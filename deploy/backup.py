"""Szyfrowana kopia zapasowa danych serwisu (BIOD-21f, RODO art. 32 ust. 1 lit. b i c).

Kopia zawiera:
  * bazę opinii (SQLite) – spójna kopia przez API kopii SQLite, także podczas pracy backendu,
  * bazę Keycloaka (konta, skróty haseł, konfiguracja realmów):
      - produkcja: pg_dump z kontenera PostgreSQL (--pg-container),
      - lokalnie: archiwum wolumenu H2 (--kc-volume; dla pewnej spójności zatrzymaj Keycloak).
Całość jest pakowana do tar i szyfrowana (Fernet: AES-128-CBC + HMAC-SHA256) kluczem z BACKUP_KEY.
Klucz przechowuj OSOBNO (menedżer haseł) – bez niego kopii nie da się odtworzyć, a kopia bez klucza
jest bezużyteczna dla kogoś, kto ją przejmie. Kopie przechowuj także poza serwerem.

  python deploy/backup.py klucz                                    # nowy klucz BACKUP_KEY
  python deploy/backup.py kopia [--pg-container NAZWA | --kc-volume NAZWA] [--katalog backups] [--zachowaj 14]
  python deploy/backup.py odtworz <plik.kns> <katalog>             # odszyfrowanie i rozpakowanie
  python deploy/backup.py sprawdz <plik.kns>                       # test odtwarzania (bez zapisu na dysk)

Odtworzenie: kns.sqlite3 -> backend/data/; keycloak.sql -> `psql -U keycloak keycloak` w nowym
kontenerze PostgreSQL; keycloak-h2.tar.gz -> rozpakować do wolumenu keycloak-db (Keycloak zatrzymany).
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

ROOT = Path(__file__).resolve().parent.parent
SQLITE = ROOT / "backend" / "data" / "kns.sqlite3"


def fernet() -> Fernet:
    key = os.environ.get("BACKUP_KEY")
    if not key:
        sys.exit("Brak zmiennej BACKUP_KEY (wygeneruj: python deploy/backup.py klucz).")
    return Fernet(key.encode())


def sqlite_bytes(path: Path) -> bytes:
    src = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    dst = sqlite3.connect(":memory:")
    try:
        src.backup(dst)                       # spójna migawka mimo równoległych zapisów
        return dst.serialize()
    finally:
        src.close()
        dst.close()


def run(cmd: list[str]) -> bytes:
    res = subprocess.run(cmd, capture_output=True)
    if res.returncode != 0:
        sys.exit(f"Polecenie nie powiodło się ({' '.join(cmd[:4])} …): {res.stderr.decode(errors='replace')[-500:]}")
    return res.stdout


def make_backup(args) -> Path:
    files: dict[str, bytes] = {}
    if SQLITE.exists():
        files["kns.sqlite3"] = sqlite_bytes(SQLITE)
    if args.pg_container:
        files["keycloak.sql"] = run(["docker", "exec", args.pg_container, "pg_dump", "-U", "keycloak", "--no-owner", "keycloak"])
    if args.kc_volume:
        files["keycloak-h2.tar.gz"] = run(["docker", "run", "--rm", "-v", f"{args.kc_volume}:/data:ro",
                                           "nginx:1.30.9-alpine", "tar", "czf", "-", "-C", "/data", "h2"])
    if not files:
        sys.exit("Nie ma czego kopiować.")
    created = datetime.now(timezone.utc)
    manifest = {"utworzono": created.isoformat(timespec="seconds"),
                "pliki": {n: {"rozmiar": len(b), "sha256": hashlib.sha256(b).hexdigest()} for n, b in files.items()}}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in {**files, "manifest.json": json.dumps(manifest, ensure_ascii=False, indent=2).encode()}.items():
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(data), int(created.timestamp())
            tar.addfile(info, io.BytesIO(data))
    out_dir = Path(args.katalog)
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"kns-{created.strftime('%Y%m%d-%H%M%S')}.kns"
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)   # tylko właściciel pliku
    with os.fdopen(fd, "wb") as f:
        f.write(fernet().encrypt(buf.getvalue()))
    for old in sorted(out_dir.glob("kns-*.kns"))[:-args.zachowaj]:  # rotacja: N najnowszych
        old.unlink()
    print(f"Kopia: {out} ({', '.join(f'{n} {m['rozmiar']} B' for n, m in manifest['pliki'].items())})")
    return out


def open_backup(path: str) -> tuple[dict, dict[str, bytes]]:
    try:
        raw = fernet().decrypt(Path(path).read_bytes())
    except InvalidToken:
        sys.exit("Nieprawidłowy klucz albo uszkodzony/zmieniony plik kopii.")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        data = {m.name: tar.extractfile(m).read() for m in tar.getmembers() if m.isfile()}
    manifest = json.loads(data.pop("manifest.json"))
    for name, meta in manifest["pliki"].items():
        if hashlib.sha256(data.get(name, b"")).hexdigest() != meta["sha256"]:
            sys.exit(f"Niezgodna suma kontrolna: {name}")
    return manifest, data


def main() -> None:
    p = argparse.ArgumentParser(description="Szyfrowana kopia zapasowa „Kierunek na Studia”.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("klucz")
    k = sub.add_parser("kopia")
    k.add_argument("--pg-container")
    k.add_argument("--kc-volume")
    k.add_argument("--katalog", default=str(ROOT / "backups"))
    k.add_argument("--zachowaj", type=int, default=14)
    o = sub.add_parser("odtworz")
    o.add_argument("plik")
    o.add_argument("katalog")
    s = sub.add_parser("sprawdz")
    s.add_argument("plik")
    args = p.parse_args()

    if args.cmd == "klucz":
        print(Fernet.generate_key().decode())
    elif args.cmd == "kopia":
        make_backup(args)
    else:
        manifest, data = open_backup(args.plik)
        if "kns.sqlite3" in data:
            db = sqlite3.connect(":memory:")
            db.deserialize(data["kns.sqlite3"])
            ok = db.execute("PRAGMA integrity_check").fetchone()[0]
            n = db.execute("SELECT count(*) FROM opinions").fetchone()[0]
            print(f"kns.sqlite3: integralność {ok}, opinii: {n}")
        if args.cmd == "odtworz":
            out = Path(args.katalog)
            out.mkdir(parents=True, exist_ok=True)
            for name, b in data.items():
                (out / name).write_bytes(b)
            print(f"Odtworzono do {out}: {', '.join(data)} (kopia z {manifest['utworzono']})")
        else:
            print(f"Kopia z {manifest['utworzono']} poprawna: {', '.join(data)}")


if __name__ == "__main__":
    main()
