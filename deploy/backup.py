"""Szyfrowana kopia zapasowa danych serwisu (BIOD-21f, RODO art. 32 ust. 1 lit. b i c).

Kopia zawiera:
  * bazę opinii (SQLite) – spójna kopia przez API kopii SQLite, także podczas pracy backendu:
      - produkcja: z kontenera backendu (--sqlite-container; baza jest w wolumenie Dockera),
      - lokalnie: z backend/data/kns.sqlite3 (albo --sqlite PLIK).
    BIOD-32: brak bazy opinii to błąd, a nie cicho pominięty plik (świadome pominięcie: --bez-opinii),
  * bazę Keycloaka (konta, skróty haseł, konfiguracja realmów):
      - produkcja: pg_dump z kontenera PostgreSQL (--pg-container),
      - lokalnie: archiwum wolumenu H2 (--kc-volume; dla pewnej spójności zatrzymaj Keycloak).

BIOD-33: szyfrowanie kluczem publicznym. Dla każdej kopii losowany jest klucz Fernet (AES-128-CBC
+ HMAC-SHA256), którym szyfrowane jest archiwum; ten klucz jest szyfrowany kluczem publicznym RSA-4096
(OAEP, SHA-256). Na serwerze jest tylko klucz publiczny – wystarcza do tworzenia kopii, ale nie do ich
odczytu. Klucz prywatny (zaszyfrowany hasłem) przechowuj poza serwerem, np. w menedżerze haseł.
Przejęcie serwera nie odsłania więc kopii, także tych przechowywanych gdzie indziej.

  python deploy/backup.py klucze [--katalog .]                     # nowa para kluczy (pyta o hasło)
  python deploy/backup.py kopia [--sqlite-container NAZWA | --sqlite PLIK | --bez-opinii]
                                [--pg-container NAZWA | --kc-volume NAZWA] [--katalog backups] [--zachowaj 14]
  python deploy/backup.py odtworz <plik.kns> <katalog>             # odszyfrowanie i rozpakowanie
  python deploy/backup.py sprawdz <plik.kns>                       # test odtwarzania (bez zapisu na dysk)

Zmienne środowiskowe: BACKUP_PUBLIC_KEY (ścieżka do klucza publicznego – kopia), BACKUP_PRIVATE_KEY
(ścieżka do klucza prywatnego – odtwarzanie), BACKUP_KEY_PASSPHRASE (hasło klucza prywatnego; bez niej
skrypt o nie pyta). Kopie w starym formacie (symetryczny BACKUP_KEY) nadal da się odczytać.

Odtworzenie: kns.sqlite3 -> backend/data/ (produkcja: wolumen backend-data); keycloak.sql ->
`psql -U keycloak keycloak` w nowym kontenerze PostgreSQL; keycloak-h2.tar.gz -> rozpakować do wolumenu
keycloak-db (Keycloak zatrzymany).
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import io
import json
import os
import sqlite3
import struct
import subprocess
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ROOT = Path(__file__).resolve().parent.parent
SQLITE = ROOT / "backend" / "data" / "kns.sqlite3"
CONTAINER_SQLITE = "/app/backend/data/kns.sqlite3"   # ścieżka bazy w kontenerze backendu
MAGIC = b"KNS-BACKUP-2\n"                            # format z kluczem publicznym (BIOD-33)
OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
# Spójna kopia bazy wewnątrz kontenera (API backup SQLite) wypisana na standardowe wyjście
SQLITE_DUMP = ("import sqlite3,sys\n"
               f"s=sqlite3.connect('file:{CONTAINER_SQLITE}?mode=ro',uri=True)\n"
               "d=sqlite3.connect(':memory:')\n"
               "s.backup(d)\n"
               "sys.stdout.buffer.write(d.serialize())\n")


def passphrase(confirm: bool = False) -> bytes:
    value = os.environ.get("BACKUP_KEY_PASSPHRASE")
    if value is None:
        value = getpass.getpass("Hasło klucza prywatnego: ")
        if confirm and value != getpass.getpass("Powtórz hasło: "):
            sys.exit("Hasła się różnią.")
    if confirm and len(value) < 12:
        sys.exit("Hasło klucza prywatnego musi mieć co najmniej 12 znaków.")
    return value.encode()


def key_path(arg: str | None, env: str, what: str) -> Path:
    path = arg or os.environ.get(env)
    if not path:
        sys.exit(f"Podaj {what} (zmienna {env}; nową parę kluczy tworzy: python deploy/backup.py klucze).")
    if not Path(path).is_file():
        sys.exit(f"Nie ma pliku klucza: {path}")
    return Path(path)


def generate_keys(directory: str) -> None:
    out = Path(directory)
    out.mkdir(parents=True, exist_ok=True)
    pub_path, priv_path = out / "kns-backup-public.pem", out / "kns-backup-private.pem"
    if pub_path.exists() or priv_path.exists():
        sys.exit(f"W {out} są już klucze kopii – nie nadpisuję ich.")
    secret = passphrase(confirm=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.BestAvailableEncryption(secret)))
    pub_path.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo))
    print(f"Klucz publiczny (na serwer, BACKUP_PUBLIC_KEY): {pub_path}\n"
          f"Klucz prywatny (POZA serwer, razem z hasłem): {priv_path}")


def encrypt(data: bytes, public_key_file: Path) -> bytes:
    public_key = serialization.load_pem_public_key(public_key_file.read_bytes())
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < 3072:
        sys.exit("Klucz publiczny musi być kluczem RSA o długości co najmniej 3072 bitów.")
    data_key = Fernet.generate_key()                        # osobny klucz dla każdej kopii
    wrapped = public_key.encrypt(data_key, OAEP)
    return MAGIC + struct.pack(">H", len(wrapped)) + wrapped + Fernet(data_key).encrypt(data)


def decrypt(blob: bytes, private_key_arg: str | None) -> bytes:
    try:
        if blob.startswith(MAGIC):
            key_file = key_path(private_key_arg, "BACKUP_PRIVATE_KEY", "klucz prywatny kopii (--klucz-prywatny)")
            try:
                private_key = serialization.load_pem_private_key(key_file.read_bytes(), password=passphrase())
            except (ValueError, TypeError):
                sys.exit("Nieprawidłowe hasło klucza prywatnego albo uszkodzony plik klucza.")
            (n,) = struct.unpack(">H", blob[len(MAGIC):len(MAGIC) + 2])
            start = len(MAGIC) + 2
            try:
                data_key = private_key.decrypt(blob[start:start + n], OAEP)
            except ValueError:
                sys.exit("Ta kopia została zaszyfrowana innym kluczem albo plik jest uszkodzony.")
            return Fernet(data_key).decrypt(blob[start + n:])
        # stary format (przed BIOD-33): symetryczny klucz BACKUP_KEY
        key = os.environ.get("BACKUP_KEY")
        if not key:
            sys.exit("To kopia w starym formacie – ustaw BACKUP_KEY, którym ją zaszyfrowano.")
        return Fernet(key.encode()).decrypt(blob)
    except (InvalidToken, struct.error):
        sys.exit("Nieprawidłowy klucz albo uszkodzony/zmieniony plik kopii.")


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


def opinions_db(args) -> bytes | None:
    if args.sqlite_container:
        data = run(["docker", "exec", args.sqlite_container, "python", "-c", SQLITE_DUMP])
    elif args.bez_opinii:
        return None
    else:
        path = Path(args.sqlite) if args.sqlite else SQLITE
        if not path.is_file():
            sys.exit(f"Nie ma bazy opinii {path}. Na produkcji użyj --sqlite-container NAZWA "
                     "(baza jest w wolumenie Dockera); świadome pominięcie: --bez-opinii.")
        data = sqlite_bytes(path)
    if not data.startswith(b"SQLite format 3\x00"):
        sys.exit("Pobrana baza opinii nie jest plikiem SQLite.")
    return data


def make_backup(args) -> Path:
    public_key_file = key_path(args.klucz_publiczny, "BACKUP_PUBLIC_KEY", "klucz publiczny kopii (--klucz-publiczny)")
    files: dict[str, bytes] = {}
    if (db := opinions_db(args)) is not None:
        files["kns.sqlite3"] = db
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
    if "onedrive" in str(out_dir.resolve()).lower():   # BIOD-35
        print("UWAGA: katalog kopii jest synchronizowany z OneDrive – kopie trafią do chmury Microsoft. "
              "Użyj katalogu spoza OneDrive (--katalog).", file=sys.stderr)
    out = out_dir / f"kns-{created.strftime('%Y%m%d-%H%M%S')}.kns"
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)   # tylko właściciel pliku
    with os.fdopen(fd, "wb") as f:
        f.write(encrypt(buf.getvalue(), public_key_file))
    for old in sorted(out_dir.glob("kns-*.kns"))[:-args.zachowaj]:  # rotacja: N najnowszych (N >= 1)
        old.unlink()
    print(f"Kopia: {out} ({', '.join(f'{n} {m['rozmiar']} B' for n, m in manifest['pliki'].items())})")
    return out


def safe_name(name: str) -> bool:
    """BIOD-33: tylko zwykła nazwa pliku – bez katalogów, „..” i ścieżek bezwzględnych."""
    return (bool(name) and name not in (".", "..") and "/" not in name and "\\" not in name
            and ":" not in name and Path(name).name == name)


def open_backup(path: str, private_key_arg: str | None) -> tuple[dict, dict[str, bytes]]:
    raw = decrypt(Path(path).read_bytes(), private_key_arg)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        members = {m.name: m for m in tar.getmembers() if m.isfile()}
        if "manifest.json" not in members:
            sys.exit("Kopia nie zawiera manifestu.")
        manifest = json.loads(tar.extractfile(members["manifest.json"]).read())
        data: dict[str, bytes] = {}
        for name, meta in manifest["pliki"].items():
            if not safe_name(name):
                sys.exit(f"Niedozwolona nazwa pliku w kopii: {name!r}")
            if name not in members:
                sys.exit(f"Brak pliku z manifestu: {name}")
            data[name] = tar.extractfile(members[name]).read()   # pliki spoza manifestu są pomijane
            if hashlib.sha256(data[name]).hexdigest() != meta["sha256"]:
                sys.exit(f"Niezgodna suma kontrolna: {name}")
    return manifest, data


def at_least_one(value: str) -> int:
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("musi być co najmniej 1")
    return n


def main() -> None:
    p = argparse.ArgumentParser(description="Szyfrowana kopia zapasowa „Kierunek na Studia”.")
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("klucze")
    g.add_argument("--katalog", default=".")
    k = sub.add_parser("kopia")
    src = k.add_mutually_exclusive_group()
    src.add_argument("--sqlite-container", help="kontener backendu (produkcja)")
    src.add_argument("--sqlite", help="plik bazy opinii (domyślnie backend/data/kns.sqlite3)")
    src.add_argument("--bez-opinii", action="store_true", help="świadomie pomiń bazę opinii")
    k.add_argument("--pg-container")
    k.add_argument("--kc-volume")
    k.add_argument("--katalog", default=str(ROOT / "backups"))
    k.add_argument("--zachowaj", type=at_least_one, default=14)
    k.add_argument("--klucz-publiczny")
    for name in ("odtworz", "sprawdz"):
        o = sub.add_parser(name)
        o.add_argument("plik")
        if name == "odtworz":
            o.add_argument("katalog")
        o.add_argument("--klucz-prywatny")
    args = p.parse_args()

    if args.cmd == "klucze":
        generate_keys(args.katalog)
    elif args.cmd == "kopia":
        make_backup(args)
    else:
        manifest, data = open_backup(args.plik, args.klucz_prywatny)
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
