"""Moderacja opinii (BIOD-21d, DSA art. 16 i 17) – narzędzie administratora, uruchamiane na serwerze.

Zgłoszenie przychodzi e-mailem (link „Zgłoś” przy opinii) i zawiera autora, uczelnię, kierunek,
stopień i datę. Ta para autor + uczelnia/kierunek/stopień jednoznacznie wskazuje opinię
(jedna opinia o kierunku na konto).

  python backend/moderate.py szukaj <autor>          # opinie danego autora (z identyfikatorami)
  python backend/moderate.py usun <id> "<powód>"     # usunięcie opinii + treść uzasadnienia dla autora
  python backend/moderate.py powiadomiono <id>       # zapis: uzasadnienie wysłane autorowi
  python backend/moderate.py dziennik                # wpisy dziennika moderacji

Na produkcji (kontener backendu):  docker compose -f docker-compose.prod.yml exec backend python backend/moderate.py …

Każde usunięcie jest zapisywane w backend/data/moderacja.log (data, id, autor, powód) – podstawa
odpowiedzi dla zgłaszającego i autora (DSA art. 16 ust. 5, art. 17). BIOD-36: przy usunięciu narzędzie
pobiera z Keycloaka adres e-mail autora (konto serwisowe kns-web, rola tylko do odczytu view-users)
i wypisuje gotowe uzasadnienie do wysłania; wysłanie potwierdza się poleceniem `powiadomiono`.
Wpisy starsze niż 12 miesięcy są usuwane z dziennika przy każdym uruchomieniu (polityka prywatności, pkt 4).
"""
from __future__ import annotations

import os
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"
DB = DATA_DIR / "kns.sqlite3"
LOG = DATA_DIR / "moderacja.log"
LOG_RETENTION = timedelta(days=365)

NOTICE = """Temat: Usunięcie Twojej opinii w serwisie Kierunek na Studia

Dzień dobry,

usunęliśmy Twoją opinię opublikowaną {created} jako „{author}”:
  {uni} – {major} ({degree})

Powód: {reason}
Podstawa: zasady publikowania opinii (polityka prywatności serwisu, punkt 9). Decyzję podjął
administrator po rozpatrzeniu zgłoszenia; nie korzystamy z automatycznego podejmowania decyzji.

Jeśli nie zgadzasz się z decyzją, odpowiedz na tę wiadomość – rozpatrzymy sprawę ponownie.
Możesz też dochodzić swoich praw przed sądem.

Administrator serwisu Kierunek na Studia
aknsbiod@interia.pl
"""


def now() -> datetime:
    return datetime.now(timezone.utc)


def log_entry(*fields: str) -> None:
    clean = ["".join(" " if c in "\r\n\t" else c for c in f) for f in fields]   # jeden wpis = jedna linia
    with LOG.open("a", encoding="utf-8") as f:
        f.write("\t".join([now().isoformat(timespec="seconds"), *clean]) + "\n")


def purge_log() -> int:
    """Usuwa wpisy dziennika starsze niż LOG_RETENTION. Zwraca liczbę usuniętych wpisów."""
    if not LOG.exists():
        return 0
    limit = now() - LOG_RETENTION
    keep, removed = [], 0
    for line in LOG.read_text(encoding="utf-8").splitlines(keepends=True):
        try:
            old = datetime.fromisoformat(line.split("\t", 1)[0]) < limit
        except ValueError:
            old = False                      # nieczytelna data – wpis zostaje do ręcznej oceny
        if old:
            removed += 1
        else:
            keep.append(line)
    if removed:
        tmp = LOG.with_suffix(".tmp")
        tmp.write_text("".join(keep), encoding="utf-8")
        tmp.replace(LOG)
    return removed


def author_email(user_sub: str) -> str | None:
    """Adres e-mail konta z API administratora Keycloaka. None, gdy konta nie ma albo Keycloak
    jest niedostępny (wtedy administrator szuka adresu ręcznie w panelu)."""
    try:
        import requests
        from dotenv import load_dotenv
        load_dotenv(Path(__file__).resolve().parent.parent / ".env")
        base = os.environ.get("KEYCLOAK_ADMIN_URL", "http://localhost:8181").rstrip("/")
        realm = os.environ.get("KEYCLOAK_REALM", "kierunek-na-studia")
        r = requests.post(f"{base}/realms/{realm}/protocol/openid-connect/token",
                          data={"grant_type": "client_credentials", "scope": "kc-admin-api"},
                          auth=(os.environ.get("KNS_CLIENT_ID", "kns-web"), os.environ["KNS_CLIENT_SECRET"]), timeout=5)
        r.raise_for_status()
        u = requests.get(f"{base}/admin/realms/{realm}/users/{user_sub}",
                         headers={"Authorization": f"Bearer {r.json()['access_token']}"}, timeout=5)
        return u.json().get("email") if u.status_code == 200 else None
    except Exception as exc:  # noqa: BLE001 – narzędzie ma działać także bez Keycloaka
        print(f"(Nie udało się pobrać adresu e-mail autora z Keycloaka: {exc})")
        return None


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in ("szukaj", "usun", "powiadomiono", "dziennik") or (argv[0] != "dziennik" and len(argv) < 2):
        print(__doc__)
        return 2
    if (n := purge_log()):
        print(f"Dziennik moderacji: usunięto {n} wpisów starszych niż 12 miesięcy.")
    if argv[0] == "dziennik":
        print(LOG.read_text(encoding="utf-8") if LOG.exists() else "Dziennik jest pusty.", end="")
        return 0
    if argv[0] == "powiadomiono":
        if not argv[1].isdigit():
            print("Podaj identyfikator usuniętej opinii.")
            return 2
        if not LOG.exists() or f"\tid={argv[1]}\t" not in LOG.read_text(encoding="utf-8"):
            print("W dzienniku nie ma usunięcia opinii o tym identyfikatorze.")
            return 1
        log_entry(f"id={argv[1]}", "powiadomienie=wysłano uzasadnienie do autora")
        print(f"Zapisano wysłanie uzasadnienia dla opinii {argv[1]}.")
        return 0

    db = sqlite3.connect(DB)
    db.row_factory = sqlite3.Row
    try:
        if argv[0] == "szukaj":
            rows = db.execute("SELECT id, uni, major, degree, created_at, opinion FROM opinions WHERE author = ? ORDER BY id",
                              (argv[1],)).fetchall()
            for r in rows:
                print(f"[{r['id']}] {r['created_at'][:10]} {r['uni']} – {r['major']} ({r['degree']})\n    {r['opinion']}")
            print(f"Znaleziono: {len(rows)}")
            return 0
        if len(argv) < 3 or not argv[1].isdigit() or not argv[2].strip():
            print("Podaj identyfikator opinii i powód usunięcia.")
            return 2
        reason = " ".join(argv[2].split())[:500]
        with db:
            row = db.execute("SELECT * FROM opinions WHERE id = ?", (int(argv[1]),)).fetchone()
            if row is None:
                print("Nie ma opinii o tym identyfikatorze.")
                return 1
            db.execute("DELETE FROM opinions WHERE id = ?", (int(argv[1]),))
        email = author_email(row["user_sub"])
        log_entry(f"id={argv[1]}", f"autor={row['author']}", f"powód={reason}",
                  "powiadomienie=" + ("oczekuje" if email else "brak adresu – sprawdź konto w panelu Keycloaka"))
        print(f"Usunięto opinię {argv[1]} (autor {row['author']}). Wpis w {LOG.name}.\n")
        print(f"Uzasadnienie dla autora (DSA art. 17) – wyślij na: {email or '(adres nieznany – konto usunięte albo Keycloak niedostępny)'}")
        print("-" * 72)
        print(NOTICE.format(created=row["created_at"][:10], author=row["author"], uni=row["uni"],
                            major=row["major"], degree=row["degree"], reason=reason))
        print("-" * 72)
        print(f"Po wysłaniu: python backend/moderate.py powiadomiono {argv[1]}")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
