"""Moderacja opinii (BIOD-21d, DSA art. 16) – narzędzie administratora, uruchamiane na serwerze.

Zgłoszenie przychodzi e-mailem (link „Zgłoś” przy opinii) i zawiera autora, uczelnię, kierunek,
stopień i datę. Ta para autor + uczelnia/kierunek/stopień jednoznacznie wskazuje opinię
(jedna opinia o kierunku na konto).

  python backend/moderate.py szukaj <autor>        # opinie danego autora (z identyfikatorami)
  python backend/moderate.py usun <id> "<powód>"   # usunięcie opinii naruszającej zasady

Każde usunięcie jest zapisywane w backend/data/moderacja.log (data, id, autor, powód) –
podstawa odpowiedzi dla zgłaszającego i autora (DSA art. 16 ust. 5, art. 17).
"""
from __future__ import annotations

import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"
DB = DATA_DIR / "kns.sqlite3"
LOG = DATA_DIR / "moderacja.log"


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[0] not in ("szukaj", "usun"):
        print(__doc__)
        return 2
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
        with db:
            row = db.execute("SELECT author FROM opinions WHERE id = ?", (int(argv[1]),)).fetchone()
            if row is None:
                print("Nie ma opinii o tym identyfikatorze.")
                return 1
            db.execute("DELETE FROM opinions WHERE id = ?", (int(argv[1]),))
        reason = " ".join(argv[2].split())[:500]
        with LOG.open("a", encoding="utf-8") as f:
            f.write(f"{datetime.now(timezone.utc).isoformat(timespec='seconds')}\tid={argv[1]}\tautor={row['author']}\tpowód={reason}\n")
        print(f"Usunięto opinię {argv[1]} (autor {row['author']}). Wpis w {LOG.name}.")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
