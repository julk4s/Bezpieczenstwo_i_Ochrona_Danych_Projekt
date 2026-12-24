"""Opinie użytkowników przypisane do kont Keycloak (SQLite).

Bezpieczeństwo:
  * wyłącznie zapytania parametryzowane (ochrona przed SQL injection),
  * walidacja po stronie serwera – miasto/uczelnia/kierunek/stopień muszą istnieć
    w zbiorze dane_studenci.json, ocena 1–5, opinia 20–500 znaków,
  * właścicielem opinii jest `sub` z ID tokenu (stały identyfikator konta w Keycloaku);
    publicznie widoczna jest tylko nazwa użytkownika, nigdy `sub` ani e-mail,
  * ograniczenie liczby dodawanych opinii (rate limiting) na konto.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
import unicodedata
from collections import defaultdict, deque
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

STATUSES = ("Student", "Absolwent")
OPINION_MIN, OPINION_MAX = 20, 500
RATE_LIMIT_COUNT, RATE_LIMIT_WINDOW = 5, 10 * 60   # maks. 5 opinii na 10 minut na konto
PUBLIC_LIMIT = 200

SCHEMA = """
CREATE TABLE IF NOT EXISTS opinions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_sub    TEXT    NOT NULL,
    author      TEXT    NOT NULL,
    city        TEXT    NOT NULL,
    uni         TEXT    NOT NULL,
    major       TEXT    NOT NULL,
    degree      TEXT    NOT NULL,
    rating      INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5),
    status      TEXT    NOT NULL CHECK (status IN ('Student', 'Absolwent')),
    opinion     TEXT    NOT NULL CHECK (length(opinion) BETWEEN 20 AND 500),
    created_at  TEXT    NOT NULL,
    UNIQUE (user_sub, uni, major, degree)
);
CREATE INDEX IF NOT EXISTS idx_opinions_user ON opinions (user_sub);
"""


class ValidationError(Exception):
    def __init__(self, errors: dict[str, str]):
        super().__init__("validation")
        self.errors = errors


class DuplicateOpinion(Exception):
    pass


class RateLimited(Exception):
    pass


def _norm(value: str) -> str:
    return unicodedata.normalize("NFC", str(value)).strip()


def _clean_text(value: str) -> str:
    """Usuwa znaki sterujące (poza nową linią) i normalizuje Unicode."""
    value = unicodedata.normalize("NFC", str(value)).replace("\r\n", "\n")
    return "".join(ch for ch in value if ch == "\n" or unicodedata.category(ch)[0] != "C").strip()


class Catalog:
    """Dozwolone kombinacje (miasto, uczelnia, kierunek, stopień) ze zbioru danych."""

    def __init__(self, data_file: Path):
        records = json.loads(data_file.read_text(encoding="utf-8"))
        self._index: dict[tuple[str, str, str, str], str] = {}
        for r in records:
            city = _norm(r.get("miasto", ""))
            key = (city.casefold(), _norm(r.get("uczelnia", "")),
                   _norm(r.get("kierunek_studiów", "")), _norm(r.get("rodzaj_studiów", "")))
            if all(key):
                self._index.setdefault(key, city)

    def canonical_city(self, city: str, uni: str, major: str, degree: str) -> str | None:
        return self._index.get((_norm(city).casefold(), _norm(uni), _norm(major), _norm(degree)))


class OpinionStore:
    def __init__(self, db_file: Path, catalog: Catalog):
        db_file.parent.mkdir(parents=True, exist_ok=True)
        self._db_file = db_file
        self._catalog = catalog
        self._rate: dict[str, deque] = defaultdict(deque)
        self._rate_lock = threading.Lock()
        with self._connect() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def _connect(self):
        """Połączenie z automatycznym commit/rollback i zamknięciem."""
        db = sqlite3.connect(self._db_file, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    # ---------------------------------------------------------- odczyt -----
    def public_list(self) -> list[dict]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT author, city, uni, major, degree, rating, status, opinion, created_at "
                "FROM opinions ORDER BY created_at DESC, id DESC LIMIT ?", (PUBLIC_LIMIT,)
            ).fetchall()
        # BIOD-10 (minimalizacja danych): publicznie tylko data dodania, bez godziny co do sekundy
        return [{**dict(r), "created_at": r["created_at"][:10]} for r in rows]

    def list_for_user(self, user_sub: str) -> list[dict]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT id, city, uni, major, degree, rating, status, opinion, created_at "
                "FROM opinions WHERE user_sub = ? ORDER BY created_at DESC, id DESC", (user_sub,)
            ).fetchall()
        return [dict(r) for r in rows]

    # ----------------------------------------------------------- zapis -----
    def validate(self, payload: dict) -> dict:
        if not isinstance(payload, dict):
            raise ValidationError({"form": "Nieprawidłowe dane formularza."})
        get = lambda k: payload.get(k) if isinstance(payload.get(k), str) else ""
        city, uni, major, degree = (_norm(get(k)) for k in ("city", "uni", "major", "degree"))
        status = get("status")
        opinion = _clean_text(get("opinion"))
        rating = payload.get("rating")

        errors: dict[str, str] = {}
        if not city:
            errors["city"] = "Wybierz miasto."
        if not uni:
            errors["uni"] = "Wybierz uczelnię."
        if not major:
            errors["major"] = "Wybierz kierunek."
        if not degree:
            errors["degree"] = "Wybierz stopień studiów."
        canonical_city = None
        if not errors:
            canonical_city = self._catalog.canonical_city(city, uni, major, degree)
            if canonical_city is None:
                errors["major"] = "Wybrana kombinacja miasta, uczelni, kierunku i stopnia nie istnieje w danych."
        if not (isinstance(rating, int) and not isinstance(rating, bool) and 1 <= rating <= 5):
            errors["rating"] = "Wybierz ocenę od 1 do 5."
        if status not in STATUSES:
            errors["status"] = "Wybierz swój status."
        if not (OPINION_MIN <= len(opinion) <= OPINION_MAX):
            errors["opinion"] = f"Opinia musi mieć od {OPINION_MIN} do {OPINION_MAX} znaków."
        if payload.get("terms") is not True:
            errors["terms"] = "Musisz zaakceptować zasady publikowania opinii."
        if errors:
            raise ValidationError(errors)
        return {"city": canonical_city, "uni": uni, "major": major, "degree": degree,
                "rating": rating, "status": status, "opinion": opinion}

    def _check_rate(self, user_sub: str) -> None:
        now = time.monotonic()
        with self._rate_lock:
            q = self._rate[user_sub]
            while q and now - q[0] > RATE_LIMIT_WINDOW:
                q.popleft()
            if len(q) >= RATE_LIMIT_COUNT:
                raise RateLimited()
            q.append(now)

    def add(self, user_sub: str, author: str, payload: dict) -> dict:
        data = self.validate(payload)
        self._check_rate(user_sub)
        created = datetime.now(timezone.utc).isoformat(timespec="seconds")
        try:
            with self._connect() as db:
                cur = db.execute(
                    "INSERT INTO opinions (user_sub, author, city, uni, major, degree, rating, status, opinion, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (user_sub, author, data["city"], data["uni"], data["major"], data["degree"],
                     data["rating"], data["status"], data["opinion"], created),
                )
                new_id = cur.lastrowid
        except sqlite3.IntegrityError as exc:
            if "UNIQUE" in str(exc):
                raise DuplicateOpinion() from exc
            raise
        return {"id": new_id, **data, "created_at": created}

    def user_subs(self) -> set[str]:
        """Identyfikatory kont, które mają opinie (do sprzątania danych usuniętych kont)."""
        with self._connect() as db:
            return {row[0] for row in db.execute("SELECT DISTINCT user_sub FROM opinions")}

    def delete_all_for_user(self, user_sub: str) -> int:
        """Usuwa wszystkie opinie konta (RODO art. 17 – usunięcie konta). Zwraca ich liczbę."""
        with self._connect() as db:
            return db.execute("DELETE FROM opinions WHERE user_sub = ?", (user_sub,)).rowcount

    def delete_for_user(self, user_sub: str, opinion_id: int) -> bool:
        """Usuwa opinię tylko wtedy, gdy należy do danego konta (ochrona przed IDOR)."""
        with self._connect() as db:
            cur = db.execute("DELETE FROM opinions WHERE id = ? AND user_sub = ?", (opinion_id, user_sub))
            return cur.rowcount == 1
