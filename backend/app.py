"""Backend aplikacji „Kierunek na Studia”.

Wzorzec BFF (Backend-for-Frontend):
  * logowanie i rejestracja odbywają się w Keycloaku (OpenID Connect,
    Authorization Code Flow + PKCE S256, state, nonce),
  * backend jest klientem poufnym – sekret klienta i tokeny nigdy nie trafiają
    do przeglądarki,
  * przeglądarka dostaje wyłącznie losowy identyfikator sesji w podpisanym
    ciasteczku HttpOnly + SameSite=Lax; dane sesji są po stronie serwera,
  * backend serwuje też statyczne pliki strony (ta sama domena = brak CORS).

Uruchomienie:  python backend/app.py   ->   http://localhost:8000
"""
from __future__ import annotations

import logging
import os
import re
import secrets
import threading
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv
from flask import Flask, abort, jsonify, redirect, request, send_from_directory, session

from opinions import Catalog, DuplicateOpinion, OpinionStore, RateLimited, ValidationError

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(__file__).resolve().parent / "data"
load_dotenv(ROOT_DIR / ".env")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("kns")


def env(name: str, default: str | None = None) -> str:
    value = os.environ.get(name, default)
    if not value:
        raise SystemExit(f"Brak zmiennej {name} – uzupełnij plik .env (wzór: .env.example).")
    return value


def origin_of(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


APP_URL = env("APP_URL", "http://localhost:8000").rstrip("/")
KEYCLOAK_URL = env("KEYCLOAK_URL", "http://localhost:8180").rstrip("/")
REALM = env("KEYCLOAK_REALM", "kierunek-na-studia")
CLIENT_ID = env("KNS_CLIENT_ID", "kns-web")
CLIENT_SECRET = env("KNS_CLIENT_SECRET")
ISSUER = f"{KEYCLOAK_URL}/realms/{REALM}"
APP_ORIGIN = origin_of(APP_URL)
USE_HTTPS = APP_URL.startswith("https://")

SESSION_IDLE_TIMEOUT = 30 * 60        # 30 min bezczynności
SESSION_ABSOLUTE_TIMEOUT = 8 * 3600   # maks. 8 h od zalogowania

app = Flask(__name__, static_folder=None)
app.config.update(
    SECRET_KEY=os.environ.get("FLASK_SECRET_KEY") or secrets.token_urlsafe(32),
    SESSION_COOKIE_NAME="kns_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",  # Lax (nie Strict): ciasteczko musi wrócić z przekierowaniem z Keycloaka
    SESSION_COOKIE_SECURE=USE_HTTPS,
    MAX_CONTENT_LENGTH=16 * 1024,
)

oauth = OAuth(app)
oauth.register(
    name="keycloak",
    client_id=CLIENT_ID,
    client_secret=CLIENT_SECRET,
    server_metadata_url=f"{ISSUER}/.well-known/openid-configuration",
    client_kwargs={"scope": "openid profile email", "code_challenge_method": "S256"},
)


# ---------------------------------------------------------------- sesje -----
class SessionStore:
    """Sesje po stronie serwera (w pamięci). Ciasteczko zawiera tylko losowe `sid`.

    Wystarcza dla jednego procesu. Przy wielu instancjach backendu
    należy użyć wspólnego magazynu, np. Redis.
    """

    def __init__(self) -> None:
        self._data: dict[str, dict] = {}
        self._lock = threading.Lock()

    def create(self, sub: str, user: dict, id_token: str | None) -> str:
        sid = secrets.token_urlsafe(32)
        now = time.time()
        with self._lock:
            self._purge(now)
            self._data[sid] = {"sub": sub, "user": user, "id_token": id_token, "created": now, "last_seen": now}
        return sid

    def get(self, sid: str) -> dict | None:
        now = time.time()
        with self._lock:
            entry = self._data.get(sid)
            if entry is None:
                return None
            if now - entry["last_seen"] > SESSION_IDLE_TIMEOUT or now - entry["created"] > SESSION_ABSOLUTE_TIMEOUT:
                del self._data[sid]
                return None
            entry["last_seen"] = now
            return entry

    def pop(self, sid: str) -> dict | None:
        with self._lock:
            return self._data.pop(sid, None)

    def _purge(self, now: float) -> None:
        expired = [
            sid for sid, e in self._data.items()
            if now - e["last_seen"] > SESSION_IDLE_TIMEOUT or now - e["created"] > SESSION_ABSOLUTE_TIMEOUT
        ]
        for sid in expired:
            del self._data[sid]


store = SessionStore()


def current_session() -> dict | None:
    sid = session.get("sid")
    if not sid:
        return None
    entry = store.get(sid)
    if entry is None:
        session.pop("sid", None)
    return entry


# Przekierowanie po zalogowaniu tylko na własne podstrony (ochrona przed open redirect)
SAFE_NEXT = re.compile(r"/(?:[a-z0-9-]+\.html)?")


def safe_next(value: str | None) -> str:
    return value if value and SAFE_NEXT.fullmatch(value) else "/moje-konto.html"


def is_same_origin_request() -> bool:
    """Ochrona przed CSRF dla żądań POST: nagłówek Origin (lub Referer) musi wskazywać naszą stronę."""
    source = request.headers.get("Origin") or request.headers.get("Referer")
    return bool(source) and origin_of(source) == APP_ORIGIN


# ------------------------------------------------------ uwierzytelnianie -----
def start_login(registration: bool = False, kc_action: str | None = None, next_url: str | None = None):
    """Przekierowanie do Keycloaka. Authlib dodaje state, nonce i code_challenge (PKCE)
    i zapisuje je w sesji, aby sprawdzić je w /auth/callback."""
    session["next"] = safe_next(next_url or request.args.get("next"))
    redirect_uri = f"{APP_URL}/auth/callback"
    extra = {"kc_action": kc_action} if kc_action else {}
    rv = oauth.keycloak.create_authorization_url(redirect_uri, ui_locales="pl", **extra)
    oauth.keycloak.save_authorize_data(redirect_uri=redirect_uri, **rv)
    url = rv["url"]
    if registration:
        # Keycloak: endpoint /registrations przyjmuje te same parametry co /auth,
        # ale od razu pokazuje formularz rejestracji (zamiast logowania).
        url = url.replace("/protocol/openid-connect/auth?", "/protocol/openid-connect/registrations?", 1)
    return redirect(url)


@app.get("/auth/login")
def login():
    try:
        return start_login()
    except Exception:
        log.exception("Nie udało się połączyć z Keycloakiem")
        return redirect("/logowanie.html?blad=serwer")


@app.get("/auth/register")
def register():
    try:
        return start_login(registration=True)
    except Exception:
        log.exception("Nie udało się połączyć z Keycloakiem")
        return redirect("/logowanie.html?blad=serwer")


# Akcje konta wykonywane na stronach Keycloaka (w motywie strony, po polsku) –
# „Application Initiated Actions”: zwykłe logowanie OIDC z parametrem kc_action.
ACCOUNT_ACTIONS = {"haslo": "UPDATE_PASSWORD", "dane": "UPDATE_PROFILE"}


@app.get("/auth/action/<name>")
def account_action(name: str):
    kc_action = ACCOUNT_ACTIONS.get(name)
    if kc_action is None:
        abort(404)
    if current_session() is None:
        return redirect("/auth/login?next=/moje-konto.html")
    session["kc_action"] = name
    try:
        return start_login(kc_action=kc_action, next_url="/moje-konto.html")
    except Exception:
        log.exception("Nie udało się połączyć z Keycloakiem")
        return redirect("/moje-konto.html?akcja=blad")


@app.get("/auth/callback")
def callback():
    action = session.pop("kc_action", None)
    if request.args.get("error"):
        log.warning("Keycloak zwrócił błąd: %s", request.args.get("error", "")[:100])
        if action and current_session() is not None:
            return redirect("/moje-konto.html?akcja=anulowano")
        return redirect("/logowanie.html?blad=logowanie")
    try:
        # Authlib sprawdza state, wymienia kod (z code_verifier PKCE) na tokeny
        # i weryfikuje ID token: podpis (JWKS), iss, aud, exp oraz nonce.
        token = oauth.keycloak.authorize_access_token()
    except Exception:
        log.exception("Błąd podczas obsługi odpowiedzi z Keycloaka")
        return redirect("/logowanie.html?blad=logowanie")

    claims = token.get("userinfo") or {}
    next_url = safe_next(session.get("next"))
    if action:
        status = request.args.get("kc_action_status")
        result = "anulowano" if status == "cancelled" else f"{action}-ok" if status == "success" else "blad"
        next_url = f"/moje-konto.html?akcja={result}"

    old_sid = session.get("sid")
    if old_sid:
        store.pop(old_sid)
    session.clear()  # nowa sesja po zalogowaniu (ochrona przed session fixation)

    user = {
        "username": claims.get("preferred_username", ""),
        "firstName": claims.get("given_name", ""),
        "lastName": claims.get("family_name", ""),
        "email": claims.get("email", ""),
    }
    # Access/refresh token nie są przechowywane – aplikacja nie wywołuje API w imieniu użytkownika.
    # ID token zostaje tylko jako `id_token_hint` przy wylogowaniu.
    session["sid"] = store.create(claims.get("sub", ""), user, token.get("id_token"))
    log.info("Zalogowano użytkownika %s", claims.get("sub"))
    return redirect(next_url)


@app.post("/auth/logout")
def logout():
    if not is_same_origin_request():
        abort(403)
    sid = session.pop("sid", None)
    entry = store.pop(sid) if sid else None
    session.clear()

    try:
        end_session = oauth.keycloak.load_server_metadata().get("end_session_endpoint")
    except Exception:
        log.exception("Keycloak niedostępny – wylogowano tylko lokalnie")
        end_session = None
    if not end_session:
        return redirect("/logowanie.html?wylogowano=1")

    # Zakończenie sesji SSO także w Keycloaku (RP-Initiated Logout)
    params = {"client_id": CLIENT_ID, "post_logout_redirect_uri": f"{APP_URL}/auth/logged-out"}
    if entry and entry.get("id_token"):
        params["id_token_hint"] = entry["id_token"]
    return redirect(f"{end_session}?{urlencode(params)}")


@app.get("/auth/logged-out")
def logged_out():
    return redirect("/logowanie.html?wylogowano=1")


@app.get("/api/me")
def me():
    entry = current_session()
    if entry is None:
        return jsonify(authenticated=False)
    return jsonify(authenticated=True, user=entry["user"])


# ------------------------------------------------------------- opinie -----
opinion_store = OpinionStore(DATA_DIR / "kns.sqlite3", Catalog(ROOT_DIR / "dane_studenci.json"))


def api_error(status: int, message: str, **extra):
    return jsonify(error=message, **extra), status


def require_user() -> dict | None:
    entry = current_session()
    return entry if entry and entry.get("sub") else None


def check_write_request():
    """Żądania zmieniające dane: tylko z naszej strony (Origin) i tylko jako JSON
    (formularz z obcej strony nie może wysłać application/json bez zgody CORS)."""
    if not is_same_origin_request():
        return api_error(403, "Żądanie spoza strony zostało odrzucone.")
    if request.method == "POST" and not request.is_json:
        return api_error(415, "Oczekiwano danych JSON.")
    return None


@app.get("/api/opinions")
def list_opinions():
    return jsonify(opinions=opinion_store.public_list())


@app.post("/api/opinions")
def add_opinion():
    if (err := check_write_request()) is not None:
        return err
    entry = require_user()
    if entry is None:
        return api_error(401, "Zaloguj się, aby dodać opinię.")
    try:
        created = opinion_store.add(entry["sub"], entry["user"]["username"], request.get_json(silent=True))
    except ValidationError as exc:
        return api_error(400, "Popraw błędy w formularzu.", errors=exc.errors)
    except DuplicateOpinion:
        return api_error(409, "Masz już opinię o tym kierunku na tej uczelni. Możesz ją usunąć na stronie Moje konto.")
    except RateLimited:
        return api_error(429, "Dodajesz opinie zbyt często. Spróbuj ponownie za kilka minut.")
    log.info("Dodano opinię %s (użytkownik %s)", created["id"], entry["sub"])
    return jsonify(opinion=created), 201


@app.get("/api/my/opinions")
def my_opinions():
    entry = require_user()
    if entry is None:
        return api_error(401, "Zaloguj się, aby zobaczyć swoje opinie.")
    return jsonify(opinions=opinion_store.list_for_user(entry["sub"]))


@app.delete("/api/my/opinions/<int:opinion_id>")
def delete_my_opinion(opinion_id: int):
    if (err := check_write_request()) is not None:
        return err
    entry = require_user()
    if entry is None:
        return api_error(401, "Zaloguj się ponownie.")
    if not opinion_store.delete_for_user(entry["sub"], opinion_id):
        return api_error(404, "Nie znaleziono opinii.")
    log.info("Usunięto opinię %s (użytkownik %s)", opinion_id, entry["sub"])
    return "", 204


# ----------------------------------------------------- pliki statyczne -----
# Serwowane są tylko pliki strony z katalogu głównego – nigdy .env, backend/, keycloak/, .git itp.
PUBLIC_EXTENSIONS = {".html", ".css", ".js", ".svg"}
PUBLIC_FILES = {"dane_studenci.json"}


@app.get("/")
def index():
    return send_from_directory(ROOT_DIR, "index.html")


@app.get("/<path:filename>")
def public_file(filename: str):
    if "/" in filename or "\\" in filename or filename.startswith("."):
        abort(404)
    if Path(filename).suffix.lower() not in PUBLIC_EXTENSIONS and filename not in PUBLIC_FILES:
        abort(404)
    return send_from_directory(ROOT_DIR, filename)


# --------------------------------------------- nagłówki bezpieczeństwa -----
CSP = "; ".join([
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src https://fonts.gstatic.com",
    "img-src 'self' data:",
    "object-src 'self'",
    "connect-src 'self'",
    "base-uri 'self'",
    f"form-action 'self' {origin_of(KEYCLOAK_URL)}",  # wylogowanie = POST, a potem przekierowanie do Keycloaka
    "frame-ancestors 'self'",  # 'self' zamiast 'none', bo mapa.html osadza mapa_polska.svg w <object>
])


@app.after_request
def security_headers(response):
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    if USE_HTTPS:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.path.startswith(("/api/", "/auth/")):
        response.headers["Cache-Control"] = "no-store"
    return response


if __name__ == "__main__":
    port = urlsplit(APP_URL).port or 8000
    # Serwer deweloperski Flask – na produkcji uruchom aplikację przez serwer WSGI (np. waitress/gunicorn) za HTTPS.
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=port, debug=False)
