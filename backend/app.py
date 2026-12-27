"""Backend aplikacji „Kierunek na Studia”.

Wzorzec BFF (Backend-for-Frontend):
  * logowanie i rejestracja odbywają się w Keycloaku (OpenID Connect,
    Authorization Code Flow + PKCE S256, state, nonce),
  * backend jest klientem poufnym – sekret klienta i tokeny nigdy nie trafiają
    do przeglądarki,
  * przeglądarka dostaje wyłącznie losowy identyfikator sesji w podpisanym
    ciasteczku HttpOnly + SameSite=Lax; dane sesji są po stronie serwera,
  * backend serwuje też statyczne pliki strony (ta sama domena = brak CORS).

Uruchomienie:  python backend/app.py   ->   http://localhost:8000   (serwer WSGI waitress)
"""
from __future__ import annotations

import gzip
import logging
import os
import re
import secrets
import threading
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit

import requests
from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv
from flask import Flask, Response, abort, jsonify, redirect, request, send_from_directory, session
from joserfc import jws
from joserfc import jwt as jose_jwt
from joserfc.jwk import KeySet
from joserfc.jws import JWSRegistry
from werkzeug.security import safe_join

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
# BIOD-15: API administratora Keycloaka nie jest dostępne pod publicznym adresem (8180),
# tylko przez osobny port administracyjny proxy (lokalnie 127.0.0.1:8181).
KEYCLOAK_ADMIN_URL = env("KEYCLOAK_ADMIN_URL", "http://localhost:8181").rstrip("/")
REALM = env("KEYCLOAK_REALM", "kierunek-na-studia")
CLIENT_ID = env("KNS_CLIENT_ID", "kns-web")
CLIENT_SECRET = env("KNS_CLIENT_SECRET")
ISSUER = f"{KEYCLOAK_URL}/realms/{REALM}"
APP_ORIGIN = origin_of(APP_URL)
USE_HTTPS = APP_URL.startswith("https://")

SESSION_IDLE_TIMEOUT = 30 * 60        # 30 min bezczynności
SESSION_ABSOLUTE_TIMEOUT = 8 * 3600   # maks. 8 h od zalogowania
# BIOD-34: limity sesji w pamięci – jedno konto nie może zwiększać zużycia pamięci bez końca
# (np. seria logowań przez SSO). Przy przekroczeniu limitu na konto usuwana jest najstarsza sesja
# tego konta; przy przekroczeniu limitu łącznego nowe logowania są odrzucane.
MAX_SESSIONS_PER_USER = int(os.environ.get("MAX_SESSIONS_PER_USER", "10"))
MAX_SESSIONS_TOTAL = int(os.environ.get("MAX_SESSIONS_TOTAL", "10000"))

app = Flask(__name__, static_folder=None)
app.config.update(
    SECRET_KEY=os.environ.get("FLASK_SECRET_KEY") or secrets.token_urlsafe(32),
    # BIOD-21b: przy HTTPS prefiks __Host- – przeglądarka przyjmie ciasteczko tylko z flagą Secure,
    # Path=/ i bez Domain (subdomena nie może go nadpisać ani podrzucić).
    SESSION_COOKIE_NAME="__Host-kns_session" if USE_HTTPS else "kns_session",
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
    # BIOD-24: limit czasu każdego połączenia z Keycloakiem (metadane, klucze, wymiana kodu) –
    # bez niego zawieszony Keycloak blokowałby wątki serwera bez końca.
    client_kwargs={"scope": "openid profile email", "code_challenge_method": "S256", "default_timeout": 5},
)


# ---------------------------------------------------------------- sesje -----
class SessionLimitReached(Exception):
    pass


class SessionStore:
    """Sesje po stronie serwera (w pamięci). Ciasteczko zawiera tylko losowe `sid`.

    Wystarcza dla jednego procesu. Przy wielu instancjach backendu
    należy użyć wspólnego magazynu, np. Redis.
    """

    def __init__(self) -> None:
        self._data: dict[str, dict] = {}
        self._lock = threading.Lock()

    def create(self, sub: str, user: dict, id_token: str | None, kc_sid: str | None) -> str:
        """`kc_sid` – identyfikator sesji w Keycloaku (claim `sid` ID tokenu), potrzebny,
        żeby wylogowanie kanałem zwrotnym zakończyło dokładnie tę sesję."""
        sid = secrets.token_urlsafe(32)
        now = time.time()
        with self._lock:
            self._purge(now)
            own = sorted((e["created"], k) for k, e in self._data.items() if e["sub"] == sub)
            for _, old in own[:max(0, len(own) - MAX_SESSIONS_PER_USER + 1)]:
                del self._data[old]                       # BIOD-34: najstarsze sesje tego konta
            if len(self._data) >= MAX_SESSIONS_TOTAL:
                raise SessionLimitReached()
            self._data[sid] = {"sub": sub, "user": user, "id_token": id_token, "kc_sid": kc_sid,
                               "created": now, "last_seen": now}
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

    def drop_user(self, sub: str) -> int:
        """Kończy wszystkie sesje danego konta (np. po jego usunięciu lub zablokowaniu)."""
        with self._lock:
            sids = [sid for sid, e in self._data.items() if e["sub"] == sub]
            for sid in sids:
                del self._data[sid]
        return len(sids)

    def drop_kc_session(self, kc_sid: str) -> int:
        """Kończy sesje aplikacji powiązane z sesją Keycloaka `kc_sid`."""
        with self._lock:
            sids = [sid for sid, e in self._data.items() if e.get("kc_sid") == kc_sid]
            for sid in sids:
                del self._data[sid]
        return len(sids)

    def subs(self) -> set[str]:
        with self._lock:
            return {e["sub"] for e in self._data.values()}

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


# ------------------------------------------- usuwanie kont (RODO art. 17) -----
# Konto usuwa Keycloak (akcja delete_account, z ponownym podaniem hasła), ale po usunięciu
# nie wraca do aplikacji. Dlatego backend sam sprawdza, czy konto nadal istnieje, i usuwa
# dane, które przechowuje (opinie, sesje):
#   * od razu, gdy użytkownik wróci na stronę po usunięciu konta (/api/me),
#   * okresowo (CLEANUP_INTERVAL), co obejmuje też konta usunięte przez administratora.
# BIOD-13: konto zablokowane (enabled=false) traci sesje w aplikacji, ale jego opinie zostają.
# Konto serwisowe klienta ma w Keycloaku tylko rolę realm-management/view-users (odczyt).
CLEANUP_INTERVAL = 15 * 60
KEYCLOAK_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
ACTIVE, DISABLED, MISSING = "active", "disabled", "missing"


class KeycloakUsers:
    def __init__(self) -> None:
        self._token: str | None = None
        self._expires = 0.0
        self._lock = threading.Lock()

    def _admin_token(self) -> str:
        with self._lock:
            if self._token and time.time() < self._expires - 30:
                return self._token
            r = requests.post(f"{KEYCLOAK_ADMIN_URL}/realms/{REALM}/protocol/openid-connect/token",
                              # kc-admin-api: od Keycloaka 26.8.2 wymagany scope (audience) API administratora
                              data={"grant_type": "client_credentials", "scope": "kc-admin-api"},
                              auth=(CLIENT_ID, CLIENT_SECRET), timeout=5)
            r.raise_for_status()
            data = r.json()
            self._token, self._expires = data["access_token"], time.time() + int(data.get("expires_in", 60))
            return self._token

    def status(self, sub: str) -> str:
        """ACTIVE / DISABLED / MISSING. Gdy nie da się tego ustalić (Keycloak niedostępny,
        brak uprawnień), rzuca wyjątek – wtedy nic nie jest usuwane."""
        if not KEYCLOAK_ID.fullmatch(sub or ""):
            raise ValueError("nieprawidłowy identyfikator konta")
        r = requests.get(f"{KEYCLOAK_ADMIN_URL}/admin/realms/{REALM}/users/{sub}",
                         headers={"Authorization": f"Bearer {self._admin_token()}"}, timeout=5)
        if r.status_code == 404:
            return MISSING
        if r.status_code == 200:
            return ACTIVE if r.json().get("enabled") is True else DISABLED
        raise RuntimeError(f"Keycloak zwrócił HTTP {r.status_code}")


kc_users = KeycloakUsers()


def erase_user_data(sub: str) -> None:
    removed = opinion_store.delete_all_for_user(sub)
    store.drop_user(sub)
    log.info("Usunięto dane konta %s (opinie: %d, sesje zakończone)", sub, removed)


def apply_account_status(sub: str, status: str) -> None:
    if status == MISSING:
        erase_user_data(sub)
    elif status == DISABLED and store.drop_user(sub):
        log.info("Konto %s jest zablokowane – sesje zakończone", sub)


def cleanup_deleted_accounts() -> None:
    """Usuwa opinie i sesje kont usuniętych z Keycloaka; kończy sesje kont zablokowanych."""
    for sub in opinion_store.user_subs() | store.subs():
        try:
            apply_account_status(sub, kc_users.status(sub))
        except ValueError:
            continue
        except Exception as exc:  # Keycloak niedostępny – spróbujemy przy następnym przebiegu
            log.warning("Sprzątanie usuniętych kont przerwane: %s", exc)
            return


def _cleanup_loop() -> None:
    time.sleep(10)
    while True:
        cleanup_deleted_accounts()
        time.sleep(CLEANUP_INTERVAL)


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


# BIOD-06 (RODO art. 17): usunięcie konta. POST z kontrolą Origin, żeby obca strona nie mogła
# rozpocząć tej operacji. Keycloak pokazuje stronę z potwierdzeniem i usuwa konto, a po powrocie
# (/auth/callback) backend usuwa opinie konta i kończy sesję.
@app.post("/auth/delete-account")
def delete_account():
    if not is_same_origin_request():
        abort(403)
    entry = current_session()
    if entry is None:
        return redirect("/logowanie.html")
    entry["pending_delete"] = True  # sprawdzane w /api/me po powrocie z Keycloaka
    session["kc_action"] = "usun"
    try:
        return start_login(kc_action="delete_account", next_url="/moje-konto.html")
    except Exception:
        log.exception("Nie udało się połączyć z Keycloakiem")
        return redirect("/moje-konto.html?akcja=blad")


OAUTH_ERRORS = {
    "access_denied", "invalid_request", "unauthorized_client", "unsupported_response_type",
    "invalid_scope", "server_error", "temporarily_unavailable", "login_required",
    "interaction_required", "consent_required", "account_selection_required",
    "invalid_request_uri", "invalid_request_object", "request_not_supported",
}


@app.get("/auth/callback")
def callback():
    """Powrót z Keycloaka po logowaniu, rejestracji albo akcji konta: weryfikacja odpowiedzi,
    nowa sesja serwerowa i przekierowanie. Hasło użytkownika nigdy nie trafia do backendu –
    wpisuje się je tylko na stronie Keycloaka, który przechowuje jego skrót Argon2id."""
    action = session.pop("kc_action", None)
    if request.args.get("error"):
        # BIOD-19: do logu trafia tylko kod z listy (RFC 6749 / OIDC), nigdy tekst z adresu –
        # znaki nowej linii pozwalałyby dopisać do logu fałszywe wpisy.
        error = request.args.get("error")
        log.warning("Keycloak zwrócił błąd: %s", error if error in OAUTH_ERRORS else "(nieznany kod)")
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
    try:
        session["sid"] = store.create(claims.get("sub", ""), user, token.get("id_token"), claims.get("sid"))
    except SessionLimitReached:
        log.warning("Osiągnięto łączny limit sesji (%d) – logowanie odrzucone", MAX_SESSIONS_TOTAL)
        return redirect("/logowanie.html?blad=serwer")
    log.info("Zalogowano użytkownika %s", claims.get("sub"))
    return redirect(next_url)


# BIOD-13: OIDC Back-Channel Logout 1.0. Keycloak wywołuje ten adres (serwer–serwer), gdy sesja
# użytkownika kończy się w Keycloaku: wylogowanie na innym urządzeniu, „wyloguj wszystkie sesje”
# u administratora, zmiana hasła z wylogowaniem pozostałych sesji. Żądanie nie pochodzi
# z przeglądarki, więc zamiast kontroli Origin backend sprawdza podpisany logout token.
BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout"
LOGOUT_TOKEN_CLAIMS = jose_jwt.JWTClaimsRegistry(
    iss={"essential": True, "value": ISSUER},
    aud={"essential": True, "value": CLIENT_ID},
    iat={"essential": True},
    jti={"essential": True},
    leeway=60,
)


JWKS_REFRESH_INTERVAL = 60
_jwks_lock = threading.Lock()
_jwks_refreshed_at = 0.0


def logout_token_keys(kid: str | None) -> KeySet:
    """Klucze realmu z pamięci. BIOD-24: ponowne pobranie z Keycloaka tylko wtedy, gdy token
    wskazuje nieznany `kid` (Keycloak zmienił klucze), i nie częściej niż raz na 60 s – inaczej
    każdy błędny token z internetu wymuszałby zapytanie do Keycloaka."""
    global _jwks_refreshed_at
    jwks = oauth.keycloak.fetch_jwk_set()
    if kid and not any(k.get("kid") == kid for k in jwks.get("keys", [])):
        with _jwks_lock:
            refresh = time.time() - _jwks_refreshed_at >= JWKS_REFRESH_INTERVAL
            if refresh:
                _jwks_refreshed_at = time.time()
        if refresh:
            jwks = oauth.keycloak.fetch_jwk_set(force=True)
    return KeySet.import_key_set(jwks)


def verify_logout_token(raw: str) -> dict:
    """Podpis (klucze realmu z JWKS, tylko RS256), iss, aud, iat/exp, zdarzenie
    backchannel-logout, brak nonce, obecne sub lub sid – wymagania specyfikacji, pkt 2.6."""
    if not raw or len(raw) > 8192:
        raise ValueError("brak lub zbyt długi logout token")
    header = jws.extract_compact(raw.encode("ascii")).protected  # błędny format -> wyjątek, bez zapytań do Keycloaka
    if header.get("alg") != "RS256":
        raise ValueError("niedozwolony algorytm")
    token = jose_jwt.decode(raw, logout_token_keys(header.get("kid")), registry=JWSRegistry(algorithms=["RS256"]))
    claims = token.claims
    LOGOUT_TOKEN_CLAIMS.validate(claims)
    if not isinstance(claims.get("events"), dict) or BACKCHANNEL_EVENT not in claims["events"]:
        raise ValueError("brak zdarzenia backchannel-logout")
    if "nonce" in claims or not (claims.get("sub") or claims.get("sid")):
        raise ValueError("nieprawidłowy logout token")
    return claims


@app.post("/auth/backchannel-logout")
def backchannel_logout():
    raw = request.form.get("logout_token", "")
    try:
        claims = verify_logout_token(raw)
    except Exception as exc:
        log.warning("Odrzucono logout token: %s", type(exc).__name__)
        return api_error(400, "invalid_request")
    dropped = store.drop_kc_session(claims["sid"]) if claims.get("sid") else store.drop_user(claims["sub"])
    log.info("Wylogowanie kanałem zwrotnym: konto %s, zakończone sesje: %d", claims.get("sub"), dropped)
    return "", 200


@app.post("/auth/logout")
def logout():
    """Wylogowanie: usunięcie sesji serwerowej i zakończenie sesji SSO w Keycloaku.
    Tylko POST z naszej strony – obca strona nie może wylogować użytkownika (CSRF)."""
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
    """Kto jest zalogowany – jedyne źródło tej informacji dla skryptu strony.
    Zwraca tylko nazwę, imię, nazwisko i e-mail; nigdy tokenów ani identyfikatora sesji."""
    entry = current_session()
    if entry is None:
        return jsonify(authenticated=False)
    if entry.get("pending_delete"):
        try:
            deleted = kc_users.status(entry["sub"]) == MISSING
        except Exception as exc:
            log.warning("Nie udało się sprawdzić konta w Keycloaku: %s", exc)
            deleted = False
        if deleted:
            erase_user_data(entry["sub"])
            session.clear()
            return jsonify(authenticated=False, deleted=True)
    return jsonify(authenticated=True, user=entry["user"])


# ------------------------------------------------------------- opinie -----
opinion_store = OpinionStore(DATA_DIR / "kns.sqlite3", Catalog(ROOT_DIR / "dane_studenci.json"))


def api_error(status: int, message: str, **extra):
    return jsonify(error=message, **extra), status


def require_user() -> dict | None:
    entry = current_session()
    return entry if entry and entry.get("sub") else None


ACCOUNT_CHECK_CACHE = 30


def require_active_user():
    """BIOD-13: przed zapisem (dodanie/usunięcie opinii) sprawdza w Keycloaku, czy konto nadal
    istnieje i nie jest zablokowane. Zwraca (sesja, None) albo (None, odpowiedź z błędem).
    Gdy Keycloak nie odpowiada, zapis jest odrzucany (bezpieczniej niż przepuścić)."""
    entry = require_user()
    if entry is None:
        return None, api_error(401, "Zaloguj się ponownie.")
    # BIOD-25: wynik „konto aktywne” jest pamiętany w sesji przez 30 s, żeby seria żądań (także
    # błędnych) nie generowała zapytań do Keycloaka. Wylogowanie i zablokowanie z wylogowaniem
    # działają od razu (back-channel logout); samo zablokowanie – najpóźniej po 30 s.
    if time.time() - entry.get("active_checked_at", 0) < ACCOUNT_CHECK_CACHE:
        return entry, None
    try:
        status = kc_users.status(entry["sub"])
    except Exception as exc:
        log.warning("Nie udało się sprawdzić konta w Keycloaku: %s", exc)
        return None, api_error(503, "Serwis logowania jest chwilowo niedostępny. Spróbuj ponownie za chwilę.")
    if status != ACTIVE:
        apply_account_status(entry["sub"], status)
        session.clear()
        return None, api_error(401, "Twoja sesja wygasła. Zaloguj się ponownie.")
    entry["active_checked_at"] = time.time()
    return entry, None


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
    if require_user() is None:
        return api_error(401, "Zaloguj się, aby dodać opinię.")
    entry, err = require_active_user()
    if err is not None:
        return err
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
    entry, err = require_active_user()
    if err is not None:
        return err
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


# BIOD-08: lokalne pliki czcionki – tylko te dwa pliki (bez dowolnych ścieżek w katalogu fonts/)
FONT_FILES = {"inter-latin-wght-normal.woff2", "inter-latin-ext-wght-normal.woff2"}


@app.get("/fonts/<name>")
def font_file(name: str):
    if name not in FONT_FILES:
        abort(404)
    return send_from_directory(ROOT_DIR / "fonts", name, mimetype="font/woff2", max_age=30 * 24 * 3600)


# BIOD-11: kompresja gzip plików statycznych (głównie 4,4 MB dane_studenci.json).
# Tylko pliki publiczne – odpowiedzi /api i /auth NIE są kompresowane (ochrona przed BREACH).
GZIP_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".json": "application/json",
}
GZIP_MIN_SIZE = 1024
_gzip_cache: dict[str, tuple[float, int, bytes]] = {}
_gzip_lock = threading.Lock()


def _accepts_gzip() -> bool:
    """Czy przeglądarka przyjmuje gzip (nagłówek Accept-Encoding, z obsługą q=0 = „nie”)."""
    for part in request.headers.get("Accept-Encoding", "").split(","):
        token, _, params = part.strip().partition(";")
        if token.strip().lower() in ("gzip", "*"):
            q = params.strip().replace(" ", "")
            return q not in ("q=0", "q=0.0", "q=0.00", "q=0.000")
    return False


def _gzipped(path: Path) -> tuple[float, int, bytes]:
    """Skompresowana zawartość pliku; liczona raz i trzymana w pamięci, dopóki plik się nie zmieni."""
    st = path.stat()
    key = str(path)
    with _gzip_lock:
        hit = _gzip_cache.get(key)
        if hit and hit[0] == st.st_mtime and hit[1] == st.st_size:
            return hit
    data = gzip.compress(path.read_bytes(), compresslevel=6, mtime=0)
    entry = (st.st_mtime, st.st_size, data)
    with _gzip_lock:
        _gzip_cache[key] = entry
    return entry


@app.get("/<path:filename>")
def public_file(filename: str):
    # BIOD-18: tylko zwykła nazwa pliku z katalogu strony. Dwukropek odrzucony, bo w Windows
    # „D:plik.html” to ścieżka na innym dysku (pathlib zignorowałby ROOT_DIR).
    if any(c in filename for c in "/\\:\0") or filename.startswith("."):
        abort(404)
    suffix = Path(filename).suffix.lower()
    if suffix not in PUBLIC_EXTENSIONS and filename not in PUBLIC_FILES:
        abort(404)
    joined = safe_join(str(ROOT_DIR), filename)
    path = Path(joined).resolve() if joined else None
    if path is None or path.parent != ROOT_DIR:
        abort(404)
    if suffix in GZIP_TYPES and path.is_file() and path.stat().st_size >= GZIP_MIN_SIZE:
        if _accepts_gzip():
            mtime, size, data = _gzipped(path)
            response = Response(data, mimetype=GZIP_TYPES[suffix])
            response.headers["Content-Encoding"] = "gzip"
            # Osobny ETag dla wariantu skompresowanego (inne bajty niż oryginał).
            response.set_etag(f"{int(mtime * 1000)}-{size}-gz")
            response.last_modified = mtime
            response.cache_control.no_cache = True
        else:
            response = send_from_directory(ROOT_DIR, filename)
        response.vary.add("Accept-Encoding")
        return response.make_conditional(request)
    return send_from_directory(ROOT_DIR, filename)


# --------------------------------------------- nagłówki bezpieczeństwa -----
# BIOD-07: Content Security Policy i pozostałe nagłówki bezpieczeństwa.
# Bez 'unsafe-inline' także dla stylów: style są tylko w plikach .css (atrybuty style="..."
# i znaczniki <style> są blokowane; skrypt ustawia style wyłącznie przez CSSOM).
def build_csp(frame_ancestors: str) -> str:
    return "; ".join([
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "font-src 'self'",            # BIOD-08: czcionka z naszego serwera, nie z Google Fonts
        "img-src 'self' data:",
        "object-src 'self'",          # mapa.html osadza mapa_polska.svg w <object>
        "frame-src 'self'",           # Chromium traktuje <object> z SVG jak ramkę – tylko własne zasoby
        "connect-src 'self'",
        "base-uri 'none'",
        f"form-action 'self' {origin_of(KEYCLOAK_URL)}",  # wylogowanie/usunięcie konta = POST, potem Keycloak
        f"frame-ancestors {frame_ancestors}",
        # BIOD-04: przeglądarka odrzuca przypisanie zwykłego tekstu do innerHTML/outerHTML/
        # insertAdjacentHTML/document.write. HTML można wstawić tylko przez jedyną politykę „kns”
        # (setHTML() w scrypt.js), która przyjmuje wyłącznie fragmenty z auto-kodującego html`...`.
        "require-trusted-types-for 'script'",
        "trusted-types kns",
        *(["upgrade-insecure-requests"] if USE_HTTPS else []),
    ])


# Żadna strona nie może być osadzona w ramce (ochrona przed clickjackingiem).
# Wyjątek: mapa SVG, którą osadza nasza własna strona mapa.html.
CSP = build_csp("'none'")
CSP_EMBEDDABLE = build_csp("'self'")
EMBEDDABLE = {"/mapa_polska.svg"}


@app.after_request
def security_headers(response):
    embeddable = request.path in EMBEDDABLE
    response.headers["Content-Security-Policy"] = CSP_EMBEDDABLE if embeddable else CSP
    response.headers["X-Frame-Options"] = "SAMEORIGIN" if embeddable else "DENY"  # starsze przeglądarki
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    if USE_HTTPS:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.path.startswith(("/api/", "/auth/")):
        response.headers["Cache-Control"] = "no-store"
    return response


if __name__ == "__main__":
    threading.Thread(target=_cleanup_loop, name="kns-cleanup", daemon=True).start()
    # BIOD-16: produkcyjny serwer WSGI waitress zamiast serwera deweloperskiego Werkzeuga
    # (limity nagłówków i treści żądań, odporność na wolnych klientów). HTTPS zapewnia proxy
    # przed aplikacją (docker-compose.prod.yml). ident="kns" – BIOD-07: nagłówek Server bez wersji.
    from waitress import serve

    port = int(os.environ.get("PORT") or urlsplit(APP_URL).port or 8000)
    host = os.environ.get("HOST", "127.0.0.1")
    log.info("Aplikacja działa: %s (serwer waitress, %s:%d)", APP_URL, host, port)
    # Za proxy HTTPS (produkcja) waitress przyjmuje X-Forwarded-* tylko od adresu TRUSTED_PROXY.
    proxy = {"trusted_proxy": os.environ["TRUSTED_PROXY"],
             "trusted_proxy_headers": "x-forwarded-for x-forwarded-proto"} if os.environ.get("TRUSTED_PROXY") else {}
    # Utwardzenie: bezczynne połączenie zamykane po 30 s (domyślnie 120 s), maks. 100 połączeń naraz.
    serve(app, host=host, port=port, ident="kns", threads=8, max_request_body_size=64 * 1024,
          channel_timeout=30, connection_limit=100, **proxy)
