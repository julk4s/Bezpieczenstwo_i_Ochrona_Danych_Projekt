# Bezpieczenstwo_i_Ochrona_Danych_Projekt
Repozytorium stworzone na potrzeby projektu studenckiego na przedmiot Bezpieczeństwo i ochrona danych. Projekt przygotowali Julia Swatowska i Marek Socha

## Architektura logowania

```
 Przeglądarka ──(ciasteczko HttpOnly z losowym ID sesji)──► Backend Flask :8000 ──(OIDC, sekret klienta)──► Keycloak :8180
      │                                                     • serwuje stronę                                  • konta, hasła (Argon2)
      └──────────── formularz logowania / rejestracji ─────────────────────────────────────────────────────►  • polityka haseł, blokada brute force
```

- **Keycloak** przechowuje konta i hasła oraz pokazuje formularze logowania i rejestracji. Pilnuje polityki haseł (min. 12 znaków, czarna lista ok. 194 tys. popularnych haseł) i blokuje konto czasowo po 5 nieudanych próbach. Stoi za **nginx** (port 8180), który ogranicza liczbę prób logowania z jednego adresu IP, a dla rejestracji stosuje osobny, ostrzejszy limit (szczegóły: BIOD-03 i BIOD-09 w [AUDYT_BEZPIECZENSTWA.md](AUDYT_BEZPIECZENSTWA.md)).
- **Backend** (`backend/app.py`) jest klientem poufnym OpenID Connect (Authorization Code Flow + PKCE S256, `state`, `nonce`). Tokeny i sekret klienta zostają na serwerze. Przeglądarka dostaje tylko ciasteczko sesji `HttpOnly; SameSite=Lax`.
- **Frontend** pyta `GET /api/me`, kto jest zalogowany. Wylogowanie to `POST /auth/logout` (z kontrolą nagłówka `Origin`), które kończy też sesję w Keycloaku.
- Backend ustawia nagłówki bezpieczeństwa (CSP bez `'unsafe-inline'`, Trusted Types, `frame-ancestors 'none'`, `X-Content-Type-Options`, `Referrer-Policy` itd.) i serwuje tylko pliki strony, nigdy `.env` ani kodu backendu. Dlatego w HTML i JS nie wolno używać atrybutów `style="…"` ani znaczników `<style>`: style należą do plików `.css`, a dynamiczne wartości ustawia się przez `element.style`.

- **Strony Keycloaka** (logowanie, rejestracja, reset i zmiana hasła, edycja danych) używają motywu `keycloak/themes/kns`, który wygląda jak reszta strony. Są wyłącznie po polsku.
- **Moje konto** (`moje-konto.html`): dane konta, przyciski „Edytuj dane” i „Zmień hasło” (otwierają formularz Keycloak przez `kc_action`), wylogowanie oraz lista własnych opinii z możliwością ich usunięcia.
- **Opinie** są zapisywane w bazie SQLite (`backend/data/kns.sqlite3`) i przypisane do konta (`sub` z tokenu Keycloak). Dodawać je mogą tylko zalogowani. Serwer sprawdza dane (kombinacja miasto/uczelnia/kierunek/stopień musi istnieć w zbiorze), pozwala na jedną opinię o danym kierunku na konto i ogranicza liczbę dodawanych opinii.

| Endpoint | Opis |
|---|---|
| `GET /auth/login`, `GET /auth/register` | przekierowanie do logowania / rejestracji w Keycloaku |
| `GET /auth/action/haslo`, `GET /auth/action/dane` | zmiana hasła / edycja danych w Keycloaku |
| `GET /auth/callback` | powrót z Keycloaka, utworzenie sesji |
| `POST /auth/logout` | wylogowanie (lokalnie i w Keycloaku) |
| `GET /api/me` | `{authenticated, user}` |
| `GET /api/opinions` | publiczna lista opinii (autor = nazwa użytkownika) |
| `POST /api/opinions` | dodanie opinii (zalogowany, JSON, kontrola `Origin`) |
| `GET /api/my/opinions` | opinie zalogowanego użytkownika |
| `DELETE /api/my/opinions/<id>` | usunięcie własnej opinii |
| `POST /auth/delete-account` | usunięcie konta w Keycloaku (z ponownym podaniem hasła) razem z opiniami |

### Prywatność (RODO)
Klauzula informacyjna i zasady publikowania opinii są w `polityka-prywatnosci.html`. Użytkownik może sam usunąć konto na stronie „Moje konto”. Keycloak usuwa wtedy konto, a backend usuwa opinie i sesje: od razu po powrocie na stronę i dodatkowo co 15 minut dla kont, których nie ma już w Keycloaku. Do tego sprawdzenia klient `kns-web` ma konto serwisowe z rolą tylko do odczytu `view-users` (ustawia je `keycloak-init`).

### Odzyskiwanie hasła
Na stronie logowania Keycloak jest link **„Nie pamiętasz hasła?”**. Po podaniu loginu lub e-maila Keycloak wysyła wiadomość z jednorazowym linkiem do ustawienia nowego hasła. Lokalnie wiadomości nie wychodzą do internetu: przechwytuje je **Mailpit**, a skrzynka jest pod adresem http://localhost:8025. Na produkcji trzeba w realmie ustawić prawdziwy serwer SMTP (Realm settings → Email).

## Uruchomienie

Wymagania: **Docker Desktop** i **Python 3.10+**.

1. **Konfiguracja**: skopiuj `.env.example` do `.env` i uzupełnij puste wartości losowymi sekretami:
   ```
   python -c "import secrets; print(secrets.token_urlsafe(32))"
   ```
2. **Keycloak**:
   ```
   docker compose up -d
   ```
   Pierwsze uruchomienie trwa ok. 1 minuty. Realm `kierunek-na-studia` i klient `kns-web` są importowane automatycznie z `keycloak/realm-kns.json`. Panel administratora: http://localhost:8180/admin (login i hasło z `.env`).
3. **Backend**:
   ```
   python -m venv .venv
   .venv\Scripts\activate          # Linux/macOS: source .venv/bin/activate
   pip install -r backend/requirements.txt
   python backend/app.py
   ```
4. Otwórz **http://localhost:8000**. Zwykły `python -m http.server` też pokaże stronę, ale logowanie będzie wtedy niedostępne.

Zatrzymanie Keycloaka: `docker compose down`. Konta zostają w wolumenie `keycloak-db`, a `docker compose down -v` usuwa je razem z nim.

> Uwaga: realm jest importowany tylko przy pierwszym starcie. Po zmianie `keycloak/realm-kns.json` albo `KNS_CLIENT_SECRET` wykonaj `docker compose down -v && docker compose up -d` (to usuwa wszystkie konta) albo zmień ustawienia w panelu administratora. Zmiany w motywie (`keycloak/themes/kns`) są widoczne od razu po odświeżeniu strony.

### Przed wdrożeniem produkcyjnym
- Keycloak w trybie `start` (nie `start-dev`) z HTTPS i bazą PostgreSQL,
- `APP_URL` z `https://` (backend włączy wtedy flagę `Secure` ciasteczka i HSTS),
- backend przez serwer WSGI (np. `waitress`, `gunicorn`), a sesje w Redisie, jeśli działa więcej niż jedna instancja,
- prawdziwy serwer SMTP zamiast Mailpit i włączenie weryfikacji adresu e-mail przy rejestracji (`verifyEmail`).
