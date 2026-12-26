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
| `POST /auth/backchannel-logout` | wywoływany przez Keycloak (serwer–serwer): koniec sesji w Keycloaku kończy sesję w aplikacji |
| `GET /api/me` | `{authenticated, user}` |
| `GET /api/opinions` | publiczna lista opinii (autor = nazwa użytkownika) |
| `POST /api/opinions` | dodanie opinii (zalogowany, JSON, kontrola `Origin`) |
| `GET /api/my/opinions` | opinie zalogowanego użytkownika |
| `DELETE /api/my/opinions/<id>` | usunięcie własnej opinii |
| `POST /auth/delete-account` | usunięcie konta w Keycloaku (z ponownym podaniem hasła) razem z opiniami |

### Prywatność (RODO)
Klauzula informacyjna i zasady publikowania opinii są w `polityka-prywatnosci.html`. Użytkownik może sam usunąć konto na stronie „Moje konto”. Keycloak usuwa wtedy konto, a backend usuwa opinie i sesje: od razu po powrocie na stronę i dodatkowo co 15 minut dla kont, których nie ma już w Keycloaku. Do tego sprawdzenia klient `kns-web` ma konto serwisowe z rolą tylko do odczytu `view-users` (ustawia je `keycloak-init`).

### Rejestracja i sesje
- Rejestracja wymaga potwierdzenia adresu e-mail. Formularz pyta tylko o nazwę użytkownika i e-mail, a hasło ustawia się po kliknięciu linku z wiadomości. Dzięki temu nikt nie założy konta z hasłem na cudzy adres (BIOD-14).
- Gdy sesja kończy się w Keycloaku (wylogowanie z innego urządzenia, „wyloguj sesje” u administratora, zmiana hasła), Keycloak wywołuje `POST /auth/backchannel-logout` i backend kończy sesję w aplikacji. Przed zapisem lub usunięciem opinii backend sprawdza, czy konto nie zostało zablokowane (BIOD-13). Wynik pamięta przez 30 s, a sprawdza go dopiero po walidacji danych (BIOD-25).
- Konta, które przez 7 dni nie potwierdziły adresu e-mail i nie mają hasła, usuwa usługa `keycloak-cleanup` (co 6 godzin, BIOD-28).

### Panel administratora
Panel Keycloaka jest pod osobnym adresem **http://localhost:8181/admin**. Pod adresem publicznym (8180) ścieżki `/admin` i `/realms/master` zwracają 404 (BIOD-15). Konto administratora ma nazwę z `KC_ADMIN_USER` i hasło z `KC_ADMIN_PASSWORD`. Przy pierwszym logowaniu Keycloak każe skonfigurować kod jednorazowy (OTP) w aplikacji uwierzytelniającej w telefonie. **Zrób to od razu po pierwszym uruchomieniu, a potem zmień hasło** (Account → Signing in), bo do konfiguracji OTP wystarczy samo hasło z `.env` (BIOD-22).

Na porcie 8181 działa tylko panel (`/admin`, `/realms/master`, `/resources`) i punkt tokenów realmu aplikacji dla backendu. Rejestracja, logowanie i konsola konta realmu aplikacji są tam niedostępne (404) i działają tylko pod adresem publicznym z limitami (BIOD-26). Logowania do panelu i czynności administratorów trafiają do dziennika zdarzeń realmu `master` (90 dni, BIOD-27).

`keycloak-init` i `keycloak-cleanup` logują się kontem serwisowym `kns-automation` (`KC_AUTOMATION_SECRET`). Przy pierwszym uruchomieniu (tryb pełny) konto zakłada administratora, a na końcu **samo odbiera sobie rolę `admin`**. Później (tryb ograniczony) może zarządzać tylko realmem aplikacji i czytać konta realmu `master`, więc wyciek sekretu nie daje przejęcia panelu (BIOD-23). Zmiany w realmie `master` (np. polityka haseł) wprowadza się w panelu albo uruchamiając `keycloak-init` z kontem administratora.

### Odzyskiwanie hasła
Na stronie logowania Keycloak jest link **„Nie pamiętasz hasła?”**. Po podaniu loginu lub e-maila Keycloak wysyła wiadomość z jednorazowym linkiem do ustawienia nowego hasła. Lokalnie wiadomości nie wychodzą do internetu: przechwytuje je **Mailpit**, a skrzynka jest pod adresem http://localhost:8025 (login `kns`, hasło `MAILPIT_PASSWORD` z `.env`). Na produkcji trzeba w realmie ustawić prawdziwy serwer SMTP (Realm settings → Email).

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
   Pierwsze uruchomienie trwa ok. 1 minuty. Realm `kierunek-na-studia` i klient `kns-web` są importowane automatycznie z `keycloak/realm-kns.json`. Panel administratora: http://localhost:8181/admin (login i hasło z `.env`, przy pierwszym logowaniu konfiguracja OTP).
3. **Backend**:
   ```
   python -m venv .venv
   .venv\Scripts\activate          # Linux/macOS: source .venv/bin/activate
   pip install --require-hashes -r backend/requirements.lock
   python backend/app.py
   ```
   Backend działa na serwerze WSGI **waitress**.
4. Otwórz **http://localhost:8000**. Zwykły `python -m http.server` też pokaże stronę, ale logowanie będzie wtedy niedostępne.

Zatrzymanie Keycloaka: `docker compose down`. Konta zostają w wolumenie `keycloak-db`, a `docker compose down -v` usuwa je razem z nim.

> Uwaga: realm jest importowany tylko przy pierwszym starcie. Po zmianie `keycloak/realm-kns.json` albo `KNS_CLIENT_SECRET` wykonaj `docker compose down -v && docker compose up -d` (to usuwa wszystkie konta) albo zmień ustawienia w panelu administratora. Zmiany w motywie (`keycloak/themes/kns`) są widoczne od razu po odświeżeniu strony.

### Wdrożenie produkcyjne (BIOD-16)
Plik `docker-compose.prod.yml` uruchamia wszystko w kontenerach:
- Keycloak w trybie `start` z bazą PostgreSQL i stałym adresem (`KC_HOSTNAME`),
- nginx z TLS dla aplikacji i Keycloaka, z przekierowaniem HTTP→HTTPS i HSTS. Certyfikaty umieść w `deploy/certs/fullchain.pem` i `deploy/certs/privkey.pem`, np. z Let's Encrypt. Ten katalog jest w `.gitignore`,
- backend na waitress, z `APP_URL` z `https://`, więc ciasteczko ma flagę `Secure`,
- prawdziwy serwer SMTP (`KC_SMTP_*`) zamiast Mailpita,
- panel administratora dostępny tylko z adresów `ADMIN_ALLOW_CIDR` (sieć administracyjna lub VPN).

```
docker compose -f docker-compose.prod.yml --env-file .env.prod up -d --build
```
Zmienne opisuje sekcja „Produkcja” w `.env.example`. Jeśli działa więcej niż jedna instancja backendu, sesje trzeba przenieść do Redisa.

### Kopie zapasowe
`deploy/backup.py` tworzy zaszyfrowaną (Fernet) kopię bazy opinii i bazy Keycloaka z sumami SHA-256 w manifeście:
```
python deploy/backup.py klucz                                  # raz: wygeneruj BACKUP_KEY i zapisz poza serwerem
python deploy/backup.py kopia --kc-volume <projekt>_keycloak-db # lokalnie (H2)
python deploy/backup.py kopia --pg-container <kontener-postgres> # produkcja (pg_dump)
python deploy/backup.py sprawdz backups/kns-RRRRMMDD-GGMMSS.kns
python deploy/backup.py odtworz backups/kns-RRRRMMDD-GGMMSS.kns katalog-docelowy
```
Klucz jest w zmiennej `BACKUP_KEY`. Kopie trafiają do `backups/` (w `.gitignore`), domyślnie zostaje 14 najnowszych (`--zachowaj`). Uruchamiaj raz dziennie (cron / Harmonogram zadań), żeby zgadzało się z okresem 14 dni z polityki prywatności. Kopia H2 wymaga krótkiego zatrzymania Keycloaka albo jest kopią „na gorąco” – do produkcji służy PostgreSQL.

### Moderacja opinii
Link „Zgłoś” pod opinią otwiera e-mail do administratora. Opinię naruszającą zasady usuwa się skryptem, który zapisuje powód w `backend/data/moderacja.log`:
```
python backend/moderate.py szukaj <nazwa-autora>
python backend/moderate.py usun <id> "powód usunięcia"
```

### Aktualizacje zależności
Dependabot (`.github/dependabot.yml`) co tydzień sprawdza biblioteki Pythona, obrazy Docker i akcje GitHub. Workflow `.github/workflows/security.yml` (każdy push i co tydzień) uruchamia `pip-audit` oraz skan Trivy obrazów backendu i proxy (błąd przy podatności HIGH/CRITICAL z dostępną poprawką) i obrazów zewnętrznych (tylko raport).

Zależności Pythona instaluje się z `backend/requirements.lock`, który przypina wersje i skróty SHA-256 wszystkich pakietów. Po zmianie `backend/requirements.txt` wygeneruj go ponownie:
```
pip install pip-tools
pip-compile --generate-hashes --no-emit-index-url --strip-extras --output-file=backend/requirements.lock backend/requirements.txt
pip-audit --require-hashes -r backend/requirements.lock
```
Obraz bazowy w `backend/Dockerfile` jest przypięty skrótem (`python:3.13-slim@sha256:…`); Dependabot aktualizuje go razem ze skrótem.

> Aktualizacja Keycloaka z 26.0 do 26.8 zmieniła domyślne dane logowania do wbudowanej bazy H2. Dlatego `docker-compose.yml` ustawia `KC_DB_USERNAME=sa` i `KC_DB_PASSWORD=password` dla wolumenu utworzonego przez starszą wersję. To dotyczy tylko bazy deweloperskiej w kontenerze.
