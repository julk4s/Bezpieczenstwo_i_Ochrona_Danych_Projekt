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
- Jedno konto może mieć najwyżej 10 jednoczesnych sesji w aplikacji; przy kolejnym logowaniu najstarsza sesja wygasa. Łącznie backend trzyma najwyżej 10 000 sesji, a ponad ten limit odrzuca nowe logowania (BIOD-34; zmienne `MAX_SESSIONS_PER_USER`, `MAX_SESSIONS_TOTAL`).
- W realmie aplikacji żaden klient nie przyjmuje loginu i hasła bezpośrednio w punkcie tokenów, a role domyślne nie zawierają `offline_access`. Hasło można więc sprawdzić tylko w formularzu logowania z limitem prób (BIOD-30, ustawia `keycloak-init`).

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
   pip install --require-hashes -r backend/requirements.txt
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
Przy **pierwszym** uruchomieniu (pusta baza) dołącz `-f deploy/bootstrap.yml`. Ten plik każe Keycloakowi utworzyć konto serwisowe `kns-automation`. Po zakończeniu `keycloak-init` uruchom polecenie jeszcze raz bez tego pliku, żeby sekret nie został w zmiennych kontenera Keycloaka (BIOD-37b). Kontenery działają bez zbędnych uprawnień jądra (`cap_drop: ALL`, `no-new-privileges`), a backend i proxy mają system plików tylko do odczytu (BIOD-37a).

Zmienne opisuje sekcja „Produkcja” w `.env.example`. Jeśli działa więcej niż jedna instancja backendu, sesje trzeba przenieść do Redisa.

### Utwardzenie
- **Keycloak:** wyłączona funkcja impersonation (administrator nie może zalogować się jako użytkownik). PKCE S256 jest wymagane dla wszystkich klientów logujących przez przeglądarkę, także wbudowanych (`account`). Refresh tokeny są rotowane (każdy działa tylko raz).
- **Kontenery** (lokalnie i na produkcji): `cap_drop: ALL` i `no-new-privileges`. Na produkcji dodatkowo limity pamięci i liczby procesów, system plików tylko do odczytu dla backendu i proxy oraz sprawdzanie stanu backendu.
- **nginx na produkcji:** krótkie limity czasu (ochrona przed wolnymi klientami), najwyżej 50 jednoczesnych połączeń z jednego IP, w TLS 1.2 tylko szyfry AEAD. Żądania z nieznaną nazwą hosta są odrzucane, dla HTTPS już przy uzgadnianiu TLS.
- **Backend:** waitress zamyka bezczynne połączenia po 30 s i przyjmuje najwyżej 100 połączeń naraz.

### Kopie zapasowe
`deploy/backup.py` tworzy zaszyfrowaną kopię bazy opinii i bazy Keycloaka z sumami SHA-256 w manifeście. Szyfruje **kluczem publicznym** (RSA-4096 + losowy klucz Fernet dla każdej kopii, BIOD-33). Na serwerze jest tylko klucz publiczny, więc przejęcie serwera nie pozwala odczytać kopii. Klucz prywatny jest zaszyfrowany hasłem i przechowywany poza serwerem.
```
python deploy/backup.py klucze --katalog <poza-repozytorium>         # raz, na komputerze administratora
python deploy/backup.py kopia --kc-volume <projekt>_keycloak-db      # lokalnie (opinie z backend/data + H2)
deploy/backup-prod.sh                                                 # produkcja: opinie z kontenera + pg_dump
python deploy/backup.py sprawdz <plik.kns>                            # test odtwarzania (klucz prywatny)
python deploy/backup.py odtworz <plik.kns> katalog-docelowy
```
Kopia wymaga `BACKUP_PUBLIC_KEY` (ścieżka do klucza publicznego), a odczyt `BACKUP_PRIVATE_KEY` i hasła (`BACKUP_KEY_PASSPHRASE` albo pytanie w terminalu). Kopie w starym formacie (`BACKUP_KEY`) nadal da się odczytać. Domyślnie zostaje 14 najnowszych kopii (`--zachowaj`, co najmniej 1).

Na produkcji baza opinii jest w wolumenie Dockera, dlatego `backup-prod.sh` pobiera ją z kontenera backendu (`--sqlite-container`). Brak bazy opinii kończy kopię błędem, zamiast cicho ją pominąć (BIOD-32). Uruchamiaj skrypt raz dziennie z crona, zgodnie z 14-dniowym okresem z polityki prywatności (przykładowa linia jest w skrypcie). Kopie przenoś też poza serwer i co jakiś czas sprawdzaj poleceniem `sprawdz`. Kopia H2 wymaga krótkiego zatrzymania Keycloaka, inaczej jest kopią „na gorąco”. Na produkcji używany jest PostgreSQL.

> Nie trzymaj repozytorium z `.env`, `backend/data/` i `backups/` w folderze synchronizowanym z chmurą (OneDrive, Dropbox). Pliki wykluczone z gita i tak trafią tam do zewnętrznego dostawcy (BIOD-35). `backup.py` ostrzega, gdy katalog kopii jest w OneDrive.

### Moderacja opinii
Link „Zgłoś” pod opinią otwiera e-mail do administratora. Opinię naruszającą zasady usuwa się skryptem, który zapisuje powód w `backend/data/moderacja.log`:
```
python backend/moderate.py szukaj <nazwa-autora>
python backend/moderate.py usun <id> "powód usunięcia"    # wypisuje adres autora i gotowe uzasadnienie
python backend/moderate.py powiadomiono <id>              # zapis: uzasadnienie wysłane
python backend/moderate.py dziennik
```
Na produkcji: `docker compose -f docker-compose.prod.yml exec backend python backend/moderate.py …`. Przy usunięciu skrypt pobiera z Keycloaka adres e-mail autora (konto serwisowe `kns-web`, tylko odczyt) i wypisuje uzasadnienie wymagane przez DSA art. 17. Wpisy dziennika starsze niż 12 miesięcy są usuwane automatycznie (BIOD-36).

### Aktualizacje zależności
Dependabot (`.github/dependabot.yml`) co tydzień sprawdza biblioteki Pythona, obrazy Docker (`docker-compose*.yml`, `backend/`, `deploy/`) i akcje GitHub. Nie proponuje nowych wersji głównych ani nowych gałęzi Pythona i nginx. Te aktualizacje wymagają migracji (np. PostgreSQL: `pg_upgrade`) i robi się je ręcznie (BIOD-31). Workflow `.github/workflows/security.yml` (każdy push i co tydzień) uruchamia `pip-audit` oraz skan Trivy obrazów backendu i proxy (błąd przy podatności HIGH/CRITICAL z dostępną poprawką) i obrazów zewnętrznych (tylko raport).

Zależności Pythona instaluje się z `backend/requirements.txt`, który przypina wersje i skróty SHA-256 wszystkich pakietów. Wersje bezpośrednie są w `backend/requirements.in`. Po jego zmianie wygeneruj plik ponownie:
```
pip install pip-tools
pip-compile --generate-hashes --no-emit-index-url --strip-extras --output-file=backend/requirements.txt backend/requirements.in
pip-audit --require-hashes -r backend/requirements.txt
```
Ten układ (`.in` + plik z `pip-compile`) rozpoznaje Dependabot i aktualizuje oba pliki. Obrazy bazowe (`backend/Dockerfile`, `deploy/proxy.Dockerfile`), akcje GitHub i obraz Trivy w CI są przypięte skrótem. Obraz backendu nie zawiera `pip` (BIOD-31).

> Aktualizacja Keycloaka z 26.0 do 26.8 zmieniła domyślne dane logowania do wbudowanej bazy H2. Dlatego `docker-compose.yml` ustawia `KC_DB_USERNAME=sa` i `KC_DB_PASSWORD=password` dla wolumenu utworzonego przez starszą wersję. To dotyczy tylko bazy deweloperskiej w kontenerze.
