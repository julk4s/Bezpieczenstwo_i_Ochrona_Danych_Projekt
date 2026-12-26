# Audyt bezpieczeństwa nr 3 – „Kierunek na Studia”

| | |
|---|---|
| **Data** | 26.12.2026 |
| **Wersja kodu** | commit `b0b7471` + niezacommitowane poprawki audytu nr 2 (BIOD-12 – BIOD-20) w katalogu roboczym |
| **Poprzednie audyty** | [AUDYT_BEZPIECZENSTWA.md](AUDYT_BEZPIECZENSTWA.md) (BIOD-01 – BIOD-11), [AUDYT_BEZPIECZENSTWA_2.md](AUDYT_BEZPIECZENSTWA_2.md) (BIOD-12 – BIOD-21) |
| **Zakres** | przede wszystkim elementy dodane lub zmienione w poprawkach audytu nr 2: wylogowanie kanałem zwrotnym, sprawdzanie stanu konta, port administracyjny, konto serwisowe `kns-automation`, weryfikacja e-mail, Keycloak 26.8.4, serwer waitress, [docker-compose.prod.yml](docker-compose.prod.yml); dodatkowo powtórny przegląd zależności, sekretów i polityki prywatności |
| **Metody** | przegląd kodu i konfiguracji; testy na działającej aplikacji (żądania HTTP, API administratora Keycloaka, dzienniki proxy nginx, skrzynka Mailpit); `pip-audit` |
| **Poprawki** | 26.12.2026 – BIOD-23 do BIOD-28 i uwagi BIOD-29; BIOD-22 wymaga działania właściciela (szczegóły: „Status” przy każdym zagrożeniu i [rozdział 5](#5-weryfikacja-poprawek)) |

---

## 1. Podsumowanie

Poprawki z audytu nr 2 działają: wszystkie testy regresji przechodzą, a zależności Pythona nie mają znanych podatności. Nie znaleziono luk krytycznych ani wysokich.

Nowe ustalenia dotyczą głównie samych poprawek:

1. **Okno przed konfiguracją OTP administratora.** Nowe konto administratora czeka na pierwsze logowanie, przy którym ustawia się OTP. Do tego czasu osoba znająca hasło może zarejestrować **własne** urządzenie OTP.
2. **Konto serwisowe `kns-automation` ma pełne uprawnienia administratora** i omija OTP: wystarczy sekret z `.env`.
3. **Wzmocnienie ataku odmowy usługi przez endpoint wylogowania kanałem zwrotnym.** Każdy błędny token powoduje zapytanie backendu do Keycloaka, a połączenia z Keycloakiem przez Authlib nie mają limitu czasu.

| ID | Zagrożenie | Poziom | Status (26.12.2026) |
|---|---|---|---|
| [BIOD-22](#biod-22--okno-przed-konfiguracją-otp-administratora) | Okno przed konfiguracją OTP administratora | 🟡 Średni | ⚠️ Wymaga działania właściciela |
| [BIOD-23](#biod-23--konto-serwisowe-kns-automation-z-pełnymi-uprawnieniami-bez-mfa) | Konto serwisowe `kns-automation` z pełnymi uprawnieniami, bez MFA | 🟡 Średni | ✅ Usunięta |
| [BIOD-24](#biod-24--wzmocnienie-ataku-odmowy-usługi-przez-back-channel-logout) | Wzmocnienie ataku odmowy usługi przez back-channel logout; brak limitów czasu połączeń z Keycloakiem | 🟡 Średni | ✅ Usunięta |
| [BIOD-25](#biod-25--zapytanie-do-keycloaka-przy-każdym-żądaniu-zapisu-opinii) | Zapytanie do Keycloaka przy każdym żądaniu zapisu opinii, także nieprawidłowym | 🟢 Niski | ✅ Usunięta |
| [BIOD-26](#biod-26--port-administracyjny-udostępnia-cały-keycloak-bez-limitu-rejestracji) | Port administracyjny udostępnia cały Keycloak, bez limitu rejestracji | 🟢 Niski | ✅ Usunięta |
| [BIOD-27](#biod-27--brak-dziennika-logowań-do-panelu-administratora) | Brak dziennika logowań do panelu administratora | 🟢 Niski | ✅ Usunięta |
| [BIOD-28](#biod-28--konta-z-niepotwierdzonym-adresem-nie-są-usuwane) | Konta z niepotwierdzonym adresem nie są usuwane | 🟢 Niski | ✅ Usunięta |
| [BIOD-29](#biod-29--uwagi-informacyjne) | Uwagi informacyjne | ⚪ Informacyjny | ✅ Rozwiązane / świadomie przyjęte |

Skala: 🔴 krytyczny · 🟠 wysoki · 🟡 średni · 🟢 niski · ⚪ informacyjny. Poziom uwzględnia obecne wdrożenie lokalne (porty tylko z `localhost`) i skutki po publikacji.

---

## 2. Szczegóły

### BIOD-22 – Okno przed konfiguracją OTP administratora

**Poziom:** 🟡 Średni · ASVS V2.2 / V2.8 (MFA dla kont uprzywilejowanych) · OWASP A07:2021

**Dowód.** Konto administratora w realmie `master` ma wymaganą akcję `CONFIGURE_TOTP`, ale wciąż tylko poświadczenie `password` (API administratora). OTP nie zostało jeszcze skonfigurowane.

**Opis.** Wymagana akcja `CONFIGURE_TOTP` oznacza, że przy **pierwszym** logowaniu hasłem Keycloak pokazuje kod QR i zapisuje urządzenie OTP osoby, która się zalogowała. Do czasu tego logowania hasło nadal jest jedynym składnikiem. Jeśli pierwszy zaloguje się ktoś, kto zna hasło (np. z kopii `.env`), zarejestruje własną aplikację OTP i przejmie konto na stałe. Hasło administratora jest też tym samym hasłem, które miało wcześniej tymczasowe konto `admin`.

**Skutek.** Pełna kontrola nad Keycloakiem: wszystkie konta, dane i ustawienia bezpieczeństwa.

**Rekomendacja.**
- Od razu zalogować się do panelu (http://localhost:8181/admin) i skonfigurować OTP.
- Następnie zmienić hasło administratora (Konto → Hasło) i wpisać nowe do `.env` albo usunąć je z `.env`. Po utworzeniu konta `keycloak-init` już go nie potrzebuje.
- Rozważyć drugie konto administratora z OTP jako awaryjne; Keycloak nie ma kodów zapasowych domyślnie włączonych.

**Status (26.12.2026): ⚠️ Wymaga działania właściciela.** Konfiguracji OTP nie da się zautomatyzować: kod QR skanuje się telefonem osoby, która będzie administratorem. Po poprawce BIOD-23 konto serwisowe celowo nie może już zmieniać kont w realmie `master`, więc nikt poza administratorem nie dokończy tego kroku. Do wykonania przez właściciela:
1. Otworzyć http://localhost:8181/admin i zalogować się kontem z `KC_ADMIN_USER` i hasłem z `KC_ADMIN_PASSWORD`.
2. Zeskanować kod QR aplikacją uwierzytelniającą (np. Aegis, Google Authenticator, Microsoft Authenticator) i wpisać kod.
3. Zmienić hasło (menu konta → *Manage account* → *Signing in* → *Password*), a nowego hasła nie wpisywać do `.env`.
4. Sprawdzić w *Users* → konto administratora → *Credentials*, że są dwa poświadczenia: `password` i `otp`.

Ryzyko do tego czasu jest mniejsze niż w chwili audytu: hasło administratora jest tylko w `.env`, a sekret `kns-automation` nie daje już uprawnień administratora. README opisuje ten krok jako obowiązkowy po pierwszym uruchomieniu.

---

### BIOD-23 – Konto serwisowe `kns-automation` z pełnymi uprawnieniami, bez MFA

**Poziom:** 🟡 Średni · ASVS V1.4 / V2.10 (konta usług, zasada najmniejszych uprawnień) · OWASP A01:2021

**Dowód.** Konto serwisowe klienta `kns-automation` w realmie `master` ma rolę **`admin`** i ustawienie `fullScopeAllowed: true`, a Keycloak ostrzega w logach, że ten przełącznik jest przestarzały. Logowanie odbywa się samym sekretem klienta (`client_credentials`), bez OTP. Sekret jest w `.env` i trafia do kontenera `keycloak-init` przy każdym `docker compose up`.

**Opis.** OTP administratora (BIOD-15) chroni logowanie człowieka. `kns-automation` daje te same uprawnienia bez drugiego składnika, więc wyciek `.env` nadal oznacza pełne przejęcie Keycloaka. Przed poprawką BIOD-15 ten sam skutek miało hasło administratora w `.env`, więc to nie pogorszenie, ale też jeszcze nie pełne zamknięcie ryzyka.

**Skutek.** Kto ma sekret i dostęp do punktu tokenów realmu `master` (lokalnie port 8181, na produkcji sieć Dockera albo `ADMIN_ALLOW_CIDR`), ten jest administratorem.

**Rekomendacja.**
- Ograniczyć role do potrzebnych: w realmie aplikacji `realm-management` (`manage-realm`, `manage-users`, `manage-clients`), w realmie `master` uprawnienia do jego polityki haseł i kont administratorów. Wyłączyć `fullScopeAllowed`.
- Na produkcji trzymać sekret w menedżerze sekretów i podawać go tylko przy wdrożeniu, a nie w stałym `.env` na serwerze. Okresowo go zmieniać.
- Opcjonalnie wyłączać klienta po konfiguracji i włączać go ręcznie (z panelu, z OTP) przed kolejnym wdrożeniem.

**Status (26.12.2026): ✅ Usunięta.**
- [configure.sh](keycloak/init/configure.sh) działa w dwóch trybach. **Pełny**, przy pierwszym uruchomieniu: zakłada administratora z OTP, włącza dziennik realmu `master` i na końcu odbiera kontu serwisowemu rolę `admin`. Zostają mu tylko role `realm-management` realmu aplikacji (`manage-realm`, `manage-users`, `manage-clients`, `view-*`, `query-*`, `view-events`) oraz `view-users` / `query-users` w realmie `master`. **Ograniczony**, przy kolejnych uruchomieniach: konfiguruje tylko realm aplikacji, a kroki dotyczące realmu `master` pomija z komunikatem.
- Test z sekretem konta serwisowego: zmiana hasła administratora, zmiana ustawień realmu `master`, utworzenie konta w `master` i nadanie roli `admin` → **403**. Konfiguracja realmu aplikacji i usuwanie niepotwierdzonych kont działają.
- `fullScopeAllowed` zostaje włączone. Token zawiera i tak tylko role, które konto ma, a te są już minimalne. Wyłączenie wymagałoby powielenia tych ról w mapowaniu zakresów i nic by nie dodało.
- Na produkcji sekret nadal trzeba trzymać w menedżerze sekretów i okresowo zmieniać; to zalecenie organizacyjne. Wyciek sekretu daje teraz dostęp do realmu aplikacji, ale nie do panelu i kont administratorów.

---

### BIOD-24 – Wzmocnienie ataku odmowy usługi przez back-channel logout

**Poziom:** 🟡 Średni · OWASP A04:2021 Insecure Design · CWE-400, CWE-1088 (brak limitu czasu)

**Dowód.**
- 20 żądań `POST /auth/backchannel-logout` z błędnym tokenem (bez logowania) dało **20 zapytań** backendu do Keycloaka o klucze (`/protocol/openid-connect/certs`), co widać w dzienniku proxy nginx. W [app.py](backend/app.py) (`verify_logout_token`) każdy błąd dekodowania powoduje pobranie kluczy na nowo (`fetch_jwk_set(force=True)`).
- Klient OAuth Authlib jest zarejestrowany bez `timeout` (`client_kwargs` ma tylko `scope` i `code_challenge_method`). Pobieranie metadanych i kluczy oraz wymiana kodu na tokeny czekają na Keycloaka bez limitu czasu. Zapytania przez `requests` w `KeycloakUsers` mają `timeout=5`.
- waitress obsługuje żądania w 8 wątkach (`threads=8`).
- Na produkcji ([deploy/nginx.prod.conf.template](deploy/nginx.prod.conf.template)) endpoint jest dostępny z internetu pod adresem aplikacji, choć Keycloak wywołuje backend bezpośrednio w sieci Dockera (`http://backend:8000`).

**Skutek.**
- Każdy w internecie może wymusić dowolną liczbę zapytań backendu do Keycloaka.
- Gdy Keycloak zwalnia albo przestaje odpowiadać, wątki waitress czekają bez końca. Po zajęciu 8 wątków cała aplikacja, także strony statyczne, przestaje odpowiadać.

**Rekomendacja.**
- Pobierać klucze na nowo tylko przy nieznanym `kid` w nagłówku tokenu i nie częściej niż np. raz na 60 s.
- Ustawić limit czasu dla Authlib: `client_kwargs={..., "timeout": 5}`.
- Na produkcji zablokować `/auth/backchannel-logout` na proxy (`location = /auth/backchannel-logout { deny all; }`), bo Keycloak i tak omija proxy. Lokalnie można przyjmować go tylko z adresów sieci Dockera.
- Ewentualnie limit żądań na proxy dla `/auth/` i `/api/`.

**Status (26.12.2026): ✅ Usunięta.**
- Authlib: `client_kwargs={"default_timeout": 5}`, czyli każde połączenie z Keycloakiem (tokeny, klucze, dane użytkownika) kończy się po 5 s.
- `verify_logout_token`: tokeny dłuższe niż 8 KB i z algorytmem innym niż RS256 są odrzucane przed jakimkolwiek zapytaniem. Klucze są pobierane na nowo tylko przy nieznanym `kid` i nie częściej niż raz na 60 s (blokada wątków).
- Proxy produkcyjne: `location = /auth/backchannel-logout { return 404; }` oraz limit 2 żądania/s (z zapasem 40) z jednego IP dla `/auth/` i `/api/`. Keycloak wywołuje backend bezpośrednio pod `http://backend:8000`.
- Test: 31 błędnych tokenów (niepoprawny format, podpis bez znanego klucza, 10 × nieznany `kid`, za długi) → 31 × 400 i najwyżej 2 pobrania kluczy (pierwsze wczytanie + 1 odświeżenie). Token podpisany obcym kluczem → 400, sesja trwa (test BIOD-13). `nginx -t` na szablonie produkcyjnym przechodzi.

---

### BIOD-25 – Zapytanie do Keycloaka przy każdym żądaniu zapisu opinii

**Poziom:** 🟢 Niski · CWE-770

**Dowód.** 15 nieprawidłowych `POST /api/opinions` (odpowiedź 400) od zalogowanego użytkownika dało 16 zapytań do API administratora Keycloaka. `require_active_user()` (BIOD-13) działa **przed** walidacją danych i limitem dodawania opinii.

**Skutek.** Zalogowany użytkownik może zalewać Keycloak zapytaniami, a limit opinii go nie zatrzyma, bo dotyczy tylko udanych zapisów. Skala jest ograniczona, bo trzeba mieć konto, a rejestrację ogranicza limit na proxy.

**Rekomendacja.** Sprawdzać konto po walidacji danych i po limicie, tuż przed zapisem. Wynik dla danej sesji trzymać w pamięci przez 30–60 s, żeby zablokowane konto i tak traciło dostęp w ciągu minuty.

**Status (26.12.2026): ✅ Usunięta.** Wynik „konto aktywne” jest zapisywany w sesji i ważny 30 s (`ACCOUNT_CHECK_CACHE`). Seria żądań z jednej sesji, także błędnych, daje najwyżej jedno zapytanie do Keycloaka na 30 s. Zablokowanie konta z wylogowaniem działa od razu (back-channel logout), samo zablokowanie najpóźniej po 30 s. Zamiast przenosić sprawdzenie za walidację wybrano pamięć podręczną, bo walidacja, limit i zapis są jedną transakcją w `OpinionStore.add`. Test: 15 nieprawidłowych `POST /api/opinions` → 15 × 400 i najwyżej 1 zapytanie o konto (wcześniej 16).

---

### BIOD-26 – Port administracyjny udostępnia cały Keycloak, bez limitu rejestracji

**Poziom:** 🟢 Niski (lokalnie port tylko z `localhost`) · OWASP A05:2021

**Dowód.** Serwer nginx na porcie 8181 ([nginx.conf](keycloak/nginx/nginx.conf)) przekazuje wszystkie ścieżki, także rejestrację w realmie aplikacji, a limituje tylko `login-actions` ogólnym limitem 20/min. 9 kolejnych prób rejestracji przez 8181 dało 9 × HTTP 200 i żadnego 429. Pod adresem publicznym ta sama seria kończy się 429 po 6 próbach (BIOD-09).

**Skutek.** Port obchodzi limit rejestracji, który chroni przed masowym sprawdzaniem, czy adres ma konto (BIOD-09), i przed masowym zakładaniem kont. Dziś to ryzyko teoretyczne, bo port jest dostępny tylko z tego komputera. Po wystawieniu portu do sieci administracyjnej obejście byłoby realne.

**Rekomendacja.** Na porcie 8181 przepuszczać tylko to, czego potrzebuje panel i backend: `/admin/`, `/realms/master/`, `/resources/` oraz `/realms/kierunek-na-studia/protocol/openid-connect/token` (token konta serwisowego backendu). Pozostałe ścieżki: 404. Albo dodać tam limit `kc_register`.

**Status (26.12.2026): ✅ Usunięta.** Port 8181 ([nginx.conf](keycloak/nginx/nginx.conf)) przepuszcza tylko `/admin`, `/realms/master`, `/resources` i `POST /realms/kierunek-na-studia/protocol/openid-connect/token`; inne ścieżki → 404. Logowanie do panelu (`/realms/master/login-actions/`) ma limit `kc_auth`. Test: rejestracja, logowanie i konsola konta realmu aplikacji przez 8181 → 404; panel → 200; token konta serwisowego backendu → 200.

---

### BIOD-27 – Brak dziennika logowań do panelu administratora

**Poziom:** 🟢 Niski · OWASP A09:2021 Security Logging and Monitoring Failures

**Dowód.** Realm `master`: `eventsEnabled: false`. Logowania do panelu administratora, w tym nieudane, oraz konfiguracja OTP nie trafiają do dziennika zdarzeń. Widać je tylko jako ostrzeżenia w logu kontenera, który jest ograniczony rozmiarem i nadpisywany. Dziennik ma tylko realm aplikacji (30 dni).

**Skutek.** Po incydencie nie da się ustalić, kto i kiedy logował się do panelu ani czy ktoś próbował zgadywać hasło administratora.

**Rekomendacja.** Włączyć zdarzenia w realmie `master` (`eventsEnabled`, `eventsExpiration` np. 90 dni) oraz zdarzenia administracyjne. Ustawić to w [configure.sh](keycloak/init/configure.sh), a w polityce prywatności dopisać, że dotyczy to administratorów.

**Status (26.12.2026): ✅ Usunięta.** `configure.sh` (tryb pełny) włącza w realmie `master` zdarzenia logowania (`eventsEnabled`, 90 dni) i zdarzenia administracyjne bez treści żądań (`adminEventsDetailsEnabled: false`, 90 dni). Polityka prywatności (punkt 4) podaje okres 90 dni dla dziennika logowań i czynności administratorów. Sprawdzenie: pełne uruchomienie `configure.sh` ustawiło te wartości bez błędu (odczyt realmu `master` przez API administratora przed ograniczeniem ról konta serwisowego).

---

### BIOD-28 – Konta z niepotwierdzonym adresem nie są usuwane

**Poziom:** 🟢 Niski · RODO art. 5 ust. 1 lit. c i e (minimalizacja, ograniczenie przechowywania)

**Dowód.** W realmie aplikacji są 2 konta z `emailVerified: false`, utworzone 28.11 i 24.12.2026, sprzed włączenia weryfikacji. Nic nie usuwa kont, które nigdy nie potwierdziły adresu. Od BIOD-14 konto założone na cudzy adres nie ma hasła, ale **zostaje** w bazie.

**Skutek.**
- Ktoś może zarejestrować cudzy adres e-mail. Prawdziwy właściciel przy rejestracji zobaczy wtedy „Konto z tym adresem e-mail już istnieje” i musi przejść przez reset hasła, żeby je przejąć.
- Serwis bezterminowo przechowuje adres osoby, która konta nie zakładała.

**Rekomendacja.** Okresowo usuwać konta z `emailVerified: false` starsze niż np. 7 dni. Może to robić pętla sprzątania backendu, ale wymaga roli `manage-users` dla konta serwisowego `kns-web`, więc lepiej zrobić to osobnym zadaniem przez `kns-automation`. Dopisać ten okres do polityki prywatności (punkt 4).

**Status (26.12.2026): ✅ Usunięta.** Nowa usługa `keycloak-cleanup` ([cleanup-unverified.sh](keycloak/init/cleanup-unverified.sh), w obu plikach compose) co 6 godzin loguje się kontem `kns-automation` i usuwa konta z `emailVerified: false` starsze niż 7 dni (`UNVERIFIED_MAX_DAYS`). Pomija konta z hasłem (założone przed BIOD-14 i używane) oraz konta serwisowe. Polityka prywatności (punkt 4) podaje okres 7 dni. Test: konto bez hasła z datą utworzenia sprzed 8 dni zostało usunięte, konto z hasłem i świeże konto zostały.

---

### BIOD-29 – Uwagi informacyjne

| # | Uwaga | Rekomendacja | Status (26.12.2026) |
|---|---|---|---|
| a | **Testy zostawiały konta testowe.** W realmie były 2 konta po testach e2e (24.12 i 26.12). Przyczyna: sprzątanie w `finally` używało tokenu administratora pobranego na początku testu, który po 60 s wygasa, a błąd usuwania przechodził bez komunikatu. Konta usunięto w trakcie audytu, a testy pobierają teraz świeży token. | Sprawdzać kod odpowiedzi przy usuwaniu w testach. | ✅ Testy pobierają świeży token przy każdym zapytaniu i sprawdzają kod odpowiedzi przy usuwaniu. |
| b | **Nie wykonano skanu obrazów Docker** (Keycloak, nginx, Mailpit): Docker Scout wymaga zalogowania do Docker Hub. Dependabot sygnalizuje nowe wersje, ale nie podatności w pakietach systemowych obrazu. | Trivy albo Docker Scout w CI (GitHub Actions) dla obrazów z `docker-compose*.yml` i `backend/Dockerfile`. | ✅ [security.yml](.github/workflows/security.yml): Trivy 0.77.0. Obrazy backendu i proxy – błąd przy HIGH/CRITICAL z poprawką; obrazy zewnętrzne – raport. Proxy budowane z `apk upgrade` ([proxy.Dockerfile](deploy/proxy.Dockerfile)). Wynik lokalny: obrazy backendu i proxy 0 podatności HIGH/CRITICAL z poprawką. Pozostałe (busybox w nginx/Mailpit/PostgreSQL, gosu w PostgreSQL) czekają na nowe obrazy – Dependabot. |
| c | **Zależności bez skrótów:** `requirements.txt` przypina wersje, ale nie skróty pakietów; `python:3.13-slim` w [backend/Dockerfile](backend/Dockerfile) bez przypiętego skrótu obrazu. | `pip-compile --generate-hashes` + `pip install --require-hashes`; `FROM python:3.13-slim@sha256:…`. | ✅ [requirements.lock](backend/requirements.lock) ze skrótami SHA-256 (`pip-compile --generate-hashes`), `pip install --require-hashes`; `python:3.13-slim@sha256:…`; `pip-audit` na pliku lock – brak podatności. |
| d | **Konsola konta Keycloaka** (`/realms/kierunek-na-studia/account`) jest dostępna, choć aplikacja jej nie używa: sesje, urządzenia, usuwanie konta, OTP. Usunięcie konta tam też działa, a opinie usuwa pętla sprzątania w ciągu 15 minut. | Świadomie zostawić (daje też użytkownikom opcjonalne 2FA) albo wyłączyć klienta `account-console`. | Świadomie przyjęte: konsola daje użytkownikom 2FA i zarządzanie sesjami. Przez port 8181 jest niedostępna (BIOD-26). |
| e | **Baza H2 z danymi `sa`/`password`** ([docker-compose.yml](docker-compose.yml)): tylko środowisko deweloperskie, baza dostępna wyłącznie w kontenerze. | Produkcja używa PostgreSQL z losowym hasłem. | Świadomie przyjęte: tylko środowisko deweloperskie. |
| f | **Otwarte uwagi z audytu nr 2 (BIOD-21 b–f):** brak prefiksu `__Host-` ciasteczka, sesje w pamięci procesu, brak zgłaszania i moderacji opinii (DSA art. 16), Mailpit bez hasła, brak kopii zapasowych. | Bez zmian względem audytu nr 2. | ✅ b: `__Host-kns_session` przy HTTPS (z `Secure`, `Path=/`). c: sesje w pamięci – świadomie przyjęte przy jednej instancji (README). d: link „Zgłoś” (e-mail z danymi opinii), opis w polityce, skrypt [moderate.py](backend/moderate.py) z dziennikiem powodów. e: Mailpit z hasłem (`MP_UI_AUTH`, `MAILPIT_PASSWORD`). f: [backup.py](deploy/backup.py) – zaszyfrowane kopie (Fernet) z sumami SHA-256, rotacja 14, odtwarzanie i sprawdzanie; okres w polityce. |

---

## 3. Co sprawdzono i działa poprawnie

- ✅ **Zależności Pythona:** `pip-audit` – brak znanych podatności. Keycloak 26.8.4 i nginx 1.30.9 to bieżące wersje.
- ✅ **Wylogowanie kanałem zwrotnym:** poprawny token kończy właściwą sesję. Token podpisany obcym kluczem → 400, sesja trwa.
- ✅ **Zablokowane konto:** zapis opinii → 401 i koniec sesji.
- ✅ **Panel administratora:** pod adresem publicznym 8180 `/admin` i `/realms/master` → 404. Samo hasło administratora nie daje tokenu.
- ✅ **Reset hasła i ponowne wysłanie e-maila weryfikacyjnego:** Keycloak sam ogranicza wysyłkę. 6 próśb o reset hasła dla jednego konta dało **1** e-mail, a 10 kliknięć „wyślij ponownie” – **1** e-mail. Nie da się więc zasypać ofiary wiadomościami.
- ✅ **Rejestracja:** formularz bez hasła; hasło ustawia się po potwierdzeniu e-maila.
- ✅ **Dziennik zdarzeń Keycloaka:** prawdziwy adres IP (BIOD-17); zdarzenia realmu aplikacji 30 dni, administracyjne 90 dni.
- ✅ **Pliki statyczne:** ścieżki z literą dysku, `..`, `.env` → 404 także na waitress.
- ✅ **Sekrety:** `.env`, `deploy/certs/` i baza opinii są w `.gitignore`. W zmianach nie ma sekretów; sekrety produkcyjne są wyłącznie zmiennymi środowiskowymi.
- ✅ **Polityka prywatności:** adres kontaktowy administratora uzupełniony, dziennik zdarzeń i weryfikacja e-mail opisane.
- ✅ **Nagłówki stron Keycloaka:** `X-Frame-Options: SAMEORIGIN`, `frame-ancestors 'self'`, `Referrer-Policy: no-referrer`.

---

## 4. Plan naprawczy

| Priorytet | Działanie | Zagrożenia | Nakład |
|---|---|---|---|
| **P1 – natychmiast** | Zalogować się do panelu i skonfigurować OTP; zmienić hasło administratora | BIOD-22 | bardzo mały |
| **P1 – natychmiast** | Limit czasu w Authlib; odświeżanie JWKS tylko przy nieznanym `kid` i nie częściej niż co 60 s; blokada `/auth/backchannel-logout` na proxy produkcyjnym | BIOD-24 | mały |
| **P2 – krótki termin** | Ograniczenie ról `kns-automation`, `fullScopeAllowed: false`; sekret produkcyjny w menedżerze sekretów | BIOD-23 | mały |
| **P2 – krótki termin** | Sprawdzanie konta po walidacji z pamięcią podręczną; ograniczenie ścieżek na porcie 8181 | BIOD-25, BIOD-26 | mały |
| **P3 – przed publikacją** | Zdarzenia w realmie `master`; usuwanie niepotwierdzonych kont po 7 dniach; skan obrazów w CI | BIOD-27, BIOD-28, BIOD-29 b | mały |
| **P4 – porządki** | Uwagi informacyjne | BIOD-29 | mały |

---

## 5. Weryfikacja poprawek

Testy na działającej aplikacji po wprowadzeniu poprawek (26.12.2026):

| Test | Wynik |
|---|---|
| Nowy test BIOD-21b/23/24/25/26/28 (tokeny wylogowania, limity czasu, pamięć sprawdzenia konta, ścieżki portu 8181, usuwanie niepotwierdzonych kont, ciasteczko `__Host-`) | ✅ wszystkie |
| Konto serwisowe po ograniczeniu: operacje na realmie `master` i kontach administratorów | ✅ 403; realm aplikacji – działa |
| Drugie uruchomienie `keycloak-init` (tryb ograniczony) | ✅ realm aplikacji skonfigurowany, kroki `master` pominięte |
| Zgłaszanie opinii (link `mailto`, treść, brak błędów CSP) i moderacja (`moderate.py szukaj/usun`, dziennik) | ✅ |
| Kopie zapasowe: H2 i PostgreSQL (`pg_dump`), sprawdzenie, odtworzenie, zły klucz i zmieniony plik odrzucone, rotacja | ✅ |
| Mailpit bez hasła / z hasłem | ✅ 401 / 200 |
| Regresja BIOD-04 – BIOD-13, refaktoryzacji i weryfikacji e-mail (Edge headless) | ✅ wszystkie |
| `pip-audit --require-hashes -r backend/requirements.lock` | ✅ brak znanych podatności |
| Trivy (HIGH/CRITICAL z poprawką): obraz backendu, obraz proxy | ✅ 0 / 0 |

Podczas regresji test BIOD-17 wykazał, że po ograniczeniu ról konto serwisowe nie czyta dziennika zdarzeń realmu aplikacji. `configure.sh` nadaje teraz rolę `view-events` (tylko odczyt). W istniejącej instalacji administrator nadaje ją w panelu: *Users* → `service-account-kns-automation` → *Role mapping* → `kierunek-na-studia-realm` `view-events`.

---

## 6. Odniesienia

- OWASP Top 10:2021 – A01, A04, A05, A07, A09; OWASP ASVS 4.0.3 – V1.4, V2.2, V2.8, V2.10
- CWE-400 (Uncontrolled Resource Consumption), CWE-770 (Allocation of Resources Without Limits), CWE-1088 (Synchronous Access of Remote Resource without Timeout)
- OpenID Connect Back-Channel Logout 1.0 – pkt 2.6 (walidacja logout tokenu)
- Trivy – dokumentacja skanowania obrazów; pip-tools – *Using hashes*
- Rozporządzenie (UE) 2016/679 (RODO) – art. 5 ust. 1 lit. c i e, art. 32
- Keycloak – dokumentacja: *Configuring a reverse proxy*, *Bootstrapping an admin account*, *Required actions*, *Auditing and events*
