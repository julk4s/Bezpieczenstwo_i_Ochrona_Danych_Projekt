# Audyt bezpieczeństwa nr 3 – „Kierunek na Studia”

| | |
|---|---|
| **Data** | 26.12.2026 |
| **Wersja kodu** | commit `b0b7471` + niezacommitowane poprawki audytu nr 2 (BIOD-12 – BIOD-20) w katalogu roboczym |
| **Poprzednie audyty** | [AUDYT_BEZPIECZENSTWA.md](AUDYT_BEZPIECZENSTWA.md) (BIOD-01 – BIOD-11), [AUDYT_BEZPIECZENSTWA_2.md](AUDYT_BEZPIECZENSTWA_2.md) (BIOD-12 – BIOD-21) |
| **Zakres** | przede wszystkim elementy dodane lub zmienione w poprawkach audytu nr 2: wylogowanie kanałem zwrotnym, sprawdzanie stanu konta, port administracyjny, konto serwisowe `kns-automation`, weryfikacja e-mail, Keycloak 26.8.4, serwer waitress, [docker-compose.prod.yml](docker-compose.prod.yml); dodatkowo powtórny przegląd zależności, sekretów i polityki prywatności |
| **Metody** | przegląd kodu i konfiguracji; testy na działającej aplikacji (żądania HTTP, API administratora Keycloaka, dzienniki proxy nginx, skrzynka Mailpit); `pip-audit` |

---

## 1. Podsumowanie

Poprawki z audytu nr 2 działają: wszystkie testy regresji przechodzą, a zależności Pythona nie mają znanych podatności. Nie znaleziono luk krytycznych ani wysokich.

Nowe ustalenia dotyczą głównie samych poprawek:

1. **Okno przed konfiguracją OTP administratora.** Nowe konto administratora czeka na pierwsze logowanie, przy którym ustawia się OTP. Do tego czasu osoba znająca hasło może zarejestrować **własne** urządzenie OTP.
2. **Konto serwisowe `kns-automation` ma pełne uprawnienia administratora** i omija OTP: wystarczy sekret z `.env`.
3. **Wzmocnienie ataku odmowy usługi przez endpoint wylogowania kanałem zwrotnym.** Każdy błędny token powoduje zapytanie backendu do Keycloaka, a połączenia z Keycloakiem przez Authlib nie mają limitu czasu.

| ID | Zagrożenie | Poziom |
|---|---|---|
| [BIOD-22](#biod-22--okno-przed-konfiguracją-otp-administratora) | Okno przed konfiguracją OTP administratora | 🟡 Średni |
| [BIOD-23](#biod-23--konto-serwisowe-kns-automation-z-pełnymi-uprawnieniami-bez-mfa) | Konto serwisowe `kns-automation` z pełnymi uprawnieniami, bez MFA | 🟡 Średni |
| [BIOD-24](#biod-24--wzmocnienie-ataku-odmowy-usługi-przez-back-channel-logout) | Wzmocnienie ataku odmowy usługi przez back-channel logout; brak limitów czasu połączeń z Keycloakiem | 🟡 Średni |
| [BIOD-25](#biod-25--zapytanie-do-keycloaka-przy-każdym-żądaniu-zapisu-opinii) | Zapytanie do Keycloaka przy każdym żądaniu zapisu opinii, także nieprawidłowym | 🟢 Niski |
| [BIOD-26](#biod-26--port-administracyjny-udostępnia-cały-keycloak-bez-limitu-rejestracji) | Port administracyjny udostępnia cały Keycloak, bez limitu rejestracji | 🟢 Niski |
| [BIOD-27](#biod-27--brak-dziennika-logowań-do-panelu-administratora) | Brak dziennika logowań do panelu administratora | 🟢 Niski |
| [BIOD-28](#biod-28--konta-z-niepotwierdzonym-adresem-nie-są-usuwane) | Konta z niepotwierdzonym adresem nie są usuwane | 🟢 Niski |
| [BIOD-29](#biod-29--uwagi-informacyjne) | Uwagi informacyjne | ⚪ Informacyjny |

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

---

### BIOD-25 – Zapytanie do Keycloaka przy każdym żądaniu zapisu opinii

**Poziom:** 🟢 Niski · CWE-770

**Dowód.** 15 nieprawidłowych `POST /api/opinions` (odpowiedź 400) od zalogowanego użytkownika dało 16 zapytań do API administratora Keycloaka. `require_active_user()` (BIOD-13) działa **przed** walidacją danych i limitem dodawania opinii.

**Skutek.** Zalogowany użytkownik może zalewać Keycloak zapytaniami, a limit opinii go nie zatrzyma, bo dotyczy tylko udanych zapisów. Skala jest ograniczona, bo trzeba mieć konto, a rejestrację ogranicza limit na proxy.

**Rekomendacja.** Sprawdzać konto po walidacji danych i po limicie, tuż przed zapisem. Wynik dla danej sesji trzymać w pamięci przez 30–60 s, żeby zablokowane konto i tak traciło dostęp w ciągu minuty.

---

### BIOD-26 – Port administracyjny udostępnia cały Keycloak, bez limitu rejestracji

**Poziom:** 🟢 Niski (lokalnie port tylko z `localhost`) · OWASP A05:2021

**Dowód.** Serwer nginx na porcie 8181 ([nginx.conf](keycloak/nginx/nginx.conf)) przekazuje wszystkie ścieżki, także rejestrację w realmie aplikacji, a limituje tylko `login-actions` ogólnym limitem 20/min. 9 kolejnych prób rejestracji przez 8181 dało 9 × HTTP 200 i żadnego 429. Pod adresem publicznym ta sama seria kończy się 429 po 6 próbach (BIOD-09).

**Skutek.** Port obchodzi limit rejestracji, który chroni przed masowym sprawdzaniem, czy adres ma konto (BIOD-09), i przed masowym zakładaniem kont. Dziś to ryzyko teoretyczne, bo port jest dostępny tylko z tego komputera. Po wystawieniu portu do sieci administracyjnej obejście byłoby realne.

**Rekomendacja.** Na porcie 8181 przepuszczać tylko to, czego potrzebuje panel i backend: `/admin/`, `/realms/master/`, `/resources/` oraz `/realms/kierunek-na-studia/protocol/openid-connect/token` (token konta serwisowego backendu). Pozostałe ścieżki: 404. Albo dodać tam limit `kc_register`.

---

### BIOD-27 – Brak dziennika logowań do panelu administratora

**Poziom:** 🟢 Niski · OWASP A09:2021 Security Logging and Monitoring Failures

**Dowód.** Realm `master`: `eventsEnabled: false`. Logowania do panelu administratora, w tym nieudane, oraz konfiguracja OTP nie trafiają do dziennika zdarzeń. Widać je tylko jako ostrzeżenia w logu kontenera, który jest ograniczony rozmiarem i nadpisywany. Dziennik ma tylko realm aplikacji (30 dni).

**Skutek.** Po incydencie nie da się ustalić, kto i kiedy logował się do panelu ani czy ktoś próbował zgadywać hasło administratora.

**Rekomendacja.** Włączyć zdarzenia w realmie `master` (`eventsEnabled`, `eventsExpiration` np. 90 dni) oraz zdarzenia administracyjne. Ustawić to w [configure.sh](keycloak/init/configure.sh), a w polityce prywatności dopisać, że dotyczy to administratorów.

---

### BIOD-28 – Konta z niepotwierdzonym adresem nie są usuwane

**Poziom:** 🟢 Niski · RODO art. 5 ust. 1 lit. c i e (minimalizacja, ograniczenie przechowywania)

**Dowód.** W realmie aplikacji są 2 konta z `emailVerified: false`, utworzone 28.11 i 24.12.2026, sprzed włączenia weryfikacji. Nic nie usuwa kont, które nigdy nie potwierdziły adresu. Od BIOD-14 konto założone na cudzy adres nie ma hasła, ale **zostaje** w bazie.

**Skutek.**
- Ktoś może zarejestrować cudzy adres e-mail. Prawdziwy właściciel przy rejestracji zobaczy wtedy „Konto z tym adresem e-mail już istnieje” i musi przejść przez reset hasła, żeby je przejąć.
- Serwis bezterminowo przechowuje adres osoby, która konta nie zakładała.

**Rekomendacja.** Okresowo usuwać konta z `emailVerified: false` starsze niż np. 7 dni. Może to robić pętla sprzątania backendu, ale wymaga roli `manage-users` dla konta serwisowego `kns-web`, więc lepiej zrobić to osobnym zadaniem przez `kns-automation`. Dopisać ten okres do polityki prywatności (punkt 4).

---

### BIOD-29 – Uwagi informacyjne

| # | Uwaga | Rekomendacja |
|---|---|---|
| a | **Testy zostawiały konta testowe.** W realmie były 2 konta po testach e2e (24.12 i 26.12). Przyczyna: sprzątanie w `finally` używało tokenu administratora pobranego na początku testu, który po 60 s wygasa, a błąd usuwania przechodził bez komunikatu. Konta usunięto w trakcie audytu, a testy pobierają teraz świeży token. | Sprawdzać kod odpowiedzi przy usuwaniu w testach. |
| b | **Nie wykonano skanu obrazów Docker** (Keycloak, nginx, Mailpit): Docker Scout wymaga zalogowania do Docker Hub. Dependabot sygnalizuje nowe wersje, ale nie podatności w pakietach systemowych obrazu. | Trivy albo Docker Scout w CI (GitHub Actions) dla obrazów z `docker-compose*.yml` i `backend/Dockerfile`. |
| c | **Zależności bez skrótów:** `requirements.txt` przypina wersje, ale nie skróty pakietów; `python:3.13-slim` w [backend/Dockerfile](backend/Dockerfile) bez przypiętego skrótu obrazu. | `pip-compile --generate-hashes` + `pip install --require-hashes`; `FROM python:3.13-slim@sha256:…`. |
| d | **Konsola konta Keycloaka** (`/realms/kierunek-na-studia/account`) jest dostępna, choć aplikacja jej nie używa: sesje, urządzenia, usuwanie konta, OTP. Usunięcie konta tam też działa, a opinie usuwa pętla sprzątania w ciągu 15 minut. | Świadomie zostawić (daje też użytkownikom opcjonalne 2FA) albo wyłączyć klienta `account-console`. |
| e | **Baza H2 z danymi `sa`/`password`** ([docker-compose.yml](docker-compose.yml)): tylko środowisko deweloperskie, baza dostępna wyłącznie w kontenerze. | Produkcja używa PostgreSQL z losowym hasłem. |
| f | **Otwarte uwagi z audytu nr 2 (BIOD-21 b–f):** brak prefiksu `__Host-` ciasteczka, sesje w pamięci procesu, brak zgłaszania i moderacji opinii (DSA art. 16), Mailpit bez hasła, brak kopii zapasowych. | Bez zmian względem audytu nr 2. |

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

## 5. Odniesienia

- OWASP Top 10:2021 – A01, A04, A05, A07, A09; OWASP ASVS 4.0.3 – V1.4, V2.2, V2.8, V2.10
- CWE-400 (Uncontrolled Resource Consumption), CWE-770 (Allocation of Resources Without Limits), CWE-1088 (Synchronous Access of Remote Resource without Timeout)
- OpenID Connect Back-Channel Logout 1.0 – pkt 2.6 (walidacja logout tokenu)
- Rozporządzenie (UE) 2016/679 (RODO) – art. 5 ust. 1 lit. c i e, art. 32
- Keycloak – dokumentacja: *Configuring a reverse proxy*, *Bootstrapping an admin account*, *Required actions*, *Auditing and events*
