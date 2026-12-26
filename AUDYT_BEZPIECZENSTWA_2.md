# Audyt bezpieczeństwa nr 2 – „Kierunek na Studia”

| | |
|---|---|
| **Data** | 25.12.2026 |
| **Wersja kodu** | commit `b0b7471` (gałąź `main`) |
| **Poprawki** | 26.12.2026 – BIOD-12 do BIOD-20, adres kontaktowy 26.12.2026 (szczegóły: „Status” przy każdym zagrożeniu i [rozdział 5](#5-weryfikacja-poprawek)) |
| **Poprzedni audyt** | [AUDYT_BEZPIECZENSTWA.md](AUDYT_BEZPIECZENSTWA.md) – zagrożenia BIOD-01 do BIOD-11 (usunięte albo ograniczone) |
| **Zakres** | backend Flask ([backend/](backend/)), skrypt i strony WWW, Keycloak (realm, motyw, [configure.sh](keycloak/init/configure.sh)), proxy nginx, [docker-compose.yml](docker-compose.yml), zależności, historia Git, polityka prywatności |
| **Metody** | przegląd kodu i konfiguracji; testy na działającej aplikacji (żądania HTTP, panel i API administratora Keycloaka, przeglądarka Edge); `pip-audit` dla zależności Pythona; przegląd komunikatów bezpieczeństwa Keycloaka; skan historii Git pod kątem sekretów |

---

## 1. Podsumowanie

Od pierwszego audytu aplikacja przeszła na serwerowe uwierzytelnianie (Keycloak + backend w modelu BFF) i zamknęła wszystkie 11 wcześniejszych zagrożeń. Nowy audyt nie znalazł luk krytycznych ani takich, które pozwalają przejąć cudze konto lub odczytać cudze dane w obecnej, lokalnej konfiguracji.

Najważniejsze nowe ustalenia:

1. **Nieaktualne komponenty** – biblioteka Authlib (odpowiada za weryfikację tokenów logowania) ma w użytej wersji kilkanaście opublikowanych podatności, a Keycloak 26.0.7 jest dwa lata starszy od bieżącej wersji 26.8.4.
2. **Zablokowanie konta w Keycloaku nie kończy sesji w aplikacji** – zablokowany użytkownik może nadal dodawać opinie przez maks. 8 godzin (potwierdzone testem).
3. **Rejestracja bez potwierdzenia adresu e-mail** oraz **panel administratora bez drugiego składnika logowania**.

| ID | Zagrożenie | Poziom | Status (26.12.2026) |
|---|---|---|---|
| [BIOD-12](#biod-12--nieaktualne-komponenty-ze-znanymi-podatnościami) | Nieaktualne komponenty ze znanymi podatnościami | 🟠 Wysoki | ✅ Usunięta |
| [BIOD-13](#biod-13--zablokowanie-konta-nie-kończy-sesji-w-aplikacji) | Zablokowanie konta nie kończy sesji w aplikacji | 🟡 Średni | ✅ Usunięta |
| [BIOD-14](#biod-14--rejestracja-bez-weryfikacji-adresu-e-mail) | Rejestracja bez weryfikacji adresu e-mail | 🟡 Średni | ✅ Usunięta |
| [BIOD-15](#biod-15--panel-administratora-keycloaka-bez-2fa-i-publicznie-dostępny) | Panel administratora Keycloaka bez 2FA i publicznie dostępny | 🟡 Średni | ✅ Usunięta |
| [BIOD-16](#biod-16--konfiguracja-deweloperska-bez-https) | Konfiguracja deweloperska bez HTTPS (dotyczy publikacji) | 🟡 Średni | ✅ Usunięta (konfiguracja gotowa) |
| [BIOD-17](#biod-17--fałszowanie-adresu-ip-w-dziennikach-keycloaka) | Fałszowanie adresu IP w dziennikach Keycloaka | 🟢 Niski | ✅ Usunięta |
| [BIOD-18](#biod-18--odczyt-plików-z-innego-dysku-przez-ścieżkę-z-literą-dysku-windows) | Odczyt plików z innego dysku przez ścieżkę `D:plik.html` (Windows) | 🟢 Niski | ✅ Usunięta |
| [BIOD-19](#biod-19--wstrzykiwanie-fałszywych-wpisów-do-logu-backendu) | Wstrzykiwanie fałszywych wpisów do logu backendu | 🟢 Niski | ✅ Usunięta |
| [BIOD-20](#biod-20--luki-w-polityce-prywatności) | Luki w polityce prywatności (RODO art. 13) | 🟢 Niski | ✅ Usunięta |
| [BIOD-21](#biod-21--uwagi-informacyjne) | Uwagi informacyjne | ⚪ Informacyjny | – (bez zmian) |

Skala: 🔴 krytyczny · 🟠 wysoki · 🟡 średni · 🟢 niski · ⚪ informacyjny. Poziom uwzględnia obecne wdrożenie (porty dostępne tylko z `localhost`) i skutki po publikacji serwisu.

---

## 2. Szczegóły

### BIOD-12 – Nieaktualne komponenty ze znanymi podatnościami

**Poziom:** 🟠 Wysoki · OWASP A06:2021 Vulnerable and Outdated Components

**Dowód.** `pip-audit` dla [backend/requirements.txt](backend/requirements.txt):

| Pakiet | Wersja | Znane podatności | Wersja z poprawkami | Znaczenie dla aplikacji |
|---|---|---|---|---|
| **Authlib** | 1.3.2 | 20 (m.in. CVE-2026-27962, CVE-2026-96760, CVE-2026-114617, CVE-2025-59420, CVE-2025-61920) | 1.9.1 | **Wysokie.** Authlib weryfikuje ID token w `/auth/callback`. CVE-2026-27962 i CVE-2026-96760 to obejście weryfikacji podpisu JWS, a CVE-2026-114617 dotyczy właśnie `OpenIDMixin.parse_id_token()` (sprawdzanie `nonce`). Token przychodzi kanałem zwrotnym z Keycloaka, więc atak wymaga podmiany odpowiedzi – realne m.in. przy połączeniu HTTP (BIOD-16). |
| **Flask** | 3.1.0 | CVE-2026-27205 (brak `Vary: Cookie`), CVE-2025-47278 | 3.1.3 | Niskie – odpowiedzi `/api` i `/auth` mają `Cache-Control: no-store`; `SECRET_KEY_FALLBACKS` nie jest używane. |
| **requests** | 2.32.3 | CVE-2024-47081 (wyciek danych z `.netrc`), CVE-2026-25645 | 2.33.0 | Niskie – adresy zapytań są stałe (Keycloak). |
| **python-dotenv** | 1.0.1 | CVE-2026-28684 (`set_key` podąża za dowiązaniami) | 1.2.2 | Brak – aplikacja tylko czyta `.env`. |
| Werkzeug | 3.1.9 (niezadeklarowana) | – | – | Wersja wynika z instalacji, nie z `requirements.txt`; inna instalacja może dostać starszą. |

Obrazy Docker:

| Komponent | W projekcie | Bieżąca | Uwagi |
|---|---|---|---|
| **Keycloak** | 26.0.7 (12.2024) | 26.8.4 (12.2026) | Gałąź 26.0 nie dostaje już poprawek. W nowszych wydaniach naprawiono m.in. CVE-2026-79651 (odmowa usługi bez uwierzytelnienia przez nieograniczone buforowanie ustawień języka) i podatności eskalacji uprawnień (CVE-2026-4629, CVE-2026-12388). |
| nginx | 1.27.3 | – | gałąź mainline z 2024 r.; zalecana aktualna stabilna |
| Mailpit | v1.21.8 | – | tylko środowisko deweloperskie |

**Skutek.** Aplikacja korzysta z bibliotek i serwera tożsamości z publicznie opisanymi lukami. Część dotyczy dokładnie tych funkcji, na których opiera się logowanie.

**Rekomendacja.**
- Zaktualizować `Authlib>=1.9.1`, `Flask>=3.1.3`, `requests>=2.33.0`, `python-dotenv>=1.2.2`; dopisać `Werkzeug` do `requirements.txt`, najlepiej z plikiem blokady i skrótami (`pip-compile --generate-hashes`).
- Zaktualizować Keycloak do 26.8.x (oba obrazy: `keycloak` i `keycloak-init`) i nginx do bieżącej wersji stabilnej; po aktualizacji uruchomić testy e2e.
- Włączyć automatyczne powiadomienia o podatnościach (Dependabot w GitHub dla `pip` i `docker`) albo `pip-audit` w CI.

**Status (26.12.2026): ✅ Usunięta.**
- Zależności Pythona: `Flask 3.1.3`, `Werkzeug 3.1.9` (przypięty), `Authlib 1.10.0`, `requests 2.34.2`, `python-dotenv 1.2.5`, nowy `waitress 3.0.2`. `pip-audit`: **brak znanych podatności**.
- Obrazy: Keycloak **26.8.4** (`keycloak` i `keycloak-init`), nginx **1.30.9** (gałąź stabilna), Mailpit v1.35.1. Baza Keycloaka zmigrowana automatycznie, konta zachowane. Przed aktualizacją zrobiono kopię wolumenu.
- Dwie zmiany zgodności wynikające z aktualizacji: Keycloak ≥ 26.8.2 wymaga scope `kc-admin-api` w tokenach kont serwisowych dla API administratora ([configure.sh](keycloak/init/configure.sh), [app.py](backend/app.py)). Wbudowana baza H2 sprzed 26.2 wymaga jawnych danych logowania `sa`/`password` ([docker-compose.yml](docker-compose.yml)).
- [.github/dependabot.yml](.github/dependabot.yml): cotygodniowe sprawdzanie `pip`, obrazów Docker i akcji GitHub.

---

### BIOD-13 – Zablokowanie konta nie kończy sesji w aplikacji

**Poziom:** 🟡 Średni · OWASP A07:2021 Identification and Authentication Failures · ASVS V3.3

**Opis.** Backend po zalogowaniu tworzy własną sesję (30 min bezczynności, maks. 8 h) i później nie pyta Keycloaka, czy konto jest nadal aktywne. Klient `kns-web` nie ma skonfigurowanego wylogowania kanałem zwrotnym (*back-channel logout*), a okresowe sprzątanie ([app.py](backend/app.py), `cleanup_deleted_accounts`) sprawdza tylko, czy konto **istnieje**, a nie czy jest **włączone**.

**Dowód (test na działającej aplikacji).**
1. Rejestracja i logowanie konta testowego → `/api/me`: `authenticated: true`.
2. Administrator blokuje konto (`enabled: false`) i wylogowuje wszystkie jego sesje w Keycloaku.
3. Ta sama sesja w aplikacji: `/api/me` → `authenticated: true`, `POST /api/opinions` → **HTTP 201** (opinia dodana).

**Skutek.**
- Użytkownik zablokowany np. za obraźliwe opinie może publikować dalej, dopóki jest aktywny (do 8 h).
- Po przejęciu konta właściciel zmienia hasło i wylogowuje wszystkie urządzenia w Keycloaku – ale sesja napastnika w aplikacji działa dalej.

**Rekomendacja.**
- Dodać endpoint `POST /auth/backchannel-logout`, który weryfikuje *logout token* (podpis JWKS, `iss`, `aud`, zdarzenie `backchannel-logout`) i kończy sesje danego `sub`/`sid` (`store.drop_user`). Ustawić jego adres w kliencie (`backchannelLogoutUrl`, `backchannelLogoutSessionRequired`).
- W `cleanup_deleted_accounts` traktować konto wyłączone jak usunięte w zakresie sesji (zakończyć sesje, nie usuwać opinii).
- Dla operacji zapisu (dodanie, usunięcie opinii) można dodatkowo sprawdzać stan konta, jeśli od ostatniego sprawdzenia minęło np. 5 minut.

**Status (26.12.2026): ✅ Usunięta.**
- Endpoint `POST /auth/backchannel-logout` ([app.py](backend/app.py)) zgodny z *OIDC Back-Channel Logout 1.0*. Sprawdza podpis logout tokenu kluczami realmu (tylko RS256), `iss`, `aud`, `iat`, `jti`, zdarzenie `backchannel-logout` i brak `nonce`. Kończy sesję aplikacji powiązaną z sesją Keycloaka (`sid`) albo wszystkie sesje konta (`sub`).
- Klient `kns-web` ma ustawione `backchannel.logout.url` i `backchannel.logout.session.required` ([realm-kns.json](keycloak/realm-kns.json), [configure.sh](keycloak/init/configure.sh)).
- Przed dodaniem i usunięciem opinii backend sprawdza w Keycloaku, czy konto istnieje i jest włączone. Jeśli nie, kończy sesję i zwraca 401. Gdy Keycloak nie odpowiada, zapis jest odrzucany (503).
- Okresowe sprzątanie kończy sesje kont zablokowanych. Opinie usuwa tylko dla kont usuniętych.
- Test: „wyloguj sesje” u administratora oraz zakończenie jednej z dwóch sesji (drugie urządzenie) kończą odpowiednie sesje w aplikacji. Zablokowane konto dostaje 401 przy dodaniu opinii. Podrobiony logout token: 400.

---

### BIOD-14 – Rejestracja bez weryfikacji adresu e-mail

**Poziom:** 🟡 Średni · ASVS V2.5 · RODO art. 5 ust. 1 lit. d (prawidłowość danych)

**Opis.** W realmie `verifyEmail: false` ([realm-kns.json](keycloak/realm-kns.json)). Konto działa od razu po rejestracji z dowolnym adresem e-mail (potwierdzone – test BIOD-10 rejestruje konto z adresem w domenie `example.com` i od razu jest zalogowany).

**Skutek.**
- Można założyć konto na cudzy adres e-mail. Właściciel adresu nie może potem założyć własnego konta (`duplicateEmailsAllowed: false`), a serwis przetwarza dane osoby, która się na to nie zgodziła.
- Łatwe masowe zakładanie kont na nieistniejące adresy (spam opinii) – ogranicza to tylko limit nginx (1 rejestracja/min z IP).
- Reset hasła trafia do prawdziwego właściciela adresu, więc może on przejąć konto założone na jego adres – mylące dla obu stron.

**Rekomendacja.** Włączyć `verifyEmail: true` (realm i [configure.sh](keycloak/init/configure.sh)) razem z prawdziwym serwerem SMTP przy publikacji. Konto bez potwierdzonego adresu nie powinno móc dodawać opinii (Keycloak wymusza akcję `VERIFY_EMAIL` przed zalogowaniem).

**Status (26.12.2026): ✅ Usunięta.**
- `verifyEmail: true` (realm i [configure.sh](keycloak/init/configure.sh)). Keycloak 26.8 przy włączonej weryfikacji **nie pyta o hasło w formularzu rejestracji**: hasło ustawia się dopiero po kliknięciu linku z e-maila. Osoba, która założy konto na cudzy adres, nie zna więc hasła do niego.
- Test: po rejestracji brak logowania. Link z Mailpita prowadzi do ustawienia hasła, a dopiero potem konto jest zalogowane.
- Istniejące konta z niepotwierdzonym adresem muszą go potwierdzić przy najbliższym logowaniu. Lokalnie e-mail trafia do Mailpita.

---

### BIOD-15 – Panel administratora Keycloaka bez 2FA i publicznie dostępny

**Poziom:** 🟡 Średni · ASVS V2.2 (MFA dla kont uprzywilejowanych) · OWASP A07:2021

**Dowód.**
- Konto administratora (realm `master`) ma tylko hasło – brak poświadczenia OTP i brak wymaganej akcji `CONFIGURE_TOTP` (sprawdzone przez API administratora).
- Nazwa konta to domyślne `admin`.
- Panel `http://localhost:8180/admin/master/console/` odpowiada **HTTP 200** przez to samo proxy, przez które użytkownicy się logują. Po publikacji byłby dostępny z internetu.
- Keycloak 26 traktuje konto utworzone zmiennymi `KC_BOOTSTRAP_ADMIN_*` jako **tymczasowe** i zaleca zastąpienie go stałym kontem.

Hasło administratora jest silne (43 znaki losowe), a logowanie chronią blokada brute force i limit nginx – dlatego poziom średni, a nie wysoki.

**Skutek.** Przejęcie hasła administratora (phishing, wyciek, złośliwe oprogramowanie) daje pełną kontrolę nad wszystkimi kontami użytkowników, ich danymi i konfiguracją bezpieczeństwa.

**Rekomendacja.**
- Wymagać OTP w realmie `master` (np. akcja `CONFIGURE_TOTP` dla administratorów albo krok „OTP Form” jako wymagany w przepływie logowania realmu `master`).
- Utworzyć stałe konto administratora z nieoczywistą nazwą i usunąć konto tymczasowe.
- Przy publikacji nie wystawiać `/admin` i `/realms/master` publicznie: osobna nazwa hosta panelu (`KC_HOSTNAME_ADMIN`) dostępna tylko z sieci administracyjnej/VPN albo `deny` dla tych ścieżek w [nginx.conf](keycloak/nginx/nginx.conf).
- Dla zwykłych użytkowników można udostępnić opcjonalne 2FA (konsola konta Keycloaka).

**Status (26.12.2026): ✅ Usunięta.**
- Panel i API administratora oraz realm `master` są dostępne tylko przez osobny port proxy **127.0.0.1:8181**. Pod adresem publicznym 8180 zwracają 404 ([nginx.conf](keycloak/nginx/nginx.conf)). Backend korzysta z API administratora przez `KEYCLOAK_ADMIN_URL`.
- Tymczasowe konto `admin` jest usunięte. Stałe konto administratora ma nieoczywistą nazwę (`KC_ADMIN_USER`) i wymaganą akcję **`CONFIGURE_TOTP`**: przy pierwszym logowaniu trzeba skonfigurować OTP, a samo hasło nie wystarcza (sprawdzone: hasło nie daje tokenu).
- [configure.sh](keycloak/init/configure.sh) loguje się kontem serwisowym `kns-automation` (sekret w `.env`), a nie kontem administratora. Na nowym wolumenie tworzy je sam Keycloak (`KC_BOOTSTRAP_ADMIN_CLIENT_*`), bez konta „admin” z hasłem.
- Produkcja ([docker-compose.prod.yml](docker-compose.prod.yml)): `/admin` i `/realms/master` tylko z adresów `ADMIN_ALLOW_CIDR` (VPN).

---

### BIOD-16 – Konfiguracja deweloperska bez HTTPS

**Poziom:** 🟡 Średni (przy publikacji; lokalnie informacyjny) · OWASP A05:2021 Security Misconfiguration · RODO art. 32

**Opis.** Całe środowisko jest skonfigurowane do pracy lokalnej i opisane tak w [README.md](README.md), ale repozytorium nie zawiera konfiguracji produkcyjnej:
- Keycloak w trybie `start-dev` (wbudowana baza H2, HTTP, wyłączone buforowanie motywów),
- backend na serwerze deweloperskim Werkzeug (`python backend/app.py`),
- brak TLS na wszystkich połączeniach, w tym backend ↔ Keycloak (wymiana kodu na tokeny, sekret klienta),
- Mailpit zamiast prawdziwego SMTP.

Mechanizmy zależne od HTTPS są gotowe (flaga `Secure` ciasteczka, HSTS, `upgrade-insecure-requests` włączają się, gdy `APP_URL` zaczyna się od `https://`).

**Skutek.** Wdrożenie „jak jest” na serwer publiczny oznacza przesyłanie haseł, ciasteczek sesji i tokenów otwartym tekstem, bazę H2 nieprzeznaczoną do produkcji i serwer HTTP podatny na proste ataki odmowy usługi.

**Rekomendacja.** Dodać konfigurację produkcyjną (np. `docker-compose.prod.yml`): Keycloak `start` z PostgreSQL, `KC_HOSTNAME`, TLS na proxy; backend przez `waitress`/`gunicorn` za proxy z certyfikatem; `APP_URL`/`KEYCLOAK_URL` z `https://`; prawdziwy SMTP.

**Status (26.12.2026): ✅ Usunięta (konfiguracja produkcyjna przygotowana).**
- [docker-compose.prod.yml](docker-compose.prod.yml): Keycloak `start` + PostgreSQL + stały `KC_HOSTNAME`. nginx z TLS 1.2/1.3 ([deploy/nginx.prod.conf.template](deploy/nginx.prod.conf.template)), przekierowanie HTTP→HTTPS, HSTS. Backend w kontenerze ([backend/Dockerfile](backend/Dockerfile), użytkownik bez uprawnień administratora). Prawdziwy SMTP (`KC_SMTP_*`), bez Mailpita. Opublikowane tylko porty 80/443.
- Backend również lokalnie działa na serwerze WSGI **waitress** zamiast serwera deweloperskiego Werkzeuga.
- Test uruchomienia (osobny projekt Dockera, certyfikat samopodpisany): Keycloak i PostgreSQL startują, `configure.sh` konfiguruje świeży realm, TLS i HSTS działają, HTTP→HTTPS 301, panel administratora spoza `ADMIN_ALLOW_CIDR`: 403. Pełnego logowania nie dało się sprawdzić bez prawdziwej domeny i certyfikatu.
- Lokalne środowisko celowo zostaje deweloperskie (`start-dev`, HTTP, Mailpit). Ryzyko dotyczyło wdrożenia „jak jest”, a do tego służy teraz osobna konfiguracja.

---

### BIOD-17 – Fałszowanie adresu IP w dziennikach Keycloaka

**Poziom:** 🟢 Niski · OWASP A09:2021 Security Logging and Monitoring Failures

**Opis.** [nginx.conf](keycloak/nginx/nginx.conf) przekazuje `X-Forwarded-For $proxy_add_x_forwarded_for`, czyli **dopisuje** prawdziwy adres do wartości nagłówka wysłanej przez klienta. Keycloak (`KC_PROXY_HEADERS: xforwarded`) bierze pierwszy adres z listy – ten podany przez klienta.

**Dowód.** Nieudane logowanie wysłane z nagłówkiem `X-Forwarded-For: 203.0.113.66` → zdarzenie `LOGIN_ERROR` w Keycloaku zapisane z `ipAddress: 203.0.113.66` zamiast prawdziwego adresu.

**Skutek.**
- Atakujący zaciera ślady w dzienniku zdarzeń (np. przy próbach odgadnięcia hasła) albo wskazuje cudzy adres.
- Odwrotnie: podając `X-Forwarded-For: 127.0.0.1`, klient z internetu wygląda dla Keycloaka na lokalnego, co osłabia ustawienie `sslRequired: external` (HTTPS wymagany tylko dla adresów zewnętrznych).
- Limit prób w nginx **nie** jest obchodzony – liczy prawdziwy adres (`$binary_remote_addr`).

**Rekomendacja.** `proxy_set_header X-Forwarded-For $remote_addr;` (nginx jest pierwszym proxy, więc nie powinien ufać nagłówkowi od klienta). Przy dodatkowym proxy przed nginx – moduł `real_ip` z listą zaufanych adresów.

**Status (26.12.2026): ✅ Usunięta.** `proxy_set_header X-Forwarded-For $remote_addr;` (oba serwery w [nginx.conf](keycloak/nginx/nginx.conf) i konfiguracja produkcyjna). Test: nieudane logowanie z nagłówkiem `X-Forwarded-For: 203.0.113.77` zapisane w Keycloaku z prawdziwym adresem.

---

### BIOD-18 – Odczyt plików z innego dysku przez ścieżkę z literą dysku (Windows)

**Poziom:** 🟢 Niski · OWASP A01:2021 Broken Access Control (path traversal) · CWE-22

**Opis.** Obsługa kompresji gzip dodana w BIOD-11 ([app.py](backend/app.py), `public_file`) buduje ścieżkę jako `ROOT_DIR / filename`, a nie przez `send_from_directory`/`safe_join`. Filtr odrzuca `/`, `\` i `..`, ale nie dwukropek. W Windows `Path("C:/…/Projekt") / "D:plik.html"` daje `D:plik.html` – plik w bieżącym katalogu **innego dysku**.

**Dowód.**
- Klient testowy Flask: `GET /C:index.html` → **200** – nazwa z dwukropkiem przechodzi przez filtr i trafia do `pathlib` w gałęzi gzip (na tym samym dysku wskazuje akurat katalog strony).
- Python: `Path(r"C:\x\proj") / "D:x.html"` → `D:x.html`; na komputerze jest dysk `D:`.
- Serwer deweloperski Werkzeug odrzuca taki adres (404), ale inny serwer WSGI (np. `waitress`) przekaże go do aplikacji.

**Skutek.** Odczyt plików `.html`, `.css`, `.js`, `.svg` (min. 1 KB) z bieżącego katalogu innych dysków. Nie dotyczy serwerów Linux ani plików z innymi rozszerzeniami (`.env`, baza danych).

**Rekomendacja.** Budować ścieżkę przez `werkzeug.security.safe_join(ROOT_DIR, filename)` i odrzucać nazwy z `:`; dodatkowo sprawdzać `path.resolve().parent == ROOT_DIR`. Dopisać przypadek `/D:x.html` do testu BIOD-11.

**Status (26.12.2026): ✅ Usunięta.** `public_file` odrzuca `:`, `/`, `\` i bajt zerowy, buduje ścieżkę przez `safe_join` i sprawdza, że `path.resolve().parent == ROOT_DIR`. Test na waitress, który w odróżnieniu od Werkzeuga przepuszcza takie adresy: `/C:index.html`, `/D:x.html`, `/c:style.css` → 404, `/index.html` → 200.

---

### BIOD-19 – Wstrzykiwanie fałszywych wpisów do logu backendu

**Poziom:** 🟢 Niski · CWE-117 Improper Output Neutralization for Logs

**Opis.** `/auth/callback` zapisuje parametr `error` z adresu do logu (`log.warning("Keycloak zwrócił błąd: %s", …[:100])`). Skrócenie do 100 znaków nie usuwa znaków nowej linii.

**Dowód.** `GET /auth/callback?error=x%0A2026-12-25 12:00:00,000 INFO Zalogowano użytkownika ADMIN-FAKE` → w logu backendu pojawia się osobna, prawdziwie wyglądająca linia `… INFO Zalogowano użytkownika ADMIN-FAKE`.

**Skutek.** Fałszowanie dziennika (np. ukrycie ataku wśród fałszywych wpisów, wprowadzenie w błąd osoby analizującej incydent). Żądanie nie wymaga logowania.

**Rekomendacja.** Logować tylko wartości z listy kodów błędów OAuth (`access_denied`, `login_required`, …) albo `repr()`/zamianę znaków sterujących; ewentualnie format logów JSON.

**Status (26.12.2026): ✅ Usunięta.** Do logu trafia tylko kod błędu z listy RFC 6749 / OIDC; inna wartość jest zapisywana jako „(nieznany kod)”. Test: wstrzyknięta linia nie pojawia się w logu.

---

### BIOD-20 – Luki w polityce prywatności

**Poziom:** 🟢 Niski · RODO art. 13 ust. 1 lit. a–b, art. 13 ust. 2 lit. a, art. 5 ust. 1 lit. e

**Opis.**
- [polityka-prywatnosci.html](polityka-prywatnosci.html) nadal zawiera szablon „[adres e-mail administratora – do uzupełnienia przed publikacją serwisu]” – brak danych kontaktowych administratora.
- Polityka nie wspomina o **dzienniku zdarzeń Keycloaka**: logowania, nieudane próby, rejestracje i zmiany hasła są zapisywane z adresem IP i identyfikatorem konta przez 30 dni (`eventsExpiration: 2592000`). Zdarzenia administracyjne (`adminEventsEnabled: true`) nie mają ustawionego czasu przechowywania.

**Rekomendacja.** Uzupełnić adres kontaktowy; dopisać dziennik zdarzeń (zakres, cel – bezpieczeństwo, art. 6 ust. 1 lit. f – i okres 30 dni); ustawić `adminEventsExpiration` (np. 90 dni).

**Status (26.12.2026): ✅ Usunięta.**
- ✅ Polityka opisuje dziennik zdarzeń konta (zakres, cel, podstawa art. 6 ust. 1 lit. f, okres 30 dni) i potwierdzanie adresu e-mail. Ustawiono `adminEventsExpiration` = 90 dni.
- ✅ Adres kontaktowy administratora uzupełniony w punkcie 1 polityki.

---

### BIOD-21 – Uwagi informacyjne

| # | Uwaga | Rekomendacja |
|---|---|---|
| a | **Nazwa użytkownika może wyglądać jak adres e-mail** (walidator Keycloaka dopuszcza `@`). Nazwa jest publiczna przy każdej opinii, więc ktoś może nieświadomie opublikować swój e-mail albo podszyć się pod cudzy. | Walidator `pattern` bez `@` w profilu użytkownika ([user-profile.json](keycloak/init/user-profile.json)) i podpowiedź w formularzu, że nazwa jest publiczna. |
| b | **Ciasteczko sesji bez prefiksu `__Host-`.** | Przy HTTPS: `SESSION_COOKIE_NAME="__Host-kns_session"` (wymusza `Secure`, `Path=/`, brak `Domain`). |
| c | **Sesje i limit dodawania opinii w pamięci procesu** – znikają po restarcie i nie działają przy wielu instancjach (opisane w README). | Przy skalowaniu – Redis. |
| d | **Brak zgłaszania i moderacji opinii.** Serwis publikuje treści użytkowników; DSA (art. 16) wymaga mechanizmu zgłaszania nielegalnych treści przez usługi hostingu. | Przycisk „Zgłoś opinię” i panel moderacji lub kontakt w polityce. |
| e | **Mailpit bez hasła** (tylko `127.0.0.1:8025`) – każdy proces lokalny może czytać e-maile resetu hasła. | Tylko w środowisku deweloperskim; usunąć przy publikacji (BIOD-16). |
| f | **Brak procedury kopii zapasowych** bazy opinii (SQLite) i wolumenu Keycloaka; dane nie są szyfrowane na dysku. | Regularna, szyfrowana kopia i test odtwarzania (RODO art. 32 ust. 1 lit. c). |

---

## 3. Mocne strony (stan po pierwszym audycie)

- ✅ **Hasła:** wpisywane tylko na stronach Keycloaka; przechowywany wyłącznie skrót **Argon2id** (sól, 5 iteracji, 7 MiB – sprawdzone w bazie Keycloaka). Polityka: min. 12 znaków, lista popularnych haseł, historia 3 haseł.
- ✅ **Ochrona logowania:** blokada konta po 5 próbach (czasowa, rosnąca) + limit prób z jednego IP w nginx; ten sam poziom dla panelu administratora.
- ✅ **OIDC/BFF:** Authorization Code + PKCE S256, `state`, `nonce`; klient poufny; tokeny i sekret klienta nigdy nie trafiają do przeglądarki; ciasteczko `HttpOnly`, `SameSite=Lax`; nowa sesja po zalogowaniu (ochrona przed *session fixation*); limity czasu sesji.
- ✅ **CSRF:** zapis tylko z nagłówkiem `Origin` naszej strony i tylko jako JSON; wylogowanie i usuwanie konta metodą POST.
- ✅ **Kontrola dostępu:** usuwanie opinii z warunkiem `user_sub` (brak IDOR); przekierowanie po logowaniu tylko na własne podstrony (brak *open redirect*); `redirectUris` klienta ograniczone do jednego adresu.
- ✅ **Wstrzykiwanie:** wyłącznie zapytania parametryzowane; walidacja opinii po stronie serwera względem katalogu kierunków; usuwanie znaków sterujących.
- ✅ **XSS:** szablon ``html`…` `` z automatycznym kodowaniem + **Trusted Types** wymuszane przez CSP; CSP bez `'unsafe-inline'`; `frame-ancestors 'none'`.
- ✅ **Nagłówki:** CSP, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP/CORP, HSTS przy HTTPS; `no-store` dla API; brak wersji serwera.
- ✅ **Pliki statyczne:** lista dozwolonych rozszerzeń, brak dostępu do `.env`, `backend/`, `.git`; kompresja tylko dla plików publicznych (brak BREACH na API).
- ✅ **Sekrety:** `.env` nigdy nie trafił do historii Git (skan wszystkich commitów); sekrety losowe, 43 znaki; usługi Docker dostępne tylko z `localhost`.
- ✅ **RODO:** polityka prywatności, minimalny zakres danych (imię i nazwisko opcjonalne), samodzielne usunięcie konta razem z opiniami, ograniczony rozmiar logów, brak zasobów z zewnętrznych serwerów.

---

## 4. Plan naprawczy

| Priorytet | Działanie | Zagrożenia | Nakład |
|---|---|---|---|
| **P1 – natychmiast** | Aktualizacja Authlib, Flask, requests, python-dotenv; przypięcie Werkzeug | BIOD-12 | mały |
| **P1 – natychmiast** | `safe_join` w obsłudze gzip; `X-Forwarded-For $remote_addr`; neutralizacja parametru `error` w logu | BIOD-17, BIOD-18, BIOD-19 | bardzo mały |
| **P2 – krótki termin** | Back-channel logout i kończenie sesji wyłączonych kont | BIOD-13 | średni |
| **P2 – krótki termin** | Aktualizacja Keycloaka do 26.8.x i nginx; Dependabot | BIOD-12 | mały |
| **P2 – krótki termin** | OTP i stałe konto administratora; uzupełnienie polityki prywatności | BIOD-15, BIOD-20 | mały |
| **P3 – przed publikacją** | Konfiguracja produkcyjna (HTTPS, PostgreSQL, WSGI, SMTP), weryfikacja e-mail, panel administratora poza publicznym adresem | BIOD-14, BIOD-15, BIOD-16 | duży |
| **P4 – porządki** | Uwagi informacyjne | BIOD-21 | mały |

---

## 5. Weryfikacja poprawek

Testy na działającej aplikacji po wprowadzeniu poprawek (26.12.2026):

| Test | Wynik |
|---|---|
| Nowy test BIOD-13/15/17/18/19 (24 sprawdzenia: back-channel logout, blokada konta, podrobiony token, panel administratora, X-Forwarded-For, ścieżki, log) | ✅ wszystkie |
| Regresja BIOD-04 – BIOD-11 i refaktoryzacji (Edge headless) po aktualizacji Keycloaka do 26.8.4 | ✅ wszystkie |
| BIOD-10 rozszerzony o weryfikację e-maila (rejestracja bez hasła → link z e-maila → ustawienie hasła → zalogowanie) | ✅ |
| `pip-audit -r backend/requirements.txt` | ✅ brak znanych podatności |
| Uruchomienie `docker-compose.prod.yml` (TLS, PostgreSQL, `start`, konfiguracja realmu) | ✅ (bez pełnego logowania – wymaga domeny) |

---

## 6. Odniesienia

- OWASP Top 10:2021 – A01, A05, A06, A07, A09; OWASP ASVS 4.0.3 – V2, V3, V7, V14
- CWE-22 (Path Traversal), CWE-117 (Log Injection)
- Rozporządzenie (UE) 2016/679 (RODO) – art. 5, 13, 32; Rozporządzenie (UE) 2022/2065 (DSA) – art. 16
- Komunikaty bezpieczeństwa: GitHub Advisory Database / PyPI Advisory Database (wynik `pip-audit`); [Keycloak 26.8.4 – informacja o wydaniu](https://www.keycloak.org/2026/12/keycloak-2684-released); [Keycloak 26.8.1 – informacja o wydaniu](https://www.keycloak.org/2026/10/keycloak-2681-released.html); [Keycloak Advisory Watch – poprawki 26.7.4–26.8.0](https://buttondown.com/keycloak-advisory-watch/archive/keycloak-security-fixes-2674-to-2680-the-catch-up/) (zestawienie niezależne); [Red Hat RHSA-2026:50846](https://access.redhat.com/errata/RHSA-2026:50846)
- Keycloak – dokumentacja: *Configuring a reverse proxy*, *Bootstrapping an admin account*, *OIDC back-channel logout*; [Skycloak – Keycloak 26.8.2: audience w API administratora (`kc-admin-api`)](https://skycloak.io/blog/keycloak-26-8-2-admin-api-audience-check-401/) (zestawienie niezależne)
- OpenID Connect Back-Channel Logout 1.0
