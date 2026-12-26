# Audyt bezpieczeństwa nr 4 – „Kierunek na Studia”

| | |
|---|---|
| **Data** | 26.12.2026 |
| **Wersja kodu** | commit `a730dc4` (poprawki audytu nr 3) |
| **Poprzednie audyty** | [AUDYT_BEZPIECZENSTWA.md](AUDYT_BEZPIECZENSTWA.md) (BIOD-01 – BIOD-11), [AUDYT_BEZPIECZENSTWA_2.md](AUDYT_BEZPIECZENSTWA_2.md) (BIOD-12 – BIOD-21), [AUDYT_BEZPIECZENSTWA_3.md](AUDYT_BEZPIECZENSTWA_3.md) (BIOD-22 – BIOD-29) |
| **Zakres** | elementy dodane w poprawkach audytu nr 3: kopie zapasowe ([deploy/backup.py](deploy/backup.py)), moderacja ([backend/moderate.py](backend/moderate.py)), usuwanie niepotwierdzonych kont ([cleanup-unverified.sh](keycloak/init/cleanup-unverified.sh)), workflow CI ([security.yml](.github/workflows/security.yml)), ograniczenia portu administracyjnego; dodatkowo powtórny przegląd klientów realmu Keycloak, sesji aplikacji, konfiguracji produkcyjnej, sekretów i polityki prywatności |
| **Metody** | przegląd kodu i konfiguracji; testy na działającej aplikacji (żądania HTTP, API administratora Keycloaka, dzienniki proxy); Trivy 0.77.0; wyniki GitHub Actions; przegląd historii git pod kątem sekretów |

---

## 1. Podsumowanie

Poprawki z audytu nr 3 działają. Konto administratora ma teraz OTP (BIOD-22 zamknięte), port administracyjny przepuszcza tylko potrzebne ścieżki, a konto serwisowe nie ma już roli `admin`. Nie znaleziono luk krytycznych ani wysokich.

Najważniejsze nowe ustalenia:

1. **Zgadywanie haseł z pominięciem limitu prób z jednego IP.** Wbudowany klient Keycloaka `admin-cli` w realmie aplikacji przyjmuje login i hasło bezpośrednio w punkcie tokenów. Limit nginx (BIOD-03) obejmuje tylko formularze logowania, więc tędy można sprawdzać popularne hasła na wielu kontach bez ograniczeń.
2. **Skan bezpieczeństwa w CI kończy się błędem od pierwszego uruchomienia.** Obraz backendu zawiera `pip` z podatnymi bibliotekami. Do tego Dependabot proponuje aktualizacje do nowych wersji głównych. Po połączeniu jednej z nich (PostgreSQL 19) produkcyjny Keycloak nie odczyta swojej bazy.
3. **Kopia zapasowa na produkcji pominęłaby bazę opinii.** Skrypt szuka bazy na dysku serwera, a na produkcji jest ona w wolumenie Dockera.

| ID | Zagrożenie | Poziom |
|---|---|---|
| [BIOD-30](#biod-30--zgadywanie-haseł-przez-punkt-tokenów-z-pominięciem-limitu-prób) | Zgadywanie haseł przez punkt tokenów (`admin-cli`) z pominięciem limitu prób; tokeny offline na 30 dni | 🟡 Średni |
| [BIOD-31](#biod-31--skan-ci-stale-czerwony-i-niebezpieczne-propozycje-dependabota) | Skan CI stale czerwony; niebezpieczne propozycje Dependabota; luki w automatycznych aktualizacjach | 🟡 Średni |
| [BIOD-32](#biod-32--kopia-zapasowa-na-produkcji-pomija-bazę-opinii) | Kopia zapasowa na produkcji pomija bazę opinii; brak harmonogramu kopii | 🟢 Niski |
| [BIOD-33](#biod-33--klucz-kopii-zapasowych-musi-być-na-serwerze) | Klucz kopii zapasowych musi być na serwerze; odtwarzanie ufa nazwom plików z archiwum | 🟢 Niski |
| [BIOD-34](#biod-34--brak-limitu-sesji-aplikacji-na-konto) | Brak limitu sesji aplikacji na konto | 🟢 Niski |
| [BIOD-35](#biod-35--sekrety-i-dane-w-folderze-synchronizowanym-z-onedrive) | Sekrety i dane w folderze synchronizowanym z OneDrive | 🟢 Niski |
| [BIOD-36](#biod-36--luki-w-polityce-prywatności-i-procesie-moderacji) | Luki w polityce prywatności i procesie moderacji | 🟢 Niski |
| [BIOD-37](#biod-37--uwagi-informacyjne) | Uwagi informacyjne | ⚪ Informacyjny |

Skala: 🔴 krytyczny · 🟠 wysoki · 🟡 średni · 🟢 niski · ⚪ informacyjny. Poziom uwzględnia obecne wdrożenie lokalne (porty tylko z `localhost`) i skutki po publikacji.

---

## 2. Szczegóły

### BIOD-30 – Zgadywanie haseł przez punkt tokenów z pominięciem limitu prób

**Poziom:** 🟡 Średni · OWASP A07:2021 Identification and Authentication Failures · ASVS V2.2.1 · CWE-307

**Dowód.**
- Klient `admin-cli` w realmie `kierunek-na-studia` (API administratora): `publicClient: true`, `directAccessGrantsEnabled: true`. To ustawienie domyślne Keycloaka dla każdego realmu. Aplikacja z tego klienta nie korzysta.
- 40 żądań `POST /realms/kierunek-na-studia/protocol/openid-connect/token` z `grant_type=password&client_id=admin-cli` i złym hasłem, rozłożonych na 3 konta, przez **publiczny** port 8180: 40 × HTTP 400, **ani jednego 429**. Formularz logowania przy takiej serii odpowiada 429 po ok. 30 próbach.
- Poprawne hasło z `scope=openid offline_access` daje token dostępu i **token offline** (`typ: Offline`), ważny 30 dni bez użycia (`offlineSessionIdleTimeout`).

**Opis.** Limit nginx z BIOD-03 obejmuje tylko `/realms/*/login-actions/`, czyli wysłanie formularza logowania. Punkt tokenów z przyznaniem `password` (*Resource Owner Password Credentials*) sprawdza to samo hasło, ale z pominięciem formularza i limitu. Blokada konta po 5 nieudanych próbach nadal działa, ale nie chroni przed sprawdzaniem jednego popularnego hasła na wielu kontach (*password spraying*). Przed tym miał chronić limit z jednego IP. Polityka haseł (min. 12 znaków, lista popularnych haseł) zmniejsza szansę trafienia, ale jej nie wyklucza.

Token offline pozwala korzystać z konta Keycloaka (konsola konta, API konta) przez 30 dni od zdobycia hasła, także bez przeglądarki.

**Skutek.** Atakujący z listą nazw użytkowników (są publiczne przy opiniach) może bez ograniczeń sprawdzać popularne hasła. Po trafieniu przejmuje konto, w tym dane w konsoli konta. Na porcie administracyjnym 8181 punkt tokenów realmu `master` też nie ma limitu, ale port jest dostępny tylko z `localhost`, a administrator ma OTP.

**Rekomendacja.**
- W realmie aplikacji wyłączyć `directAccessGrantsEnabled` dla `admin-cli`, albo wyłączyć tego klienta. Ustawić to w [configure.sh](keycloak/init/configure.sh), żeby obejmowało też nowe instalacje.
- Usunąć rolę `offline_access` z ról domyślnych realmu (`default-roles-kierunek-na-studia`), bo aplikacja nie używa tokenów offline.
- Nie dodawać ogólnego limitu na `/protocol/openid-connect/token` na proxy. Backend wymienia tam kod na tokeny ze swojego adresu IP, więc limit z jednego IP objąłby wszystkich użytkowników naraz.

---

### BIOD-31 – Skan CI stale czerwony i niebezpieczne propozycje Dependabota

**Poziom:** 🟡 Średni · OWASP A06:2021 Vulnerable and Outdated Components · A08:2021 Software and Data Integrity Failures

**Dowód.**
- Workflow „Skan bezpieczeństwa” zakończył się błędem na `main` (commit `a730dc4`) i na wszystkich pull requestach Dependabota. Za każdym razem nie przechodzi krok `Trivy --exit-code 1 kns-backend`. `pip-audit` przechodzi.
- Trivy w obrazie backendu (HIGH, z dostępną poprawką): `urllib3 2.7.0` (CVE-2026-97687, CVE-2026-97689), `msgpack 1.1.2` (CVE-2026-114613, GHSA-6v7p-g79w-8964), `setuptools 70.3.0` (CVE-2025-47273). To **nie** zależności aplikacji: `requirements.lock` ma `urllib3==2.8.1`. Są to biblioteki dołączone do `pip` 26.2.2 z obrazu bazowego (`pip/_vendor`), którego aplikacja nie używa w czasie działania. W audycie nr 3 lokalny skan dał 0 wyników. Wpisy pojawiły się w bazie podatności Trivy później.
- Otwarte pull requesty Dependabota:
  - #1 `postgres 17.12 → 19.0`: nowa wersja główna. PostgreSQL 19 nie uruchomi się na katalogu danych z wersji 17 bez `pg_upgrade`, więc produkcyjny Keycloak straciłby bazę kont.
  - #2 `python 3.13-slim → 3.15-slim`: nowa wersja główna.
  - #3 `nginx 1.30.9 → 1.31.0`: gałąź *mainline* zamiast *stable*.
- Dependabot nie aktualizuje plików, z których naprawdę się instaluje. `pip` w `/backend` zmienia `requirements.txt`, a obraz i README instalują z `requirements.lock`, którego Dependabot nie rozpoznaje jako pliku `pip-compile`. Wpisu dla `deploy/proxy.Dockerfile` (obraz proxy produkcyjnego) brak.
- Akcje (`actions/checkout@v7.0.1`, `actions/setup-python@v7.1.0`) i obraz `aquasec/trivy:0.77.0` są przypięte etykietą, nie skrótem. Etykietę można przestawić na inny kod.

**Skutek.** Skan, który zawsze jest czerwony, przestaje cokolwiek sygnalizować: nowa, prawdziwa podatność zginie wśród stałych błędów. Pull requesty z zieloną listą zmian, ale czerwonym CI, są łączone „mimo błędu”. Przy PR #1 skończyłoby się to awarią produkcji. Poprawki bibliotek Pythona od Dependabota nie zmieniłyby zainstalowanych wersji.

**Rekomendacja.**
- Usunąć `pip` z obrazu po instalacji zależności (`pip uninstall -y pip` w tym samym kroku `RUN`) albo użyć budowania wieloetapowego. Aplikacja nie potrzebuje `pip` w czasie działania.
- W [dependabot.yml](.github/dependabot.yml) dodać `ignore` dla wersji głównych (`update-types: ["version-update:semver-major"]`) dla `postgres` i `python`, a dla `nginx` przypiąć gałąź stable. Zamknąć PR #1 – #3. Aktualizację PostgreSQL do nowej wersji głównej przeprowadzić ręcznie: kopia, `pg_upgrade` albo zrzut i odtworzenie.
- Zmienić nazwy plików na układ `pip-compile`, który Dependabot rozpoznaje: `requirements.in` (wersje bezpośrednie) i `requirements.txt` (plik ze skrótami). Dodać wpis `docker` dla `/deploy`.
- Przypiąć akcje pełnym skrótem commita (Dependabot aktualizuje też takie przypięcia), a obraz Trivy skrótem `@sha256:`.

---

### BIOD-32 – Kopia zapasowa na produkcji pomija bazę opinii

**Poziom:** 🟢 Niski (produkcja jeszcze nie działa) · RODO art. 32 ust. 1 lit. b i c (dostępność, przywracanie)

**Dowód.**
- [backup.py](deploy/backup.py) kopiuje bazę opinii ze ścieżki `backend/data/kns.sqlite3` **na dysku komputera**, na którym jest uruchamiany, i pomija ją bez ostrzeżenia, gdy pliku nie ma (`if SQLITE.exists()`).
- W [docker-compose.prod.yml](docker-compose.prod.yml) baza opinii jest w wolumenie Dockera `backend-data` (`/app/backend/data` w kontenerze), a nie w katalogu repozytorium. `backup.py kopia --pg-container …` na serwerze produkcyjnym utworzy więc kopię tylko z bazą Keycloaka. Jeśli w katalogu repozytorium jest stara baza z testów, w kopii trafi właśnie ona.
- Nic nie uruchamia kopii automatycznie: w plikach compose nie ma usługi kopii, a README tylko zaleca harmonogram.
- [moderate.py](backend/moderate.py) nie jest kopiowany do obrazu backendu ([Dockerfile](backend/Dockerfile) kopiuje tylko `app.py` i `opinions.py`), więc polecenie z README nie zadziała na produkcji.

**Skutek.** Po awarii serwera albo usunięciu wolumenu wszystkie opinie przepadają, mimo że kopie „są robione”. Polityka prywatności podaje 14-dniowy okres przechowywania kopii, a kopii z danymi opinii w praktyce nie ma.

**Rekomendacja.**
- W `backup.py` dodać źródło `--sqlite-container NAZWA`, które pobiera spójną kopię z kontenera, np. `docker exec … python -c` z API `backup` SQLite. Gdy nie ma żadnej bazy opinii, kończyć się błędem, a nie pomijać jej po cichu.
- Dodać `moderate.py` do obrazu i opisać w README polecenie `docker compose exec backend python backend/moderate.py …`.
- Uruchamiać kopię z harmonogramu (cron na serwerze albo osobna usługa) i sprawdzać ją okresowo poleceniem `sprawdz`. Kopie przenosić poza serwer.

---

### BIOD-33 – Klucz kopii zapasowych musi być na serwerze

**Poziom:** 🟢 Niski · RODO art. 32 ust. 1 lit. a (szyfrowanie) · CWE-320, CWE-22

**Dowód.**
- Kopie są szyfrowane symetrycznie (Fernet). Ten sam `BACKUP_KEY` szyfruje i odszyfrowuje, więc przy automatycznej kopii klucz musi być na serwerze (zmienna środowiskowa, `.env`).
- `odtworz` zapisuje pliki pod nazwami z archiwum (`(out / name).write_bytes(b)`) bez sprawdzenia, że nazwa nie zawiera `../` ani ścieżki bezwzględnej. Archiwum jest uwierzytelnione (HMAC Fernet), więc spreparować je może tylko ktoś, kto ma klucz.

**Skutek.** Kto przejmie serwer, ma też klucz, więc odczyta wszystkie kopie, także te trzymane poza serwerem: skróty haseł, adresy e-mail, opinie. Szyfrowanie chroni kopie tylko przed wyciekiem samego nośnika. Przy wycieku klucza spreparowana kopia mogłaby przy odtwarzaniu nadpisać plik poza katalogiem docelowym.

**Rekomendacja.**
- Szyfrowanie asymetryczne: serwer ma tylko klucz publiczny (np. [age](https://age-encryption.org/) albo RSA-OAEP + klucz Fernet losowany dla każdej kopii), a klucz prywatny jest offline u administratora. Wtedy przejęcie serwera nie odsłania starszych kopii.
- W `odtworz` przyjmować tylko nazwy z manifestu bez ukośników (`Path(name).name == name`).

---

### BIOD-34 – Brak limitu sesji aplikacji na konto

**Poziom:** 🟢 Niski · CWE-770 (Allocation of Resources Without Limits) · ASVS V3.3

**Dowód.** Zalogowany użytkownik wywołał 60 razy `GET /auth/login` z ciasteczkiem sesji Keycloaka, ale bez ciasteczka aplikacji. Keycloak za każdym razem od razu odesłał do `/auth/callback` (SSO, bez formularza i bez limitu `login-actions`). Powstało 60 różnych, **jednocześnie aktywnych** sesji aplikacji z jednej sesji Keycloaka. `SessionStore` ([app.py](backend/app.py)) trzyma w pamięci każdą sesję z ID tokenem (ok. 1–2 KB) przez 30 minut bezczynności i nie ogranicza ich liczby ani na konto, ani łącznie.

**Skutek.** Jedno konto może zwiększać zużycie pamięci backendu. Lokalnie nic tego nie ogranicza. Na produkcji ogranicza to limit proxy 2 żądania/s z jednego IP (BIOD-24), co daje kilka tysięcy sesji z jednego adresu na 30 minut. Przy wielu adresach rośnie to dalej, aż do wyczerpania pamięci procesu. Każde logowanie to też zapytanie do Keycloaka.

**Rekomendacja.** Ograniczyć liczbę sesji na konto (np. 10; przy przekroczeniu usuwać najstarszą) i łączną liczbę sesji w procesie. Przy przekroczeniu limitu łącznego odrzucać nowe logowania z błędem 503. Opcjonalnie: nie przechowywać całego ID tokenu, tylko to, co potrzebne do wylogowania.

---

### BIOD-35 – Sekrety i dane w folderze synchronizowanym z OneDrive

**Poziom:** 🟢 Niski (środowisko deweloperskie) · RODO art. 28, art. 32 · OWASP A05:2021

**Dowód.** Repozytorium jest w `C:\Users\…\OneDrive\Pulpit\…`. Pliki wykluczone z gita (`.gitignore`) są nadal synchronizowane z chmurą Microsoft:
- `.env` – wszystkie sekrety środowiska: sekret klienta `kns-web`, `FLASK_SECRET_KEY`, sekret `kns-automation`, hasła Mailpita,
- `backend/data/kns.sqlite3` – opinie z identyfikatorami kont,
- `backend/data/moderacja.log` – nazwy autorów usuniętych opinii i powody,
- `backups/` – kopie zapasowe, gdy są tworzone lokalnie.

Prawa dostępu `0o600` ustawiane przez `backup.py` nie działają w Windows ani w OneDrive.

**Skutek.** Kopie sekretów i danych są u zewnętrznego dostawcy, poza „serwerem administratora”, o którym mówi polityka prywatności (punkt 5). Przejęcie konta Microsoft albo udostępnienie folderu odsłania wszystkie sekrety. Dziś dotyczy to środowiska deweloperskiego z danymi testowymi, ale ten sam nawyk przeniesiony na dane produkcyjne byłby naruszeniem.

**Rekomendacja.** Przenieść repozytorium poza OneDrive (np. `C:\dev\…`) albo wykluczyć z synchronizacji przynajmniej `.env`, `backend/data/` i `backups/`. Sekretów produkcyjnych (`.env.prod`) nigdy nie trzymać w folderze synchronizowanym. Po przeniesieniu rozważyć zmianę sekretów lokalnych.

---

### BIOD-36 – Luki w polityce prywatności i procesie moderacji

**Poziom:** 🟢 Niski · RODO art. 13 ust. 1 lit. e, art. 13 ust. 2 lit. a · DSA art. 16 ust. 5, art. 17

**Dowód.**
- Punkt 5 polityki: „Nie udostępniamy Twoich danych innym podmiotom. Dane są przechowywane na serwerze administratora.” Na produkcji dane przetwarzają co najmniej **dostawca serwera** i **dostawca poczty** (SMTP: adres e-mail i treść wiadomości weryfikacyjnych). To odbiorcy w rozumieniu RODO, których polityka nie wymienia.
- Dziennik moderacji (`moderacja.log`: data, nazwa autora, powód) nie ma okresu przechowywania w polityce (punkt 4) ani rotacji.
- Polityka (punkt 9) obiecuje, że „autor otrzymuje uzasadnienie na adres e-mail konta”. `moderate.py` nie podaje jednak adresu e-mail autora i nie wysyła wiadomości. Administrator musi ręcznie znaleźć konto w panelu Keycloaka, a narzędzie tego kroku nie wspiera ani nie zapisuje.

**Skutek.** Niepełna klauzula informacyjna (art. 13). Ryzyko, że autor usuniętej opinii nie dostanie uzasadnienia wymaganego przez DSA art. 17.

**Rekomendacja.**
- W punkcie 5 dopisać kategorie odbiorców: dostawca hostingu i dostawca usług poczty elektronicznej (podmioty przetwarzające na podstawie umowy powierzenia, art. 28).
- W punkcie 4 podać okres przechowywania dziennika moderacji (np. 12 miesięcy) i dodać jego czyszczenie w `moderate.py`.
- W `moderate.py usun` pobierać przez API administratora adres e-mail autora (konto serwisowe `kns-web` ma `view-users`) i wypisywać gotową treść uzasadnienia. W dzienniku zapisywać, że powiadomienie wysłano.

---

### BIOD-37 – Uwagi informacyjne

| # | Uwaga | Rekomendacja |
|---|---|---|
| a | **Utwardzenie kontenerów produkcyjnych:** backend i proxy działają bez `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]` i `read_only: true`. Backend działa jako użytkownik bez uprawnień (`kns`), co ogranicza skutki. | Dodać te opcje w [docker-compose.prod.yml](docker-compose.prod.yml); dla `read_only` – `tmpfs` na `/tmp`. |
| b | **Sekret konta serwisowego w środowisku Keycloaka:** `KC_BOOTSTRAP_ADMIN_CLIENT_SECRET` zostaje w zmiennych działającego kontenera (`docker inspect`), choć potrzebny jest tylko przy pierwszym starcie. Po BIOD-23 daje już tylko ograniczone uprawnienia. | Po pierwszym uruchomieniu usunąć zmienną z konfiguracji Keycloaka (zostaje w `keycloak-init` i `keycloak-cleanup`). |
| c | **Stronicowanie w `cleanup-unverified.sh`:** usuwanie kont w trakcie przeglądania stron (`first += 100`) przesuwa wyniki, więc przy ponad 100 niepotwierdzonych kontach część zostanie pominięta do następnego przebiegu (6 h). `backup.py --zachowaj 0` zachowuje wszystkie kopie zamiast żadnej. | Po usunięciu nie zwiększać `first`; sprawdzać `--zachowaj ≥ 1`. |
| d | **Kopia H2 „na gorąco”:** archiwum wolumenu H2 przy działającym Keycloaku może być niespójne (opisane w skrypcie). | Dotyczy tylko środowiska deweloperskiego; produkcja używa `pg_dump`. |
| e | **Zgłaszanie tylko przez `mailto:`:** link wymaga skonfigurowanego programu pocztowego. Bez niego kliknięcie nic nie robi. Adres jest jednak podany w polityce. | Rozważyć prosty formularz zgłoszenia w serwisie (DSA art. 16 ust. 1: „łatwo dostępny, przyjazny dla użytkownika”). |

---

## 3. Co sprawdzono i działa poprawnie

- ✅ **BIOD-22:** konto administratora ma poświadczenia `password` i `otp`, brak oczekujących akcji. Logowanie samym hasłem z `.env` jest odrzucane.
- ✅ **Konto serwisowe po BIOD-23:** bez roli `admin`; ma `view-events` (nadane przez administratora w panelu).
- ✅ **Klient `kns-web`:** poufny, bez *direct grant* i *implicit flow*, jeden dokładny adres przekierowania. Pozostałe klienty realmu oprócz `admin-cli` (BIOD-30) bez przyznania `password`.
- ✅ **Realm aplikacji:** blokada konta po 5 próbach (rosnąca, `MULTIPLE`), polityka haseł bez zmian, weryfikacja e-mail, dziennik zdarzeń 30 dni, `sslRequired: external`, nagłówki bezpieczeństwa stron Keycloaka.
- ✅ **Porty:** opublikowane tylko `127.0.0.1:8180`, `127.0.0.1:8181`, `127.0.0.1:8025`. Port SMTP Mailpita (1025) jest dostępny tylko w sieci Dockera.
- ✅ **Sekrety w gicie:** żadna wartość sekretu z `.env` nie występuje w historii repozytorium (`git log -S` dla każdej). `.env`, `deploy/certs/`, `backend/data/` i `backups/` nie są śledzone.
- ✅ **Kopie zapasowe:** szyfrowanie z uwierzytelnieniem (zmieniony plik i zły klucz odrzucone), sumy SHA-256 w manifeście, spójna kopia SQLite przez API `backup`, `pg_dump` sprawdzony na tymczasowym PostgreSQL.
- ✅ **`moderate.py`:** zapytania z parametrami (brak SQL injection), powód w dzienniku oczyszczony ze znaków nowej linii (brak wstrzykiwania wpisów).
- ✅ **Link „Zgłoś”:** temat i treść kodowane `encodeURIComponent`, więc nazwa autora nie może dopisać nagłówków wiadomości. Wstawianie przez `html`…`` z Trusted Types.
- ✅ **`cleanup-unverified.sh`:** pomija konta serwisowe, konta z hasłem i konta młodsze niż 7 dni (test w audycie nr 3).
- ✅ **Konfiguracja produkcyjna nginx:** `nginx -t` na szablonie przechodzi; `/auth/backchannel-logout` → 404; limit `/auth/` i `/api/`.
- ✅ **Zależności Pythona:** `pip-audit --require-hashes -r backend/requirements.lock` w GitHub Actions – brak znanych podatności.
- ✅ **Wylogowanie kanałem zwrotnym, ścieżki portu 8181, pamięć sprawdzenia konta:** testy z audytu nr 3 przechodzą bez zmian.

---

## 4. Plan naprawczy

| Priorytet | Działanie | Zagrożenia | Nakład |
|---|---|---|---|
| **P1 – natychmiast** | Wyłączyć *direct grant* dla `admin-cli` w realmie aplikacji (też w `configure.sh`); usunąć `offline_access` z ról domyślnych | BIOD-30 | bardzo mały |
| **P1 – natychmiast** | Zamknąć PR Dependabota #1 – #3; `ignore` dla wersji głównych; usunąć `pip` z obrazu backendu, żeby CI było zielone | BIOD-31 | mały |
| **P2 – krótki termin** | Nazwy plików `requirements.in` / `requirements.txt`; Dependabot dla `/deploy`; akcje i Trivy przypięte skrótem | BIOD-31 | mały |
| **P2 – krótki termin** | Limit sesji na konto i łączny | BIOD-34 | mały |
| **P2 – krótki termin** | Przenieść repozytorium poza OneDrive albo wykluczyć `.env`, `backend/data/`, `backups/` | BIOD-35 | bardzo mały |
| **P3 – przed publikacją** | Kopia bazy opinii z kontenera, błąd przy braku bazy, harmonogram; `moderate.py` w obrazie | BIOD-32 | mały |
| **P3 – przed publikacją** | Szyfrowanie kopii kluczem publicznym; sprawdzanie nazw przy odtwarzaniu | BIOD-33 | średni |
| **P3 – przed publikacją** | Odbiorcy danych i okres dziennika moderacji w polityce; adres autora i uzasadnienie w `moderate.py` | BIOD-36 | mały |
| **P4 – porządki** | Uwagi informacyjne | BIOD-37 | mały |

---

## 5. Odniesienia

- OWASP Top 10:2021 – A05, A06, A07, A08; OWASP ASVS 4.0.3 – V2.2, V3.3, V14.2
- CWE-22 (Path Traversal), CWE-307 (Improper Restriction of Excessive Authentication Attempts), CWE-320 (Key Management Errors), CWE-770 (Allocation of Resources Without Limits)
- RFC 9700 *OAuth 2.0 Security Best Current Practice*, pkt 2.4: przyznanie *Resource Owner Password Credentials* nie powinno być używane
- Rozporządzenie (UE) 2016/679 (RODO) – art. 13, 28, 32; Rozporządzenie (UE) 2022/2065 (DSA) – art. 16, 17
- Keycloak – dokumentacja: *Server Administration Guide* (direct access grants, offline access, brute force detection)
- GitHub – dokumentacja Dependabot: `ignore`, `update-types`, obsługa `pip-compile`; *Security hardening for GitHub Actions* (przypinanie akcji skrótem commita)
- Trivy – dokumentacja skanowania obrazów; PostgreSQL – dokumentacja `pg_upgrade`
