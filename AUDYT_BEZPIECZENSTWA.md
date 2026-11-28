# Audyt cyberbezpieczeństwa – „Kierunek na Studia”

| | |
|---|---|
| **Data audytu** | 18.11.2026 |
| **Zakres** | Całe repozytorium (commit `fc14d87` – „dodanie logowania”): `index.html`, `kierunki.html`, `logowanie.html`, `mapa.html`, `o-projekcie.html`, `ranking.html`, `scrypt.js`, `style.css`, `mapa_polska.svg`, `dane_studenci.json` |
| **Metoda** | Przegląd kodu źródłowego (white-box, analiza statyczna), analiza przepływu danych do niebezpiecznych miejsc (sinków DOM), przegląd zgodności z zasadami ochrony danych osobowych (RODO) |
| **Poza zakresem** | Konfiguracja serwera / hostingu (nagłówki HTTP, TLS), testy penetracyjne działającej instancji |

---

## 1. Podsumowanie

Aplikacja jest statyczną stroną (HTML + JavaScript, bez backendu), która prezentuje publiczne dane GUS o studentach i absolwentach. Zawiera dwa moduły przetwarzające dane użytkowników:

1. **Logowanie i rejestrację** – konta trzymane w `localStorage` przeglądarki,
2. **Formularz ocen uczelni** – opinie zapisywane w `localStorage`.

Większość renderowania danych jest zrobiona poprawnie: używana jest funkcja `escapeHtml()` oraz `textContent`. Najpoważniejsze problemy dotyczą **modułu uwierzytelniania**. Jest on w całości po stronie klienta, więc nie zapewnia żadnej realnej ochrony: hasła są zapisane jawnym tekstem, a sesję można sfałszować jedną linijką w konsoli przeglądarki. Komentarz w kodzie mówi, że to wersja tymczasowa. Mimo to w obecnej postaci moduł nie może chronić żadnych zasobów ani danych.

### Zestawienie wyników

| ID | Tytuł | Poziom ryzyka |
|---|---|---|
| [BIOD-01](#biod-01--hasła-przechowywane-jawnym-tekstem-w-localstorage) | Hasła przechowywane jawnym tekstem w `localStorage` | 🔴 Wysoki |
| [BIOD-02](#biod-02--uwierzytelnianie-wyłącznie-po-stronie-klienta--możliwość-podszycia-się-pod-dowolnego-użytkownika) | Uwierzytelnianie wyłącznie po stronie klienta, sesja do sfałszowania | 🔴 Wysoki |
| [BIOD-03](#biod-03--brak-polityki-haseł-i-ochrony-przed-atakiem-brute-force) | Brak polityki haseł i ochrony przed brute force | 🟠 Średni · ✅ **Usunięta** (28.11.2026) |
| [BIOD-04](#biod-04--niezabezpieczone-wstawianie-danych-do-innerhtml-potencjalny-dom-xss) | Wstawianie niezabezpieczonych danych do `innerHTML` (potencjalny DOM XSS) | 🟠 Średni |
| [BIOD-05](#biod-05--brak-walidacji-danych-odczytywanych-z-localstorage) | Brak walidacji danych odczytywanych z `localStorage` | 🟠 Średni |
| [BIOD-06](#biod-06--przetwarzanie-danych-osobowych-bez-klauzuli-informacyjnej-rodo) | Przetwarzanie danych osobowych bez klauzuli informacyjnej (RODO) | 🟠 Średni |
| [BIOD-07](#biod-07--brak-content-security-policy-i-nagłówków-bezpieczeństwa) | Brak Content Security Policy i nagłówków bezpieczeństwa | 🟡 Niski |
| [BIOD-08](#biod-08--zewnętrzne-zasoby-google-fonts--transfer-adresu-ip-do-podmiotu-trzeciego) | Google Fonts: przekazywanie adresu IP podmiotowi trzeciemu | 🟡 Niski |
| [BIOD-09](#biod-09--enumeracja-kont-podczas-rejestracji) | Enumeracja kont podczas rejestracji | 🟡 Niski |
| [BIOD-10](#biod-10--nadmiarowe-zbieranie-danych-w-formularzu-ocen) | Nadmiarowe zbieranie danych w formularzu ocen | 🟡 Niski |
| [BIOD-11](#biod-11--drobne-uwagi-informacyjne) | Drobne uwagi informacyjne | ⚪ Informacyjny |

**Skala ryzyka:** 🔴 Wysoki: realne przejęcie konta lub ujawnienie poufnych danych · 🟠 Średni: słabość, którą da się wykorzystać w określonych warunkach · 🟡 Niski: utrudnia obronę albo wymaga nietypowych warunków · ⚪ Informacyjny: dobra praktyka.

---

## 2. Szczegółowe wyniki

### BIOD-01 – Hasła przechowywane jawnym tekstem w `localStorage`

**Ryzyko:** 🔴 Wysoki **Lokalizacja:** [scrypt.js:969-970](scrypt.js#L969-L970), [scrypt.js:932](scrypt.js#L932)

```js
users.push({ firstName, lastName, username, email, password });
try { localStorage.setItem(USERS_KEY, JSON.stringify(users)); } catch {}
```

Hasło trafia do `localStorage` (klucz `kns_users_v1`) bez żadnego hashowania. Logowanie porównuje je wprost: `u.password === password`.

**Skutki:**
- Każdy, kto ma dostęp do przeglądarki (wspólny komputer w pracowni, rozszerzenie przeglądarki, dowolny skrypt XSS na tej samej domenie), odczyta hasła wszystkich kont założonych na tym urządzeniu: `localStorage.getItem("kns_users_v1")`.
- Użytkownicy często używają tego samego hasła w wielu serwisach. Wyciek hasła stąd może więc prowadzić do przejęcia kont w innych miejscach (credential stuffing).
- `localStorage` nie wygasa i nie jest szyfrowany. Dane zostają na dysku do ręcznego wyczyszczenia.

**Rekomendacje:**
1. Docelowo: przenieść uwierzytelnianie na backend. Hasła hashować algorytmem przeznaczonym do haseł (**Argon2id**, **scrypt** albo **bcrypt**) z unikalną solą.
2. Do czasu powstania backendu: **nie przechowywać haseł w ogóle**. Jeśli moduł ma zostać jako demonstracja, można użyć `crypto.subtle` (PBKDF2-SHA-256, ≥ 600 000 iteracji, losowa sól 16 B) i zapisywać tylko `{salt, hash}`. To chroni przed odczytem „na oko”, ale nie zastępuje backendu.
3. Wyraźnie poinformować użytkownika na stronie logowania, że jest to wersja demonstracyjna i nie należy podawać prawdziwego hasła.

---

### BIOD-02 – Uwierzytelnianie wyłącznie po stronie klienta – możliwość podszycia się pod dowolnego użytkownika

**Ryzyko:** 🔴 Wysoki **Lokalizacja:** [scrypt.js:826-833](scrypt.js#L826-L833), [scrypt.js:937](scrypt.js#L937)

Stan „zalogowany” to po prostu adres e-mail zapisany pod kluczem `kns_session_v1`. Nie ma tokenu, podpisu, czasu wygaśnięcia ani weryfikacji po stronie serwera.

**Dowód (PoC):** w konsoli przeglądarki:
```js
localStorage.setItem("kns_session_v1", JSON.stringify("ofiara@example.com"));
location.reload();   // aplikacja pokazuje: „Zalogowano jako …”
```
Można też dopisać dowolne konto bezpośrednio do `kns_users_v1`, z pominięciem walidacji z formularza.

**Skutki:** mechanizm logowania nie chroni niczego. Jeśli w przyszłości jakaś funkcja (np. dodawanie opinii, panel administracyjny) zostanie udostępniona tylko zalogowanym na podstawie `getLoggedEmail()`, każdy ominie to zabezpieczenie.

**Rekomendacje:**
1. Uwierzytelnianie i autoryzacja **muszą** odbywać się na serwerze. Sesję przechowywać w ciasteczku `HttpOnly; Secure; SameSite=Lax/Strict` z losowym identyfikatorem (≥ 128 bitów entropii) albo w krótko żyjącym, podpisanym tokenie.
2. Ustawić czas wygaśnięcia sesji (np. 30 min bezczynności) oraz unieważniać sesję po stronie serwera przy wylogowaniu.
3. Do czasu wdrożenia backendu: nie uzależniać od statusu zalogowania żadnej funkcji, która ma mieć znaczenie dla bezpieczeństwa.

---

### BIOD-03 – Brak polityki haseł i ochrony przed atakiem brute force

**Ryzyko:** 🟠 Średni **Lokalizacja:** [scrypt.js:963](scrypt.js#L963), [scrypt.js:922-941](scrypt.js#L922-L941)

```js
"reg-password": !password ? "Podaj hasło." : "",
```

- Akceptowane jest hasło jednoznakowe (np. `1`). Brak minimalnej długości i sprawdzania haseł z list wycieków.
- Brak limitu prób logowania, opóźnień i blokady konta.

**Rekomendacje (zgodnie z NIST SP 800-63B / OWASP ASVS V2):**
- Minimum **12 znaków** (lub 8 przy włączonym MFA), maksimum co najmniej 64. Nie wymuszać sztucznych reguł („wielka litera + cyfra”), za to blokować hasła z list popularnych/wyciekłych (np. API *Have I Been Pwned – k-anonymity*).
- Wskaźnik siły hasła w formularzu rejestracji.
- Na backendzie: rate-limiting per konto i per IP, rosnące opóźnienia, ewentualnie CAPTCHA po kilku nieudanych próbach.

#### ✅ Status: usunięta (28.11.2026)

Uwierzytelnianie przeniesiono do Keycloaka. Opisany kod z `scrypt.js` już nie istnieje.

| Rekomendacja | Wdrożenie | Gdzie |
|---|---|---|
| Min. 12 znaków, maks. ≥ 64, bez sztucznych reguł | `length(12) and maxLength(128)`, bez wymogu wielkich liter i cyfr | [keycloak/realm-kns.json](keycloak/realm-kns.json), [keycloak/init/configure.sh](keycloak/init/configure.sh) |
| Blokowanie haseł popularnych i wyciekłych | `passwordBlacklist`: 193 651 haseł (xato.net 1M, NCSC 100k, polska lista 1M, hasła związane z nazwą strony), porównanie bez rozróżniania wielkości liter | [keycloak/password-blacklists/](keycloak/password-blacklists/) |
| Hasło różne od danych konta | `notUsername and notEmail`, dodatkowo `passwordHistory(3)` | jw. |
| Rate-limiting per konto, rosnące opóźnienia | Brute force detection: po 5 błędach konto blokowane czasowo na 60 s, z każdą serią dłużej, maks. 15 min. Blokada tymczasowa, a nie stała, żeby atakujący nie mógł trwale zablokować cudzego konta (DoS). Komunikat nie zdradza blokady. | [keycloak/init/configure.sh](keycloak/init/configure.sh) |
| Rate-limiting per IP | nginx przed Keycloakiem: maks. 20 prób na minutę z jednego IP (+10 w krótkim zrywie) dla wszystkich formularzy logowania, rejestracji i resetu hasła; potem odpowiedź 429 z polską stroną. Chroni przed *password spraying*, którego nie wykryje blokada pojedynczego konta. Keycloak nie jest wystawiony bezpośrednio. | [keycloak/nginx/nginx.conf](keycloak/nginx/nginx.conf), [docker-compose.yml](docker-compose.yml) |
| *(znalezione przy poprawce)* Panel administratora bez ochrony | Realm `master` miał wyłączone wykrywanie brute force i brak polityki haseł. Teraz ma te same ustawienia co realm aplikacji. | [keycloak/init/configure.sh](keycloak/init/configure.sh) |

Usługa `keycloak-init` stosuje te ustawienia przy każdym `docker compose up`, także na istniejących instalacjach (import realmu działa tylko przy pierwszym starcie).

**Weryfikacja (test automatyczny, 18/18 sprawdzeń zaliczonych):** odrzucenie hasła 11-znakowego, haseł z czarnej listy (także `KierunekNaStudia` i polskiego `Niezapominajka`) oraz hasła równego loginowi. Po 5 błędnych hasłach poprawne hasło nie loguje, a API administratora potwierdza blokadę. 25 prób z jednego IP na różne konta kończy się odpowiedziami 429. Dotychczasowy test regresji (rejestracja, opinie, zmiana i reset hasła) przechodzi przez nowe proxy bez zmian.

**Nie wdrożono (ryzyko akceptowalne dla projektu):**
- **CAPTCHA**: Keycloak obsługuje reCAPTCHA tylko przy rejestracji, a wymaga to kluczy Google i przekazuje dane do Google (por. BIOD-08). Limit IP i blokada konta pokrywają ten sam scenariusz.
- **Sprawdzanie w Have I Been Pwned**: wymagałoby dodatkowego rozszerzenia Keycloaka i zapytań do zewnętrznego API. Zastępuje je lokalna czarna lista.
- **Wskaźnik siły hasła** w formularzu: nie wpływa na bezpieczeństwo, bo reguły egzekwuje serwer.
- Na `localhost` wszyscy klienci mają ten sam adres IP (bramka Dockera), więc limit IP działa tu wspólnie. Na produkcji nginx widzi prawdziwe adresy klientów.

---

### BIOD-04 – Niezabezpieczone wstawianie danych do `innerHTML` (potencjalny DOM XSS)

**Ryzyko:** 🟠 Średni (obecnie trudne do wykorzystania, bo źródła danych są statyczne) **Lokalizacja:** [scrypt.js:709](scrypt.js#L709), [scrypt.js:718](scrypt.js#L718)

W prawie całym kodzie dane są poprawnie kodowane przez `escapeHtml()`. Wyjątkiem jest funkcja `renderRegionSidePanel()`:

```js
<p class="empty-title">Województwo ${capitalizeFirst(regionName)}</p>          // brak escapeHtml
<h2 class="card-title" ...>Województwo ${wojInfo.prettyName}</h2>             // brak escapeHtml
```

`prettyName` pochodzi z pola `województwo` w `dane_studenci.json`, a `regionName` z atrybutu `data-region`/`id` w `mapa_polska.svg`. Dziś oba pliki są statyczne i zaufane. Wystarczy jednak, że plik danych zostanie podmieniony na pobierany z zewnętrznego API lub generowany z niezaufanego źródła, a wartość typu `<img src=x onerror=alert(document.cookie)>` wykona się w kontekście strony. W połączeniu z BIOD-01 oznacza to kradzież wszystkich haseł z `localStorage`.

**Rekomendacje:**
- Owinąć obie wartości w `escapeHtml(...)`.
- Rozważyć budowanie DOM przez `document.createElement` + `textContent` zamiast szablonów HTML w `innerHTML` albo użycie `Element.setHTML()` / biblioteki DOMPurify.
- Wprowadzić CSP (BIOD-07) jako drugą linię obrony.

---

### BIOD-05 – Brak walidacji danych odczytywanych z `localStorage`

**Ryzyko:** 🟠 Średni **Lokalizacja:** [scrypt.js:406-408](scrypt.js#L406-L408), [scrypt.js:451](scrypt.js#L451)

```js
<span class="stars-static" aria-label="Ocena ${r.rating} na 5">${"★".repeat(r.rating)}${"☆".repeat(5 - r.rating)}</span>
```

Oceny odczytane z `localStorage` (`kns_ratings_v1`) są renderowane bez sprawdzenia typu. Pole `rating` nie przechodzi przez `escapeHtml()`. Pozostałe pola tak, co jest poprawne.

**Skutki:**
- Wartość typu `"5\" onmouseover=\"alert(1)"` zapisana w `rating` wstrzykuje atrybut HTML (stored XSS w obrębie przeglądarki ofiary). Atakujący potrzebuje do tego innego wektora zapisu do `localStorage` (np. XSS z BIOD-04 albo dostępu fizycznego), ale taki ładunek jest **trwały**.
- Wartość `rating` spoza zakresu 0-5 (np. `-1` lub `10`) powoduje `RangeError` w `String.prototype.repeat`. Zakładka „Oceny użytkowników” przestaje wtedy działać (lokalny DoS).

**Rekomendacje:**
```js
const rating = Math.min(5, Math.max(0, Math.trunc(Number(r.rating)) || 0));
```
Dodatkowo każdy obiekt z `localStorage` sprawdzać względem schematu: typy pól i maksymalne długości. Wpisy niepoprawne odrzucać.

---

### BIOD-06 – Przetwarzanie danych osobowych bez klauzuli informacyjnej (RODO)

**Ryzyko:** 🟠 Średni (zgodność prawna) **Lokalizacja:** [logowanie.html:107-160](logowanie.html#L107-L160), [ranking.html:108-180](ranking.html#L108-L180)

Aplikacja zbiera dane osobowe:
- **rejestracja:** imię, nazwisko, nazwa użytkownika, e-mail, hasło,
- **formularz ocen:** imię i nazwisko (pole *„Imię i Nazwisko”*, placeholder „Jan Nowak”), e-mail, status (student/absolwent), treść opinii.

Na stronach brakuje:
- klauzuli informacyjnej (art. 13 RODO): administrator, cel, podstawa prawna, okres przechowywania, prawa osoby,
- informacji, że dane zostają wyłącznie w przeglądarce,
- funkcji usunięcia konta / opinii (prawo do usunięcia danych, art. 17). Wylogowanie nie usuwa danych konta.

Checkbox w formularzu ocen dotyczy „zasad publikowania opinii”, ale te zasady nie są nigdzie opisane.

**Rekomendacje:**
- Dodać politykę prywatności i link do niej przy każdym formularzu.
- Dodać przycisk „Usuń konto” / „Usuń moje dane”, który czyści odpowiednie wpisy w `localStorage`.
- Opisać zasady publikowania opinii, które użytkownik akceptuje.

---

### BIOD-07 – Brak Content Security Policy i nagłówków bezpieczeństwa

**Ryzyko:** 🟡 Niski **Lokalizacja:** wszystkie pliki `*.html` (sekcja `<head>`)

Strony nie definiują polityki CSP (ani w nagłówku, ani w `<meta http-equiv>`). Nie ma też zabezpieczenia przed osadzeniem w ramce (clickjacking formularza logowania). W kodzie występują atrybuty `style="..."` generowane przez JS (np. [scrypt.js:138](scrypt.js#L138), [scrypt.js:718-728](scrypt.js#L718-L728)), co wymusza `'unsafe-inline'` dla stylów.

**Rekomendacja:** proponowana polityka, dostosowana do obecnych zasobów:

```html
<meta http-equiv="Content-Security-Policy"
      content="default-src 'self';
               script-src 'self';
               style-src 'self' https://fonts.googleapis.com 'unsafe-inline';
               font-src https://fonts.gstatic.com;
               img-src 'self' data:;
               object-src 'self';
               base-uri 'self';
               form-action 'self'">
```

Po stronie serwera / hostingu (np. GitHub Pages przez proxy, Netlify `_headers`, nginx) dodatkowo ustawić:

| Nagłówek | Wartość |
|---|---|
| `Content-Security-Policy` | jak wyżej + `frame-ancestors 'none'` (działa tylko jako nagłówek) |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=()` |

Docelowo warto przenieść style inline do klas CSS i usunąć `'unsafe-inline'`.

---

### BIOD-08 – Zewnętrzne zasoby (Google Fonts) – transfer adresu IP do podmiotu trzeciego

**Ryzyko:** 🟡 Niski **Lokalizacja:** wszystkie `*.html`, linie 9-11

```html
<link href="https://fonts.googleapis.com/css2?family=Inter:..." rel="stylesheet" />
```

Każde wejście na stronę wysyła adres IP użytkownika do serwerów Google. Sąd Okręgowy w Monachium (wyrok z 20.01.2022, sygn. 3 O 17493/20) uznał takie dynamiczne osadzanie Google Fonts bez zgody za naruszenie RODO. Zewnętrzny zasób to też dodatkowa zależność w łańcuchu dostaw.

**Rekomendacja:** pobrać pliki czcionki Inter (licencja SIL OFL) i serwować je lokalnie (`@font-face` w `style.css`). Pozwala to też zaostrzyć CSP do `font-src 'self'`.

---

### BIOD-09 – Enumeracja kont podczas rejestracji

**Ryzyko:** 🟡 Niski **Lokalizacja:** [scrypt.js:959](scrypt.js#L959), [scrypt.js:962](scrypt.js#L962)

Komunikaty „Ta nazwa użytkownika jest już zajęta” i „Konto z tym adresem e-mail już istnieje” pozwalają sprawdzić, czy dany e-mail ma konto. Logowanie robi to dobrze: zwraca jeden wspólny komunikat „Nieprawidłowy login lub hasło”.

W obecnej wersji (dane lokalne) skutki są pomijalne. Po wdrożeniu backendu stanie się to realnym wektorem.

**Rekomendacja:** przy rejestracji z istniejącym adresem e-mail pokazywać neutralny komunikat („Jeśli adres jest poprawny, wysłaliśmy wiadomość z dalszymi krokami”) i wysyłać mail na ten adres. Unikalność nazwy użytkownika może zostać jawna, ale endpoint należy objąć rate-limitingiem.

---

### BIOD-10 – Nadmiarowe zbieranie danych w formularzu ocen

**Ryzyko:** 🟡 Niski (zasada minimalizacji danych, art. 5 ust. 1 lit. c RODO) **Lokalizacja:** [ranking.html:111-117](ranking.html#L111-L117), [scrypt.js:575-578](scrypt.js#L575-L578)

- Pole **e-mail** jest wymagane, ale kod je odrzuca przed zapisem (`const { email, ...publicData } = data;`). Brak zapisu jest dobrą praktyką, ale **wymaganie** pola nie ma uzasadnienia.
- Pole nazywa się „Imię i Nazwisko”, a walidacja mówi o „imieniu lub pseudonimie”. Pełne imię i nazwisko jest wyświetlane publicznie razem z opinią, co zachęca do ujawniania tożsamości.

**Rekomendacja:** usunąć pole e-mail albo uczynić je opcjonalnym z podanym celem (np. weryfikacja opinii). Zmienić etykietę na „Pseudonim” / „Podpis (opcjonalnie)”.

---

### BIOD-11 – Drobne uwagi informacyjne

| # | Uwaga | Lokalizacja |
|---|---|---|
| a | **Brak `.gitignore`.** Łatwo przypadkiem zacommitować pliki `.env`, klucze API czy pliki IDE, gdy pojawi się backend. | katalog główny |
| b | **Brak kontroli integralności skryptu.** Niespójne wersjonowanie `scrypt.js` (`?v=2`, `?v=4`, bez wersji) może sprawić, że użytkownik dostanie starą, niezałataną wersję z cache. Zalecane: jeden numer wersji / hash w nazwie pliku. | `*.html` (ostatnie linie) |
| c | **Duży plik danych pobierany z `cache: "no-store"`** (≈ 4,4 MB przy każdym wejściu na każdą podstronę). To nie luka, ale zwiększa podatność na wyczerpanie transferu i pogarsza dostępność na słabych łączach. Zalecane: kompresja (gzip/brotli), cache z walidacją (`ETag`). | [scrypt.js:69](scrypt.js#L69) |
| d | **Dane osobowe autorów w historii Git.** Adresy e-mail autorów commitów są widoczne publicznie w repozytorium. Warto rozważyć adresy `noreply` GitHub. | historia `git log` |
| e | **Formularze z `novalidate`.** Walidacja odbywa się w JS, co jest w porządku. Przy backendzie walidację **trzeba** powtórzyć po stronie serwera. | [logowanie.html:78](logowanie.html#L78), [logowanie.html:107](logowanie.html#L107) |
| f | **Brak limitów długości pól rejestracji** (`maxlength`). Bardzo długie wartości trafiają do `localStorage` (limit ~5 MB), co może zablokować zapis innych danych. | [logowanie.html:113-150](logowanie.html#L113-L150) |

---

## 3. Mocne strony (pozytywne obserwacje)

- ✅ Spójne użycie `escapeHtml()` przy renderowaniu danych z JSON i opinii użytkowników ([scrypt.js:108-110](scrypt.js#L108-L110)). Koduje wszystkie 5 znaków specjalnych HTML, także w atrybutach.
- ✅ Komunikaty dla użytkownika (`showMessage`, `setError`, nazwa zalogowanego) wstawiane przez `textContent`, a nie `innerHTML`.
- ✅ Opcje list `<select>`/`<datalist>` tworzone przez `new Option()` / `createElement`, odporne na wstrzyknięcie.
- ✅ `"use strict"` w całym skrypcie.
- ✅ Odczyt z `localStorage` owinięty w `try/catch`, więc uszkodzone dane nie wywracają aplikacji (z wyjątkiem BIOD-05).
- ✅ Logowanie zwraca jednolity komunikat błędu („Nieprawidłowy login lub hasło”).
- ✅ Adres e-mail z formularza ocen nie jest zapisywany ani publikowany.
- ✅ Poprawne atrybuty `autocomplete` (`current-password`, `new-password`, `username`), które pozwalają menedżerom haseł generować i wypełniać silne hasła.
- ✅ Brak skryptów inline i zewnętrznych bibliotek JS, czyli mała powierzchnia ataku i łatwe wdrożenie ścisłej CSP (`script-src 'self'`).
- ✅ Plik SVG nie zawiera elementów `<script>`, uchwytów zdarzeń ani `foreignObject`.
- ✅ Dane statystyczne pochodzą z publicznego źródła (GUS) i nie zawierają danych osobowych.

---

## 4. Plan naprawczy (priorytety)

| Priorytet | Działanie | Wyniki | Nakład |
|---|---|---|---|
| **P1 – natychmiast** | Przestać zapisywać hasła jawnym tekstem (hash PBKDF2 albo rezygnacja z zapisu hasła) i dodać ostrzeżenie „wersja demonstracyjna” | BIOD-01 | mały |
| **P1 – natychmiast** | Dodać `escapeHtml()` w `renderRegionSidePanel()` i walidację `rating` | BIOD-04, BIOD-05 | bardzo mały |
| **P2 – krótki termin** | Polityka haseł (min. długość), CSP w `<meta>`, lokalne czcionki | BIOD-03, BIOD-07, BIOD-08 | mały |
| **P2 – krótki termin** | Klauzula informacyjna RODO, przycisk usuwania danych, zmiana pól formularza ocen | BIOD-06, BIOD-10 | mały |
| **P3 – etap backendu** | Uwierzytelnianie po stronie serwera (Argon2id, sesje `HttpOnly`), rate-limiting, neutralne komunikaty rejestracji, nagłówki HTTP | BIOD-02, BIOD-03, BIOD-07, BIOD-09 | duży |
| **P4 – porządki** | `.gitignore`, spójne wersjonowanie zasobów, `maxlength`, cache danych | BIOD-11 | bardzo mały |

---

## 5. Odniesienia

- OWASP Top 10:2021: A02 Cryptographic Failures, A03 Injection, A05 Security Misconfiguration, A07 Identification and Authentication Failures
- OWASP ASVS 4.0.3: V2 (Authentication), V3 (Session Management), V5 (Validation, Sanitization and Encoding), V14 (Configuration)
- OWASP Cheat Sheets: *Password Storage*, *HTML5 Security* (sekcja Local Storage), *DOM based XSS Prevention*, *Content Security Policy*
- NIST SP 800-63B: Digital Identity Guidelines – Authentication
- Rozporządzenie (UE) 2016/679 (RODO): art. 5, 13, 17, 25, 32
