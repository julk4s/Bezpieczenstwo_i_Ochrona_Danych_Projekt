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
| [BIOD-04](#biod-04--niezabezpieczone-wstawianie-danych-do-innerhtml-potencjalny-dom-xss) | Wstawianie niezabezpieczonych danych do `innerHTML` (potencjalny DOM XSS) | 🟠 Średni · ✅ **Usunięta** (24.12.2026) |
| [BIOD-05](#biod-05--brak-walidacji-danych-odczytywanych-z-localstorage) | Brak walidacji danych odczytywanych z `localStorage` | 🟠 Średni · ✅ **Usunięta** (24.12.2026) |
| [BIOD-06](#biod-06--przetwarzanie-danych-osobowych-bez-klauzuli-informacyjnej-rodo) | Przetwarzanie danych osobowych bez klauzuli informacyjnej (RODO) | 🟠 Średni · ✅ **Usunięta** (24.12.2026) |
| [BIOD-07](#biod-07--brak-content-security-policy-i-nagłówków-bezpieczeństwa) | Brak Content Security Policy i nagłówków bezpieczeństwa | 🟡 Niski · ✅ **Usunięta** (24.12.2026) |
| [BIOD-08](#biod-08--zewnętrzne-zasoby-google-fonts--transfer-adresu-ip-do-podmiotu-trzeciego) | Google Fonts: przekazywanie adresu IP podmiotowi trzeciemu | 🟡 Niski · ✅ **Usunięta** (24.12.2026) |
| [BIOD-09](#biod-09--enumeracja-kont-podczas-rejestracji) | Enumeracja kont podczas rejestracji | 🟡 Niski · 🟢 **Ograniczona**, ryzyko szczątkowe zaakceptowane (24.12.2026) |
| [BIOD-10](#biod-10--nadmiarowe-zbieranie-danych-w-formularzu-ocen) | Nadmiarowe zbieranie danych w formularzu ocen | 🟡 Niski · ✅ **Usunięta** (24.12.2026) |
| [BIOD-11](#biod-11--drobne-uwagi-informacyjne) | Drobne uwagi informacyjne | ⚪ Informacyjny · ✅ **Usunięta** (24.12.2026), punkt d wymaga decyzji właściciela repozytorium |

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

#### ✅ Status: usunięta (24.12.2026)

Poprawiono nie tylko dwa wskazane miejsca, ale cały mechanizm wstawiania HTML w `scrypt.js`, tak żeby tego błędu nie dało się popełnić ponownie.

| Rekomendacja | Wdrożenie | Gdzie |
|---|---|---|
| Kodowanie wartości w `renderRegionSidePanel()` | Nazwa województwa (z JSON-a i z SVG), nazwy miast i uczelni są kodowane. Funkcja jest przepisana na nowy szablon. | [scrypt.js](scrypt.js) (`renderRegionSidePanel`) |
| Bezpieczne budowanie DOM zamiast ręcznych szablonów | Szablon `` html`…` `` **sam koduje każdą** wstawianą wartość `${…}`, więc nie trzeba pamiętać o `escapeHtml()`. Bez kodowania wstawiane są tylko fragmenty, które same powstały z `` html`…` `` (obiekt `SafeHtml`). Do DOM trafiają wyłącznie przez `setHTML()`, które odrzuca zwykły tekst. Wszystkie 11 miejsc, które wstawiały HTML przez `innerHTML` (tabele, pager, rankingi, mapa, dymek, opinie, „Moje opinie”), przeniesiono na ten mechanizm, a 2 miejsca czyszczące listy `<select>` na `replaceChildren()`. | [scrypt.js](scrypt.js) (`html`, `setHTML`) |
| CSP jako druga linia obrony | Do CSP dodano **Trusted Types**: `require-trusted-types-for 'script'; trusted-types kns`. Przeglądarka odrzuca każde przypisanie zwykłego tekstu do `innerHTML`, `outerHTML`, `insertAdjacentHTML` czy `document.write`. Jedyna polityka `kns` jest zamknięta w `setHTML()` i nie da się utworzyć drugiej. Nawet przyszły błąd (ktoś napisze `el.innerHTML = dane`) skończy się wyjątkiem zamiast XSS. CSP bez `unsafe-inline` dla skryptów było już wcześniej (BIOD-07). | [backend/app.py](backend/app.py) (`CSP`) |

**Weryfikacja (test automatyczny w Edge, 26/26 sprawdzeń zaliczonych):**
- Do bazy wstawiono opinię z ładunkami `<img onerror>`, `<script>` oraz wyjściem z atrybutu (`">`, `'`) we wszystkich polach. W rankingu wyświetla się jako zwykły tekst, żaden element nie powstaje, a kod się nie wykonuje.
- `renderRegionSidePanel()` ze złośliwą nazwą województwa, miasta i uczelni pokazuje ją jako tekst.
- W przeglądarce `el.innerHTML = '…'`, `insertAdjacentHTML` i `setHTML(el, 'tekst')` kończą się wyjątkiem `TypeError`, a utworzenie drugiej polityki Trusted Types jest zablokowane.
- Wszystkie podstrony (tabele, paginacja, filtry, mapa z dymkiem i panelem, rankingi) działają bez błędów w konsoli.

**Ograniczenie:** Trusted Types egzekwują przeglądarki oparte na Chromium (Chrome, Edge, Opera) oraz nowsze wersje Firefoksa i Safari. W starszej przeglądarce działa tylko pierwsza linia obrony, czyli auto-kodujący szablon, który sam w sobie usuwa podatność.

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

#### ✅ Status: usunięta (24.12.2026)

Opisany kod już nie istnieje. Oceny nie są przechowywane w `localStorage`, tylko w bazie na serwerze (po wdrożeniu Keycloaka). Ta sama klasa błędu dotyczy jednak każdych danych spoza skryptu, dlatego walidację schematu wdrożono dla wszystkich źródeł.

| Rekomendacja | Wdrożenie | Gdzie |
|---|---|---|
| Ograniczenie `rating` do liczby całkowitej z zakresu | Opinia z oceną spoza 1–5, ułamkową, tekstową lub logiczną jest **odrzucana** w całości. Przy wyświetlaniu `safeRating()` dodatkowo przycina wartość do 1–5, więc `String.prototype.repeat` nie może rzucić `RangeError`. Ocena przechodzi przez auto-kodujący szablon (BIOD-04). | [scrypt.js](scrypt.js) (`parseOpinion`, `safeRating`) |
| Sprawdzanie każdego obiektu względem schematu | `parseOpinion()` sprawdza każde pole: typ, długość, dozwolone wartości (`status`), poprawną datę i `id` (dla własnych opinii). Kopiuje tylko znane pola do nowego, zamrożonego obiektu, więc dodatkowe pola i `__proto__` są pomijane. `parseOpinionList()` odrzuca odpowiedź o złym kształcie i ogranicza liczbę wpisów do 500. Dane konta z `/api/me` przechodzą przez `parseUser()`. | [scrypt.js](scrypt.js) |
| Walidacja danych z `localStorage` | Jedyne dane, które zostały w `localStorage`, to preferencje dostępności (`kns_a11y_v1`). Odrzucany jest wpis dłuższy niż 200 znaków, niebędący obiektem albo uszkodzony JSON. Wartości są sprawdzane z listą dozwolonych. Stare klucze (`kns_ratings_v1`, `kns_users_v1`, `kns_session_v1`) są usuwane przy każdym wejściu na stronę. | [scrypt.js](scrypt.js) (`readA11yPrefs`, `LEGACY_STORAGE_KEYS`) |
| Walidacja po stronie serwera | Bez zmian, już istniała: serwer przyjmuje tylko ocenę 1–5 i znane statusy, a baza ma ograniczenia `CHECK`. Walidacja w przeglądarce to druga linia obrony, na wypadek uszkodzonej bazy lub podmienionej odpowiedzi. | [backend/opinions.py](backend/opinions.py) |

**Weryfikacja (test automatyczny w Edge, 20/20 sprawdzeń zaliczonych):**
- Siedem rodzajów uszkodzonych lub złośliwych wpisów `kns_a11y_v1` (zły typ, liczba, tablica, `null`, uszkodzony JSON, 100 kB, `__proto__`): strona działa bez błędów z ustawieniami domyślnymi. Poprawne preferencje nadal działają.
- Podstawiona odpowiedź `/api/opinions` z 1 poprawnym i 15 błędnymi wpisami (ocena `10`, `-1`, `4.5`, `true`, `"5\" onmouseover=…"`, zły status, opinia 5000 znaków lub obiekt, tablica z `<img onerror>`, zła data, brak pola, `null`, tekst, liczba, tablica): wyświetla się tylko poprawny wpis, zakładka działa, żaden kod się nie wykonuje.
- Po zalogowaniu przez Keycloak strona „Moje konto” pokazuje profil, a dodanie, wyświetlenie i usunięcie własnej opinii działa.
- Test BIOD-04 (26/26) nadal przechodzi.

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

#### ✅ Status: usunięta (24.12.2026)

Po wdrożeniu Keycloaka dane nie zostają już w przeglądarce, tylko na serwerze (konta w Keycloaku, opinie w bazie SQLite), więc rekomendacje dostosowano do nowej architektury.

| Rekomendacja | Wdrożenie | Gdzie |
|---|---|---|
| Polityka prywatności (art. 13 RODO) | Nowa strona z pełną klauzulą informacyjną: administrator, zakres danych, cele i podstawy prawne (art. 6 ust. 1 lit. b i f), okresy przechowywania, odbiorcy (w tym Google Fonts, por. BIOD-08), przekazywanie poza EOG, brak profilowania, prawa osoby z opisem, jak je wykonać, skarga do PUODO, dobrowolność. | [polityka-prywatnosci.html](polityka-prywatnosci.html) |
| Link do polityki przy każdym formularzu | Stopka wszystkich stron. Strona logowania: krótka informacja o zbieranych danych. Formularz opinii: informacja o publikacji pod nazwą użytkownika. Formularz rejestracji w Keycloaku: skrócona klauzula z linkiem. Stopka wszystkich stron Keycloaka. | wszystkie `*.html`, [keycloak/themes/kns/login/](keycloak/themes/kns/login/) |
| Usunięcie konta i danych (art. 17) | Przycisk „Usuń konto i wszystkie dane” na stronie Moje konto, wysyłany jako POST z kontrolą `Origin` (ochrona przed CSRF). Keycloak prosi o ponowne podanie hasła i pokazuje potwierdzenie po polsku, a potem usuwa konto. Opinie i sesje usuwa backend: od razu, gdy użytkownik wróci na stronę, a także okresowo co 15 min dla wszystkich kont, których nie ma już w Keycloaku (np. usuniętych przez administratora). Do sprawdzania kont backend używa konta serwisowego z rolą tylko do odczytu (`view-users`), bez możliwości zmiany ani usuwania kont. Usuwanie pojedynczych opinii działało już wcześniej. | [moje-konto.html](moje-konto.html), [backend/app.py](backend/app.py), [keycloak/init/configure.sh](keycloak/init/configure.sh) |
| Opis zasad publikowania opinii | Sekcja „Zasady publikowania opinii” w polityce prywatności. Checkbox w formularzu opinii prowadzi do niej linkiem. | [polityka-prywatnosci.html#zasady-opinii](polityka-prywatnosci.html), [ranking.html](ranking.html) |
| *(znalezione przy poprawce)* Nieprawdziwe informacje | Strona „O projekcie” twierdziła, że oceny są tylko w `localStorage` i nic nie trafia na serwer. Treść poprawiono. | [o-projekcie.html](o-projekcie.html) |
| *(znalezione przy poprawce)* Nieograniczone logi | Logi kontenerów (zawierają adresy IP) mają rotację: maks. 3 pliki po 5 MB na usługę. | [docker-compose.yml](docker-compose.yml) |

**Weryfikacja (test automatyczny w Edge, 38/38 sprawdzeń zaliczonych):** strona polityki zawiera wszystkie elementy art. 13, a link `#zasady-opinii` przewija do sekcji. Link do polityki jest w stopce wszystkich 8 stron, przy logowaniu, formularzu opinii i rejestracji w Keycloaku. Pełny przebieg usuwania konta w przeglądarce sprawdzono w obu wariantach: po anulowaniu konto i opinia zostają, a po potwierdzeniu konto znika z Keycloaka, opinie z bazy i sesja się kończy. Zbadano też żądanie z obcej strony (403) i okresowe sprzątanie (opinia nieistniejącego konta znika, istniejącego zostaje). Konto serwisowe może odczytać konto, ale nie może go zmienić ani usunąć (403). Testy BIOD-04 i BIOD-05 nadal przechodzą.

**Do uzupełnienia przez autorów:** adres e-mail administratora w punkcie 1 polityki (obecnie oznaczony jako „do uzupełnienia”). Ograniczenia przetwarzania, przenoszenia danych i sprzeciwu nie da się wykonać samodzielnie, wymagają kontaktu z administratorem.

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

#### ✅ Status: usunięta (24.12.2026)

Nagłówki ustawia backend Flask dla każdej odpowiedzi: stron, plików, API, błędów i przekierowań. Polityka jest ostrzejsza niż proponowana w rekomendacji, bo wdrożono też zalecenie docelowe, czyli usunięcie `'unsafe-inline'`.

| Rekomendacja | Wdrożenie | Gdzie |
|---|---|---|
| CSP | `default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; object-src 'self'; frame-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self' <Keycloak>; frame-ancestors 'none'` oraz Trusted Types (BIOD-04). **Bez `'unsafe-inline'` i `'unsafe-eval'`**, także dla stylów. | [backend/app.py](backend/app.py) (`build_csp`) |
| Usunięcie stylów inline | Atrybuty `style="…"` w HTML (sprite ikon), w szablonach JS (pager, panel województwa) i w mapie SVG (16 ścieżek) zastąpiono klasami CSS i atrybutem `fill`. `<style>` z SVG przeniesiono do [mapa_polska.css](mapa_polska.css). Wysokość słupków rankingu jest ustawiana przez CSSOM (`element.style`), na które CSP pozwala. | [scrypt.js](scrypt.js), [style.css](style.css), [mapa_polska.svg](mapa_polska.svg), `*.html` |
| Ochrona przed clickjackingiem | `frame-ancestors 'none'` i `X-Frame-Options: DENY` dla wszystkich stron. Jedyny wyjątek to `mapa_polska.svg` (`'self'` / `SAMEORIGIN`), bo osadza ją nasza strona `mapa.html`. | [backend/app.py](backend/app.py) |
| `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy` | `nosniff`, `strict-origin-when-cross-origin`, `camera=(), microphone=(), geolocation=(), payment=(), usb=()` | jw. |
| `Strict-Transport-Security` | Wysyłany, gdy `APP_URL` zaczyna się od `https://` (przez HTTP przeglądarki go ignorują). W trybie HTTPS dochodzi `upgrade-insecure-requests`. | jw. |
| *(dodatkowo)* | `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Cache-Control: no-store` dla `/api/` i `/auth/`. Nagłówek `Server` nie zdradza wersji Werkzeuga i Pythona. Strona błędu 429 z nginx ma własną, najostrzejszą CSP (`default-src 'none'`). Strony Keycloaka mają własne nagłówki bezpieczeństwa ustawiane przez Keycloak. | [backend/app.py](backend/app.py), [keycloak/nginx/nginx.conf](keycloak/nginx/nginx.conf) |

**Weryfikacja (test automatyczny, 37/37 sprawdzeń zaliczonych):**
- Nagłówki są obecne na odpowiedziach 200, 302 i 404 oraz w API.
- Na wszystkich 8 stronach przeglądarka nie zgłasza żadnego naruszenia CSP (zdarzenie `securitypolicyviolation`) ani błędu w konsoli.
- Wygląd po usunięciu stylów inline jest bez zmian: słupki rankingu, wyróżnienie bieżącej strony w pagerze, kolory i obrysy mapy, panel województwa.
- Próba osadzenia strony logowania w ramce, nawet z tej samej domeny, jest blokowana.
- Testy BIOD-04, BIOD-05 i BIOD-06 nadal przechodzą.

**Uwaga z testów:** Chromium sprawdza osadzony w `<object>` dokument SVG także według reguły `frame-src`, dlatego jest ona ustawiona na `'self'`, a nie `'none'`. Obce ramki nadal są blokowane.

**Uzupełnienie (BIOD-08):** po przeniesieniu czcionki na własny serwer z CSP usunięto `https://fonts.googleapis.com` i `https://fonts.gstatic.com`. Obecnie `style-src 'self'; font-src 'self'`, więc strona nie dopuszcza żadnego zewnętrznego źródła.

---

### BIOD-08 – Zewnętrzne zasoby (Google Fonts) – transfer adresu IP do podmiotu trzeciego

**Ryzyko:** 🟡 Niski **Lokalizacja:** wszystkie `*.html`, linie 9-11

```html
<link href="https://fonts.googleapis.com/css2?family=Inter:..." rel="stylesheet" />
```

Każde wejście na stronę wysyła adres IP użytkownika do serwerów Google. Sąd Okręgowy w Monachium (wyrok z 20.01.2022, sygn. 3 O 17493/20) uznał takie dynamiczne osadzanie Google Fonts bez zgody za naruszenie RODO. Zewnętrzny zasób to też dodatkowa zależność w łańcuchu dostaw.

**Rekomendacja:** pobrać pliki czcionki Inter (licencja SIL OFL) i serwować je lokalnie (`@font-face` w `style.css`). Pozwala to też zaostrzyć CSP do `font-src 'self'`.

#### ✅ Status: usunięta (24.12.2026)

| Rekomendacja | Wdrożenie | Gdzie |
|---|---|---|
| Lokalne pliki czcionki | Inter w wersji zmiennej (jeden plik na grubości 100–900), zestawy `latin` i `latin-ext` (polskie znaki), razem ok. 120 kB. Licencja SIL OFL 1.1 dołączona jako `OFL.txt`. Pliki pochodzą z pakietu `@fontsource-variable/inter@5.1.0`. | [fonts/](fonts/) |
| `@font-face` w `style.css` | Dwie reguły `@font-face` z `unicode-range`, więc przeglądarka pobiera plik `latin-ext` tylko wtedy, gdy na stronie są znaki spoza podstawowego alfabetu. `font-display: swap`. Usunięto `<link>` i `preconnect` do Google ze wszystkich 8 stron, a dodano `preload` głównego pliku. | [style.css](style.css), `*.html` |
| Strony Keycloaka | Motyw logowania i rejestracji importował czcionkę z Google (`@import` w `kns.css`). Teraz używa kopii plików w zasobach motywu. | [keycloak/themes/kns/login/resources/](keycloak/themes/kns/login/resources/) |
| Zaostrzenie CSP | `font-src 'self'`, `style-src 'self'`. W polityce nie ma żadnego zewnętrznego hosta. | [backend/app.py](backend/app.py) |
| Serwowanie plików | Osobna ścieżka `/fonts/<plik>` z listą dozwolonych nazw (tylko 2 pliki `.woff2`, typ `font/woff2`, cache 30 dni). Reszta katalogu i próby wyjścia poza niego dają 404. | [backend/app.py](backend/app.py) (`font_file`) |
| *(skutek dla RODO)* | Z polityki prywatności usunięto informację o przekazywaniu adresu IP do Google (punkty 5 i 6, por. BIOD-06). | [polityka-prywatnosci.html](polityka-prywatnosci.html) |

**Weryfikacja (test automatyczny w Edge, 29/29 sprawdzeń zaliczonych):**
- Na 8 stronach aplikacji oraz na stronach logowania i rejestracji Keycloaka przeglądarka nie wysyła ani jednego zapytania poza `localhost:8000` i `localhost:8180` (podgląd ruchu przez CDP).
- Według silnika renderującego (`CSS.getPlatformFontsForNode`) tekst jest wyświetlany lokalną czcionką Inter, także polskie znaki (`Zażółć gęślą jaźń ŁÓDŹ`, plik `latin-ext`).
- Pliki czcionek mają poprawny typ, a `/fonts/OFL.txt`, `/fonts/../.env` i nieznane nazwy dają 404.
- Testy BIOD-04 do BIOD-07 nadal przechodzą.

---

### BIOD-09 – Enumeracja kont podczas rejestracji

**Ryzyko:** 🟡 Niski **Lokalizacja:** [scrypt.js:959](scrypt.js#L959), [scrypt.js:962](scrypt.js#L962)

Komunikaty „Ta nazwa użytkownika jest już zajęta” i „Konto z tym adresem e-mail już istnieje” pozwalają sprawdzić, czy dany e-mail ma konto. Logowanie robi to dobrze: zwraca jeden wspólny komunikat „Nieprawidłowy login lub hasło”.

W obecnej wersji (dane lokalne) skutki są pomijalne. Po wdrożeniu backendu stanie się to realnym wektorem.

**Rekomendacja:** przy rejestracji z istniejącym adresem e-mail pokazywać neutralny komunikat („Jeśli adres jest poprawny, wysłaliśmy wiadomość z dalszymi krokami”) i wysyłać mail na ten adres. Unikalność nazwy użytkownika może zostać jawna, ale endpoint należy objąć rate-limitingiem.

#### 🟢 Status: ograniczona, ryzyko szczątkowe zaakceptowane (24.12.2026)

Opisany kod już nie istnieje: rejestrację prowadzi Keycloak. Sonda pokazała stan po zmianie architektury:

| Formularz | Czy zdradza istnienie konta? |
|---|---|
| Logowanie | **Nie.** Ten sam komunikat dla złego hasła i nieistniejącego konta, także po blokadzie konta (BIOD-03). |
| Reset hasła | **Nie.** Identyczna odpowiedź („Powinieneś otrzymywać wkrótce pocztę…”) niezależnie od tego, czy konto istnieje. |
| Rejestracja | **Tak.** Keycloak odrzuca zajęty e-mail lub nazwę użytkownika z komunikatem. Nie ma opcji neutralnej odpowiedzi. |

Rozważono trzy warianty:
1. Rejestracja przez link e-mail z neutralnym komunikatem. Wymaga nadania backendowi w Keycloaku prawa zakładania i zmieniania kont (`manage-users`).
2. Własne rozszerzenie Keycloaka w Javie.
3. Ograniczenie skutków.

Wybrano wariant 3, bo przy niskiej wadze podatności dwa pierwsze zwiększają uprawnienia backendu lub złożoność utrzymania bardziej, niż zmniejszają ryzyko.

| Działanie | Wdrożenie | Gdzie |
|---|---|---|
| Ostrzejszy limit dla rejestracji | Wysłanie formularza rejestracji ma własny limit w nginx: 5 prób od razu, potem 1 na minutę z jednego IP (ok. 60 sprawdzeń adresów na godzinę zamiast 1200 przy ogólnym limicie). Logowanie i reset hasła nie są nim objęte. | [keycloak/nginx/nginx.conf](keycloak/nginx/nginx.conf) |
| Ogólny limit prób | Nadal obowiązuje: 20 na minutę z IP dla wszystkich formularzy (BIOD-03). | jw. |
| Czytelniejsze komunikaty | „Konto z tym adresem e-mail już istnieje. Jeśli to Twój adres, zaloguj się albo użyj opcji »Nie pamiętasz hasła?«” oraz „Ta nazwa użytkownika jest zajęta”. Nie zmieniają ryzyka, ale prowadzą prawowitego właściciela do odzyskania konta. | [messages_pl.properties](keycloak/themes/kns/login/messages/messages_pl.properties) |

**Weryfikacja (test automatyczny, 8/8 sprawdzeń zaliczonych):**
- Siódma szybka próba rejestracji z jednego IP dostaje 429 z polską stroną. Logowanie działa w tym czasie bez przeszkód.
- Reset hasła i logowanie dają identyczne odpowiedzi dla istniejących i nieistniejących kont.
- Żadne konto testowe nie powstało.

**Ryzyko szczątkowe (zaakceptowane):**
- Atakujący może sprawdzić około 60 adresów e-mail na godzinę z jednego adresu IP, więcej przy użyciu wielu adresów IP.
- Nazwy użytkowników i tak są publiczne, bo podpisują opinie.
- Zmiana e-maila w „Edytuj dane” też informuje o zajętym adresie, ale wymaga zalogowanego konta i podlega ogólnemu limitowi.

Pełne usunięcie wymagałoby wariantu 1 lub 2.

---

### BIOD-10 – Nadmiarowe zbieranie danych w formularzu ocen

**Ryzyko:** 🟡 Niski (zasada minimalizacji danych, art. 5 ust. 1 lit. c RODO) **Lokalizacja:** [ranking.html:111-117](ranking.html#L111-L117), [scrypt.js:575-578](scrypt.js#L575-L578)

- Pole **e-mail** jest wymagane, ale kod je odrzuca przed zapisem (`const { email, ...publicData } = data;`). Brak zapisu jest dobrą praktyką, ale **wymaganie** pola nie ma uzasadnienia.
- Pole nazywa się „Imię i Nazwisko”, a walidacja mówi o „imieniu lub pseudonimie”. Pełne imię i nazwisko jest wyświetlane publicznie razem z opinią, co zachęca do ujawniania tożsamości.

**Rekomendacja:** usunąć pole e-mail albo uczynić je opcjonalnym z podanym celem (np. weryfikacja opinii). Zmienić etykietę na „Pseudonim” / „Podpis (opcjonalnie)”.

#### ✅ Status: usunięta (24.12.2026)

Opisane pola zniknęły przy przejściu na Keycloaka. Formularz opinii nie ma pól „Imię i Nazwisko” ani „E-mail”, a opinię podpisuje nazwa użytkownika z konta. Przy tej poprawce sprawdzono jednak minimalizację danych w całym nowym przepływie i usunięto dwa nadmiary:

| Problem | Wdrożenie | Gdzie |
|---|---|---|
| Formularz opinii zbierał imię, nazwisko i e-mail | Pola usunięte. Formularz zbiera tylko to, co jest publikowane (uczelnia, kierunek, stopień, miasto, ocena, status, treść). Autor to nazwa użytkownika z konta, a nad formularzem jest informacja „Opinia zostanie opublikowana jako …”. | [ranking.html](ranking.html), [scrypt.js](scrypt.js) |
| *(znalezione przy poprawce)* Rejestracja wymagała imienia i nazwiska, choć aplikacja ich nie potrzebuje | Imię i nazwisko są opcjonalne (profil użytkownika Keycloaka). W formularzu mają etykietę „(opcjonalnie)” i nie mają gwiazdki. Wymagane zostają tylko login i e-mail, bo e-mail jest potrzebny do resetu hasła. Istniejące konta nie są zmuszane do żadnej akcji. Strona Moje konto pokazuje wtedy nazwę użytkownika i „—”. | [keycloak/init/user-profile.json](keycloak/init/user-profile.json), [keycloak/init/configure.sh](keycloak/init/configure.sh), [messages_pl.properties](keycloak/themes/kns/login/messages/messages_pl.properties) |
| *(znalezione przy poprawce)* Publiczne API zwracało dokładny czas dodania opinii | Publicznie tylko data (`RRRR-MM-DD`), bo strona i tak pokazuje sam dzień. Pełny znacznik czasu widzi wyłącznie autor w „Moje opinie”. Publiczna lista nie zawiera `sub`, `id` ani e-maila. | [backend/opinions.py](backend/opinions.py) (`public_list`) |
| Spójność z klauzulą informacyjną | Polityka prywatności i informacja na stronie logowania opisują imię i nazwisko jako opcjonalne oraz publikację samej daty. | [polityka-prywatnosci.html](polityka-prywatnosci.html), [logowanie.html](logowanie.html) |

**Weryfikacja (test automatyczny, 12/12 sprawdzeń zaliczonych):**
- Rejestracja bez imienia i nazwiska tworzy konto bez wymuszonych akcji i loguje. Rejestracja bez e-maila jest odrzucana.
- Publiczne API zwraca wyłącznie 9 pól potrzebnych do wyświetlenia i datę bez godziny.
- Strona Moje konto i ranking poprawnie wyświetlają konto bez imienia i nazwiska.
- Testy BIOD-05, BIOD-06 i BIOD-08 nadal przechodzą.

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

#### ✅ Status: usunięta (24.12.2026), punkt d wymaga decyzji właściciela repozytorium

| # | Stan | Wdrożenie / uzasadnienie | Gdzie |
|---|---|---|---|
| a | ✅ Usunięta (wcześniej) | `.gitignore` obejmuje `.env` i `.env.*` (z wyjątkiem `.env.example`), `backend/data/` (baza SQLite z opiniami), `__pycache__`, środowiska `venv`, katalogi IDE i pliki systemowe. | [.gitignore](.gitignore) |
| b | ✅ Usunięta | Wszystkie 8 stron ładuje `scrypt.js?v=10` i `style.css?v=10` (jeden numer wersji, podbity przy tej poprawce). Pliki statyczne mają `Cache-Control: no-cache` i `ETag`, więc przeglądarka zawsze sprawdza aktualność i nie użyje starej, niezałatanej wersji. Skrypt jest serwowany z własnego serwera (`script-src 'self'`), więc SRI nie jest potrzebne. | `*.html`, [backend/app.py](backend/app.py) |
| c | ✅ Usunięta | Backend kompresuje gzipem pliki `.json`, `.js`, `.css`, `.html` i `.svg`. `dane_studenci.json` przesyła się jako ≈ 151 KB zamiast 4,4 MB (−96%). Wersja skompresowana jest liczona raz i trzymana w pamięci do zmiany pliku. Ma osobny `ETag` i nagłówek `Vary: Accept-Encoding`. Skrypt pobiera dane z `cache: "no-cache"` zamiast `"no-store"`, więc przy kolejnych wejściach przeglądarka dostaje `304 Not Modified` (ok. 0,8 KB samych nagłówków). Odpowiedzi `/api/*` i `/auth/*` **nie są** kompresowane, bo kompresja treści z danymi sesji i tajnymi wartościami otwiera drogę do ataku BREACH. | [backend/app.py](backend/app.py) (`public_file`, `_gzipped`), [scrypt.js](scrypt.js) (`loadData`) |
| d | ⚠️ Wymaga decyzji | Historia Git zawiera adresy e-mail autorów (dwie domeny). Usunięcie ich wymaga przepisania historii (`git filter-repo --mailmap`) i wymuszonego wypchnięcia (`push --force`), co zmienia identyfikatory wszystkich commitów i psuje kopie u innych osób. Kopie już pobrane i tak zachowają stare dane. Dlatego historii nie zmieniono bez zgody właściciela. **Zalecenie na przyszłość:** w GitHub włączyć *Settings → Emails → Keep my email addresses private* i *Block command line pushes that expose my email*, a lokalnie ustawić `git config user.email <id>+<login>@users.noreply.github.com`. | historia `git log` |
| e | ✅ Usunięta (wcześniej) | Rejestracja i logowanie przeszły do Keycloaka, który waliduje dane po stronie serwera. Jedyny formularz aplikacji z `novalidate` (opinie) ma pełną walidację serwerową: `OpinionStore.validate` sprawdza pola, długości, ocenę, status i zgodność z katalogiem kierunków. | [ranking.html](ranking.html), [backend/opinions.py](backend/opinions.py) |
| f | ✅ Usunięta | Dane konta nie trafiają już do `localStorage`. Pola rejestracji mają limity długości w profilu użytkownika Keycloaka (walidator `length`, max 255). Formularz opinii ma `maxlength` na treści (500) i, od tej poprawki, na polu miasta (100). Backend ogranicza też rozmiar żądania (`MAX_CONTENT_LENGTH` = 16 KB). | [keycloak/init/user-profile.json](keycloak/init/user-profile.json), [ranking.html](ranking.html), [backend/app.py](backend/app.py) |

**Weryfikacja (test automatyczny, 21/21 sprawdzeń zaliczonych):**
- `dane_studenci.json` przychodzi jako gzip (< 10% oryginału) i po dekompresji jest identyczny bajt w bajt z plikiem. `If-None-Match` daje `304` bez treści. Klient bez obsługi gzip dostaje oryginał, a `ETag` wariantu gzip do niego nie pasuje.
- JS, CSS, HTML i SVG są kompresowane i zachowują nagłówki bezpieczeństwa (CSP, `nosniff`). `/api/me` i `/api/opinions` nie są kompresowane i mają `no-store`.
- W przeglądarce (Edge) pierwsze wejście na ranking przesyła < 300 KB danych. Ponowne wejście kończy się rewalidacją: przesłane są tylko nagłówki. Ranking renderuje się bez błędów JS i bez naruszeń CSP. Pole miasta ma `maxlength=100`.
- Testy regresyjne BIOD-04 do BIOD-10 nadal przechodzą.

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
