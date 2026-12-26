"use strict";
/* =============================================================================
 * Kierunek na Studia – wspólny skrypt wszystkich podstron.
 *
 * Bezpieczeństwo – co gdzie jest:
 *  • Hasła NIE są przetwarzane ani hashowane w przeglądarce. Logowanie, rejestracja oraz
 *    zmiana i reset hasła odbywają się na stronach Keycloaka, który przechowuje wyłącznie
 *    skróty haseł Argon2id (szczegóły: keycloak/init/configure.sh). Ten skrypt nie widzi
 *    haseł ani tokenów – dostaje od backendu tylko informację, kto jest zalogowany.
 *  • Każdy fragment HTML powstaje szablonem html`...` i trafia do strony przez setHTML() (BIOD-04).
 *  • Dane z sieci i z localStorage są sprawdzane schematem przed użyciem (BIOD-05).
 *  • Style elementów ustawiane są tylko przez CSSOM, bo CSP blokuje style inline (BIOD-07).
 *
 * Sekcje:  1. Narzędzia            2. Bezpieczne wstawianie HTML   3. Dane GUS
 *          4. Wykresy i stronicowanie  5. Strona główna i uczelnie  6. Wyszukiwarka kierunków
 *          7. Mapa województw      8. Walidacja danych z zewnątrz   9. Opinie i ranking
 *         10. Formularz opinii    11. Nawigacja                   12. Ułatwienia dostępu
 *         13. Logowanie           14. Moje konto                  15. Uruchomienie
 * ========================================================================== */

/* ---------- 1. Narzędzia ---------- */

const DATA_URL = "dane_studenci.json";
const PAGE_SIZE = 10; // wierszy na stronę w tabelach

// Stan współdzielony przez wszystkie podstrony
const state = {
  loaded: false,
  universities: [],          // uczelnie: nazwa, miasto, województwo, suma studentów
  records: [],               // rekordy GUS: uczelnia × kierunek × stopień
  uniPage: 1,
  majPage: 1,
  majFilters: { q: "", city: "", woj: "", uni: "", deg: "" },
  rankTab: "majors",         // majors | unis | ratings
  rating: 0,                 // liczba gwiazdek wybrana w formularzu opinii
  opinions: [],              // opinie wszystkich użytkowników (z backendu)
  opinionsStatus: "loading", // loading | ok | offline
};

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const collator = new Intl.Collator("pl", { sensitivity: "base" });
const fmt = new Intl.NumberFormat("pl-PL");

// Elementy istnieją tylko na niektórych podstronach – brak elementu oznacza „nic nie rób”
const setText = (sel, text) => { const el = $(sel); if (el) el.textContent = text; };
const setHidden = (sel, hidden) => { const el = $(sel); if (el) el.hidden = hidden; };

// Wyszukiwanie bez względu na wielkość liter, z polskimi znakami
const lowerPl = (s) => s.toLocaleLowerCase("pl-PL");
const includesPl = (text, query) => lowerPl(text).includes(lowerPl(query));

// Posortowana lista unikalnych, niepustych wartości
const unique = (arr) => [...new Set(arr.filter(Boolean))].sort(collator.compare);

// GET do własnego API: z ciasteczkiem sesji i bez cache (odpowiedź zależy od zalogowanego)
const apiGet = (url) => fetch(url, { credentials: "same-origin", cache: "no-store", headers: { Accept: "application/json" } });

// Listy <select>/<datalist> budowane z obiektów Option – wartości nigdy nie są parsowane jako HTML
function fillSelect(select, values, placeholder) {
  if (!select) return;
  const current = select.value;
  select.replaceChildren(new Option(placeholder, ""), ...values.map((v) => new Option(v, v)));
  if (values.includes(current)) select.value = current;
}

function fillDatalist(list, values) {
  if (!list) return;
  list.replaceChildren(...values.map((value) => Object.assign(document.createElement("option"), { value })));
}

/* ---------- 2. Bezpieczne wstawianie HTML (BIOD-04) ----------
 * Każdy fragment HTML budujemy szablonem html`...`, który SAM koduje każdą wstawianą
 * wartość (${...}). Nie trzeba pamiętać o escapeHtml(), więc nie da się o nim zapomnieć.
 * Bez kodowania wstawiane są tylko fragmenty, które same powstały z html`...` (SafeHtml).
 * Do DOM trafia to wyłącznie przez setHTML(). Nagłówek CSP z „require-trusted-types-for”
 * sprawia, że przeglądarka odrzuca każde inne przypisanie tekstu do innerHTML. */

// Koduje wszystkie 5 znaków specjalnych HTML – bezpieczne także w wartościach atrybutów
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

// Znacznik „ten tekst to już bezpieczny HTML” – tworzy go wyłącznie funkcja html``
class SafeHtml {
  constructor(value) { this.value = value; Object.freeze(this); }
  get isEmpty() { return this.value.trim() === ""; }
}

// Wartość wstawiana do szablonu: SafeHtml bez zmian, tablice łączone, null/false pomijane, reszta kodowana
const toHtml = (v) => {
  if (v instanceof SafeHtml) return v.value;
  if (Array.isArray(v)) return v.map(toHtml).join("");
  if (v === null || v === undefined || v === false) return "";
  return escapeHtml(v);
};

function html(strings, ...values) {
  return new SafeHtml(strings.reduce((out, str, i) => out + toHtml(values[i - 1]) + str));
}

const setHTML = (() => {
  // Jedyna polityka Trusted Types na stronie. Jest dostępna tylko w tym domknięciu i przyjmuje
  // wyłącznie wynik html`...`, więc zwykły tekst nie może trafić do innerHTML.
  const policy = window.trustedTypes?.createPolicy?.("kns", { createHTML: (s) => s }) ?? null;
  return (el, fragment) => {
    if (!(fragment instanceof SafeHtml)) throw new TypeError("setHTML: dozwolony jest tylko szablon html`...`");
    el.innerHTML = policy ? policy.createHTML(fragment.value) : fragment.value;
  };
})();

/* ---------- 3. Dane GUS (dane_studenci.json) ---------- */

// "1 234,5" -> 1234.5; wszystko, co nie jest liczbą -> 0
const toNum = (v) => {
  const n = Number(String(v).replace(/\s/g, "").replace(",", "."));
  return Number.isFinite(n) ? n : 0;
};

// Rekord eksportu GUS -> obiekt z krótkimi nazwami pól (nazwy uczelni w danych mają spacje na końcu)
function normaliseRecord(r) {
  const text = (key) => String(r[key] ?? "").trim();
  return {
    uczelnia: text("uczelnia"),
    miasto: text("miasto"),
    wojewodztwo: text("województwo"),
    kierunek: text("kierunek_studiów"),
    stopien: text("rodzaj_studiów"),
    studenci: toNum(r["wartość"] ?? 0),
  };
}

// Suma studentów wszystkich kierunków danej uczelni (uczelnia = nazwa + miasto)
function aggregateUniversities(records) {
  const map = new Map();
  for (const r of records) {
    if (!r.uczelnia) continue;
    const key = `${r.uczelnia}|${r.miasto}`;
    const u = map.get(key) || { nazwa: r.uczelnia, miasto: r.miasto, wojewodztwo: r.wojewodztwo, studenci: 0 };
    u.studenci += r.studenci;
    map.set(key, u);
  }
  return [...map.values()];
}

async function loadData() {
  try {
    // "no-cache" = przeglądarka sprawdza ETag i przy braku zmian dostaje 304 zamiast 4 MB (BIOD-11)
    const res = await fetch(DATA_URL, { cache: "no-cache" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const json = await res.json();
    if (!Array.isArray(json)) throw new TypeError("Plik danych powinien zawierać tablicę rekordów");
    state.records = json.filter(isPlainObject).map(normaliseRecord).filter((r) => r.uczelnia || r.kierunek);
    state.universities = aggregateUniversities(state.records);
    state.loaded = state.records.length > 0;
  } catch (err) {
    console.error("Błąd podczas ładowania danych:", err);
    state.loaded = false;
  }
}

// Komunikat „brak danych” na podstronach, gdy pliku nie udało się wczytać
function renderAlerts() {
  const tpl = $("#alert-template");
  $$(".data-alert").forEach((el) => {
    el.hidden = state.loaded;
    if (!state.loaded && tpl && !el.childElementCount) el.append(tpl.content.cloneNode(true));
  });
}

/* ---------- 4. Wykresy i stronicowanie ---------- */

// Przyciski „poprzednia / następna strona”; zwraca liczbę stron
function renderPager(name, page, total, onChange) {
  const el = $(`[data-pager="${name}"]`);
  if (!el) return 1;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  setHTML(el, html`
    <span>Strona ${page} z ${pages}</span>
    <div class="pager-btns">
      <button type="button" data-p="${page - 1}" aria-label="Poprzednia strona" ${page <= 1 && html`disabled`}><svg class="icon" aria-hidden="true" viewBox="0 0 24 24"><path d="m15 18-6-6 6-6"/></svg></button>
      <button type="button" class="pager-current" aria-current="page" disabled>${page}</button>
      <button type="button" data-p="${page + 1}" aria-label="Następna strona" ${page >= pages && html`disabled`}><svg class="icon" aria-hidden="true" viewBox="0 0 24 24"><path d="m9 18 6-6-6-6"/></svg></button>
    </div>`);
  $$("button[data-p]", el).forEach((b) => b.addEventListener("click", () => onChange(Number(b.dataset.p))));
  return pages;
}

// Fragment tabeli dla bieżącej strony (poprawia numer strony, gdy wyników ubyło)
function paginate(list, name, pageKey, rerender) {
  const pages = renderPager(name, state[pageKey], list.length, (p) => { state[pageKey] = p; rerender(); });
  state[pageKey] = Math.min(state[pageKey], pages);
  return list.slice((state[pageKey] - 1) * PAGE_SIZE, state[pageKey] * PAGE_SIZE);
}

// Wykres słupkowy rankingu (Top 3 / Top 5)
function rankingMarkup(items, unit = "studentów") {
  const max = Math.max(1, ...items.map((i) => i.value));
  return html`${items.map(
    (it, idx) => html`
      <li class="rank-item">
        <span class="rank-pos">${idx + 1}</span>
        <div class="rank-main">
          <p class="rank-name" title="${it.name}">${it.name}</p>
          ${it.meta && html`<p class="rank-meta">${it.meta}</p>`}
        </div>
        <div class="rank-bar" role="img" aria-label="${it.name}: ${fmt.format(it.value)} ${unit}"><span aria-hidden="true" data-pct="${(it.value / max) * 100}"></span></div>
        <span class="rank-value" title="${unit}">${fmt.format(it.value)}</span>
      </li>`
  )}`;
}

// BIOD-07: CSP bez 'unsafe-inline' blokuje atrybuty style="..." w HTML, ale pozwala
// ustawiać style przez CSSOM (element.style). Stąd wysokość słupka w data-pct.
function applyBarHeights(root) {
  $$(".rank-bar span[data-pct]", root).forEach((bar) => {
    const pct = Number(bar.dataset.pct);
    bar.style.height = `${Number.isFinite(pct) ? Math.min(100, Math.max(0, pct)) : 0}%`;
  });
}

// Kierunki z największą łączną liczbą studentów
function topMajors(limit) {
  const totals = new Map();
  for (const r of state.records) {
    if (r.kierunek) totals.set(r.kierunek, (totals.get(r.kierunek) || 0) + r.studenci);
  }
  return [...totals].map(([name, value]) => ({ name, value })).sort((a, b) => b.value - a.value).slice(0, limit);
}

/* ---------- 5. Strona główna: statystyki i lista uczelni ---------- */

function renderStats() {
  if (!state.loaded) return;
  const unis = fmt.format(state.universities.length);
  setText("#stat-uni", unis);
  setText("#stat-students", fmt.format(state.universities.reduce((s, u) => s + u.studenci, 0)));
  setText("#stat-majors", fmt.format(unique(state.records.map((r) => r.kierunek)).length));
  setText("#uni-sub", `${unis} uczelni w zbiorze`);

  const top3 = topMajors(3);
  const top3List = $("#top3-list");
  if (top3List) {
    top3List.classList.add("rank-chart");
    setHTML(top3List, rankingMarkup(top3));
    applyBarHeights(top3List);
  }
  setHidden("#top3-empty", top3.length > 0);
}

function initUniversities() {
  const q = $("#uni-q"), woj = $("#uni-woj"), city = $("#uni-city"), sort = $("#uni-sort");
  if (!q || !woj || !city || !sort) return;

  fillSelect(woj, unique(state.universities.map((u) => u.wojewodztwo)), "Wszystkie");
  // Podpowiedzi miast zawężone do wybranego województwa
  const refreshCities = () => {
    const src = woj.value ? state.universities.filter((u) => u.wojewodztwo === woj.value) : state.universities;
    fillDatalist($("#uni-city-options"), unique(src.map((u) => u.miasto)));
  };
  refreshCities();

  const update = () => { state.uniPage = 1; renderUniversities(); };
  q.addEventListener("input", update);
  woj.addEventListener("change", () => { refreshCities(); update(); });
  city.addEventListener("input", update);
  sort.addEventListener("change", update);
  $("#uni-clear")?.addEventListener("click", () => {
    q.value = ""; woj.value = ""; city.value = ""; sort.value = "name-asc"; refreshCities(); update();
  });

  // Wyszukiwarka w nagłówku strony głównej wypełnia filtr tabeli i przewija do niej
  const heroSearch = $("#hero-search"), heroInput = $("#hero-search-input");
  if (heroSearch) {
    const syncHeroSearch = () => { if (heroInput) q.value = heroInput.value.trim(); update(); };
    heroInput?.addEventListener("input", syncHeroSearch);
    heroSearch.addEventListener("submit", (e) => {
      e.preventDefault();
      syncHeroSearch();
      q.closest(".card")?.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }

  renderUniversities();
}

const UNI_SORTERS = {
  "name-asc": (a, b) => collator.compare(a.nazwa, b.nazwa),
  "name-desc": (a, b) => collator.compare(b.nazwa, a.nazwa),
  "students-desc": (a, b) => b.studenci - a.studenci,
  "students-asc": (a, b) => a.studenci - b.studenci,
};

function renderUniversities() {
  const tbody = $("#uni-tbody");
  if (!tbody) return;
  const q = $("#uni-q").value.trim(), woj = $("#uni-woj").value, city = $("#uni-city").value;
  const list = state.universities.filter(
    (u) => (!q || includesPl(u.nazwa, q)) && (!woj || u.wojewodztwo === woj) && (!city || includesPl(u.miasto, city))
  );
  list.sort(UNI_SORTERS[$("#uni-sort").value] || UNI_SORTERS["name-asc"]);

  const slice = paginate(list, "uni", "uniPage", renderUniversities);
  setHTML(tbody, html`${slice.map((u) =>
    html`<tr><td class="strong">${u.nazwa}</td><td>${u.miasto}</td><td>${u.wojewodztwo}</td><td class="num">${fmt.format(u.studenci)}</td></tr>`)}`);
  setHidden("#uni-empty", slice.length > 0);
}

/* ---------- 6. Wyszukiwarka kierunków (kierunki.html) ---------- */

const EMPTY_MAJOR_FILTERS = { q: "", city: "", woj: "", uni: "", deg: "" };

function initMajors() {
  const r = state.records;
  fillDatalist($("#list-miasta"), unique(r.map((x) => x.miasto)));
  fillSelect($("#maj-woj"), unique(r.map((x) => x.wojewodztwo)), "Wszystkie");
  fillDatalist($("#list-uczelnie"), unique(r.map((x) => x.uczelnia)));
  fillSelect($("#maj-deg"), unique(r.map((x) => x.stopien)), "Wszystkie");

  // Filtry są stosowane dopiero po kliknięciu „Szukaj” (submit), nie przy każdym znaku
  const form = $("#major-form");
  const value = (sel) => $(sel)?.value || "";
  form?.addEventListener("submit", (e) => {
    e.preventDefault();
    state.majFilters = { q: value("#input-kierunek").trim(), city: value("#maj-city"), woj: value("#maj-woj"), uni: value("#maj-uni"), deg: value("#maj-deg") };
    state.majPage = 1;
    renderMajors();
  });
  $("#maj-clear")?.addEventListener("click", () => {
    form?.reset();
    state.majFilters = { ...EMPTY_MAJOR_FILTERS };
    state.majPage = 1;
    renderMajors();
  });
  $("#maj-sort")?.addEventListener("change", () => { state.majPage = 1; renderMajors(); });

  renderMajors();
}

const MAJOR_SORTERS = {
  "students-desc": (a, b) => b.studenci - a.studenci,
  "students-asc": (a, b) => a.studenci - b.studenci,
  "name-asc": (a, b) => collator.compare(a.kierunek, b.kierunek),
  "city-asc": (a, b) => collator.compare(a.miasto, b.miasto),
};

function renderMajors() {
  const f = state.majFilters;
  const list = state.records.filter(
    (r) =>
      (!f.q || includesPl(r.kierunek, f.q)) &&
      (!f.city || includesPl(r.miasto, f.city)) &&
      (!f.woj || r.wojewodztwo === f.woj) &&
      (!f.uni || includesPl(r.uczelnia, f.uni)) &&
      (!f.deg || r.stopien === f.deg)
  );
  list.sort(MAJOR_SORTERS[$("#maj-sort")?.value] || MAJOR_SORTERS["students-desc"]);
  setText("#maj-count", state.loaded ? `${fmt.format(list.length)} pasujących rekordów` : "Brak wczytanych rekordów");

  const slice = paginate(list, "maj", "majPage", renderMajors);
  const tbody = $("#maj-tbody");
  if (tbody) {
    setHTML(tbody, html`${slice.map((r) =>
      html`<tr><td>${r.miasto}</td><td>${r.uczelnia}</td><td class="strong">${r.kierunek}</td><td>${r.stopien}</td><td class="num">${fmt.format(r.studenci)}</td></tr>`)}`);
  }
  setHidden("#maj-empty", slice.length > 0);
}

/* ---------- 7. Mapa województw (mapa.html + mapa_polska.svg) ---------- */

// "Województwo Łódzkie" -> "lodzkie" (taki sam klucz jak data-region w pliku SVG)
function normalizeRegionName(name) {
  if (!name) return "";
  return lowerPl(String(name).trim())
    .normalize("NFD").replace(/[̀-ͯ]/g, "")
    .replace(/ł/g, "l")
    .replace(/^wojewodztwo\s+/, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "");
}

const capitalizeFirst = (s) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : "");

// Panel obok mapy: miasta i uczelnie wybranego województwa
function renderRegionSidePanel(container, regionName, wojInfo) {
  if (!container) return;

  // Nazwa województwa pochodzi z dane_studenci.json albo z atrybutu w mapa_polska.svg,
  // więc jest kodowana tak samo jak każda inna wartość (BIOD-04)
  if (!wojInfo || Object.keys(wojInfo.cities).length === 0) {
    setHTML(container, html`
      <div class="empty">
        <span class="empty-icon"><svg class="icon"><use href="#i-file"/></svg></span>
        <p class="empty-title">Województwo ${capitalizeFirst(regionName)}</p>
        <p class="empty-text">Brak danych o szkołach wyższych w wybranym regionie.</p>
      </div>`);
    return;
  }

  setHTML(container, html`
    <div class="region-detail-content">
      <p class="eyebrow">Szczegóły regionu</p>
      <h2 class="card-title region-panel-title">Województwo ${wojInfo.prettyName}</h2>
      ${Object.entries(wojInfo.cities).map(([cityName, uniSet]) => html`
        <div class="city-group">
          <h3 class="city-name">${cityName}</h3>
          <ul class="city-unis">
            ${[...uniSet].map((uni) => html`<li>${uni}</li>`)}
          </ul>
        </div>`)}
    </div>`);
}

function initMapModule() {
  const mapObject = $("#poland-map");
  if (!mapObject) return;
  const mapWrapper = $("#map-wrapper"), tooltip = $("#map-tooltip"), regionDetail = $("#region-detail");

  // województwo -> { prettyName, cities: { miasto -> Set(uczelnie) } }
  const mappedData = new Map();
  for (const row of state.records) {
    if (!row.wojewodztwo || !row.uczelnia) continue;
    const key = normalizeRegionName(row.wojewodztwo);
    if (!mappedData.has(key)) mappedData.set(key, { prettyName: capitalizeFirst(row.wojewodztwo), cities: {} });
    const cities = mappedData.get(key).cities;
    (cities[row.miasto || "Inne miasta"] ??= new Set()).add(row.uczelnia);
  }

  // SVG jest osadzony przez <object>, więc zdarzenia podpinamy do jego dokumentu po załadowaniu
  const attachMapEvents = () => {
    const polandSvg = mapObject.contentDocument?.querySelector("svg");
    if (!polandSvg) return;
    polandSvg.classList.toggle("high-contrast", document.documentElement.classList.contains("high-contrast"));

    polandSvg.querySelectorAll("path.region").forEach((region) => {
      const regionId = region.getAttribute("data-region") || region.id;
      const wojInfo = mappedData.get(normalizeRegionName(regionId));
      const hideTooltip = () => { if (tooltip) tooltip.style.display = "none"; };

      const showTooltip = (event) => {
        if (!tooltip || !mapWrapper) return;
        const title = wojInfo?.prettyName || capitalizeFirst(regionId);
        const entries = wojInfo
          ? Object.entries(wojInfo.cities).flatMap(([city, universities]) =>
              [...universities].map((university) => html`<li><strong>${city}:</strong> ${university}</li>`))
          : [];
        setHTML(tooltip, html`<h4>Województwo ${title}</h4>${entries.length
          ? html`<ul>${entries}</ul>`
          : html`<p>Brak uczelni w danych dla tego województwa.</p>`}`);
        tooltip.style.display = "block";

        // Dymek przy kursorze, ale zawsze w granicach mapy
        const rect = mapWrapper.getBoundingClientRect();
        const x = event?.clientX ? event.clientX - rect.left + 12 : 8;
        const y = event?.clientY ? event.clientY - rect.top + 12 : 8;
        tooltip.style.left = `${Math.max(8, Math.min(x, rect.width - tooltip.offsetWidth - 8))}px`;
        tooltip.style.top = `${Math.max(8, Math.min(y, rect.height - tooltip.offsetHeight - 8))}px`;
      };

      region.addEventListener("mouseenter", showTooltip);
      region.addEventListener("mousemove", (event) => { if (tooltip?.style.display === "block") showTooltip(event); });
      region.addEventListener("mouseleave", hideTooltip);
      region.addEventListener("focus", showTooltip);
      region.addEventListener("blur", hideTooltip);

      // Wybór województwa myszą albo klawiaturą (Enter / spacja)
      const selectRegion = () => renderRegionSidePanel(regionDetail, wojInfo?.prettyName || regionId, wojInfo);
      region.addEventListener("click", selectRegion);
      region.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") { event.preventDefault(); selectRegion(); }
      });
    });
  };

  if (mapObject.contentDocument?.querySelector("svg")) attachMapEvents();
  else mapObject.addEventListener("load", attachMapEvents, { once: true });
}

/* ---------- 8. Walidacja danych spoza skryptu (BIOD-05) ----------
 * Wszystko, co przychodzi z localStorage albo z API, jest traktowane jako niezaufane:
 * sprawdzany jest typ każdego pola, dozwolone wartości i maksymalna długość. Wpis, który
 * nie pasuje do schematu, jest w całości odrzucany (a nie „naprawiany”). Do kodu trafia
 * nowy, zamrożony obiekt zawierający wyłącznie znane pola. */

// Zwykły obiekt {…} – nie tablica, nie null i bez podmienionego prototypu
function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v) && [Object.prototype, null].includes(Object.getPrototypeOf(v));
}

const OPINION_STATUSES = ["Student", "Absolwent"];
const MAX_OPINIONS = 500;
// Limity z zapasem względem serwera (500 znaków opinii liczonych w punktach kodowych
// może dać do 1000 jednostek UTF-16 w JS, np. przy emoji)
const OPINION_SCHEMA = {
  author: { max: 255 }, city: { max: 300 }, uni: { max: 300 }, major: { max: 300 },
  degree: { max: 100 }, opinion: { min: 1, max: 1000 }, created_at: { max: 40 },
};

const isValidString = (v, { min = 1, max }) => typeof v === "string" && v.trim().length >= min && v.length <= max;

// Zwraca bezpieczną kopię opinii albo null, gdy wpis nie spełnia schematu.
// mine = opinia z „Moje opinie”: ma id (do usuwania), a nie ma pola author.
function parseOpinion(o, { mine = false } = {}) {
  if (!isPlainObject(o)) return null;
  const fields = Object.keys(OPINION_SCHEMA).filter((k) => !(mine && k === "author"));
  if (!fields.every((k) => isValidString(o[k], OPINION_SCHEMA[k]))) return null;
  if (!Number.isInteger(o.rating) || o.rating < 1 || o.rating > 5) return null;
  if (!OPINION_STATUSES.includes(o.status)) return null;
  if (Number.isNaN(Date.parse(o.created_at))) return null;
  if (mine && !(Number.isSafeInteger(o.id) && o.id > 0)) return null;
  const clean = { rating: o.rating, status: o.status };
  fields.forEach((k) => { clean[k] = o[k]; });
  if (mine) clean.id = o.id;
  return Object.freeze(clean);
}

// Odpowiedź { opinions: [...] } -> lista poprawnych opinii (maks. MAX_OPINIONS)
function parseOpinionList(data, options) {
  const list = isPlainObject(data) && Array.isArray(data.opinions) ? data.opinions.slice(0, MAX_OPINIONS) : null;
  if (!list) throw new TypeError("Nieprawidłowa odpowiedź serwera");
  const valid = list.map((o) => parseOpinion(o, options)).filter(Boolean);
  if (valid.length < list.length) console.warn(`Odrzucono ${list.length - valid.length} niepoprawnych opinii.`);
  return valid;
}

// Dane konta z /api/me: tylko znane pola tekstowe o rozsądnej długości
function parseUser(u) {
  const clean = {};
  for (const k of ["username", "firstName", "lastName", "email"]) {
    clean[k] = isPlainObject(u) && typeof u[k] === "string" ? u[k].slice(0, 255) : "";
  }
  return Object.freeze(clean);
}

/* ---------- 9. Opinie i ranking (ranking.html, backend /api/opinions) ---------- */

// Ocena zawsze jako liczba całkowita 1–5, niezależnie od tego, co przyszło z sieci
const safeRating = (value) => Math.min(5, Math.max(1, Math.trunc(Number(value)) || 1));

const formatDate = (iso) => {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleDateString("pl-PL");
};

// BIOD-21d (DSA art. 16): zgłoszenie opinii naruszającej prawo lub zasady – e-mail do administratora
// z danymi, które jednoznacznie wskazują opinię (autor + uczelnia, kierunek, stopień).
const REPORT_EMAIL = "aknsbiod@interia.pl";
function reportLink(o) {
  const body = [
    "Zgłaszam opinię opublikowaną w serwisie Kierunek na Studia:",
    `Autor: ${o.author}`, `Uczelnia: ${o.uni}`, `Kierunek: ${o.major} (${o.degree})`, `Data: ${formatDate(o.created_at)}`,
    "", "Dlaczego treść narusza prawo lub zasady publikowania opinii:", "",
    "Oświadczam w dobrej wierze, że informacje w zgłoszeniu są prawdziwe i kompletne.",
  ].join("\n");
  return `mailto:${REPORT_EMAIL}?subject=${encodeURIComponent("Zgłoszenie opinii")}&body=${encodeURIComponent(body)}`;
}

// Wspólny wygląd opinii (ranking i strona „Moje konto”). Wszystkie teksty kodowane przez html`...`.
function opinionMarkup(o, { mine = false } = {}) {
  const rating = safeRating(o.rating);
  const footer = mine
    ? html`<div class="opinion-footer">
         <p class="rank-meta">${o.status} · dodano ${formatDate(o.created_at)}</p>
         <button type="button" class="btn btn-outline btn-sm btn-danger" data-delete-opinion="${Number(o.id)}">
           <svg class="icon" aria-hidden="true"><use href="#i-trash"/></svg>Usuń
         </button>
       </div>`
    : html`<div class="opinion-footer">
         <p class="rank-meta">${o.author} · ${o.status} · ${formatDate(o.created_at)}</p>
         <a class="link-btn opinion-report" href="${reportLink(o)}">Zgłoś</a>
       </div>`;
  return html`<li class="rating-entry">
      <header>
        <div><strong>${o.uni}</strong><p class="rank-meta">${o.major} · ${o.degree} · ${o.city}</p></div>
        <span class="stars-static" role="img" aria-label="Ocena ${rating} na 5">${"★".repeat(rating)}${"☆".repeat(5 - rating)}</span>
      </header>
      <p class="opinion-text">${o.opinion}</p>
      ${footer}
    </li>`;
}

async function loadOpinions() {
  try {
    const res = await apiGet("/api/opinions");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    state.opinions = parseOpinionList(await res.json());
    state.opinionsStatus = "ok";
  } catch {
    state.opinions = [];
    state.opinionsStatus = "offline";
  }
  if (state.rankTab === "ratings") renderRanking();
}

function initRanking() {
  $$("[data-rank-tab]").forEach((btn) =>
    btn.addEventListener("click", () => {
      state.rankTab = btn.dataset.rankTab;
      $$("[data-rank-tab]").forEach((b) => b.setAttribute("aria-selected", String(b === btn)));
      renderRanking();
    })
  );
  renderRanking();
}

// Nagłówki zakładek rankingu i komunikaty, gdy lista jest pusta ([tytuł, opis])
const RANK_TABS = {
  majors: { eyebrow: "Top 5", title: "Kierunki według liczby absolwentów" },
  unis: { eyebrow: "Top 5", title: "Uczelnie według liczby absolwentów" },
  ratings: { eyebrow: "Społeczność", title: "Opinie użytkowników" },
};
const RANK_EMPTY = {
  data: ["Brak danych do utworzenia rankingu", "Ranking zostanie obliczony automatycznie po dodaniu JSON-u."],
  offline: ["Opinie są niedostępne", "Uruchom backend (python backend/app.py) i otwórz stronę pod adresem http://localhost:8000."],
  loading: ["Wczytywanie opinii…", ""],
  ok: ["Brak opinii", "Dodaj pierwszą opinię za pomocą formularza poniżej."],
};

function renderRanking() {
  const list = $("#rank-list");
  if (!list) return;
  const tab = RANK_TABS[state.rankTab] ? state.rankTab : "ratings";
  let markup, empty;
  if (tab === "majors") {
    markup = rankingMarkup(topMajors(5));
    empty = RANK_EMPTY.data;
  } else if (tab === "unis") {
    const top = [...state.universities].sort((a, b) => b.studenci - a.studenci).slice(0, 5)
      .map((u) => ({ name: u.nazwa, meta: [u.miasto, u.wojewodztwo].filter(Boolean).join(", "), value: u.studenci }));
    markup = rankingMarkup(top);
    empty = RANK_EMPTY.data;
  } else {
    markup = html`${state.opinions.map((o) => opinionMarkup(o))}`;
    empty = RANK_EMPTY[state.opinionsStatus];
  }

  list.classList.toggle("rank-chart", tab !== "ratings");
  setText("#rank-eyebrow", RANK_TABS[tab].eyebrow);
  setText("#rank-title", RANK_TABS[tab].title);
  setText("#rank-empty-title", empty[0]);
  setText("#rank-empty-text", empty[1]);
  setHTML(list, markup);
  applyBarHeights(list);
  setHidden("#rank-empty", !markup.isEmpty);
}

/* ---------- 10. Formularz opinii (tylko dla zalogowanych) ---------- */

function initRatingForm() {
  const form = $("#rating-form");
  if (!form) return;
  const city = $("#r-city"), uni = $("#r-uni"), major = $("#r-major"), degree = $("#r-deg");
  const opinion = $("#r-opinion"), counter = $("#r-counter");

  // Poprawienie pola czyści jego komunikat błędu
  form.addEventListener("input", (event) => { if (event.target.id) setError(event.target.id, ""); });
  form.addEventListener("change", (event) => {
    const key = event.target.name === "status" ? "status" : event.target.id;
    if (key) setError(key, "");
  });

  // Listy zależne: miasto -> uczelnie -> kierunki -> stopnie (tylko istniejące w danych GUS)
  const sameCity = (record) => lowerPl(record.miasto) === lowerPl(city.value.trim());
  fillDatalist($("#r-city-options"), unique(state.records.map((r) => r.miasto)));
  const refreshUnis = () => {
    const src = city.value ? state.records.filter(sameCity) : state.records;
    fillSelect(uni, unique(src.map((r) => r.uczelnia)), "Wybierz uczelnię");
  };
  const refreshDegrees = () => {
    const src = state.records.filter((r) => (!city.value || sameCity(r)) && r.uczelnia === uni.value && r.kierunek === major.value);
    fillSelect(degree, unique(src.map((r) => r.stopien).filter((v) => v !== "Brak danych")), "Wybierz stopień");
    degree.disabled = !major.value || src.length === 0;
  };
  const refreshMajors = () => {
    major.disabled = !uni.value;
    if (!uni.value) {
      major.replaceChildren(new Option("Najpierw wybierz uczelnię", ""));
    } else {
      const src = state.records.filter((r) => (!city.value || sameCity(r)) && r.uczelnia === uni.value);
      fillSelect(major, unique(src.map((r) => r.kierunek)), "Wybierz kierunek");
    }
    refreshDegrees();
  };
  refreshUnis();
  city.addEventListener("input", () => { refreshUnis(); refreshMajors(); });
  uni.addEventListener("change", refreshMajors);
  major.addEventListener("change", refreshDegrees);

  // Gwiazdki: podgląd po najechaniu, wybór kliknięciem
  const stars = $$("#stars button");
  const showStars = (n) => {
    stars.forEach((s) => {
      s.classList.toggle("on", Number(s.dataset.v) <= n);
      s.setAttribute("aria-checked", String(Number(s.dataset.v) === state.rating));
    });
    setText("#stars-value", n ? `${n} ${n === 1 ? "gwiazdka" : "gwiazdki"} z 5` : "Nie wybrano oceny");
  };
  stars.forEach((s) => {
    s.addEventListener("click", () => { state.rating = Number(s.dataset.v); showStars(state.rating); setError("stars", ""); });
    s.addEventListener("mouseenter", () => showStars(Number(s.dataset.v)));
  });
  $("#stars")?.addEventListener("mouseleave", () => showStars(state.rating));

  if (opinion && counter) opinion.addEventListener("input", () => { counter.textContent = `${opinion.value.length}/500`; });

  // Pola odpowiedzi serwera -> identyfikatory pól formularza
  const SERVER_FIELDS = { city: "r-city", uni: "r-uni", major: "r-major", degree: "r-deg", rating: "stars", status: "status", opinion: "r-opinion", terms: "r-terms" };
  const submitBtn = form.querySelector('button[type="submit"]');

  // Ustawia komunikaty błędów i przenosi fokus na pierwsze błędne pole; false = brak błędów
  const showErrors = (errs) => {
    Object.entries(errs).forEach(([k, msg]) => setError(k, msg));
    const first = Object.keys(errs).find((k) => errs[k]);
    if (!first) return false;
    const el = first === "status" ? form.querySelector('input[name="status"]') : first === "stars" ? $("#stars button") : document.getElementById(first);
    el?.focus();
    return true;
  };

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    setHidden("#r-success", true);
    showMessage("r-message", "");
    const data = {
      city: city.value,
      uni: uni.value,
      major: major.value,
      degree: degree.value,
      rating: state.rating,
      status: form.querySelector('input[name="status"]:checked')?.value || "",
      opinion: opinion ? opinion.value.trim() : "",
      terms: Boolean($("#r-terms")?.checked),
    };

    const cityRecords = state.records.filter((r) => lowerPl(r.miasto) === lowerPl(data.city.trim()));
    const universityRecords = cityRecords.filter((r) => r.uczelnia === data.uni);
    const majorRecords = universityRecords.filter((r) => r.kierunek === data.major);

    // Walidacja w przeglądarce = wygoda użytkownika; tę samą walidację wykonuje serwer.
    const errors = {
      "r-city": !data.city ? (state.loaded ? "Wybierz miasto." : "Brak danych – dodaj plik JSON, aby wybrać miasto.") : !cityRecords.length ? "Wybierz miasto dostępne na liście." : "",
      "r-uni": !data.uni ? "Wybierz uczelnię." : !universityRecords.length ? "Wybierz uczelnię związaną z podanym miastem." : "",
      "r-major": !data.major ? "Wybierz kierunek." : !majorRecords.length ? "Wybierz kierunek dostępny na tej uczelni." : "",
      "r-deg": !data.degree ? "Wybierz stopień studiów." : !majorRecords.some((r) => r.stopien === data.degree) ? "Wybierz stopień dostępny dla tego kierunku." : "",
      stars: !data.rating ? "Wybierz ocenę od 1 do 5." : "",
      status: !data.status ? "Wybierz swój status." : "",
      "r-opinion": data.opinion.length < 20 ? "Opinia musi mieć minimum 20 znaków." : "",
      "r-terms": !data.terms ? "Musisz zaakceptować zasady publikowania opinii." : "",
    };
    if (showErrors(errors)) return;

    // Wysyłka jako JSON – backend przyjmuje tylko application/json z naszej domeny (ochrona CSRF)
    if (submitBtn) submitBtn.disabled = true;
    let res, body = {};
    try {
      res = await fetch("/api/opinions", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify(data),
      });
      body = await res.json().catch(() => ({}));
    } catch {
      showMessage("r-message", "Nie udało się połączyć z serwerem. Spróbuj ponownie.");
      return;
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }

    if (res.status === 401) {
      showMessage("r-message", "Sesja wygasła. Zaloguj się ponownie, aby dodać opinię.");
      authState = { status: "out", user: null };
      updateAuthHeader();
      renderRatingGate();
      return;
    }
    if (res.status === 400 && isPlainObject(body.errors)) {
      const serverErrors = {};
      Object.entries(body.errors).forEach(([field, msg]) => { serverErrors[SERVER_FIELDS[field] || field] = String(msg); });
      showErrors(serverErrors);
      showMessage("r-message", body.error || "Popraw błędy w formularzu.");
      return;
    }
    if (!res.ok) {
      showMessage("r-message", body.error || "Nie udało się zapisać opinii. Spróbuj ponownie.");
      return;
    }

    form.reset();
    state.rating = 0;
    showStars(0);
    if (counter) counter.textContent = "0/500";
    refreshUnis();
    refreshMajors();
    setHidden("#r-success", false);
    loadOpinions();
  });
}

// Formularz opinii tylko dla zalogowanych; pozostali widzą zaproszenie do logowania
function renderRatingGate() {
  const form = $("#rating-form");
  if (!form) return;
  const s = authState.status;
  form.hidden = s !== "in";
  setHidden("#rating-gate", s !== "out");
  setHidden("#rating-offline", s !== "offline");
  if (s === "in") setText("#rating-author-name", authState.user?.username || "");
}

// Komunikat błędu pod polem + oznaczenie pola dla czytników ekranu (aria-invalid)
function setError(key, msg) {
  const out = document.querySelector(`[data-error-for="${key}"]`);
  if (out) out.textContent = msg;
  const input = document.getElementById(key) || (key === "status" ? document.querySelector('input[name="status"]') : null);
  if (input && input.matches("input, select, textarea")) {
    input.classList.toggle("invalid", Boolean(msg));
    input.setAttribute("aria-invalid", String(Boolean(msg)));
  }
  const group = key === "stars" ? $("#stars") : key === "status" ? $(".radio-group") : null;
  if (group) group.setAttribute("aria-invalid", String(Boolean(msg)));
}

/* ---------- 11. Nawigacja ---------- */

const ROUTES = ["start", "mapa", "kierunki", "ranking", "o-projekcie"];

// Zaznacza aktywną pozycję menu (podstrona z data-page albo #kotwica)
function route() {
  const hash = location.hash.replace("#", "");
  const current = ROUTES.includes(hash) ? hash : ($(".page")?.dataset.page || "start");
  $$(".page").forEach((p) => { p.hidden = p.dataset.page !== current; });
  $$(".main-nav a").forEach((a) => {
    const active = a.dataset.route === current;
    a.classList.toggle("active", active);
    if (active) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  closeNav();
  // Kotwica do sekcji (np. polityka-prywatnosci.html#zasady-opinii) – nie przewijaj na górę
  if (!hash || ROUTES.includes(hash)) window.scrollTo({ top: 0, behavior: "instant" });
}

// Menu mobilne (przycisk „hamburger”)
function closeNav() {
  $("#main-nav")?.classList.remove("open");
  $(".nav-toggle")?.setAttribute("aria-expanded", "false");
}

function initNav() {
  const toggle = $(".nav-toggle");
  toggle?.addEventListener("click", () => {
    toggle.setAttribute("aria-expanded", String($("#main-nav").classList.toggle("open")));
  });
  window.addEventListener("hashchange", route);
  route();
}

/* ---------- 12. Ułatwienia dostępu: rozmiar tekstu i wysoki kontrast ---------- */

const A11Y_KEY = "kns_a11y_v1";
const TEXT_SIZES = ["small", "normal", "large"];
const DEFAULT_A11Y = { size: "normal", contrast: false };

function readA11yPrefs() {
  try {
    // BIOD-05: zapis w localStorage może być dowolny (ręcznie zmieniony, uszkodzony, za duży)
    const raw = localStorage.getItem(A11Y_KEY);
    const saved = raw && raw.length <= 200 ? JSON.parse(raw) : null;
    if (!isPlainObject(saved)) return { ...DEFAULT_A11Y };
    return { size: TEXT_SIZES.includes(saved.size) ? saved.size : "normal", contrast: saved.contrast === true };
  } catch {
    return { ...DEFAULT_A11Y };
  }
}

function applyA11yPrefs(prefs) {
  const root = document.documentElement;
  if (prefs.size === "normal") root.removeAttribute("data-text-size");
  else root.setAttribute("data-text-size", prefs.size);
  root.classList.toggle("high-contrast", prefs.contrast);
  document.body?.classList.toggle("high-contrast", prefs.contrast);
  // Mapa SVG to osobny dokument – kontrast trzeba przełączyć także w nim
  $("#poland-map")?.contentDocument?.querySelector("svg")?.classList.toggle("high-contrast", prefs.contrast);

  $$(".text-size button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.size === prefs.size)));
  $("#contrast-toggle")?.setAttribute("aria-pressed", String(prefs.contrast));
  const theme = $('meta[name="theme-color"]');
  if (theme) theme.content = prefs.contrast ? "#242424" : "#2563eb";

  try { localStorage.setItem(A11Y_KEY, JSON.stringify(prefs)); } catch {}
}

function initA11y() {
  const prefs = readA11yPrefs();
  applyA11yPrefs(prefs);
  $$(".text-size button").forEach((b) => b.addEventListener("click", () => { prefs.size = b.dataset.size; applyA11yPrefs(prefs); }));
  $("#contrast-toggle")?.addEventListener("click", () => { prefs.contrast = !prefs.contrast; applyA11yPrefs(prefs); });
}

/* ---------- 13. Logowanie (Keycloak przez backend – wzorzec BFF) ----------
 * Logowanie i rejestracja odbywają się w Keycloaku (OpenID Connect, Authorization Code + PKCE).
 * Przeglądarka nie widzi haseł ani tokenów – backend trzyma sesję i ustawia ciasteczko HttpOnly.
 * Hasła hashuje Keycloak (Argon2id), więc w tym skrypcie nie ma żadnego kodu haseł.
 * Ten skrypt pyta tylko /api/me, kto jest zalogowany.
 */

// Dawne dane z localStorage: konta z hasłami jawnym tekstem i niepodpisane, lokalne oceny (BIOD-01)
const LEGACY_STORAGE_KEYS = ["kns_users_v1", "kns_session_v1", "kns_ratings_v1"];
// Komunikaty strony logowania (?wylogowano=1 itp.) – stała lista, parametr nie jest wyświetlany
const AUTH_NOTICES = {
  wylogowano: { text: "Wylogowano.", success: true },
  "konto-usuniete": { text: "Konto zostało usunięte razem ze wszystkimi Twoimi opiniami.", success: true },
  blad: { text: "Logowanie nie powiodło się. Spróbuj ponownie.", success: false },
};
// Komunikaty strony konta po powrocie z formularza Keycloak (?akcja=...)
const ACCOUNT_NOTICES = {
  "haslo-ok": { text: "Hasło zostało zmienione.", success: true },
  "dane-ok": { text: "Dane konta zostały zaktualizowane.", success: true },
  anulowano: { text: "Anulowano – nic nie zostało zmienione.", success: true },
  blad: { text: "Nie udało się wykonać operacji. Spróbuj ponownie.", success: false },
};
let authState = { status: "unknown", user: null }; // unknown | in | out | offline

async function fetchAuthState() {
  try {
    const res = await apiGet("/api/me");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (!isPlainObject(data)) throw new TypeError("Nieprawidłowa odpowiedź serwera");
    // Backend potwierdził usunięcie konta w Keycloaku i usunął jego dane (BIOD-06)
    if (data.deleted === true && !location.search.includes("konto-usuniete")) {
      location.replace("/logowanie.html?konto-usuniete=1");
    }
    return data.authenticated === true ? { status: "in", user: parseUser(data.user) } : { status: "out", user: null };
  } catch {
    return { status: "offline", user: null };
  }
}

const fullNameOf = (user) => [user.firstName, user.lastName].filter(Boolean).join(" ");

// "Imię Nazwisko (nazwa)" albo to, co jest dostępne
function userLabel(user) {
  if (!user) return "";
  const fullName = fullNameOf(user);
  if (fullName && user.username) return `${fullName} (${user.username})`;
  return fullName || user.username || user.email || "";
}

// Przycisk w nagłówku: „Zaloguj się” albo „Moje konto”
function updateAuthHeader() {
  const loggedIn = authState.status === "in";
  const current = loggedIn ? Boolean($("#page-konto")) : Boolean($("#page-logowanie"));
  $$("[data-auth-link]").forEach((link) => {
    const label = $(".auth-link-label", link);
    if (label) label.textContent = loggedIn ? "Moje konto" : "Zaloguj się";
    link.href = loggedIn ? "moje-konto.html" : "logowanie.html";
    link.title = loggedIn ? `Zalogowano jako ${userLabel(authState.user)}` : "Zaloguj się";
    if (current) link.setAttribute("aria-current", "page"); else link.removeAttribute("aria-current");
  });
}

// Strona logowania: przyciski dla gościa; zalogowany trafia od razu na „Moje konto”
function renderAuthPage() {
  if (!$("#page-logowanie")) return;
  const s = authState.status;
  setHidden("#auth-loading", true);
  setHidden("#auth-guest", s !== "out");
  setHidden("#auth-logged", s !== "in");
  setHidden("#auth-offline", s !== "offline");
  if (s === "in") location.replace("moje-konto.html");
}

// Komunikat w elemencie strony (zawsze przez textContent, nigdy jako HTML)
function showMessage(id, text, success = false) {
  const el = document.getElementById(id);
  if (!el) return;
  el.textContent = text;
  el.classList.toggle("success", success);
  el.hidden = !text;
}

// Komunikat z parametru adresu (?wylogowano=1, ?akcja=...) – tylko klucze z listy, sam parametr nie jest wyświetlany
function showNoticeFromUrl(messageId, notices, param = null) {
  if (!document.getElementById(messageId)) return;
  const params = new URLSearchParams(location.search);
  const key = param ? params.get(param) : Object.keys(notices).find((k) => params.has(k));
  if (!key || !Object.hasOwn(notices, key)) return;
  showMessage(messageId, notices[key].text, notices[key].success);
  history.replaceState(null, "", location.pathname);
}

/* ---------- 14. Strona „Moje konto” ---------- */

function initials(user) {
  const a = (user.firstName || user.username || "?").trim().charAt(0);
  const b = (user.lastName || "").trim().charAt(0);
  return (a + b).toLocaleUpperCase("pl-PL");
}

// Imię i nazwisko są opcjonalne (BIOD-10) – wtedy pokazujemy nazwę użytkownika i „—”
function renderAccountProfile() {
  const u = authState.user || {};
  setText("#account-avatar", initials(u));
  setText("#account-name", fullNameOf(u) || u.username || "");
  setText("#account-username", u.username ? `@${u.username}` : "");
  setText("#account-first", u.firstName || "—");
  setText("#account-last", u.lastName || "—");
  setText("#account-login", u.username || "—");
  setText("#account-email", u.email || "—");
}

// Odmiana: 1 opinia, 2–4 opinie, 5+ opinii (12–14 opinii)
function opinionCountLabel(n) {
  if (n === 1) return "1 opinia";
  const last = n % 10, lastTwo = n % 100;
  return `${n} ${last >= 2 && last <= 4 && (lastTwo < 12 || lastTwo > 14) ? "opinie" : "opinii"}`;
}

async function loadMyOpinions() {
  const list = $("#my-opinions");
  if (!list) return;
  let opinions;
  try {
    const res = await apiGet("/api/my/opinions");
    if (res.status === 401) { location.reload(); return; } // sesja wygasła
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    opinions = parseOpinionList(await res.json(), { mine: true });
  } catch {
    showMessage("account-message", "Nie udało się wczytać opinii. Odśwież stronę.");
    return;
  }
  setHTML(list, html`${opinions.map((o) => opinionMarkup(o, { mine: true }))}`);
  setHidden("#my-opinions-empty", opinions.length > 0);
  setText("#my-opinions-count", opinions.length ? opinionCountLabel(opinions.length) : "");
}

// Usunięcie własnej opinii – backend i tak sprawdza, czy opinia należy do zalogowanego
async function deleteMyOpinion(button) {
  const id = Number(button.dataset.deleteOpinion);
  if (!Number.isInteger(id) || !window.confirm("Czy na pewno usunąć tę opinię? Tej operacji nie można cofnąć.")) return;
  button.disabled = true;
  try {
    const res = await fetch(`/api/my/opinions/${id}`, { method: "DELETE", credentials: "same-origin", headers: { Accept: "application/json" } });
    if (res.status === 401) { location.reload(); return; }
    if (!res.ok && res.status !== 404) throw new Error(`HTTP ${res.status}`);
    showMessage("account-message", "Opinia została usunięta.", true);
  } catch {
    showMessage("account-message", "Nie udało się usunąć opinii. Spróbuj ponownie.");
    button.disabled = false;
    return;
  }
  loadMyOpinions();
}

function renderAccountPage() {
  if (!$("#page-konto")) return;
  const s = authState.status;
  setHidden("#account-loading", true);
  setHidden("#account-guest", s !== "out");
  setHidden("#account-offline", s !== "offline");
  setHidden("#account-view", s !== "in");
  if (s !== "in") return;
  renderAccountProfile();
  loadMyOpinions();
}

async function initAuth() {
  // Usuń dane po dawnym logowaniu w przeglądarce (hasła jawnym tekstem – BIOD-01)
  LEGACY_STORAGE_KEYS.forEach((key) => { try { localStorage.removeItem(key); } catch {} });
  showNoticeFromUrl("auth-message", AUTH_NOTICES);
  showNoticeFromUrl("account-message", ACCOUNT_NOTICES, "akcja");
  // Usunięcie konta: formularz POST do /auth/delete-account, Keycloak prosi jeszcze o hasło (BIOD-06)
  $("#delete-account-form")?.addEventListener("submit", (e) => {
    if (!window.confirm("Czy na pewno chcesz usunąć konto? Usuniemy też wszystkie Twoje opinie. Tej operacji nie można cofnąć.")) e.preventDefault();
  });
  $("#my-opinions")?.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-delete-opinion]");
    if (btn) deleteMyOpinion(btn);
  });

  authState = await fetchAuthState();
  updateAuthHeader();
  renderAuthPage();
  renderAccountPage();
  renderRatingGate();
}

/* ---------- 15. Uruchomienie ---------- */

// Ustawienia dostępności od razu (przed DOMContentLoaded), żeby strona nie „mrugała”
initA11y();

document.addEventListener("DOMContentLoaded", async () => {
  initNav();
  initAuth(); // asynchronicznie, równolegle z wczytywaniem danych
  await loadData();
  renderAlerts();
  renderStats();
  initUniversities();
  initMajors();
  initRanking();
  if ($("#rank-list")) loadOpinions();
  initRatingForm();
  initMapModule();
});