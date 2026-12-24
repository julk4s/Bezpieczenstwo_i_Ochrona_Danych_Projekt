"use strict";

const DATA_URL = "dane_studenci.json";
const PAGE_SIZE = 10;

const state = {
  loaded: false,
  universities: [],
  records: [],
  uniPage: 1,
  majPage: 1,
  majFilters: { q: "", city: "", woj: "", uni: "", deg: "" },
  rankTab: "majors",
  mapTab: "woj",
  selectedRegion: null,
  rating: 0,
  opinions: [],             // opinie wszystkich użytkowników (z backendu)
  opinionsStatus: "loading", // loading | ok | offline
};

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const collator = new Intl.Collator("pl", { sensitivity: "base" });
const fmt = new Intl.NumberFormat("pl-PL");

const pick = (obj, keys, fallback = "") => {
  for (const k of keys) if (obj[k] !== undefined && obj[k] !== null && obj[k] !== "") return obj[k];
  return fallback;
};

const toNum = (v) => {
  const n = Number(String(v).replace(/\s/g, "").replace(",", "."));
  return Number.isFinite(n) ? n : 0;
};

function normaliseRecord(r) {
  return {
    uczelnia: String(pick(r, ["uczelnia", "nazwa_uczelni", "university", "nazwa"])).trim(),
    miasto: String(pick(r, ["miasto", "city"])).trim(),
    wojewodztwo: String(pick(r, ["wojewodztwo", "województwo", "region"])).trim(),
    kierunek: String(pick(r, ["kierunek_studiów", "kierunek", "nazwa_kierunku", "major"])).trim(),
    stopien: String(pick(r, ["rodzaj_studiów", "stopien", "stopień", "poziom", "degree"])).trim(),
    studenci: toNum(pick(r, ["wartość", "studenci", "liczba_studentow", "liczba_studentów", "students"], 0)),
  };
}

function normaliseUniversity(u) {
  return {
    nazwa: String(pick(u, ["nazwa", "uczelnia", "nazwa_uczelni", "name"])).trim(),
    miasto: String(pick(u, ["miasto", "city"])).trim(),
    wojewodztwo: String(pick(u, ["wojewodztwo", "województwo", "region"])).trim(),
    studenci: toNum(pick(u, ["liczba_studentow", "liczba_studentów", "studenci", "students"], 0)),
  };
}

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
    const res = await fetch(DATA_URL, { cache: "no-cache" }); // BIOD-11: rewalidacja ETag (304) zamiast pobierania 4 MB za każdym razem
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const json = await res.json();

    const rawRecords = Array.isArray(json) ? json : json.kierunki || json.records || [];
    state.records = rawRecords.map(normaliseRecord).filter((r) => r.uczelnia || r.kierunek);

    const rawUnis = !Array.isArray(json) && Array.isArray(json.uczelnie) ? json.uczelnie : null;
    state.universities = rawUnis
      ? rawUnis.map(normaliseUniversity).filter((u) => u.nazwa)
      : aggregateUniversities(state.records);

    state.loaded = state.universities.length > 0 || state.records.length > 0;
  } catch (err) {
    console.error("Błąd podczas ładowania danych:", err);
    state.loaded = false;
  }
}

const unique = (arr) => [...new Set(arr.filter(Boolean))].sort(collator.compare);

function fillSelect(select, values, placeholder) {
  if (!select) return;
  const current = select.value;
  select.replaceChildren(new Option(placeholder, ""));
  values.forEach((v) => select.append(new Option(v, v)));
  if (values.includes(current)) select.value = current;
}

function fillDatalist(list, values) {
  if (!list) return;
  list.replaceChildren(...values.map((value) => {
    const option = document.createElement("option");
    option.value = value;
    return option;
  }));
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

/* ---------- Bezpieczne wstawianie HTML (BIOD-04) ----------
 * Każdy fragment HTML budujemy szablonem html`...`, który SAM koduje każdą wstawianą
 * wartość (${...}). Nie trzeba pamiętać o escapeHtml(), więc nie da się o nim zapomnieć.
 * Bez kodowania wstawiane są tylko fragmenty, które same powstały z html`...` (SafeHtml).
 * Do DOM trafia to wyłącznie przez setHTML(). Nagłówek CSP z „require-trusted-types-for”
 * sprawia, że przeglądarka odrzuca każde inne przypisanie tekstu do innerHTML. */
class SafeHtml {
  constructor(value) { this.value = value; Object.freeze(this); }
  get isEmpty() { return this.value.trim() === ""; }
}

const toHtml = (v) => {
  if (v instanceof SafeHtml) return v.value;
  if (Array.isArray(v)) return v.map(toHtml).join("");
  if (v === null || v === undefined || v === false) return "";
  return escapeHtml(v);
};

function html(strings, ...values) {
  let out = strings[0];
  values.forEach((v, i) => { out += toHtml(v) + strings[i + 1]; });
  return new SafeHtml(out);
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

function topMajors(limit) {
  const totals = new Map();
  for (const r of state.records) {
    if (!r.kierunek) continue;
    totals.set(r.kierunek, (totals.get(r.kierunek) || 0) + r.studenci);
  }
  return [...totals.entries()]
    .map(([name, value]) => ({ name, value }))
    .sort((a, b) => b.value - a.value)
    .slice(0, limit);
}

function renderAlerts() {
  const tpl = $("#alert-template");
  $$(".data-alert").forEach((el) => {
    el.hidden = state.loaded;
    if (!state.loaded && tpl && !el.childElementCount) el.append(tpl.content.cloneNode(true));
  });
}

function renderStats() {
  if (!state.loaded) return;
  const students = state.universities.reduce((s, u) => s + u.studenci, 0);
  if ($("#stat-uni")) $("#stat-uni").textContent = fmt.format(state.universities.length);
  if ($("#stat-students")) $("#stat-students").textContent = fmt.format(students);
  if ($("#stat-majors")) $("#stat-majors").textContent = fmt.format(unique(state.records.map((r) => r.kierunek)).length);
  if ($("#uni-sub")) $("#uni-sub").textContent = `${fmt.format(state.universities.length)} uczelni w zbiorze`;

  const top3 = topMajors(3);
  const top3List = $("#top3-list");
  if (top3List) {
    top3List.classList.add("rank-chart");
    setHTML(top3List, rankingMarkup(top3));
    applyBarHeights(top3List);
  }
  if ($("#top3-empty")) $("#top3-empty").hidden = top3.length > 0;
}

function initUniversities() {
  const q = $("#uni-q"), woj = $("#uni-woj"), city = $("#uni-city"), sort = $("#uni-sort");
  if (!q || !woj || !city || !sort) return;

  fillSelect(woj, unique(state.universities.map((u) => u.wojewodztwo)), "Wszystkie");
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
  
  const clearBtn = $("#uni-clear");
  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      q.value = ""; woj.value = ""; city.value = ""; refreshCities(); sort.value = "name-asc"; update();
    });
  }

  const heroSearch = $("#hero-search");
  if (heroSearch) {
    const heroInput = $("#hero-search-input");
    const syncHeroSearch = () => {
      if (heroInput) q.value = heroInput.value.trim();
      update();
    };
    heroInput?.addEventListener("input", syncHeroSearch);
    heroSearch.addEventListener("submit", (e) => {
      e.preventDefault();
      syncHeroSearch();
      q.closest(".card")?.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }

  renderUniversities();
}

function renderUniversities() {
  const qEl = $("#uni-q"), wojEl = $("#uni-woj"), cityEl = $("#uni-city"), sortEl = $("#uni-sort");
  if (!qEl || !wojEl || !cityEl || !sortEl) return;

  const q = qEl.value.trim().toLowerCase();
  const woj = wojEl.value, city = cityEl.value, sort = sortEl.value;

  let list = state.universities.filter(
    (u) => (!q || u.nazwa.toLowerCase().includes(q)) && (!woj || u.wojewodztwo === woj) &&
      (!city || u.miasto.toLocaleLowerCase("pl-PL").includes(city.toLocaleLowerCase("pl-PL")))
  );
  const sorters = {
    "name-asc": (a, b) => collator.compare(a.nazwa, b.nazwa),
    "name-desc": (a, b) => collator.compare(b.nazwa, a.nazwa),
    "students-desc": (a, b) => b.studenci - a.studenci,
    "students-asc": (a, b) => a.studenci - b.studenci,
  };
  if (sorters[sort]) list.sort(sorters[sort]);

  const pages = renderPager("uni", state.uniPage, list.length, (p) => { state.uniPage = p; renderUniversities(); });
  state.uniPage = Math.min(state.uniPage, pages);
  const slice = list.slice((state.uniPage - 1) * PAGE_SIZE, state.uniPage * PAGE_SIZE);

  const tbody = $("#uni-tbody");
  if (tbody) {
    setHTML(tbody, html`${slice.map((u) =>
      html`<tr><td class="strong">${u.nazwa}</td><td>${u.miasto}</td><td>${u.wojewodztwo}</td><td class="num">${fmt.format(u.studenci)}</td></tr>`)}`);
  }
  const emptyEl = $("#uni-empty");
  if (emptyEl) emptyEl.hidden = slice.length > 0;
}

function initMajors() {
  const r = state.records;
  fillDatalist($("#list-miasta"), unique(r.map((x) => x.miasto)));
  fillSelect($("#maj-woj"), unique(r.map((x) => x.wojewodztwo)), "Wszystkie");
  fillDatalist($("#list-uczelnie"), unique(r.map((x) => x.uczelnia)));
  fillSelect($("#maj-deg"), unique(r.map((x) => x.stopien)), "Wszystkie");

  const form = $("#major-form");
  if (form) {
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      state.majFilters = {
        q: ($("#input-kierunek")?.value || "").trim().toLowerCase(),
        city: $("#maj-city")?.value || "",
        woj: $("#maj-woj")?.value || "",
        uni: $("#maj-uni")?.value || "",
        deg: $("#maj-deg")?.value || "",
      };
      state.majPage = 1;
      renderMajors();
    });
  }

  const clearBtn = $("#maj-clear");
  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      if (form) form.reset();
      state.majFilters = { q: "", city: "", woj: "", uni: "", deg: "" };
      state.majPage = 1;
      renderMajors();
    });
  }

  const sortEl = $("#maj-sort");
  if (sortEl) {
    sortEl.addEventListener("change", () => { state.majPage = 1; renderMajors(); });
  }

  renderMajors();
}

function renderMajors() {
  const f = state.majFilters;
  const sort = $("#maj-sort")?.value || "students-desc";
  let list = state.records.filter(
    (r) =>
      (!f.q || r.kierunek.toLowerCase().includes(f.q)) &&
      (!f.city || r.miasto.toLocaleLowerCase("pl-PL").includes(f.city.toLocaleLowerCase("pl-PL"))) &&
      (!f.woj || r.wojewodztwo === f.woj) &&
      (!f.uni || r.uczelnia.toLocaleLowerCase("pl-PL").includes(f.uni.toLocaleLowerCase("pl-PL"))) &&
      (!f.deg || r.stopien === f.deg)
  );
  const sorters = {
    "students-desc": (a, b) => b.studenci - a.studenci,
    "students-asc": (a, b) => a.studenci - b.studenci,
    "name-asc": (a, b) => collator.compare(a.kierunek, b.kierunek),
    "city-asc": (a, b) => collator.compare(a.miasto, b.miasto),
  };
  if (sorters[sort]) list.sort(sorters[sort]);

  const countEl = $("#maj-count");
  if (countEl) countEl.textContent = state.loaded ? `${fmt.format(list.length)} pasujących rekordów` : "Brak wczytanych rekordów";

  const pages = renderPager("maj", state.majPage, list.length, (p) => { state.majPage = p; renderMajors(); });
  state.majPage = Math.min(state.majPage, pages);
  const slice = list.slice((state.majPage - 1) * PAGE_SIZE, state.majPage * PAGE_SIZE);

  const tbody = $("#maj-tbody");
  if (tbody) {
    setHTML(tbody, html`${slice.map((r) =>
      html`<tr><td>${r.miasto}</td><td>${r.uczelnia}</td><td class="strong">${r.kierunek}</td><td>${r.stopien}</td><td class="num">${fmt.format(r.studenci)}</td></tr>`)}`);
  }
  const emptyEl = $("#maj-empty");
  if (emptyEl) emptyEl.hidden = slice.length > 0;
}

function initMap() {
  $$("[data-map-tab]").forEach((btn) =>
    btn.addEventListener("click", () => {
      state.mapTab = btn.dataset.mapTab;
      state.selectedRegion = null;
      $$("[data-map-tab]").forEach((b) => b.setAttribute("aria-selected", String(b === btn)));
      const hintTitle = $("#region-hint-title");
      if (hintTitle) hintTitle.textContent = state.mapTab === "woj" ? "Wybierz województwo" : "Wybierz miasto";
      renderMap();
    })
  );
  renderMap();
}

function groupUniversities(key) {
  const groups = new Map();
  for (const u of state.universities) {
    const k = u[key] || "—";
    const g = groups.get(k) || { name: k, unis: [], students: 0 };
    g.unis.push(u);
    g.students += u.studenci;
    groups.set(k, g);
  }
  return [...groups.values()].sort((a, b) => b.students - a.students);
}

function renderMap() {
  const list = $("#region-list");
  if (!list) return;

  if (!state.loaded) {
    list.hidden = true;
    if ($("#map-placeholder")) $("#map-placeholder").hidden = false;
    return;
  }
  if ($("#map-placeholder")) $("#map-placeholder").hidden = true;
  list.hidden = false;

  const groups = groupUniversities(state.mapTab === "woj" ? "wojewodztwo" : "miasto");
  setHTML(list, html`${groups.map(
    (g) => html`<li><button type="button" aria-pressed="${String(state.selectedRegion === g.name)}" data-region="${g.name}">
        <strong>${g.name}</strong>
        <span>${g.unis.length} uczelni · ${fmt.format(g.students)} studentów</span>
      </button></li>`
  )}`);

  $$("button[data-region]", list).forEach((btn) =>
    btn.addEventListener("click", () => {
      state.selectedRegion = btn.dataset.region;
      renderMap();
      renderRegionDetail(groups.find((g) => g.name === state.selectedRegion));
    })
  );
}

function renderRegionDetail(group) {
  if (!group || !$("#region-detail")) return;
  const unis = [...group.unis].sort((a, b) => b.studenci - a.studenci);
  setHTML($("#region-detail"), html`
    <p class="eyebrow">${state.mapTab === "woj" ? "Województwo" : "Miasto"}</p>
    <h2>${group.name}</h2>
    <div class="detail-stats">
      <div><p>Uczelnie</p><p>${fmt.format(unis.length)}</p></div>
      <div><p>Studenci</p><p>${fmt.format(group.students)}</p></div>
    </div>
    <ul class="detail-list">
      ${unis.map((u) => html`<li><span>${u.nazwa}</span><strong>${fmt.format(u.studenci)}</strong></li>`)}
    </ul>`);
}

/* ---------- Walidacja danych spoza skryptu (BIOD-05) ----------
 * Wszystko, co przychodzi z localStorage albo z API, jest traktowane jako niezaufane:
 * sprawdzany jest typ każdego pola, dozwolone wartości i maksymalna długość. Wpis, który
 * nie pasuje do schematu, jest w całości odrzucany (a nie „naprawiany”). Do kodu trafia
 * nowy, zamrożony obiekt zawierający wyłącznie znane pola. */
const isPlainObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v) &&
  [Object.prototype, null].includes(Object.getPrototypeOf(v));

const OPINION_STATUSES = ["Student", "Absolwent"];
const MAX_OPINIONS = 500;
// Limity z zapasem względem serwera (500 znaków opinii liczonych w punktach kodowych
// może dać do 1000 jednostek UTF-16 w JS, np. przy emoji)
const OPINION_SCHEMA = {
  author: { max: 255 }, city: { max: 300 }, uni: { max: 300 }, major: { max: 300 },
  degree: { max: 100 }, opinion: { min: 1, max: 1000 }, created_at: { max: 40 },
};

function isValidString(v, { min = 1, max }) {
  return typeof v === "string" && v.trim().length >= min && v.length <= max;
}

// Zwraca bezpieczną kopię opinii albo null, gdy wpis nie spełnia schematu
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

/* ---------- Opinie (backend /api/opinions) ---------- */

// Ocena zawsze jako liczba całkowita 1–5, niezależnie od tego, co przyszło z sieci
const safeRating = (value) => Math.min(5, Math.max(1, Math.trunc(Number(value)) || 1));

const formatDate = (iso) => {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleDateString("pl-PL");
};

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
    : html`<p class="rank-meta">${o.author} · ${o.status} · ${formatDate(o.created_at)}</p>`;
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
    const res = await fetch("/api/opinions", { credentials: "same-origin", cache: "no-store", headers: { Accept: "application/json" } });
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

function renderRanking() {
  const list = $("#rank-list");
  if (!list) return;
  list.classList.toggle("rank-chart", state.rankTab !== "ratings");
  const emptyTitle = $("#rank-empty-title"), emptyText = $("#rank-empty-text");
  let markup = html``;

  if (state.rankTab === "majors") {
    if ($("#rank-eyebrow")) $("#rank-eyebrow").textContent = "Top 5";
    if ($("#rank-title")) $("#rank-title").textContent = "Kierunki według liczby absolwentów";
    markup = rankingMarkup(topMajors(5));
    if (emptyTitle) emptyTitle.textContent = "Brak danych do utworzenia rankingu";
    if (emptyText) emptyText.textContent = "Ranking zostanie obliczony automatycznie po dodaniu JSON-u.";
  } else if (state.rankTab === "unis") {
    if ($("#rank-eyebrow")) $("#rank-eyebrow").textContent = "Top 5";
    if ($("#rank-title")) $("#rank-title").textContent = "Uczelnie według liczby absolwentów";
    const top = [...state.universities].sort((a, b) => b.studenci - a.studenci).slice(0, 5)
      .map((u) => ({ name: u.nazwa, meta: [u.miasto, u.wojewodztwo].filter(Boolean).join(", "), value: u.studenci }));
    markup = rankingMarkup(top);
    if (emptyTitle) emptyTitle.textContent = "Brak danych do utworzenia rankingu";
    if (emptyText) emptyText.textContent = "Ranking zostanie obliczony automatycznie po dodaniu JSON-u.";
  } else {
    if ($("#rank-eyebrow")) $("#rank-eyebrow").textContent = "Społeczność";
    if ($("#rank-title")) $("#rank-title").textContent = "Opinie użytkowników";
    markup = html`${state.opinions.map((o) => opinionMarkup(o))}`;
    if (state.opinionsStatus === "offline") {
      if (emptyTitle) emptyTitle.textContent = "Opinie są niedostępne";
      if (emptyText) emptyText.textContent = "Uruchom backend (python backend/app.py) i otwórz stronę pod adresem http://localhost:8000.";
    } else if (state.opinionsStatus === "loading") {
      if (emptyTitle) emptyTitle.textContent = "Wczytywanie opinii…";
      if (emptyText) emptyText.textContent = "";
    } else {
      if (emptyTitle) emptyTitle.textContent = "Brak opinii";
      if (emptyText) emptyText.textContent = "Dodaj pierwszą opinię za pomocą formularza poniżej.";
    }
  }

  setHTML(list, markup);
  applyBarHeights(list);
  if ($("#rank-empty")) $("#rank-empty").hidden = !markup.isEmpty;
}

function initRatingForm() {
  const form = $("#rating-form");
  if (!form) return;
  const city = $("#r-city"), uni = $("#r-uni"), major = $("#r-major");
  const degree = $("#r-deg");
  const opinion = $("#r-opinion"), counter = $("#r-counter");
  form.addEventListener("input", (event) => {
    if (event.target.id) setError(event.target.id, "");
  });
  form.addEventListener("change", (event) => {
    const key = event.target.name === "status" ? "status" : event.target.id;
    if (key) setError(key, "");
  });
  const normaliseValue = (value) => value.trim().toLocaleLowerCase("pl-PL");
  const cityMatches = (record) => normaliseValue(record.miasto) === normaliseValue(city.value);

  fillDatalist($("#r-city-options"), unique(state.records.map((r) => r.miasto)));
  const refreshUnis = () => {
    const src = city.value ? state.records.filter(cityMatches) : state.records;
    fillSelect(uni, unique(src.map((r) => r.uczelnia)), "Wybierz uczelnię");
  };
  const refreshDegrees = () => {
    const src = state.records.filter((r) => (!city.value || cityMatches(r)) && r.uczelnia === uni.value && r.kierunek === major.value);
    fillSelect(degree, unique(src.map((r) => r.stopien).filter((value) => value !== "Brak danych")), "Wybierz stopień");
    degree.disabled = !major.value || src.length === 0;
  };
  const refreshMajors = () => {
    if (!uni.value) {
      major.replaceChildren(new Option("Najpierw wybierz uczelnię", ""));
      major.disabled = true;
      refreshDegrees();
      return;
    }
    major.disabled = false;
    const src = state.records.filter((r) => (!city.value || cityMatches(r)) && r.uczelnia === uni.value);
    fillSelect(major, unique(src.map((r) => r.kierunek)), "Wybierz kierunek");
    refreshDegrees();
  };
  refreshUnis();
  city.addEventListener("input", () => { refreshUnis(); refreshMajors(); });
  uni.addEventListener("change", refreshMajors);
  major.addEventListener("change", refreshDegrees);

  const stars = $$("#stars button");
  const paintStars = (n) => stars.forEach((s) => {
    const on = Number(s.dataset.v) <= n;
    s.classList.toggle("on", on);
    s.setAttribute("aria-checked", String(Number(s.dataset.v) === state.rating));
  });
  const starsValue = $("#stars-value");
  const updateStarsValue = (n) => {
    if (starsValue) starsValue.textContent = n ? `${n} ${n === 1 ? "gwiazdka" : "gwiazdki"} z 5` : "Nie wybrano oceny";
  };
  stars.forEach((s) => {
    s.addEventListener("click", () => { state.rating = Number(s.dataset.v); paintStars(state.rating); updateStarsValue(state.rating); setError("stars", ""); });
    s.addEventListener("mouseenter", () => { paintStars(Number(s.dataset.v)); updateStarsValue(Number(s.dataset.v)); });
  });
  if ($("#stars")) $("#stars").addEventListener("mouseleave", () => { paintStars(state.rating); updateStarsValue(state.rating); });

  if (opinion && counter) {
    opinion.addEventListener("input", () => { counter.textContent = `${opinion.value.length}/500`; });
  }

  // Pola odpowiedzi serwera -> identyfikatory pól formularza
  const SERVER_FIELDS = { city: "r-city", uni: "r-uni", major: "r-major", degree: "r-deg", rating: "stars", status: "status", opinion: "r-opinion", terms: "r-terms" };
  const submitBtn = form.querySelector('button[type="submit"]');

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if ($("#r-success")) $("#r-success").hidden = true;
    showMessage("r-message", "");
    const data = {
      city: city.value,
      uni: uni.value,
      major: major.value,
      degree: $("#r-deg")?.value || "",
      rating: state.rating,
      status: (form.querySelector('input[name="status"]:checked') || {}).value || "",
      opinion: opinion ? opinion.value.trim() : "",
      terms: Boolean($("#r-terms")?.checked),
    };

    const cityRecords = state.records.filter((r) => normaliseValue(r.miasto) === normaliseValue(data.city));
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
    const focusFirstError = (errs) => {
      const firstInvalid = Object.keys(errs).find((k) => errs[k]);
      if (!firstInvalid) return false;
      const el = firstInvalid === "status"
        ? form.querySelector('input[name="status"]')
        : firstInvalid === "stars"
          ? $("#stars button")
          : document.getElementById(firstInvalid);
      if (el) el.focus();
      return true;
    };
    Object.entries(errors).forEach(([k, msg]) => setError(k, msg));
    if (focusFirstError(errors)) return;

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
    if (res.status === 400 && body.errors) {
      const serverErrors = {};
      Object.entries(body.errors).forEach(([field, msg]) => { serverErrors[SERVER_FIELDS[field] || field] = String(msg); });
      Object.entries(serverErrors).forEach(([k, msg]) => setError(k, msg));
      showMessage("r-message", body.error || "Popraw błędy w formularzu.");
      focusFirstError(serverErrors);
      return;
    }
    if (!res.ok) {
      showMessage("r-message", body.error || "Nie udało się zapisać opinii. Spróbuj ponownie.");
      return;
    }

    form.reset();
    state.rating = 0;
    paintStars(0);
    updateStarsValue(0);
    if (counter) counter.textContent = "0/500";
    refreshUnis();
    refreshMajors();
    if ($("#r-success")) $("#r-success").hidden = false;
    loadOpinions();
  });
}

// Formularz opinii tylko dla zalogowanych; pozostali widzą zaproszenie do logowania
function renderRatingGate() {
  const form = $("#rating-form");
  if (!form) return;
  const s = authState.status;
  form.hidden = s !== "in";
  if ($("#rating-gate")) $("#rating-gate").hidden = s !== "out";
  if ($("#rating-offline")) $("#rating-offline").hidden = s !== "offline";
  if (s === "in" && $("#rating-author-name")) $("#rating-author-name").textContent = authState.user?.username || "";
}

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

const ROUTES = ["start", "mapa", "kierunki", "ranking", "o-projekcie"];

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

function closeNav() {
  const nav = $("#main-nav");
  if (nav) nav.classList.remove("open");
  const toggle = $(".nav-toggle");
  if (toggle) toggle.setAttribute("aria-expanded", "false");
}

function initNav() {
  const toggle = $(".nav-toggle");
  if (toggle) {
    toggle.addEventListener("click", () => {
      const open = $("#main-nav").classList.toggle("open");
      toggle.setAttribute("aria-expanded", String(open));
    });
  }
  window.addEventListener("hashchange", route);
  route();
}

const A11Y_KEY = "kns_a11y_v1";
const TEXT_SIZES = ["small", "normal", "large"];

function readA11yPrefs() {
  try {
    // BIOD-05: zapis w localStorage może być dowolny (ręcznie zmieniony, uszkodzony, za duży)
    const raw = localStorage.getItem(A11Y_KEY);
    const saved = raw && raw.length <= 200 ? JSON.parse(raw) : null;
    if (!isPlainObject(saved)) return { size: "normal", contrast: false };
    return { size: TEXT_SIZES.includes(saved.size) ? saved.size : "normal", contrast: saved.contrast === true };
  } catch {
    return { size: "normal", contrast: false };
  }
}

function applyA11yPrefs(prefs) {
  const root = document.documentElement;
  if (prefs.size === "normal") root.removeAttribute("data-text-size");
  else root.setAttribute("data-text-size", prefs.size);
  root.classList.toggle("high-contrast", prefs.contrast);
  if (document.body) document.body.classList.toggle("high-contrast", prefs.contrast);
  const mapSvg = document.querySelector("#poland-map")?.contentDocument?.querySelector("svg");
  if (mapSvg) mapSvg.classList.toggle("high-contrast", prefs.contrast);

  $$(".text-size button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.size === prefs.size)));
  const contrastToggle = $("#contrast-toggle");
  if (contrastToggle) contrastToggle.setAttribute("aria-pressed", String(prefs.contrast));
  const theme = document.querySelector('meta[name="theme-color"]');
  if (theme) theme.content = prefs.contrast ? "#242424" : "#2563eb";

  try { localStorage.setItem(A11Y_KEY, JSON.stringify(prefs)); } catch {}
}

function initA11y() {
  const prefs = readA11yPrefs();
  applyA11yPrefs(prefs);

  $$(".text-size button").forEach((b) =>
    b.addEventListener("click", () => {
      prefs.size = b.dataset.size;
      applyA11yPrefs(prefs);
    })
  );
  const contrastToggle = $("#contrast-toggle");
  if (contrastToggle) {
    contrastToggle.addEventListener("click", () => {
      prefs.contrast = !prefs.contrast;
      applyA11yPrefs(prefs);
    });
  }
}

function normalizeRegionName(name) {
  if (!name) return '';
  return String(name).trim().toLocaleLowerCase('pl-PL')
    .normalize('NFD').replace(/[\u0300-\u036f]/g, '')
    .replace(/ł/g, 'l')
    .replace(/^wojewodztwo\s+/, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '');
}

function capitalizeFirst(string) {
  if (!string) return '';
  return string.charAt(0).toUpperCase() + string.slice(1);
}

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
  const mapObject = document.getElementById('poland-map');
  const mapWrapper = document.getElementById('map-wrapper');
  const tooltip = document.getElementById('map-tooltip');
  const regionDetail = document.getElementById('region-detail');
  if (!mapObject) return;

  const mappedData = new Map();
  state.records.forEach((row) => {
    const rawWoj = row.wojewodztwo.trim();
    const uni = row.uczelnia.trim();
    if (!rawWoj || !uni) return;

    const key = normalizeRegionName(rawWoj);
    if (!mappedData.has(key)) mappedData.set(key, { prettyName: capitalizeFirst(rawWoj), cities: {} });
    const cities = mappedData.get(key).cities;
    const city = row.miasto.trim() || 'Inne miasta';
    if (!cities[city]) cities[city] = new Set();
    cities[city].add(uni);
  });

  const attachMapEvents = () => {
    const polandSvg = mapObject.contentDocument?.querySelector('svg');
    if (!polandSvg) return;
    polandSvg.classList.toggle('high-contrast', document.documentElement.classList.contains('high-contrast'));

    polandSvg.querySelectorAll('path.region').forEach((region) => {
      const regionId = region.getAttribute('data-region') || region.id;
      const normalizedId = normalizeRegionName(regionId);
      const wojInfo = mappedData.get(normalizedId);

      const showTooltip = (event) => {
        if (!tooltip || !mapWrapper) return;
        const title = wojInfo?.prettyName || capitalizeFirst(regionId);
        const entries = wojInfo
          ? Object.entries(wojInfo.cities).flatMap(([city, universities]) =>
              [...universities].map((university) => html`<li><strong>${city}:</strong> ${university}</li>`)
            )
          : [];
        setHTML(tooltip, html`<h4>Województwo ${title}</h4>${entries.length
          ? html`<ul>${entries}</ul>`
          : html`<p>Brak uczelni w danych dla tego województwa.</p>`}`);
        tooltip.style.display = 'block';

        const rect = mapWrapper.getBoundingClientRect();
        const x = event?.clientX ? event.clientX - rect.left + 12 : 8;
        const y = event?.clientY ? event.clientY - rect.top + 12 : 8;
        tooltip.style.left = `${Math.max(8, Math.min(x, rect.width - tooltip.offsetWidth - 8))}px`;
        tooltip.style.top = `${Math.max(8, Math.min(y, rect.height - tooltip.offsetHeight - 8))}px`;
      };

      region.addEventListener('mouseenter', showTooltip);
      region.addEventListener('mousemove', (event) => {
        if (tooltip?.style.display === 'block') showTooltip(event);
      });
      region.addEventListener('mouseleave', () => {
        if (tooltip) tooltip.style.display = 'none';
      });
      region.addEventListener('focus', showTooltip);
      region.addEventListener('blur', () => {
        if (tooltip) tooltip.style.display = 'none';
      });

      const selectRegion = () => renderRegionSidePanel(regionDetail, wojInfo?.prettyName || regionId, wojInfo);
      region.addEventListener('click', selectRegion);
      region.addEventListener('keydown', (event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          selectRegion();
        }
      });
    });
  };

  if (mapObject.contentDocument?.querySelector('svg')) attachMapEvents();
  else mapObject.addEventListener('load', attachMapEvents, { once: true });
}

/* ---------- Logowanie (Keycloak przez backend – wzorzec BFF) ----------
 * Logowanie i rejestracja odbywają się w Keycloaku (OpenID Connect, Authorization Code + PKCE).
 * Przeglądarka nie widzi haseł ani tokenów – backend trzyma sesję i ustawia ciasteczko HttpOnly.
 * Ten skrypt pyta tylko /api/me, kto jest zalogowany.
 */
// Dawne dane z localStorage: konta z hasłami jawnym tekstem i niepodpisane, lokalne oceny
const LEGACY_STORAGE_KEYS = ["kns_users_v1", "kns_session_v1", "kns_ratings_v1"];
const AUTH_NOTICES = {
  wylogowano: { text: "Wylogowano.", success: true },
  "konto-usuniete": { text: "Konto zostało usunięte razem ze wszystkimi Twoimi opiniami.", success: true },
  blad: { text: "Logowanie nie powiodło się. Spróbuj ponownie.", success: false },
};
// Komunikaty strony konta po powrocie z formularza Keycloak (?akcja=...) – stała lista, parametr nie jest wyświetlany
const ACCOUNT_NOTICES = {
  "haslo-ok": { text: "Hasło zostało zmienione.", success: true },
  "dane-ok": { text: "Dane konta zostały zaktualizowane.", success: true },
  anulowano: { text: "Anulowano – nic nie zostało zmienione.", success: true },
  blad: { text: "Nie udało się wykonać operacji. Spróbuj ponownie.", success: false },
};
let authState = { status: "unknown", user: null };

async function fetchAuthState() {
  try {
    const res = await fetch("/api/me", { credentials: "same-origin", cache: "no-store", headers: { Accept: "application/json" } });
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

// "Imię Nazwisko (nazwa)" albo to, co jest dostępne
function userLabel(user) {
  if (!user) return "";
  const fullName = [user.firstName, user.lastName].filter(Boolean).join(" ");
  if (fullName && user.username) return `${fullName} (${user.username})`;
  return fullName || user.username || user.email || "";
}

// Przycisk w nagłówku: „Zaloguj się” albo „Moje konto”
function updateAuthHeader() {
  const loggedIn = authState.status === "in";
  const onAccountPage = Boolean($("#page-konto")), onLoginPage = Boolean($("#page-logowanie"));
  $$("[data-auth-link]").forEach((link) => {
    const label = $(".auth-link-label", link);
    if (label) label.textContent = loggedIn ? "Moje konto" : "Zaloguj się";
    link.href = loggedIn ? "moje-konto.html" : "logowanie.html";
    link.title = loggedIn ? `Zalogowano jako ${userLabel(authState.user)}` : "Zaloguj się";
    if ((loggedIn && onAccountPage) || (!loggedIn && onLoginPage)) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
}

function renderAuthPage() {
  if (!$("#page-logowanie")) return;
  const s = authState.status;
  if ($("#auth-loading")) $("#auth-loading").hidden = true;
  if ($("#auth-guest")) $("#auth-guest").hidden = s !== "out";
  if ($("#auth-logged")) $("#auth-logged").hidden = s !== "in";
  if ($("#auth-offline")) $("#auth-offline").hidden = s !== "offline";
  if (s === "in") location.replace("moje-konto.html");
}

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

/* ---------- Strona „Moje konto” ---------- */

function initials(user) {
  const a = (user.firstName || user.username || "?").trim().charAt(0);
  const b = (user.lastName || "").trim().charAt(0);
  return (a + b).toLocaleUpperCase("pl-PL");
}

function renderAccountProfile() {
  const u = authState.user || {};
  const fullName = [u.firstName, u.lastName].filter(Boolean).join(" ");
  $("#account-avatar").textContent = initials(u);
  $("#account-name").textContent = fullName || u.username || "";
  $("#account-username").textContent = u.username ? `@${u.username}` : "";
  $("#account-first").textContent = u.firstName || "—";
  $("#account-last").textContent = u.lastName || "—";
  $("#account-login").textContent = u.username || "—";
  $("#account-email").textContent = u.email || "—";
}

function opinionCountLabel(n) {
  if (n === 1) return "1 opinia";
  const last = n % 10, lastTwo = n % 100;
  return `${n} ${last >= 2 && last <= 4 && (lastTwo < 12 || lastTwo > 14) ? "opinie" : "opinii"}`;
}

async function loadMyOpinions() {
  const list = $("#my-opinions");
  if (!list) return;
  let opinions = [];
  try {
    const res = await fetch("/api/my/opinions", { credentials: "same-origin", cache: "no-store", headers: { Accept: "application/json" } });
    if (res.status === 401) { location.reload(); return; }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    opinions = parseOpinionList(await res.json(), { mine: true });
  } catch {
    showMessage("account-message", "Nie udało się wczytać opinii. Odśwież stronę.");
    return;
  }
  setHTML(list, html`${opinions.map((o) => opinionMarkup(o, { mine: true }))}`);
  $("#my-opinions-empty").hidden = opinions.length > 0;
  $("#my-opinions-count").textContent = opinions.length ? opinionCountLabel(opinions.length) : "";
}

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
  $("#account-loading").hidden = true;
  $("#account-guest").hidden = s !== "out";
  $("#account-offline").hidden = s !== "offline";
  $("#account-view").hidden = s !== "in";
  if (s !== "in") return;
  renderAccountProfile();
  loadMyOpinions();
}

async function initAuth() {
  LEGACY_STORAGE_KEYS.forEach((key) => { try { localStorage.removeItem(key); } catch {} });
  showNoticeFromUrl("auth-message", AUTH_NOTICES);
  showNoticeFromUrl("account-message", ACCOUNT_NOTICES, "akcja");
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

// Inicjalizacja DALEJ po pobraniu danych
initA11y();

document.addEventListener("DOMContentLoaded", async () => {
  initNav();
  initAuth(); // asynchronicznie, równolegle z wczytywaniem danych
  await loadData();
  renderAlerts();
  renderStats();
  initUniversities();
  initMajors();
  initMap();
  initRanking();
  if ($("#rank-list")) loadOpinions();
  initRatingForm();
  initMapModule();
});