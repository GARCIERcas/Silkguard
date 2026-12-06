import { play } from "../vendor/ascii-magic/runtime/player.js";
import * as caravan from "../vendor/ascii-magic/pieces/camel-caravan-dusk.js";
import { segmented, scanner, statCard, toggleList, checklist, powerButton } from "./components.js";

/* ---------- storage: chrome.storage in the extension, localStorage when opened as a page ---------- */
const hasChrome = typeof chrome !== "undefined" && chrome.storage && chrome.storage.local;
const store = {
  async get(defaults) {
    if (hasChrome) return chrome.storage.local.get(defaults);
    try { return { ...defaults, ...JSON.parse(localStorage.getItem("caravan-av") || "{}") }; } catch { return { ...defaults }; }
  },
  async set(patch) {
    if (hasChrome) return chrome.storage.local.set(patch);
    const cur = await store.get({});
    localStorage.setItem("caravan-av", JSON.stringify({ ...cur, ...patch }));
  },
};

const SHIELDS = [
  { key: "ads", name: "Блокировка рекламы", desc: "Баннеры и рекламные скрипты" },
  { key: "web", name: "Веб-защита", desc: "Блокирует опасные сайты" },
  { key: "downloads", name: "Загрузки", desc: "Проверяет скачанные файлы" },
  { key: "phishing", name: "Антифишинг", desc: "Распознаёт поддельные страницы" },
  { key: "tracking", name: "Трекеры", desc: "Скрывает вас от счётчиков" },
];
const TASKS = [
  { key: "update", name: "Обновить базы сигнатур" },
  { key: "twofa", name: "Включить двухфакторный вход" },
  { key: "passwords", name: "Сменить повторяющиеся пароли" },
  { key: "extensions", name: "Удалить лишние расширения" },
];
const DEFAULTS = {
  theme: "dark",
  enabled: true,
  shields: { ads: true, web: true, downloads: true, phishing: true, tracking: true },
  tasks: { update: true },
  lastScan: 0,
  sigUpdated: 0,
  sigBuild: 0,
};

const plural = (n, one, few, many) => {
  const a = n % 10, b = n % 100;
  return a === 1 && b !== 11 ? one : a >= 2 && a <= 4 && (b < 12 || b > 14) ? few : many;
};
const fmtInt = (v) => Math.round(v).toLocaleString("ru-RU");
const fmtWhen = (ts) => {
  const d = new Date(ts), now = new Date();
  const time = d.toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" });
  return d.toDateString() === now.toDateString()
    ? `сегодня, ${time}`
    : `${d.toLocaleDateString("ru-RU", { day: "numeric", month: "long" })}, ${time}`;
};
const fmtScan = (ts) => (ts ? `Последняя проверка: ${fmtWhen(ts)}` : "Проверка ещё не проводилась");
const fmtSigs = (ts, build) => {
  if (!ts) return "Базы не обновлялись ·";
  const d = new Date(ts), p = (n) => String(n).padStart(2, "0");
  return `Базы ${d.getFullYear()}.${p(d.getMonth() + 1)}.${p(d.getDate())}.${build} ·`;
};

const $ = (id) => document.getElementById(id);

/* ad blocking: the "ads" ruleset in rules/ads.json runs only while protection is on */
async function applyAdBlock(on) {
  if (!hasChrome || !chrome.declarativeNetRequest) return;
  try {
    await chrome.declarativeNetRequest.updateEnabledRulesets(on ? { enableRulesetIds: ["ads"] } : { disableRulesetIds: ["ads"] });
  } catch (e) {
    console.error("Не удалось переключить блокировку рекламы", e);
  }
}

async function main() {
  const state = await store.get(DEFAULTS);
  state.shields = { ...DEFAULTS.shields, ...state.shields };
  state.tasks = { ...state.tasks };

  /* theme: the hero art always stays on its dusk sky; everything else follows */
  const html = document.documentElement, themeBtn = $("theme");
  const applyTheme = (t) => {
    html.dataset.theme = t;
    const light = t === "light";
    themeBtn.setAttribute("aria-pressed", light);
    themeBtn.setAttribute("aria-label", light ? "Тёмная тема" : "Светлая тема");
    themeBtn.title = themeBtn.getAttribute("aria-label");
  };
  applyTheme(state.theme);
  themeBtn.addEventListener("click", () => {
    state.theme = state.theme === "light" ? "dark" : "light";
    applyTheme(state.theme);
    store.set({ theme: state.theme });
  });

  /* hero: Camel Caravan Dusk, sized so its 192 square cells fill the stage width */
  const art = $("art");
  const fit = () => {
    const w = art.parentElement.clientWidth;
    art.style.fontSize = w / caravan.meta.cols / 0.602 + "px"; // 0.602 = CELL_W in the ASCII Magic runtime
  };
  fit();
  play(art, caravan);

  /* status badge */
  const status = $("status"), statusText = $("status-text");
  const shieldsOn = () => SHIELDS.filter((s) => state.shields[s.key]).length;
  const updateStatus = () => {
    const all = shieldsOn() === SHIELDS.length;
    status.classList.toggle("off", !state.enabled);
    status.classList.toggle("warn", state.enabled && !all);
    statusText.textContent = !state.enabled ? "Защита выключена" : all ? "Защита активна" : "Защита ослаблена";
  };
  // While protection is off, the scan and every shield are locked.
  const applyPower = () => {
    document.body.classList.toggle("off", !state.enabled);
    document.querySelectorAll("#shields .ts-sw, #scan .ls, #sig-btn").forEach((b) => (b.disabled = !state.enabled));
    updateStatus();
    applyAdBlock(state.enabled && state.shields.ads);
  };
  $("last-scan").textContent = fmtScan(state.lastScan);

  /* sections */
  const views = [0, 1, 2].map((i) => $("view-" + i));
  let tasksDone = () => TASKS.filter((t) => state.tasks[t.key]).length;
  const nav = segmented($("nav"), {
    tabs: ["Обзор", "Щиты", "Советы"],
    caption: (i) => {
      if (i === 0) return `<b>3 ${plural(3, "угроза", "угрозы", "угроз")}</b> заблокировано сегодня`;
      if (i === 1) return state.enabled ? `<b>${shieldsOn()} из ${SHIELDS.length}</b> щитов включено` : `Защита <b>выключена</b>`;
      return `<b>${tasksDone()} из ${TASKS.length}</b> советов выполнено`;
    },
    onChange: (i) => views.forEach((v, n) => (v.hidden = n !== i)),
  });
  nav.select(0);

  /* overview: scan + stats */
  scanner($("scan"), {
    steps: ["Файлы", "Память", "Сеть", "Готово"],
    idleLabel: "Проверить",
    doneLabel: "Чисто",
    onDone: () => {
      state.lastScan = Date.now();
      $("last-scan").textContent = fmtScan(state.lastScan);
      store.set({ lastScan: state.lastScan });
    },
  });
  /* signature update: Loading to success. There is no real signature server yet,
     so this only records the time and bumps the build number. */
  $("sig-info").textContent = fmtSigs(state.sigUpdated, state.sigBuild);
  const sigBtn = $("sig-btn"), sigLabel = sigBtn.querySelector("span");
  sigBtn.addEventListener("click", () => {
    if (sigBtn.getAttribute("aria-busy")) return;
    sigBtn.setAttribute("aria-busy", "true");
    sigLabel.textContent = "Обновление…";
    $("sig-live").textContent = "Обновление баз сигнатур";
    setTimeout(() => {
      const now = Date.now();
      const sameDay = state.sigUpdated && new Date(state.sigUpdated).toDateString() === new Date(now).toDateString();
      state.sigBuild = sameDay ? state.sigBuild + 1 : 1;
      state.sigUpdated = now;
      $("sig-info").textContent = fmtSigs(now, state.sigBuild);
      store.set({ sigUpdated: now, sigBuild: state.sigBuild });
      sigBtn.removeAttribute("aria-busy");
      sigLabel.textContent = "Обновить";
      $("sig-live").textContent = "Базы сигнатур обновлены";
    }, 1800);
  });

  statCard($("stats"), {
    label: "Заблокировано угроз",
    format: fmtInt,
    ranges: [
      { name: "Неделя", v: 37, d: 8.2, pts: [0.3, 0.42, 0.36, 0.5, 0.46, 0.58, 0.52, 0.64, 0.6, 0.7, 0.66, 0.78] },
      { name: "Месяц", v: 164, d: 12.4, pts: [0.22, 0.28, 0.4, 0.34, 0.48, 0.44, 0.6, 0.56, 0.66, 0.74, 0.7, 0.86] },
      { name: "Год", v: 1982, d: 31.9, pts: [0.1, 0.16, 0.14, 0.26, 0.34, 0.3, 0.46, 0.52, 0.58, 0.7, 0.8, 0.94] },
    ],
  });

  /* shields */
  toggleList($("shields"), {
    items: SHIELDS,
    state: state.shields,
    onChange: (key, on) => {
      state.shields[key] = on;
      store.set({ shields: state.shields });
      if (key === "ads") applyAdBlock(state.enabled && on);
      updateStatus();
      nav.refresh();
    },
  });

  /* master power switch */
  powerButton($("power"), {
    on: state.enabled,
    onChange: (on) => {
      state.enabled = on;
      store.set({ enabled: on });
      applyPower();
      nav.refresh();
    },
  });
  applyPower();

  /* recommendations */
  checklist($("tasks"), {
    title: "Сегодня",
    items: TASKS,
    state: state.tasks,
    onChange: (key, on) => {
      state.tasks[key] = on;
      store.set({ tasks: state.tasks });
      nav.refresh();
    },
  });
}

main();
