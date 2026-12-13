import { reasons } from "./reasons.js";
import { showSiteLog } from "./site-log.js";
import { play } from "../vendor/ascii-magic/runtime/player.js";
import * as caravan from "../vendor/ascii-magic/pieces/camel-caravan-dusk.js";
import { segmented, scanner, toggleList, powerButton } from "./components.js";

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
  { key: "ads", name: "Блокировка рекламы", desc: "Баннеры и рекламные скрипты",
    icon: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM6 6l12 12" },
  { key: "web", name: "Веб-защита", desc: "Опасные сайты и скрипты",
    icon: "M12 2 4 5v6q0 7 8 11 8-4 8-11V5ZM8.5 11.5l2.5 2.5 5-5" },
  { key: "downloads", name: "Загрузки", desc: "Адреса, типы и имена файлов",
    icon: "M12 3v12m-5-5 5 5 5-5M4 16v3q0 2 2 2h12q2 0 2-2v-3" },
  { key: "phishing", name: "Антифишинг", desc: "Сайты-двойники и защита форм",
    icon: "M7 10V7a5 5 0 0 1 10 0v3M4 12q0-2 2-2h12q2 0 2 2v7q0 2-2 2H6q-2 0-2-2ZM12 14v3" },
  { key: "tracking", name: "Защита от трекеров", desc: "Счётчики и скрипты слежения",
    icon: "M3 3l18 18M9 5.5Q17 4 22 12q-1 2-3 4M6 6.5Q3 9 2 12q6 10 16 6M10 10a3 3 0 0 0 4 4" },
];
const names = { web: "URLhaus", phishing: "Phishing Army", tif: "HaGeZi",
  ads: "EasyList", tracking: "EasyPrivacy", regional: "RU AdList" };
const DEFAULTS = {
  enabled: true,
  shields: { ads: true, web: true, downloads: true, phishing: true, tracking: true },
  feedSizes: {}, scanner: false,
  failed: [],
  ruleError: false,
  scanResult: null,
  lastScan: 0,
  sigUpdated: 0,
  sigBuild: 0,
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
const $ = (id) => document.getElementById(id);

async function request(type) {
  const response = await chrome.runtime.sendMessage({ type });
  if (!response || response.error) throw new Error(type);
  return response.data;
}

function scanText(result) {
  const risks = (result.site?.risks?.length || 0) + result.downloads + result.pages;
  if (risks) return { label: "Есть риски", warning: true };
  if (result.site?.unavailable) return { label: "Нет доступа", warning: true };
  if (result.incomplete || result.site?.limited) return { label: "Неполная", warning: true };
  return { label: result.repaired ? "Исправлено" : "Проверено" };
}

function addRow(parent, tag, text) {
  const element = document.createElement(tag);
  element.textContent = text;
  parent.append(element);
  return element;
}

async function main() {
  const state = await store.get(DEFAULTS);
  state.shields = { ...DEFAULTS.shields, ...state.shields };
  const [active] = hasChrome ? await chrome.tabs.query({ active: true, lastFocusedWindow: true }) : [];
  $("setup").hidden = !hasChrome;
  if (hasChrome) {
    const options = chrome.runtime.id + " --amsi --quarantine";
    if (!chrome.runtime.getManifest().permissions.includes("declarativeNetRequestFeedback")) {
      $("build-command").previousElementSibling.hidden = $("build-command").hidden = true;
    }
    $("command").textContent = ".\\silkguard-scanner.exe " + options;
    $("build-command").textContent = "cargo run --release --locked --manifest-path native/Cargo.toml -- " + options;
  }
  const siteName = $("site-name");
  function showHost(host) {
    // On long names keep the domain suffix visible. The title contains the full host.
    siteName.dir = host ? "rtl" : "auto";
    siteName.title = host || (hasChrome ? "Откройте веб-сайт для проверки" : "Предпросмотр расширения");
    siteName.replaceChildren();
    addRow(siteName, "bdi", siteName.title).dir = "ltr";
  }
  showHost(/^https?:/.test(active?.url) ? new URL(active.url).hostname : "");
  const outcomes = {
    scanning: "Файл уже скачан. Идёт проверка, пока не открывайте его.",
    clean: "Проверка завершена. Антивирус угроз не обнаружил.",
    infected: "Обнаружена угроза. Не открывайте файл.",
    quarantined: "Файл перемещён в карантин.",
    rejected: "Файл не проверен. Проверьте папку и размер файла.",
    error: "Не удалось проверить файл. Проверьте его антивирусом.",
  };
  let check, expiry;
  function showDownload() {
    const enabled = state.enabled && state.shields.downloads;
    $("setup").querySelector("summary").textContent = state.scanner ? "Настройки локального модуля" : "Как подключить антивирус Windows";
    $("native-status").hidden = state.scanner;
    $("file-mode").textContent = !enabled ? "Проверка загрузок выключена." : !state.scanner ?
      "Проверяем адрес, имя и тип файла. Проверка содержимого выключена." :
      "Антивирус проверяет новые файлы до 64 МиБ после скачивания. Chrome позволяет открыть файл до результата.";
    const el = $("file-result");
    clearTimeout(expiry);
    el.hidden = !check || !hasChrome || !!active?.incognito;
    if (el.hidden) return;
    const wait = check.at + 120000 - Date.now();
    const status = check.status === "scanning" && wait <= 0 ? "error" : check.status;
    if (status === "scanning") expiry = setTimeout(showDownload, wait);
    el.dataset.status = status;
    const record = check;
    const message = " · " + fmtWhen(check.at) + " · " + outcomes[status];
    el.textContent = "Загрузка №" + check.id + message;
    chrome.downloads.search({ id: record.id }).then(([item]) => {
      if (record !== check || !item?.filename || item.incognito || el.dataset.status !== status) return;
      const name = item.filename.split(/[\\/]/).pop().replace(/\p{Cf}/gu, "");
      el.textContent = "";
      addRow(el, "bdi", name);
      el.append(message);
    }).catch(() => {});
  }
  if (hasChrome) {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === "session" && changes.downloadCheck) check = changes.downloadCheck.newValue;
      else if (area === "local" && changes.scanner) state.scanner = changes.scanner.newValue;
      else return;
      showDownload();
    });
    check = (await chrome.storage.session.get("downloadCheck")).downloadCheck;
  }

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
  const total = Object.keys(names).length;
  function feedWarning() {
    if (!hasChrome) return "";
    if (state.ruleError) return "Не удалось применить правила защиты";
    if (state.failed.length) return "Не удалось обновить " + state.failed.length + " из " + total + " баз";
    if (!state.sigUpdated) return "Базы ещё не обновлялись";
    if (Date.now() - state.sigUpdated >= 86400000) return "Базы устарели. Нажмите «Обновить»";
    return "";
  }
  const updateStatus = () => {
    showDownload();
    const all = shieldsOn() === SHIELDS.length && !feedWarning();
    status.classList.toggle("off", !state.enabled);
    status.classList.toggle("warn", state.enabled && !all);
    statusText.textContent = !state.enabled ? "Защита выключена" : all ? "Защита активна" : "Защита ослаблена";
    nav.refresh();
  };
  // While protection is off, the scan and every shield are locked.
  const applyPower = () => {
    document.body.classList.toggle("off", !state.enabled);
    document.querySelectorAll("#shields .ts-sw").forEach(b => b.disabled = !state.enabled);
    $("scan").querySelector("button").disabled = $("sig-btn").disabled = !state.enabled || !hasChrome;
    updateStatus();
  };
  function showScan() {
    const result = state.scanResult;
    $("last-scan").textContent = fmtScan(result?.lastScan || state.lastScan);
    if (!result?.site) return;
    const site = result.site, panel = $("report");
    const details = panel.querySelector("details") || document.createElement("details");
    panel.replaceChildren();
    panel.hidden = false;
    if (site.host) showHost(site.host);
    const issues = site.risks || [];
    const partial = site.limited || result.incomplete;
    const risks = issues.length + result.downloads + result.pages;
    const title = risks ? "Найдены признаки риска" : site.unavailable ? "Код страницы недоступен" :
      partial ? "Проверка выполнена частично" : "В проверенной части угроз не найдено";
    addRow(panel, "strong", title).classList.toggle("warning", !!(risks || site.unavailable || partial));
    for (const key of issues) addRow(panel, "p", reasons[key] || "Подозрительная активность").className = "finding";
    if (risks && site.unavailable) addRow(panel, "p", "Код страницы недоступен");
    const counts = "Риски в загрузках " + result.downloads + " · Во вкладках " + result.pages;
    if (result.downloads || result.pages) addRow(panel, "p", counts);
    details.replaceChildren();
    panel.append(details);
    addRow(details, "summary", "Подробности проверки");
    addRow(details, "p", "Ручная проверка учитывает адреса, имена и прошлые результаты. Содержимое файлов повторно не проверяется.");
    if (!result.downloads && !result.pages) addRow(details, "p", counts);
    if (!site.unavailable) {
      addRow(details, "p", "Документов " + site.documents + " · Скриптов " + site.scripts +
        " · Форм " + site.forms).className = "coverage";
      if (site.external) addRow(details, "p", "Внешний код из кэша " + site.cached + " из " + site.external +
        (site.cached < site.external ? " · Остальные по адресу" : ""));
      addRow(details, "p", "Встроенных скриптов " + site.inline + " · Обработчиков " + site.handlers);
      addRow(details, "p", "Фреймов " + site.frames + " · Открытых Shadow DOM " + site.shadowRoots);
      addRow(details, "p", site.rust ? "Rust · Проверено байт кода " + fmtInt(site.bytes) :
        site.limited ? "Глубокая проверка кода недоступна." : "Доступного кода для анализа нет.");
    }
    if (site.limited) addRow(details, "p", "Часть документов или кода недоступна для анализа.");
    if (result.incomplete) addRow(details, "p", "Проверьте базы, разрешения и состояние локального модуля.");
    if (result.repaired) addRow(details, "p", "Правила восстановлены. Перезагрузите страницы.");
  }
  showScan();
  const views = [0, 1, 2].map(i => $("view-" + i));
  const nav = segmented($("nav"), {
    tabs: ["Обзор", "Блокировки", "Щиты"],
    captionElement: $("caption"),
    caption: i => {
      if (!state.enabled) return "Для включения нажмите кнопку питания";
      if (i === 1) return "Блокировки текущей страницы";
      const count = shieldsOn();
      if ((i === 0 || count === SHIELDS.length) && feedWarning()) return feedWarning();
      return (count === 1 ? "Включён " : "Включено ") + count + " из " + SHIELDS.length + " щитов";
    },
    onChange: i => {
      views.forEach((v, n) => (v.hidden = n !== i));
      $("views").scrollTop = 0;
    },
  });
  nav.select(0);
  if (hasChrome) showSiteLog(active, () => nav.select(1, true)).catch(console.error);
  else $("site-empty").textContent = "Блокировки сайта видны в установленном расширении.";

  scanner($("scan"), {
    steps: ["Код", "Загрузки", "Правила", "Готово"],
    runScan: (async (setStep) => {
      if (!hasChrome) return { label: "Демо", warning: true };
      // Keep the previous result in place until the new report is ready.
      $("report").setAttribute("aria-busy", "true");
      const progress = message => {
        if (message.type === "progress") setStep(message.step);
      };
      chrome.runtime.onMessage.addListener(progress);
      try {
        state.scanResult = await request("scan");
        setStep(3);
        showScan();
        return scanText(state.scanResult);
      } catch (error) {
        setStep(-1);
        $("report").replaceChildren();
        $("report").hidden = false;
        addRow($("report"), "strong", "Не удалось завершить проверку").className = "warning";
        addRow($("report"), "p", "Убедитесь, что защита включена, и повторите проверку.");
        throw error;
      } finally {
        $("report").removeAttribute("aria-busy");
        chrome.runtime.onMessage.removeListener(progress);
      }
    }),
    idleLabel: "Глубокая проверка",
    doneLabel: "Проверено",
    onDone() {},
  });
  function showSignatures() {
    const count = Object.keys(state.feedSizes).length;
    $("sig-info").textContent = !hasChrome ? "Только в расширении" :
      (state.failed.length ? "Сбой обновления" : count + " из " + total) +
      (state.sigUpdated ? " · " + fmtWhen(state.sigUpdated) : "");
    $("sig-info").classList.toggle("warning", !!feedWarning());
    $("feeds").replaceChildren();
    for (const [key, name] of Object.entries(names)) {
      const row = addRow($("feeds"), "li", name);
      const size = state.feedSizes[key];
      row.classList.toggle("warning", state.failed.includes(key));
      addRow(row, "span", (state.failed.includes(key) ? "Сбой · " : "") + (size ? fmtInt(size) : "Нет данных"));
    }
    $("build").textContent = "Источники баз" +
      (state.sigBuild ? " · Сборка " + state.sigBuild : "");
    updateStatus();
  }
  showSignatures();
  const sigBtn = $("sig-btn"), sigLabel = sigBtn.querySelector("span");
  sigBtn.addEventListener("click", async () => {
    if (sigBtn.getAttribute("aria-busy")) return;
    sigBtn.setAttribute("aria-busy", "true");
    sigLabel.textContent = "Обновляем";
    $("sig-live").textContent = "";
    try {
      const meta = await request("update");
      Object.assign(state, meta);
      showSignatures();
      $("sig-live").textContent = meta.failed.length ? "Обновление частичное" :
        meta.changed.length ? "Обновлено источников " + meta.changed.length : "Базы актуальны, изменений нет";
    } catch {
      $("sig-live").textContent = "Не удалось обновить базы. Проверьте подключение.";
    } finally {
      sigBtn.removeAttribute("aria-busy");
      sigLabel.textContent = "Обновить";
    }
  });

  // Reveal the expanded content inside the scrolling panel, keeping the header fixed.
  $("views").addEventListener("toggle", event => {
    if (event.target.open) event.target.scrollIntoView({ block: "nearest" });
  }, true);

  /* shields */
  toggleList($("shields"), {
    items: SHIELDS,
    state: state.shields,
    onChange: (key, on) => {
      state.shields[key] = on;
      store.set({ shields: state.shields });
      updateStatus();
    },
  });

  /* master power switch */
  powerButton($("power"), {
    on: state.enabled,
    onChange: (on) => {
      state.enabled = on;
      store.set({ enabled: on });
      applyPower();
    },
  });
  applyPower();

  if (!hasChrome) return;
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== "local") return;
    for (const key of ["sigUpdated", "sigBuild", "failed", "ruleError", "feedSizes"]) {
      if (changes[key]) state[key] = changes[key].newValue ?? DEFAULTS[key];
    }
    if (changes.sigUpdated || changes.failed || changes.ruleError || changes.feedSizes) showSignatures();
  });
}

main();
