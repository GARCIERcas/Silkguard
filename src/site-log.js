import { categories, ruleCategory } from "../engine/stats.js";
import { tabLogKey } from "../engine/tab-log.js";

const kinds = {
  ads: "Реклама", tracking: "Трекер", web: "Опасный источник", mining: "Майнинг",
  phishing: "Фишинг", form: "Небезопасная отправка формы", other: "Сетевой фильтр",
};
const resources = {
  script: "Скрипт", image: "Изображение", sub_frame: "Фрейм", stylesheet: "Стили",
  font: "Шрифт", media: "Медиа", object: "Объект", ping: "Пинг", websocket: "WebSocket",
  xmlhttprequest: "Запрос", webtransport: "WebTransport", webbundle: "Веб-пакет",
};
const $ = id => document.getElementById(id);

function row(entry) {
  const li = document.createElement("li");
  const title = document.createElement("b");
  const detail = document.createElement("span");
  const reason = kinds[categories[entry.kind]] || kinds.other;
  title.textContent = entry.host || reason;
  detail.textContent = !entry.host ? "Без адреса" : entry.resource === "form" ? reason :
    reason + " · " + (resources[entry.resource] || "Запрос");
  li.append(title, detail);
  return li;
}

// Chrome may only provide rule IDs in a packaged installation. Restrict any
// such summary to the actual tab and the current document's time origin.
async function summary(tabId) {
  const [frame] = await chrome.scripting.executeScript({
    target: { tabId }, func: () => performance.timeOrigin,
  });
  const result = await chrome.declarativeNetRequest.getMatchedRules({
    tabId, minTimeStamp: frame.result,
  });
  const types = new Set();
  for (const { rule } of result.rulesMatchedInfo) {
    if (rule.rulesetId === chrome.declarativeNetRequest.SESSION_RULESET_ID) continue;
    types.add(ruleCategory(rule));
  }
  return Array.from(types, kind => ({ kind, host: "", resource: "" }));
}

export async function showSiteLog(tab, open) {
  if (!tab?.id || !/^https?:/.test(tab.url || "")) return;
  const host = new URL(tab.url).hostname, key = tabLogKey(tab.id);
  const link = $("site-link"), more = $("site-more");
  let expanded = false;
  let current = null, fallback = null;
  $("site-host").title = $("site-host").textContent = host;
  $("site-log").hidden = link.hidden = false;
  link.onclick = open;

  function display() {
    // On Chrome builds without debug events only forms are recorded locally.
    const rows = [...(current?.rows || []), ...(fallback || [])];
    link.classList.toggle("has-events", rows.length > 0);
    $("site-empty").hidden = rows.length > 0;
    $("site-empty").textContent = "После загрузки страницы блокировок не отмечено.";
    if (tab.incognito || (!current && !fallback && !chrome.declarativeNetRequest.onRuleMatchedDebug)) {
      $("site-empty").textContent = tab.incognito ? "В инкогнито подробный журнал отключён." :
        "Chrome не предоставил сведения о блокировках.";
    }
    $("site-items").replaceChildren(...(expanded ? rows : rows.slice(0, 3)).map(row));
    more.hidden = rows.length <= 3;
    more.setAttribute("aria-expanded", String(expanded));
    more.textContent = expanded ? "Свернуть" : "Показать ещё";
    $("site-note").hidden = !current?.truncated && !fallback?.length;
    $("site-note").textContent = current?.truncated ? "Показаны последние блокировки." :
      "Для сетевых запросов Chrome предоставил только категории.";
  }
  more.onclick = () => { expanded = !expanded; display(); };
  display();
  if (tab.incognito) return;
  function refresh(value) {
    current = value?.site === host ? value : null;
    display();
  }
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "session" && changes[key]) {
      if (!changes[key].newValue) fallback = null;
      refresh(changes[key].newValue);
    }
  });
  await chrome.runtime.sendMessage({ type: "flushTab", tabId: tab.id });
  refresh((await chrome.storage.session.get(key))[key]);
  if (!chrome.declarativeNetRequest.onRuleMatchedDebug) {
    fallback = await summary(tab.id).catch(() => null);
    display();
  }
}
