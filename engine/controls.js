import { displayFilename, enabled } from "./signatures.js";

const host = "org.silkguard.scanner";
const permission = { rtc: "privacy", scanner: "nativeMessaging" };
const policy = "disable_non_proxied_udp";
const db = chrome.storage.local;
const dnr = chrome.declarativeNetRequest;

export const permissionsPolicy = "geolocation=(), camera=(), microphone=()";
export const strictPolicy = "script-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-src 'self'";

function notify(message) {
  return chrome.notifications.create({
    type: "basic", title: "Silkguard", message, iconUrl: "icons/icon-128.png",
  });
}

export async function createMenus() {
  await chrome.contextMenus.removeAll();
  const values = await db.get({ rtc: false, scanner: false });
  for (const [id, title] of [
    ["rtc", "WebRTC — ограничить UDP"],
    ["scanner", "Проверять содержимое загрузок (AMSI / ClamAV)"],
  ]) {
    chrome.contextMenus.create({ id, title, contexts: ["action"], type: "checkbox", checked: values[id] });
  }
  chrome.contextMenus.create({
    id: "safeBrowsing", title: "Проверить состояние Google Safe Browsing", contexts: ["action"],
  });
  chrome.contextMenus.create({
    id: "strict", title: "Строгий режим сайта в этой вкладке — вкл./выкл.", contexts: ["action"],
  });
}

// Never override policy or another extension. Clearing our setting restores
// the underlying value, even if it changed while our override was active.
export async function setRTC(on) {
  const setting = chrome.privacy.network.webRTCIPHandlingPolicy;
  const before = await setting.get({});
  if (!on) {
    if (before.levelOfControl === "controlled_by_this_extension") await setting.clear({});
    return;
  }
  if (!["controlled_by_this_extension", "controllable_by_this_extension"].includes(before.levelOfControl)) {
    throw new Error("Этой настройкой WebRTC управляет другая программа.");
  }
  await setting.set({ value: policy });
  const result = await setting.get({});
  if (result.value !== policy || result.levelOfControl !== "controlled_by_this_extension") {
    throw new Error("Chrome не применил ограничение WebRTC.");
  }
}

// Session-only, scoped to a single origin AND tab. No browsing history is stored.
export async function toggleStrict(tab) {
  if (!tab?.id || !/^https?:\/\//i.test(tab.url || "")) throw new Error("Откройте веб-сайт в обычной вкладке.");
  const origin = new URL(tab.url).origin;
  const urlFilter = "|" + origin + "/";
  const rules = await dnr.getSessionRules();
  const current = rules.find(r => r.id === tab.id);
  const on = current?.condition.urlFilter !== urlFilter;
  if (on && !enabled(await db.get(["enabled", "shields"]), "web")) {
    throw new Error("Сначала включите веб-защиту.");
  }
  const rule = {
    id: tab.id,
    condition: { tabIds: [tab.id], urlFilter, resourceTypes: ["main_frame", "sub_frame"] },
    action: {
      type: "modifyHeaders",
      responseHeaders: [
        { header: "content-security-policy", operation: "append", value: strictPolicy },
        { header: "permissions-policy", operation: "append", value: permissionsPolicy },
      ],
    },
  };
  await dnr.updateSessionRules({ removeRuleIds: [tab.id], addRules: on ? [rule] : [] });
  await notify("Строгий режим " + (on ? "включён" : "выключен") + " для " + origin + ". Обновите вкладку.");
}

export async function clearStrict(tabId) {
  const rules = await dnr.getSessionRules();
  const ids = rules.filter(rule => tabId === undefined || rule.id === tabId).map(r => r.id);
  if (ids.length) await dnr.updateSessionRules({ removeRuleIds: ids });
}

export async function safeBrowsingStatus() {
  if (!await chrome.permissions.request({ permissions: ["privacy"] })) {
    throw new Error("Для чтения настроек Chrome нужно разрешение privacy.");
  }
  const setting = await chrome.privacy.services.safeBrowsingEnabled.get({});
  return notify(setting.value ? "Google Safe Browsing включён в Chrome." :
    "Google Safe Browsing выключен. Проверьте раздел «Безопасность» в настройках Chrome.");
}

async function changeOption(info, tab) {
  const id = info.menuItemId;
  if (id === "strict") return toggleStrict(tab);
  if (id === "safeBrowsing") return safeBrowsingStatus();
  if (!Object.hasOwn(permission, id)) return;
  const on = info.checked;
  try {
    if (on && !await chrome.permissions.request({ permissions: [permission[id]] })) {
      throw new Error("Разрешение не предоставлено.");
    }
    if (id === "rtc") await setRTC(on);
    if (id === "scanner" && on) {
      const result = await chrome.runtime.sendNativeMessage(host, { op: "status" });
      if (result?.status !== "ready") throw new Error("Проверьте локальный модуль.");
    }
    await db.set({ [id]: on });
  } catch (error) {
    await chrome.contextMenus.update(id, { checked: info.wasChecked });
    if (id === "scanner" && on) throw new Error("Модуль недоступен. Откройте «Щиты» для инструкции по подключению.");
    throw error;
  }
}

export function listenForControls() {
  chrome.contextMenus.onClicked.addListener((info, tab) => {
    changeOption(info, tab).catch(error => notify(error.message));
  });
  chrome.tabs.onRemoved.addListener(id => clearStrict(id).catch(console.error));
  chrome.permissions.onRemoved.addListener(async removed => {
    for (const [id, name] of Object.entries(permission)) {
      if (!removed.permissions?.includes(name)) continue;
      await db.set({ [id]: false });
      await chrome.contextMenus.update(id, { checked: false });
    }
  });
}

export async function scanCompleted(id) {
  const config = await db.get(["scanner", "enabled", "shields"]);
  if (!config.scanner || !enabled(config, "downloads")) return;
  const [item] = await chrome.downloads.search({ id });
  if (item?.state !== "complete" || !item.exists || !item.filename || item.incognito) return;
  // Session only. Never persist a path or filename.
  const publish = status => chrome.storage.session.set({ downloadCheck: { id, status, at: Date.now() } }).catch(console.error);
  await publish("scanning");
  const result = await chrome.runtime.sendNativeMessage(host, { op: "scan", path: item.filename })
    .catch(() => ({ status: "error" }));
  await publish(["clean", "infected", "quarantined", "rejected"].includes(result?.status) ? result.status : "error");
  // Serialized by the worker. Store no filenames or paths. Chrome IDs alone
  // are insufficient to match a record restored from another download history.
  const { fileVerdicts = [] } = await db.get("fileVerdicts");
  const remaining = fileVerdicts.filter(entry => entry.id !== id);
  const status = ["infected", "quarantined"].includes(result?.status) ? "infected" : "error";
  if (result?.status !== "clean") remaining.push({ id, start: item.startTime, status });
  if (remaining.length || fileVerdicts.length) await db.set({ fileVerdicts: remaining.slice(-500) });
  const name = displayFilename(item.filename);
  if (result?.status === "quarantined") {
    await notify("Файл «" + name + "» перемещён в карантин Silkguard.").catch(console.error);
  } else if (result?.status === "infected") {
    await notify("Антивирус сообщил о риске. Не открывайте файл «" + name + "». Проверьте его системным антивирусом.");
  } else if (result?.status !== "clean") {
    await notify("Не удалось проверить «" + name + "». Проверьте локальный модуль, папку и размер файла.");
  }
  return result?.status;
}
