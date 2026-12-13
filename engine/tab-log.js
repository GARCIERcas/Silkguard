import { categories, ruleCategory } from "./stats.js";

export const tabLogKey = id => "site:" + id;
const MAX_BATCH = 160;

function hostOf(raw) {
  try {
    const url = new URL(raw);
    return /^(https?|wss?):$/.test(url.protocol) ? url.hostname.slice(0, 253) : "";
  } catch { return ""; }
}

export function asBlock(rule, request, at) {
  if (!request || request.tabId < 0 || request.type === "main_frame" ||
      !["_dynamic", "ads"].includes(rule?.rulesetId)) return;
  const host = hostOf(request.url);
  const kind = ruleCategory(rule);
  if (!host || !kind) return;
  return { host, kind, resource: request.type, at };
}

// Group only confirmed blocks. Page scan findings and unrelated browser errors
// must never be shown as actions taken by Silkguard.
export function mergeBlocks(previous, batch) {
  const events = [...(previous?.rows || [])].reverse().concat(batch);
  const unique = new Map();
  for (const item of events) {
    const key = [item.host, item.kind, item.resource].join("\0");
    unique.delete(key);
    unique.set(key, item);
  }
  return { rows: [...unique.values()].slice(-80).reverse(), truncated: !!previous?.truncated || unique.size > 80 };
}

export function listenForTabBlocks(schedule, report, recordForm) {
  const session = chrome.storage.session;
  const pending = new Map();
  function reset(tabId) {
    const batch = pending.get(tabId);
    if (batch) clearTimeout(batch.timer);
    pending.delete(tabId);
    return schedule(() => session.remove(tabLogKey(tabId))).catch(report);
  }

  function flush(tabId) {
    const batch = pending.get(tabId);
    if (!batch) return;
    clearTimeout(batch.timer);
    pending.delete(tabId);
    return schedule(async () => {
      const key = tabLogKey(tabId);
      const tab = await chrome.tabs.get(tabId).catch(() => null);
      if (!tab || tab.incognito || !/^https?:/.test(tab.url || "")) return;
      const site = hostOf(tab.url);
      const old = (await session.get(key))[key];
      const next = mergeBlocks(old?.site === site ? old : null, batch.items);
      await session.set({ [key]: { ...next, site } });
    }).catch(report);
  }

  function append(tabId, item) {
    if (!pending.has(tabId)) {
      pending.set(tabId, { items: [], timer: setTimeout(() => flush(tabId), 80) });
    }
    const items = pending.get(tabId).items;
    items.push(item);
    if (items.length >= MAX_BATCH) flush(tabId);
  }

  chrome.tabs.onRemoved.addListener(reset);
  chrome.tabs.onUpdated.addListener((id, change) => {
    if (change.status === "loading") return reset(id);
  });
  // Optional unpacked-build enrichment. The popup queries activeTab independently.
  const permissions = chrome.runtime.getManifest?.().permissions;
  if (!permissions || permissions.includes("declarativeNetRequestFeedback")) {
    chrome.declarativeNetRequest.onRuleMatchedDebug?.addListener(({ request, rule }) => {
      const item = asBlock(rule, request, Date.now());
      if (item) append(request.tabId, item);
    });
  }
  chrome.runtime.onMessage.addListener((message, sender) => {
    if (message?.type !== "blockedForm" || sender.id !== chrome.runtime.id ||
        !sender.tab || sender.tab.incognito || !/^https?:/.test(sender.url || "")) return;
    const host = hostOf(message.origin), at = Date.now();
    append(sender.tab.id, { host, kind: categories.indexOf("form"), resource: "form", at });
    recordForm(at).catch(report);
  });
  return { reset, flush };
}
