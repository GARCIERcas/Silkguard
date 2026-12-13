import metrics from "./metrics.wasm.js";
import { categories, ruleCategory } from "./stats.js";

export const tabLogKey = id => "site:" + id;
const MAX_GROUPS = 80;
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
  const hosts = new Map(), types = new Map();
  function intern(map, key) {
    if (!map.has(key)) map.set(key, map.size);
    return map.get(key);
  }
  metrics.reset_rows();
  events.forEach(({ host, resource, kind }, i) => {
    metrics.add_row(intern(hosts, host), kind, intern(types, resource), i);
  });
  const n = Math.min(metrics.row_count(), MAX_GROUPS);
  const packed = new Uint32Array(metrics.memory.buffer, metrics.sorted_rows(), n * 4);
  const rows = [];
  for (let i = 0; i < n; i++) {
    rows.push(events[packed[4*i + 3]]);
  }
  return { rows, truncated: previous?.truncated || metrics.row_count() > MAX_GROUPS };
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
  chrome.declarativeNetRequest.onRuleMatchedDebug?.addListener(({ request, rule }) => {
    const item = asBlock(rule, request, Date.now());
    if (item) append(request.tabId, item);
  });
  chrome.runtime.onMessage.addListener((message, sender) => {
    if (message?.type !== "blockedForm" || sender.id !== chrome.runtime.id ||
        !sender.tab || sender.tab.incognito || !/^https?:/.test(sender.url || "")) return;
    const host = hostOf(message.origin), at = Date.now();
    append(sender.tab.id, { host, kind: categories.indexOf("form"), resource: "form", at });
    recordForm(at).catch(report);
  });
  return { reset, flush };
}
