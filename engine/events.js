import { enabled, listedHost, miners } from "./signatures.js";
import { impersonatesLogin } from "./impersonation.js";
import { category } from "./stats.js";

const miningHosts = new Set(miners);

export function threat(host, config, index) {
  host = host.replace(/\.$/, "");
  if (enabled(config, "phishing") && (impersonatesLogin(host) || listedHost(host, index.phishing))) return "phishing";
  if (enabled(config, "web") && listedHost(host, index.web)) return "web";
  return "";
}

export function inspectSources(report, index) {
  const risks = new Set(report.risks);
  for (const { kind, host } of report.sources) {
    if (threat(host, {}, index) || (kind === "script" && listedHost(host, miningHosts))) {
      risks.add(({ script: "scriptSource", frame: "frameSource", form: "formSource",
        embed: "embedSource", redirect: "redirectSource" })[kind]);
    }
  }
  return [...risks];
}

export function journal(current, events, now = Date.now()) {
  // Bound both the retention period and the storage budget. Never keep paths.
  return [...events, ...current].filter(item => item.at >= now - 7 * 86400000)
    .sort((a, b) => b.at - a.at).slice(0, 100);
}

export function networkSummary(matches, cursor) {
  const groups = new Map();
  for (const { rule, timeStamp } of matches) {
    if (timeStamp <= cursor) continue;
    const type = category(rule);
    // Security events are recorded separately with the blocked hostname.
    if (!["ads", "tracking"].includes(type)) continue;
    if ((groups.get(type)?.at || 0) < timeStamp) groups.set(type, { type, at: timeStamp });
  }
  return [...groups.values()];
}

export function listenForRisks(settings, getIndex, log, report) {
  async function replace(tab, host, reason) {
    const url = chrome.runtime.getURL("blocked.html") + "?" + new URLSearchParams({ host, reason });
    await chrome.tabs.update(tab.id, { url });
    if (!tab.incognito) await log({ type: reason, host, at: Date.now() });
  }
  async function denied(details) {
    const { url, tabId, type } = details;
    const host = new URL(url).hostname;
    const config = await settings();
    if (config.enabled === false) return;
    let reason = threat(host, config, await getIndex());
    if (!reason && type === "script" && enabled(config, "web") && listedHost(host, miningHosts)) reason = "mining";
    if (!reason) return;
    let tab = await chrome.tabs.get(tabId).catch(() => null);
    if (!tab) return;
    if (type !== "main_frame") {
      if (!tab.incognito) await log({ type: type === "script" ? "scriptSource" : "frameSource", host, at: Date.now() });
      return;
    }
    // Chrome can report a blocked request before committing the error page,
    // especially with a warm domain index. Wait briefly for this exact URL.
    const normalize = value => value?.split("#")[0];
    const target = normalize(url);
    for (const delay of [25, 75, 200, 400]) {
      if (normalize(tab.pendingUrl || tab.url) === target) break;
      if (tab.pendingUrl) return;
      await new Promise(resolve => setTimeout(resolve, delay));
      tab = await chrome.tabs.get(tabId).catch(() => null);
      if (!tab) return;
    }
    if (normalize(tab.pendingUrl || tab.url) === target) await replace(tab, host, reason);
  }

  chrome.webRequest.onErrorOccurred.addListener(details => {
    if (details.tabId >= 0 && details.error === "net::ERR_BLOCKED_BY_CLIENT") {
      denied(details).catch(report);
    }
  }, { urls: ["http://*/*", "https://*/*"], types: ["main_frame", "sub_frame", "script"] });

  async function inline(reason, sender) {
    if (!enabled(await settings(), "web")) return;
    const tab = await chrome.tabs.get(sender.tab.id);
    if ((tab.pendingUrl || tab.url) !== sender.url) return;
    // Confirm the sending document still exists, even after a same-URL reload.
    const frames = await chrome.scripting.executeScript({
      target: { tabId: tab.id, documentIds: [sender.documentId] },
      injectImmediately: true,
      func: () => { window.stop(); return true; },
    }).catch(() => []);
    if (frames[0]?.result) await replace(tab, new URL(sender.url).hostname, reason);
  }

  chrome.runtime.onMessage.addListener((message, sender) => {
    if (sender.id !== chrome.runtime.id || !sender.tab || sender.frameId !== 0 ||
        !sender.documentId || !/^https?:/.test(sender.url) || message?.type !== "inlineRisk" ||
        !["capture", "mining", "clickfix"].includes(message.reason)) return;
    inline(message.reason, sender).catch(report);
  });
}
