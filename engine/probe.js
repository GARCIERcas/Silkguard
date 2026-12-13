import { inspectSources, threat } from "./events.js";

let binary;
async function analyzer() {
  if (!binary) {
    const response = await fetch(chrome.runtime.getURL("engine/deep.wasm"));
    if (!response.ok) throw new Error("Missing local analyzer");
    binary = btoa(String.fromCharCode(...new Uint8Array(await response.arrayBuffer())));
  }
  return binary;
}

const counters = ["scripts", "inline", "forms", "frames", "handlers", "shadowRoots", "external", "cached", "bytes"];

export function aggregate(reports, index) {
  const summary = Object.fromEntries(counters.map(key => [key, 0]));
  const risks = new Set();
  summary.documents = reports.length;
  summary.rust = reports.length > 0;
  summary.limited = false;
  for (const result of reports) {
    for (const key of counters) summary[key] += result[key];
    for (const key of inspectSources(result, index)) risks.add(key);
    summary.rust &&= result.rust;
    summary.limited ||= result.limited;
  }
  summary.limited ||= summary.frames + 1 > summary.documents;
  summary.risks = [...risks];
  return summary;
}

export async function checkPage(tab, index) {
  if (!tab?.id || !/^https?:/.test(tab.url || "")) return { unavailable: true };
  const host = new URL(tab.url).hostname;
  const address = threat(host, {}, index);
  const tabId = tab.id;
  const prepare = target => chrome.scripting.executeScript({
    target, world: "ISOLATED", files: ["engine/classifier.js", "engine/site.js"],
  });
  const inspect = (documentIds, bytes) => chrome.scripting.executeScript({
    target: { tabId, documentIds }, world: "ISOLATED",
    func: async data => globalThis.silkguardSite.inspect(data), args: [bytes],
  });
  try {
    let partial = false;
    const frames = await prepare({ tabId, allFrames: true }).catch(() => {
      partial = true;
      return prepare({ tabId });
    });
    const main = frames.find(f => f.frameId === 0);
    if (!main?.documentId) throw new Error("No main document");
    const docs = frames.filter(f => f.frameId !== 0 && f.documentId).slice(0, 15);
    const bytes = await analyzer().catch(() => "");
    // A subframe can disappear during a scan. Keep the main document report.
    const [top, nested] = await Promise.all([
      inspect([main.documentId], bytes),
      docs.length ? inspect(docs.map(f => f.documentId), bytes).catch(() => []) : [],
    ]);
    const latest = await chrome.tabs.get(tabId);
    if (latest.url !== tab.url || latest.pendingUrl || !top[0]?.result ||
        top[0].documentId !== main.documentId) return { unavailable: true };
    const summary = aggregate([...top, ...nested].map(frame => frame.result).filter(Boolean), index);
    summary.limited ||= partial || summary.documents < frames.length;
    if (address) summary.risks.unshift(address);
    return { host, ...summary };
  } catch {
    return { host, unavailable: true, risks: address ? [address] : [] };
  }
}
