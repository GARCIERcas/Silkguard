import { createMenus, listenForControls, clearStrict, scanCompleted } from "./engine/controls.js";
import {
  parseFeed, feedSize, sources, fetchFeed, truncatedFeed, enabled, buildRules, indexFeeds,
  unsafeUrl, unsafeDownload, downloadRisk, displayFilename,
} from "./engine/signatures.js";
import { ruleChanges, scriptMatches } from "./engine/integrity.js";
import { checkPage } from "./engine/probe.js";
import { journal, listenForRisks, networkSummary } from "./engine/events.js";
import { listenForTabBlocks } from "./engine/tab-log.js";

const db = chrome.storage.local;
const dnr = chrome.declarativeNetRequest;
const settings = () => db.get(["enabled", "shields"]);
const report = error => console.error("Silkguard", error);

// Serialize read/modify/write operations across alarms, popup and Chrome events.
function queue() {
  let tail = Promise.resolve();
  return job => {
    const next = tail.then(job);
    tail = next.catch(() => {}); // The caller handles errors. Keep the queue usable.
    return next;
  };
}
const changeRules = queue(), changeJournal = queue();
const tabLog = listenForTabBlocks(queue(), report, at => logBlock({ type: "form", at }));
let cachedHosts;
let bundled;
async function withFallback(feeds) {
  if (feeds.tif) return feeds;
  bundled ??= fetch(chrome.runtime.getURL("rules/hagezi-tif.mini-onlydomains.txt"))
    .then(response => response.text()).then(text => parseFeed(text, "tif"))
    .catch(error => { bundled = undefined; throw error; });
  return { ...feeds, tif: await bundled };
}

async function hosts() {
  cachedHosts ??= db.get({ feeds: {} }).then(({ feeds }) => withFallback(feeds)).then(feeds => ({
    web: indexFeeds({ web: feeds.web, tif: feeds.tif }),
    phishing: indexFeeds({ phishing: feeds.phishing }),
    has(name) { return this.web.has(name) || this.phishing.has(name); },
    matches(name) { return this.web.matches(name) || this.phishing.matches(name); },
    get size() { return this.web.size + this.phishing.size; },
  })).catch(error => { cachedHosts = undefined; throw error; });
  return cachedHosts;
}

// Persistent registration protects the first page even when the worker is asleep.
// Changing the switch affects new documents. Already loaded pages need a reload.
const privacyScript = {
  id: "silkguard-privacy",
  matches: ["https://*/*", "http://*/*"],
  js: ["engine/privacy.js"],
  world: "MAIN",
  runAt: "document_start",
  allFrames: true,
  matchOriginAsFallback: true,
  persistAcrossSessions: true,
};

const cosmeticScript = {
  id: "silkguard-ads",
  matches: privacyScript.matches,
  css: ["engine/cosmetic.css"],
  runAt: "document_start",
  allFrames: true,
  persistAcrossSessions: true,
};

async function syncScripts(config) {
  const scripts = [[privacyScript, "tracking"], [cosmeticScript, "ads"],
    [{ ...privacyScript, id: "silkguard-forms", world: "ISOLATED",
      js: ["engine/forms.js", "engine/verification.js"] }, "phishing"],
    [{ ...privacyScript, id: "silkguard-code", world: "ISOLATED",
      js: ["engine/classifier.js", "engine/watch.js"], allFrames: false }, "web"],
    [{ ...privacyScript, id: "silkguard-insert", js: ["engine/insert.js"] }, "web"]];
  const registered = await chrome.scripting.getRegisteredContentScripts();
  const add = [], remove = [], update = [];
  for (const [script, shield] of scripts) {
    const active = registered.find(item => item.id === script.id);
    if (enabled(config, shield)) {
      if (!active) add.push(script);
      else if (!scriptMatches(script, active)) update.push({ ...script, excludeMatches: [] });
    } else if (active) remove.push(script.id);
  }
  if (remove.length) await chrome.scripting.unregisterContentScripts({ ids: remove });
  if (add.length) await chrome.scripting.registerContentScripts(add);
  if (update.length) await chrome.scripting.updateContentScripts(update);
  return !!(remove.length || add.length || update.length);
}

async function installRules(config, feeds) {
  // A denied script permission must not disable network filtering.
  let ready = true;
  const scriptsChanged = await syncScripts(config).catch(error => {
    report(error);
    ready = false;
    return false;
  });
  if (!enabled(config, "web")) await clearStrict();
  const ads = enabled(config, "ads");
  const adsChanged = (await dnr.getEnabledRulesets()).includes("ads") !== ads;
  if (adsChanged) await dnr.updateEnabledRulesets(ads ? { enableRulesetIds: ["ads"] } : { disableRulesetIds: ["ads"] });
  if (enabled(config, "web")) feeds = await withFallback(feeds);
  const changes = ruleChanges(buildRules(config, feeds), await dnr.getDynamicRules());
  const rulesChanged = !!(changes.removeRuleIds.length || changes.addRules.length);
  if (rulesChanged) await dnr.updateDynamicRules(changes);
  return { ready, changed: scriptsChanged || adsChanged || rulesChanged };
}

async function sync() {
  try {
    const { feeds = {}, feedSizes } = await db.get(["feeds", "feedSizes"]);
    const result = await installRules(await settings(), feeds);
    const patch = { ruleError: !result.ready };
    if (!feedSizes && Object.keys(feeds).length) patch.feedSizes = sizes(feeds);
    await db.set(patch);
    return { ...result, complete: Object.keys(sources).every(key => !!feeds[key]) };
  } catch (error) {
    await db.set({ ruleError: true });
    throw error;
  }
}

function sizes(feeds) {
  return Object.fromEntries(Object.entries(feeds).map(([key, list]) => [key, feedSize(list)]));
}

let updating;
function update() {
  updating ??= refresh().finally(() => { updating = undefined; });
  return updating;
}

async function refresh() {
  if ((await settings()).enabled === false) throw new Error("Disabled");
  const results = await Promise.allSettled(
    Object.entries(sources).map(([key, url]) => fetchFeed(url, key))
  );
  return changeRules(async () => {
    const config = await settings();
    if (config.enabled === false) throw new Error("Disabled");
    const { feeds = {}, sigBuild = 0 } = await db.get(["feeds", "sigBuild"]);
    const baseline = await withFallback(feeds);
    const next = { ...feeds };
    const failed = [];
    Object.keys(sources).forEach((key, i) => {
      const result = results[i];
      // Discard truncated or unexpectedly small updates independently.
      if (result.status === "rejected" || truncatedFeed(result.value, baseline[key])) {
        failed.push(key);
      } else {
        next[key] = result.value;
      }
    });
    if (failed.length === results.length) {
      await db.set({ failed });
      throw new Error("No feeds available");
    }
    // Check the 10 MiB storage.local budget before changing active rules.
    // Retain previous copies of the fastest-growing lists if necessary.
    // Prefer updating security lists when remaining space is limited.
    for (const key of ["regional", "tracking", "ads", "tif", "phishing", "web"]) {
      if (JSON.stringify(next).length <= 9500000) break;
      if ((next[key]?.length || 0) <= (feeds[key]?.length || 0)) continue;
      if (feeds[key]) next[key] = feeds[key];
      else delete next[key];
      failed.push(key);
    }
    if (failed.length === results.length || JSON.stringify(next).length > 9500000) {
      await db.set({ failed: Object.keys(sources) });
      throw new Error("Combined lists exceed storage budget");
    }
    const changed = Object.keys(next).filter(key => next[key] !== feeds[key]);
    const feedSizes = sizes(next);
    const meta = { failed, changed, feedSizes, sigBuild: sigBuild + Number(changed.length > 0),
      sigUpdated: Date.now(), ruleError: false };
    try {
      meta.ruleError = !(await installRules(config, next)).ready;
    } catch (error) {
      await db.set({ failed: Object.keys(sources), ruleError: true });
      throw error;
    }
    try {
      await db.set({ feeds: next, feedCount: Object.keys(next).length, ...meta });
      cachedHosts = undefined;
    } catch (error) {
      await installRules(config, feeds);
      throw error;
    }
    return meta;
  });
}

async function autoUpdate() {
  const { enabled = true, sigUpdated, failed, feedCount } =
    await db.get(["enabled", "sigUpdated", "failed", "feedCount"]);
  if (enabled && (feedCount !== Object.keys(sources).length || !sigUpdated ||
      failed?.length || Date.now() - sigUpdated >= 4 * 3600000)) await update();
}

async function start() {
  await db.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
  await dnr.setExtensionActionOptions({ displayActionCountAsBadgeText: false });
  await chrome.alarms.clear("stats");
  await changeJournal(async () => {
    // Migrate only the timestamp used to avoid replaying old journal entries.
    const { history, blocks = [], journalCursor = 0, clearedAt = 0 } =
      await db.get(["history", "blocks", "journalCursor", "clearedAt"]);
    if (history || clearedAt) {
      await db.set({
        journalCursor: Math.max(journalCursor, history?.cursor || 0, clearedAt),
        blocks: journal(blocks, []).map(({ count, ...entry }) => entry),
      });
      await db.remove(["history", "clearedAt"]);
    }
  });
  await chrome.alarms.create("journal", { periodInMinutes: 2 });
  await chrome.alarms.create("feeds", { periodInMinutes: 60 });
  // Discard synthetic scan and update timestamps from 0.2.
  if (!(await db.get("engineVersion")).engineVersion) {
    await db.remove(["lastScan", "sigBuild", "sigUpdated"]);
    await db.set({ engineVersion: 1 });
  }
  await changeRules(sync);
  await autoUpdate();
}
listenForControls();
chrome.runtime.onInstalled.addListener(() => {
  createMenus().catch(report);
  return start().catch(report);
});
chrome.runtime.onStartup.addListener(() => start().catch(report));
chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local" || !(changes.enabled || changes.shields)) return;
  if (changes.enabled?.newValue) autoUpdate().catch(report);
  return changeRules(sync).catch(report);
});

function logBlock(entry) {
  return changeJournal(async () => {
    const { blocks = [] } = await db.get("blocks");
    await db.set({ blocks: journal(blocks, [entry]) });
  });
}
listenForRisks(settings, hosts, logBlock, report);

function refreshJournal() {
  return changeJournal(async () => {
    const { blocks = [], journalCursor = 0 } = await db.get(["blocks", "journalCursor"]);
    let matches = [];
    // The general journal receives ad and tracker categories without browsing URLs.
    try {
      if (chrome.runtime.getManifest && !chrome.runtime.getManifest().permissions?.includes("declarativeNetRequestFeedback")) return blocks;
      const result = await dnr.getMatchedRules({ minTimeStamp: journalCursor });
      matches = result.rulesMatchedInfo.filter(m => m.rule.rulesetId !== dnr.SESSION_RULESET_ID);
    } catch (error) { report(error); }
    const cursor = matches.reduce((latest, m) => Math.max(latest, m.timeStamp), journalCursor);
    const items = journal(blocks, networkSummary(matches, journalCursor));
    if (cursor !== journalCursor || items.length !== blocks.length) {
      await db.set({ journalCursor: cursor, blocks: items });
    }
    return items;
  });
}
chrome.alarms.onAlarm.addListener(({ name }) => {
  if (name === "journal") return refreshJournal().catch(report);
  if (name === "feeds") {
    // Keep local recovery independent of provider availability.
    return changeRules(sync).catch(report).then(autoUpdate).catch(report);
  }
});

const localScan = queue(), pending = new Map();
async function inspect(id, initial) {
  // Serialize changes to one download without delaying unrelated files.
  const task = (pending.get(id) || Promise.resolve()).catch(() => {}).then(async () => {
    if (!enabled(await settings(), "downloads")) return;
    const item = initial || (await chrome.downloads.search({ id }))[0];
    if (item?.state !== "in_progress") return;
    // Do not wait for a cold domain index when Chrome or the name already flags a risk.
    const reason = downloadRisk(item, new Set()) || downloadRisk(item, await hosts());
    if (!reason) return;
    if (!enabled(await settings(), "downloads")) return;
    await chrome.downloads.cancel(id);
    const [after] = await chrome.downloads.search({ id });
    if (after?.error !== "USER_CANCELED") return;
    if (!item.incognito) await logBlock({ type: "downloads", reason, at: Date.now() });
    if (!item.incognito) await chrome.notifications.create({
      type: "basic", iconUrl: "icons/icon-128.png", title: "Silkguard · Загрузка отменена",
      message: [reason, displayFilename(item.filename)].filter(Boolean).join(" "),
    });
  });
  pending.set(id, task);
  try { await task; } finally { if (pending.get(id) === task) pending.delete(id); }
}
chrome.downloads.onCreated.addListener(item => inspect(item.id, item).catch(report));
chrome.downloads.onChanged.addListener(delta => {
  if (delta.state?.current === "complete") return localScan(async () => {
    try {
      if (enabled(await settings(), "downloads")) {
        const [file] = await chrome.downloads.search({ id: delta.id });
        if (file?.exists && !file.incognito) {
          const reason = downloadRisk(file, new Set()) || downloadRisk(file, await hosts());
          if (!reason) return;
          await chrome.notifications.create({
            type: "basic", iconUrl: "icons/icon-128.png", title: "Silkguard · Опасная загрузка",
            message: reason + " Загрузка уже завершилась. Не открывайте файл «" +
              displayFilename(file.filename) + "». Проверьте его антивирусом.",
          });
        }
      }
    } finally {
      if (await scanCompleted(delta.id) === "quarantined") {
        await logBlock({ type: "quarantine", reason: "Обнаружена угроза в содержимом файла", at: Date.now() });
      }
    }
  }).catch(report);
  if (delta.danger || delta.referrer || delta.filename || delta.finalUrl || delta.mime || delta.state?.current === "in_progress") return inspect(delta.id).catch(report);
});

async function scan() {
  if ((await settings()).enabled === false) throw new Error("Disabled");
  const [active] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  const list = await hosts();
  const site = await checkPage(active, list);
  progress(1);
  const files = await chrome.downloads.search({ limit: 500, orderBy: ["-startTime"] });
  const { fileVerdicts = [] } = await db.get("fileVerdicts");
  const verdicts = new Map(fileVerdicts.map(entry => [entry.id, entry]));
  let downloads = 0, unverified = false;
  for (const item of files) {
    if (!item.exists || item.state === "interrupted") continue;
    const record = verdicts.get(item.id);
    const status = record && record.start === item.startTime ? record.status : undefined;
    if (status === "infected" || unsafeDownload(item, list)) downloads++;
    if (status === "error") unverified = true;
  }
  const tabs = await chrome.tabs.query({});
  const pages = tabs.filter(t => unsafeUrl(t.url, list) || unsafeUrl(t.pendingUrl, list)).length;
  progress(2);
  const health = await changeRules(sync).catch(error => {
    report(error);
    return { ready: false, changed: false };
  });
  const { enabled: on, failed = [], sigUpdated, feedCount } =
    await db.get(["enabled", "failed", "sigUpdated", "feedCount"]);
  if (on === false) throw new Error("Disabled");
  const incomplete = unverified || !health.ready || !health.complete || failed.length > 0 || !list.size ||
    feedCount !== Object.keys(sources).length || !sigUpdated || Date.now() - sigUpdated > 24 * 3600000;
  const result = { lastScan: Date.now(), downloads, pages, incomplete, repaired: health.ready && health.changed };
  await db.set({ lastScan: result.lastScan, scanResult: result });
  return { ...result, site };
}

function progress(step) {
  chrome.runtime.sendMessage({ type: "progress", step }).catch(() => {}); // popup closed
}

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== chrome.runtime.id || sender.url !== chrome.runtime.getURL("popup.html")) return;
  const actions = { scan, update, journal: refreshJournal,
    flushTab: () => Number.isInteger(message.tabId) ? Promise.resolve(tabLog.flush(message.tabId)) : Promise.resolve(),
    clear: () => changeJournal(() => db.set({ blocks: [], journalCursor: Date.now() })) };
  if (!Object.hasOwn(actions, message.type)) return;
  actions[message.type]().then(data => reply({ data }), error => {
    report(error);
    reply({ error: true });
  });
  return true;
});
