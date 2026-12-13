import { test } from "node:test";
import assert from "node:assert/strict";
import { setTimeout as wait } from "node:timers/promises";

function event() {
  const handlers = [];
  return {
    addListener(fn) { handlers.push(fn); },
    emit(...args) { return handlers.map(fn => fn(...args)); },
  };
}

test("worker lifecycle, refresh recovery, scan, download cancellation and power control", async t => {
  const data = { sigUpdated: 123, lastScan: 456, history: { cursor: 9, days: { 1: 25 } },
    blocks: [{ type: "tracking", count: 25, at: Date.now() }] };
  const alarms = new Set(["stats"]);
  let badge;
  let ads = false, rules = [], failure = "", rejectRules = false;
  const item = { id: 1, exists: true, state: "in_progress", finalUrl: "https://bad1.test/file" };
  const runtime = {
    id: "extension", getURL: path => "chrome-extension://extension/" + path,
    onMessage: event(), onInstalled: event(), onStartup: event(), sendMessage: async () => {},
  };
  const storage = {
    onChanged: event(),
    local: {
      async setAccessLevel({ accessLevel }) { assert.equal(accessLevel, "TRUSTED_CONTEXTS"); },
      async get(keys) {
        const defaults = typeof keys === "string" ? { [keys]: undefined } :
          Array.isArray(keys) ? Object.fromEntries(keys.map(k => [k, undefined])) : keys;
        return structuredClone(Object.fromEntries(Object.entries(defaults).map(([k, v]) => [k, data[k] ?? v])));
      },
      async set(values) {
        const changes = Object.fromEntries(Object.entries(values).map(([k, newValue]) => [k, { newValue }]));
        Object.assign(data, structuredClone(values));
        storage.onChanged.emit(changes, "local");
      },
      async remove(keys) { keys.forEach(key => delete data[key]); },
    },
  };
  const downloads = {
    onCreated: event(), onChanged: event(), search: async () => [item],
    async cancel() { item.state = "interrupted"; item.error = "USER_CANCELED"; },
  };
  let registered = [], writes = 0;
  const notices = [];
  globalThis.chrome = {
    webRequest: { onErrorOccurred: event() },
    scripting: {
      async getRegisteredContentScripts() { return registered; },
      async registerContentScripts(scripts) {
        registered.push(...structuredClone(scripts));
      },
      async updateContentScripts(scripts) {
        for (const script of scripts) Object.assign(registered.find(s => s.id === script.id), script);
      },
      async unregisterContentScripts({ ids }) {
        registered = registered.filter(script => !ids.includes(script.id));
      },
    },
    contextMenus: { removeAll: async () => {}, create() {}, update: async () => {}, onClicked: event() },
    permissions: { onRemoved: event() },
    notifications: { create: async notice => notices.push(notice) },
    runtime, storage, downloads, alarms: { create: async name => alarms.add(name), clear: async name => alarms.delete(name), onAlarm: event() },
    tabs: { onRemoved: event(), onUpdated: event(), query: async () => [{ url: "https://phish3.test" }, { url: "chrome://settings" }] },
    declarativeNetRequest: {
      async getSessionRules() { return []; },
      async setExtensionActionOptions(options) { badge = options.displayActionCountAsBadgeText; },
      async updateEnabledRulesets(opts) { ads = !!opts.enableRulesetIds; },
      async getEnabledRulesets() { return ads ? ["ads"] : []; },
      async getDynamicRules() { return rules; },
      async updateDynamicRules({ addRules, removeRuleIds }) {
        if (rejectRules) throw new Error("quota");
        writes++;
        rules = rules.filter(rule => !removeRuleIds.includes(rule.id)).concat(structuredClone(addRules)).sort((a,b) => a.id - b.id);
      },
      async getMatchedRules() { return { rulesMatchedInfo: [] }; },
    },
  };
  t.after(() => { delete globalThis.chrome; });
  t.mock.method(console, "error", () => {});
  t.mock.method(globalThis, "fetch", async url => {
    const prefix = url.includes("phishing.army") ? "phish" : "bad";
    if (failure === prefix || failure === "both") throw new Error("offline");
    if (url.includes("easylist.to") || url.includes("ruadlist")) {
      const title = url.includes("ruadlist") ? "RU, UA, UZ, KZ" : url.endsWith("easyprivacy.txt") ? "EasyPrivacy" : "EasyList";
      const entries = Array.from({ length: 150 }, (_, i) => "||" + title.split(",")[0] + i + ".test^");
      return new Response("[Adblock Plus 2.0]\n! Title: " + title + "\n" + entries.join("\n"));
    }
    const length = failure === "truncated" && prefix === "phish" ? 100 : 350;
    return new Response(Array.from({ length }, (_, i) => prefix + i + ".test").join("\n"));
  });
  const sender = { id: runtime.id, url: runtime.getURL("popup.html") };
  const send = type => new Promise(resolve => runtime.onMessage.emit({ type }, sender, resolve));
  await import("../background.js");
  await Promise.all(runtime.onInstalled.emit());
  assert.equal(data.lastScan, undefined);
  assert.equal(data.history, undefined);
  assert.equal(data.journalCursor, 9);
  assert.equal(data.blocks[0].type, "tracking");
  assert.ok(!("count" in data.blocks[0]));
  assert.equal(badge, false);
  assert.ok(alarms.has("journal") && !alarms.has("stats"));
  assert.equal(data.sigBuild, 1);
  assert.equal(registered.length, 5);
  assert.deepEqual(registered[1].css, ["engine/cosmetic.css"]);
  assert.equal(registered[0].world, "MAIN");
  assert.equal(registered[0].runAt, "document_start");
  assert.deepEqual(registered[0].js, ["engine/privacy.js"]);
  assert.equal(ads, true);
  assert.deepEqual(rules.map(r => r.id), [1, 2, 3, 4, 50, 90, 91, 92, 93, 100, 1000, 2000, 3000, 4000, 5000]);
  const { data: result } = await send("scan");
  assert.equal(result.downloads, 1);
  assert.equal(result.pages, 1);
  assert.equal(result.incomplete, false);
  assert.equal(result.repaired, false);
  assert.equal(data.lastScan, result.lastScan);
  assert.ok(!JSON.stringify(data.scanResult).includes(".test"));

  const before = writes;
  registered[2].js = ["old.js"];
  rules.find(r => r.id === 91).condition.requestDomains.pop();
  rules.find(r => r.id === 1000).condition.excludedRequestDomains = ["phish3.test"];
  assert.equal((await send("scan")).data.repaired, true);
  assert.deepEqual(registered[2].js, ["engine/forms.js", "engine/verification.js"]);
  assert.equal((await send("scan")).data.repaired, false);
  assert.equal(writes, before + 1);
  rules = rules.filter(rule => rule.id !== 90);
  registered.pop();
  ads = false;
  await Promise.all(chrome.alarms.onAlarm.emit({ name: "feeds" }));
  assert.ok(ads && rules.some(rule => rule.id === 90) && registered.length === 5);

  const original = item.finalUrl;
  item.finalUrl = "https://safe.test";
  item.startTime = "test-start";
  data.fileVerdicts = [{ id: item.id, start: item.startTime, status: "infected" }];
  assert.equal((await send("scan")).data.downloads, 1);
  data.fileVerdicts[0].status = "error";
  assert.equal((await send("scan")).data.incomplete, true);
  data.fileVerdicts = [];
  item.finalUrl = original;

  const initial = data.feeds;
  failure = "phish";
  assert.deepEqual((await send("update")).data.failed, ["phishing"]);
  assert.deepEqual(data.feeds, initial);
  assert.equal((await send("scan")).data.incomplete, true);
  failure = "both";
  assert.ok((await send("update")).error);
  assert.equal(data.sigBuild, 1);
  assert.deepEqual(data.feeds, initial);
  failure = "";
  rejectRules = true;
  rules = rules.filter(rule => rule.id !== 91);
  assert.ok((await send("update")).error);
  assert.equal((await send("scan")).data.incomplete, true);
  assert.equal(data.sigBuild, 1);
  rejectRules = false;
  await Promise.all([send("update"), send("update")]);
  assert.equal(data.sigBuild, 1);
  failure = "truncated";
  assert.deepEqual((await send("update")).data.failed, ["phishing"]);
  assert.deepEqual(data.feeds, initial);
  failure = "";

  await storage.local.set({ enabled: false });
  await wait(0);
  assert.equal(ads, false);
  assert.deepEqual(rules, []);
  assert.deepEqual(registered, []);
  assert.ok((await send("scan")).error);
  assert.ok((await send("update")).error);
  await storage.local.set({ enabled: true, shields: { ads: false, downloads: false } });
  await Promise.all(downloads.onCreated.emit(item));
  assert.equal(item.state, "in_progress");
  assert.equal(ads, false);
  await storage.local.set({ shields: { web: false } });
  await Promise.all(downloads.onChanged.emit({ id: 1, finalUrl: {} }));
  assert.equal(item.state, "interrupted");
  assert.ok((await send("journal")).data.some(entry => entry.type === "downloads"));
  assert.equal(data.history, undefined);
  assert.deepEqual(rules.map(rule => rule.id), [1, 2, 3, 4, 90, 91, 92, 93, 1000, 2000, 3000, 4000]);
  await storage.local.set({ shields: { tracking: false } });
  await wait(0);
  assert.equal(ads, true);
  assert.deepEqual(rules.map(rule => rule.id), [50, 90, 91, 92, 93, 100, 1000, 2000, 4000, 5000]);
  assert.deepEqual(registered.map(s => s.id).sort(), ["silkguard-ads", "silkguard-code", "silkguard-forms", "silkguard-insert"]);
  await storage.local.set({ shields: { ads: false } });
  await wait(0);
  assert.equal(ads, false);
  assert.deepEqual(rules.map(rule => rule.id), [1, 2, 3, 4, 50, 90, 91, 92, 93, 100, 1000, 3000, 5000]);
  assert.equal(registered.length, 4);

  Object.assign(item, { state: "in_progress", finalUrl: "https://safe.test", filename: "Инвойс.pdf.exe" });
  await Promise.all(downloads.onChanged.emit({ id: 1, filename: { current: item.filename } }));
  assert.equal(item.state, "interrupted");
  assert.match(notices.at(-1).message, /скрывает его тип/);
  const count = notices.length;
  Object.assign(item, { state: "in_progress", incognito: true });
  await Promise.all(downloads.onCreated.emit(item));
  assert.equal(item.state, "interrupted");
  assert.equal(notices.length, count);

  registered = [];
  chrome.scripting.registerContentScripts = async () => { throw new Error("site access denied"); };
  await storage.local.set({ shields: { ads: true } });
  await wait(0);
  assert.equal(data.ruleError, true);
  assert.equal(ads, true);
  assert.ok(rules.some(rule => rule.id === 1));
  assert.equal((await send("scan")).data.incomplete, true);
});

test("independent RTC control, strict session policy and native scan opt-in", async t => {
  const config = { enabled: true };
  const notices = [], requests = [], states = [];
  let rules = [], level = "controllable_by_this_extension", rtc = "default";
  globalThis.chrome = {
    storage: { session: { set: async ({ downloadCheck }) => states.push(downloadCheck.status) }, local: { get: async () => config, set: async patch => Object.assign(config, patch) } },
    permissions: { request: async () => true },
    privacy: { services: { safeBrowsingEnabled: { get: async () => ({ value: true }) } }, network: { webRTCIPHandlingPolicy: {
      get: async () => ({ value: rtc, levelOfControl: level }),
      async set({ value }) { rtc = value; level = "controlled_by_this_extension"; },
      async clear() { rtc = "default"; level = "controllable_by_this_extension"; },
    } } },
    declarativeNetRequest: {
      getSessionRules: async () => rules,
      async updateSessionRules({ removeRuleIds, addRules = [] }) {
        rules = rules.filter(r => !removeRuleIds.includes(r.id)).concat(addRules);
      },
    },
    notifications: { create: async n => notices.push(n) },
    downloads: { search: async () => [{ state: "complete", exists: true, filename: "/downloads/doc.pdf" }] },
    runtime: { async sendNativeMessage(host, data) { requests.push(data); return { status: "infected" }; } },
  };
  t.after(() => { delete globalThis.chrome; });
  const controls = await import("../engine/controls.js?test");
  await controls.safeBrowsingStatus();
  assert.match(notices.at(-1).message, /включён/);
  await controls.setRTC(true);
  assert.equal(rtc, "disable_non_proxied_udp");
  await controls.setRTC(false);
  assert.equal(rtc, "default");
  level = "controlled_by_other_extensions";
  await assert.rejects(controls.setRTC(true));
  assert.equal(rtc, "default");
  const tab = { id: 33, url: "https://example.test/a" };
  await controls.toggleStrict(tab);
  assert.deepEqual(rules[0].condition.tabIds, [33]);
  assert.equal(rules[0].condition.urlFilter, "|https://example.test/");
  assert.equal(rules[0].action.responseHeaders[0].operation, "append");
  await controls.toggleStrict(tab);
  assert.equal(rules.length, 0);
  await controls.scanCompleted(5);
  assert.equal(requests.length, 0);
  config.scanner = true;
  await controls.scanCompleted(5);
  assert.deepEqual(requests, [{ op: "scan", path: "/downloads/doc.pdf" }]);
  assert.match(notices.at(-1).message, /doc.pdf/);
  assert.equal(config.fileVerdicts[0].status, "infected");
  assert.deepEqual(states, ["scanning", "infected"]);
  assert.ok(!JSON.stringify(config.fileVerdicts).includes("doc.pdf"));
  config.enabled = false;
  await controls.scanCompleted(5);
  assert.equal(requests.length, 1);
  await assert.rejects(controls.toggleStrict(tab));
});
