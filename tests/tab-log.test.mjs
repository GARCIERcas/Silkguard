import { test } from "node:test";
import assert from "node:assert/strict";
import { asBlock, mergeBlocks, listenForTabBlocks } from "../engine/tab-log.js";
import { categories } from "../engine/stats.js";
import { feedSize, parseFeed, downloadRisk, indexFeeds } from "../engine/signatures.js";

const rule = { rulesetId: "_dynamic", ruleId: 1 };
const request = { tabId: 27, type: "script", url: "https://foo.test/path?secret=1234" };

test("only blocking rules are attributed and paths never reach session records", () => {
  const block = asBlock(rule, request, 10);
  assert.deepEqual(block, { host: "foo.test", kind: 2, resource: "script", at: 10 });
  assert.equal(asBlock({ rulesetId: "_session", ruleId: 50 }, request, 10), undefined);
  assert.equal(asBlock(rule, { ...request, tabId: -1 }, 10), undefined);
  assert.equal(asBlock(rule, { ...request, type: "main_frame" }, 10), undefined);
  assert.equal(categories[asBlock({ ...rule, ruleId: 50 }, request, 10).kind], "mining");
  assert.equal(categories[asBlock({ rulesetId: "ads", ruleId: 1 }, request, 10).kind], "ads");
});

test("Journal groups by hostname, resource type and category, newest first", () => {
  const item = asBlock(rule, request, 1);
  const a = mergeBlocks(null, [item, { ...item, at: 2, resource: "image" }]);
  const b = mergeBlocks(a, [{ ...item, kind: 1, at: 3 }, { ...item, at: 4 }]);
  assert.ok(!("total" in b));
  assert.equal(b.rows.length, 3);
  assert.deepEqual(b.rows.map(row => row.at), [4, 3, 2]);
  assert.ok(b.rows.every(row => !("count" in row)));
  const many = mergeBlocks(b, Array.from({ length: 160 }, (_, i) => ({ ...item, host: i + ".test" })));
  assert.equal(many.truncated, true);
  assert.equal(many.rows.length, 80);
  assert.equal(many.rows[0].host, "159.test");
});

test("tab isolation, navigation, close, pending event cancellation and incognito", async t => {
  const data = {};
  const event = () => ({ addListener(handler) { this.emit = handler; } });
  const tabs = { onRemoved: event(), onUpdated: event(), get: async id => ({
    url: "https://same.test/", incognito: id === 3,
  }) };
  const debug = event();
  globalThis.chrome = {
    storage: { session: {
      async get(key) { return { [key]: data[key] }; },
      async set(patch) { Object.assign(data, patch); },
      async remove(key) { delete data[key]; },
    } },
    tabs, runtime: { onMessage: event() }, declarativeNetRequest: { onRuleMatchedDebug: debug },
  };
  t.after(() => { delete globalThis.chrome; });
  const formTimes = [];
  const log = listenForTabBlocks(job => job(), assert.fail, async at => formTimes.push(at));
  for (const id of [1, 2, 3]) {
    debug.emit({ request: { ...request, tabId: id }, rule });
    await log.flush(id);
  }
  assert.equal(data["site:1"].rows.length, 1);
  assert.equal(data["site:2"].rows.length, 1);
  assert.equal(data["site:3"], undefined);
  assert.ok(!JSON.stringify(data).includes("secret"));
  debug.emit({ request: { ...request, tabId: 1 }, rule });
  await tabs.onUpdated.emit(1, { status: "loading" });
  await log.flush(1);
  assert.equal(data["site:1"], undefined);
  assert.equal(data["site:2"].rows.length, 1);
  const form = { type: "blockedForm", origin: "http://receiver.test/path?value=secret" };
  chrome.runtime.onMessage.emit(form, { tab: { id: 2 }, url: "https://same.test/" });
  chrome.runtime.onMessage.emit(form, { tab: { id: 3, incognito: true }, url: "https://same.test/" });
  await log.flush(2);
  assert.equal(formTimes.length, 1);
  assert.equal(data["site:2"].rows.length, 2);
  assert.equal(data["site:2"].rows[0].host, "receiver.test");
  assert.ok(!JSON.stringify(data).includes("secret"));
  await tabs.onRemoved.emit(2);
  assert.deepEqual(data, {});
});

test("Rust feed and download checks reject malformed input and accept literal records", () => {
  const base = Array.from({ length: 110 }, (_, i) => "ok" + i + ".test").join("\n");
  const extra = "127.0.0.1 SUB.Example.TEST # inline\nno-.test\n.foo.test\nbad..test\nok.xn--p1ai";
  const parsed = parseFeed(base + "\n" + extra, "web");
  assert.equal(feedSize(parsed), 112);
  assert.equal(feedSize(""), 0);
  assert.ok(parsed.endsWith("sub.example.test\nok.xn--p1ai"));
  assert.ok(downloadRisk({ filename: "Отчёт.docx (37).CMD" }, new Set()));
  assert.ok(downloadRisk({ filename: "report.pdf", mime: "Application/X-MSDOWNLOAD; extra" }, new Set()));
  assert.equal(downloadRisk({ filename: "setup.msi" }, new Set()), "");
});

test("Rust domain indexes keep exact and suffix lookups separate across feed updates", () => {
  const maximum = ["a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61)].join(".");
  const old = indexFeeds({ tif: "xyz.test\nbad.test\n" + maximum, web: "abc.test", ads: "ad.test" });
  const updated = indexFeeds({ phishing: "new.test" });
  assert.ok(old.has(maximum) && old.has("xyz.test") && old.has("abc.test"));
  assert.ok(old.matches("deep.sub.bad.test") && !old.has("deep.sub.bad.test"));
  assert.ok(!old.matches("notbad.test") && !old.matches("bad.test.example") && !old.matches("ad.test"));
  assert.ok(!updated.matches("bad.test") && updated.matches("new.test"));
  assert.throws(() => indexFeeds({ tif: "bad..test" }));
});

test("release summary uses activeTab, current document and known rules only", async t => {
  const { summary } = await import("../src/site-log.js");
  globalThis.chrome = {
    scripting: { executeScript: async () => [{ result: 100 }] },
    declarativeNetRequest: {
      async getMatchedRules(filter) {
        assert.deepEqual(filter, { tabId: 7, minTimeStamp: 100 });
        const hit = { tabId: 7, timeStamp: 101, rule };
        return { rulesMatchedInfo: [hit, hit, { ...hit, tabId: 3, rule: { ...rule, ruleId: 50 } },
          { ...hit, timeStamp: 90, rule: { ...rule, ruleId: 90 } },
          { ...hit, rule: { rulesetId: "_session", ruleId: 1 } }] };
      },
    },
  };
  t.after(() => { delete globalThis.chrome; });
  assert.deepEqual(await summary(7), [{ kind: 2, host: "", resource: "" }]);
  chrome.declarativeNetRequest.getMatchedRules = async () => { throw Error("quota"); };
  await assert.rejects(summary(7), /quota/);
});
