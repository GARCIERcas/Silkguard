import { test } from "node:test";
import assert from "node:assert/strict";
import { parseFeed, buildRules, unsafeUrl, unsafeDownload, indexFeeds, fetchFeed } from "../engine/signatures.js";
import { category } from "../engine/stats.js";

const domains = Array.from({ length: 2100 }, (_, i) => `bad${i}.test`);
const feeds = { web: domains.join("\n"), phishing: "fake.test" };

test("hosts and domains lists are normalized and filtered", () => {
  const text = domains.map(host => "0.0.0.0 " + host.toUpperCase() + " # comment").join("\r\n");
  assert.equal(parseFeed(text + "\nbad0.test\ngoogle.com\n||filter^\n*.org\narmy\nphishing.army"), feeds.web);
  assert.throws(() => parseFeed("<html>error</html>"));
  assert.throws(() => parseFeed("one.test\n".repeat(1000)));
});

test("filter exceptions apply across batches and preserve literal path case", () => {
  const rows = [
    "[Adblock Plus 2.0]", "! Title: EasyList", ...domains.map(h => "||" + h + "^"),
    "||BAD2.test^", "||GOOGLE.com/keep.js", "||BAD1.test/skip.js", "||cdn.test/Logo.js^",
    "||cdn.test/Logo.js^", "@@||sub.Bad1.test/path", "@@||BAD1.test^",
  ];
  const ads = parseFeed(rows.join("\r\n"), "ads");
  const expected = domains.filter(h => h !== "bad1.test");
  assert.deepEqual(ads.split("\n"), [...expected, "||cdn.test/Logo.js^"]);
  const rules = buildRules({}, { ads }).filter(r => r.id >= 2000);
  assert.deepEqual(rules.map(r => r.id), [2000, 2001, 6000]);
  assert.deepEqual(rules.slice(0, 2).flatMap(r => r.condition.requestDomains), expected);
  assert.equal(rules[2].condition.urlFilter, "||cdn.test/Logo.js^");
  assert.throws(() => buildRules({}, { ads: "good.test\n||cdn.test/*" }), /Invalid stored feed/);
});

test("reject HTTP failures and oversized feeds", async t => {
  t.mock.method(globalThis, "fetch", async () => new Response(feeds.web, { status: 403 }));
  await assert.rejects(fetchFeed(""), /403/);
  fetch.mock.mockImplementation(async () => new Response("a".repeat(4500001)));
  await assert.rejects(fetchFeed(""), /Oversized/);
});

test("DNR covers top-level navigation, splits batches and respects individual switches", () => {
  const rules = buildRules({}, feeds);
  const web = rules.filter(rule => rule.id >= 100 && rule.id < 1000);
  assert.equal(web.length, 2);
  assert.equal(new Set(rules.map(r => r.id)).size, rules.length);
  assert.ok(web[0].condition.resourceTypes.includes("main_frame"));
  assert.deepEqual(web.flatMap(r => r.condition.requestDomains), domains);
  assert.deepEqual(buildRules({ enabled: false }, feeds), []);
  const single = buildRules({ shields: { web: false, tracking: false } }, feeds);
  assert.deepEqual(single.map(r => r.id), [90, 91, 92, 93, 1000]);
  assert.ok(buildRules({ shields: { phishing: false } }, feeds).every(r => r.id < 1000));
});

test("matches domain boundaries, redirects and Chrome danger signals", () => {
  const hosts = indexFeeds(feeds);
  for (const url of ["https://a.fake.test./", "blob:https://bad1.test/id", "http://FAKE.test:81"]) {
    assert.ok(unsafeUrl(url, hosts));
  }
  for (const url of ["https://notfake.test", "chrome://fake.test", "https://fake.test@safe.test/", "garbage"]) {
    assert.ok(!unsafeUrl(url, hosts));
  }
  assert.ok(unsafeDownload({ finalUrl: "https://bad1.test/file" }, hosts));
  assert.ok(unsafeDownload({ danger: "content" }, hosts));
  assert.ok(!unsafeDownload({ danger: "safe", url: "https://safe.test" }, hosts));
});

test("filter feeds honor exceptions, skip scripts and never classify trackers as malware", () => {
  const title = "[Adblock Plus 2.0]\n! Title: EasyList\n";
  const list = [
    ...domains.map(host => "||" + host + "^"),
    "@@||sub.bad1.test/file", "||with-option.test^$third-party", "||scope.test^$domain=example.org",
    "||inject.test^$redirect=example.js", "||github.io^", "||easylist.to^", "example.org##.some-class",
  ].join("\n");
  const ads = parseFeed(title + list, "ads");
  assert.throws(() => parseFeed(title + list, "tracking"));
  const names = new Set(ads.split("\n"));
  assert.equal(names.size, domains.length);
  assert.ok(names.has("with-option.test"));
  for (const host of ["bad1.test", "scope.test", "inject.test", "github.io", "easylist.to"]) {
    assert.ok(!names.has(host), host);
  }
  const combined = { ads, tracking: "metric.test", web: "malware.test" };
  assert.deepEqual([...indexFeeds(combined)], ["malware.test"]);
  const rules = buildRules({}, combined).filter(rule => rule.id >= 2000);
  assert.ok(rules.length === 3 && rules.every(rule => rule.condition.domainType === "thirdParty"));
  assert.deepEqual(buildRules({ shields: { ads: false, tracking: false } }, combined).map(r => r.id), [50, 90, 91, 92, 93, 100]);
});

test("dangerous file disguises are detected without flagging ordinary installers or directory names", () => {
  const hosts = new Set();
  for (const filename of ["receipt.pdf.exe", "image.JPG (1).SCR", "scan\u202efdp.exe", "invoice.docx.\u200bCMD"]) {
    assert.equal(unsafeDownload({ filename }, hosts), true, filename);
  }
  for (const filename of ["setup.exe", "docs.zip", "D:\\dir.pdf\\tool.exe", "photo.jpg.png", "report.pdf", "run.sh"]) {
    assert.equal(unsafeDownload({ filename }, hosts), false, filename);
  }
  assert.ok(unsafeDownload({ finalUrl: "https://example.org/invoice.pdf%2Eexe?dl=1" }, hosts));
  assert.ok(!unsafeDownload({ finalUrl: "https://example.org/?dl=invoice.pdf.exe" }, hosts));
});

test("supplementary lists, literal paths, IDNs and login impersonation respect switches", () => {
  const title = "[Adblock Plus 2.0]\n! Title: RU, UA, UZ, KZ\n";
  const regional = parseFeed(title + domains.map(h => "||" + h + "^").join("\n") +
    "\n||cdn.test/banners/ad.js^\n||skip.test/banner.js\n@@||skip.test/banner.js\n||bad.xn--p1ai^", "regional");
  const extra = { regional, tif: "bad.test" };
  const rules = buildRules({}, extra);
  assert.ok(rules.some(r => r.id >= 4000 && r.id < 5000 && r.condition.requestDomains.includes("bad.xn--p1ai")));
  assert.deepEqual(rules.filter(r => r.id >= 8000).map(r => r.condition.urlFilter), ["||cdn.test/banners/ad.js^"]);
  assert.ok(rules.find(r => r.id === 5000).condition.resourceTypes.includes("main_frame"));
  const regex = new RegExp(rules.find(r => r.id === 90).condition.regexFilter);
  assert.ok(regex.test("https://accounts.google.com.example.test/"));
  assert.ok(!regex.test("https://accounts.google.com/"));
  assert.deepEqual(buildRules({ shields: { ads: false, web: false, phishing: false, tracking: false } }, extra), []);
  assert.ok(unsafeDownload({ referrer: "https://bad.test/" }, indexFeeds(extra)));
  assert.ok(unsafeDownload({ filename: "отчёт.pdf.msix" }, new Set()));
});

test("journal categories separate static ads, extra sources and security rules", () => {
  const ids = [1, 1, 90, 100, 1000, 4000, 5000, 6000, 7000, 8000];
  assert.deepEqual(ids.map((ruleId, i) => category({ ruleId, rulesetId: i ? "_dynamic" : "ads" })),
    ["ads", "tracking", "phishing", "web", "phishing", "ads", "web", "ads", "tracking", "ads"]);
});
