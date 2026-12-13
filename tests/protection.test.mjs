import { test } from "node:test";
import assert from "node:assert/strict";
import { buildRules, unsafeUrl, unsafeDownload, displayFilename, truncatedFeed } from "../engine/signatures.js";
import { ruleChanges, scriptMatches } from "../engine/integrity.js";
import { category } from "../engine/stats.js";

test("feed shrinkage is checked by entry count and size independently", () => {
  const baseline = "a.test\nb.test\nc.test\nd.test\ne.test";
  assert.ok(truncatedFeed("one-very-long-domain.test\ntwo-very-long-domains.test", baseline));
  assert.ok(truncatedFeed("a.io\nb.io\nc.io", baseline));
  assert.ok(!truncatedFeed("a.test\nb.test\nc.test", baseline));
  assert.ok(!truncatedFeed(baseline, undefined));
});

test("offline lookalike domains match across frames, scans and download sources", () => {
  const empty = new Set();
  const rule = buildRules({}, {}).find(r => r.id === 91);
  assert.deepEqual(rule.condition.resourceTypes, ["main_frame", "sub_frame"]);
  const names = rule.condition.requestDomains;
  assert.ok(names.length > 200 && names.length < 2000);
  assert.equal(names.length, new Set(names).size);
  for (const host of names) {
    assert.match(host, /^[a-z0-9.-]+$/);
    assert.ok(unsafeUrl("https://sub." + host + "/", empty));
  }
  for (const host of ["g\u043e\u043egle.com", "micr0soft.com", "p\u0430ypal.com", "y\u0430ndex.ru"]) {
    const url = new URL("https://" + host);
    assert.ok(names.includes(url.hostname));
    assert.ok(unsafeDownload({ referrer: url.href }, empty));
    assert.ok(unsafeUrl("blob:" + url.href + "id", empty));
  }
  for (const host of ["accounts.google.com", "login.microsoftonline.com", "icloud.com",
    "github.com", "ya.ru", "gosuslugi.ru", "погода.рф", "notgoogle.com", "g00gle.com.example.test"]) {
    assert.ok(!unsafeUrl("https://" + host + "/?next=https://g00gle.com", empty), host);
  }
  assert.ok(!buildRules({ shields: { phishing: false } }, {}).some(r => r.id === 91));
  assert.equal(category({ ruleId: 91 }), "phishing");
});

test("embedded login hosts match on label boundaries, not in paths or parameters", () => {
  const patterns = buildRules({}, {}).filter(r => r.condition.regexFilter).map(r => new RegExp(r.condition.regexFilter));
  for (const [url, expected] of [
    ["https://auth.accounts.google.com.example.test/", true],
    ["https://esia.gosuslugi.ru.example.test:8443/", true],
    ["https://id.vk.com/", false],
    ["https://notaccounts.google.com.example.test/", false],
    ["https://example.test/esia.gosuslugi.ru.example.test/", false],
    ["https://example.test/?next=accounts.google.com.example.test", false],
  ]) {
    assert.equal(patterns.some(pattern => pattern.test(url)), expected);
    assert.equal(unsafeUrl(url, new Set()), expected);
  }
});

test("disguised files, sanitized notification names and additional Chrome verdicts", () => {
  const hosts = new Set();
  for (const filename of ["Счёт.pdf.url", "arch.7z (2).msixbundle", "photo.heic.lnk",
    "table.csv.\u2060xll", "image.png...exe. ", "brief.odt.library-ms", "doc.pdf.\ufeffcmd"]) {
    assert.ok(unsafeDownload({ filename }, hosts), filename);
  }
  for (const filename of ["example.url", "installer.msixbundle", "photos.zip", "run.dll", "doc.pdf.txt"]) {
    assert.ok(!unsafeDownload({ filename }, hosts), filename);
  }
  for (const danger of ["accountCompromise", "deepScannedOpenedDangerous"]) {
    assert.ok(unsafeDownload({ danger }, hosts));
  }
  assert.equal(displayFilename("C:\\folder\\report\u202efdp.exe\n"), "reportfdp.exe");
});

test("script reconciliation preserves load order and rejects new exclusions", () => {
  const spec = { js: ["first.js", "other.js"], matches: ["https://*/*", "http://*/*"] };
  const stored = structuredClone(spec);
  stored.matches.reverse();
  assert.ok(scriptMatches(spec, stored));
  assert.ok(!scriptMatches(spec, { ...stored, excludeMatches: ["https://example.test/*"] }));
  assert.ok(!scriptMatches(spec, { ...stored, js: [...spec.js].reverse() }));
  assert.ok(!scriptMatches(spec, { ...stored, js: ["first.js", "first.js"] }));
});

test("rule reconciliation replaces only changed rules and removes obsolete ones", () => {
  const rules = buildRules({}, { web: "a.test\nb.test" });
  const installed = structuredClone(rules);
  installed.find(r => r.id === 100).condition.requestDomains.reverse();
  installed.reverse();
  assert.deepEqual(ruleChanges(rules, installed), { removeRuleIds: [], addRules: [] });
  installed.find(r => r.id === 100).condition.requestDomains[1] = "b.test";
  installed.find(r => r.id === 90).action.type = "allow";
  installed.push({ id: 1001 });
  const delta = ruleChanges(rules, installed);
  assert.deepEqual(delta.removeRuleIds.sort((a, b) => a - b), [90, 100, 1001]);
  assert.deepEqual(delta.addRules.map(r => r.id), [90, 100]);
});
