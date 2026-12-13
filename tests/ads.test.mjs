import { test } from "node:test";
import assert from "node:assert/strict";
import ads from "../rules/ads.json" with { type: "json" };
import { buildRules } from "../engine/signatures.js";

test("static ad rules cover network and local assets and limit navigation filtering to known redirects", () => {
  assert.equal(new Set(ads.map(r => r.id)).size, ads.length);
  for (const { id, action, condition } of ads) {
    assert.ok(Number.isInteger(id) && id > 0);
    assert.equal(action.type, "block");
    if (condition.resourceTypes.includes("main_frame")) {
      assert.equal(condition.domainType, "thirdParty");
      assert.match(condition.urlFilter, /^\|\|(?:onclickads\.net\/|onclickperformance\.com\/|popads\.net\/serve|popcash\.net\/flight\/|googleadservices\.com\/pagead\/aclk|ad\.doubleclick\.net\/ddm\/clk\/|an\.yandex\.ru\/count\/)$/);
    }
    assert.ok(condition.requestDomains || condition.urlFilter);
  }
  const network = ads.find(r => r.condition.requestDomains).condition;
  assert.ok(network.resourceTypes.includes("xmlhttprequest"));
  for (const host of ["adcolony.com", "unityads.unity3d.com", "samsungads.com", "ads.pinterest.com"]) {
    assert.ok(network.requestDomains.includes(host), host);
  }
  for (const host of ["amazonaws.com", "youtube.com", "apple.com", "cloudfront.net"]) {
    assert.ok(!network.requestDomains.includes(host), host);
  }
  const types = pattern => ads.find(r => r.condition.urlFilter === pattern).condition.resourceTypes;
  for (const script of ["/ads.js^", "/pagead.js^"]) assert.deepEqual(types(script), ["script"]);
  for (const type of ["image", "object", "xmlhttprequest"]) assert.ok(types("_ads_banner.").includes(type));
});

test("tracking rules only affect third parties and target specific services", () => {
  const rules = buildRules({ shields: { phishing: false } }, {});
  assert.ok(rules.every(r => r.condition.domainType === "thirdParty"));
  const hosts = rules.flatMap(r => r.condition.requestDomains ?? []);
  for (const host of ["sentry-cdn.com", "bugsnag.com", "luckyorange.com", "pixel.facebook.com"]) {
    assert.ok(hosts.includes(host), host);
  }
  for (const host of ["cloudfront.net", "facebook.com", "googletagmanager.com", "google.com"]) {
    assert.ok(!hosts.includes(host), host);
  }
  assert.ok(rules.some(r => r.condition.urlFilter === "||googletagmanager.com/gtag/js^"));
  assert.deepEqual(buildRules({ shields: { tracking: false, phishing: false } }, {}).map(r => r.id), [50]);
});

test("anti-tracking includes cross-site ID and fingerprint services but leaves first-party pages available", () => {
  const rules = buildRules({ shields: { phishing: false } }, {});
  const hosts = rules.flatMap(rule => rule.condition.requestDomains || []);
  for (const host of ["fpjs.io", "fpjscdn.net", "id5-sync.com", "tapad.com", "trackersimulator.org", "eviltracker.net", "do-not-tracker.org"]) {
    assert.ok(hosts.includes(host), host);
  }
  assert.ok(!hosts.includes("eff.org"));
  assert.ok(!hosts.includes("firstpartysimulator.net"));
  assert.ok(rules.every(rule => rule.condition.domainType === "thirdParty"));
  assert.deepEqual(buildRules({ enabled: false }, {}), []);
});

test("anti-mining and pop-under filters cover their target resources", () => {
  const miners = buildRules({}, {}).find(rule => rule.id === 50);
  assert.ok(miners.condition.requestDomains.includes("coinimp.com"));
  assert.ok(miners.condition.resourceTypes.includes("websocket"));
  assert.ok(!miners.condition.resourceTypes.includes("main_frame"));
  assert.ok(!buildRules({ shields: { web: false } }, {}).some(r => r.id === 50));
  assert.ok(ads.some(r => r.condition.urlFilter === "/ultimate-popunder/"));
});
