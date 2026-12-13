import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { threat, inspectSources, journal, networkSummary } from "../engine/events.js";
import { downloadRisk } from "../engine/signatures.js";

const read = file => readFileSync(new URL("../engine/" + file + ".js", import.meta.url), "utf8").replaceAll("\r", "");

test("isolated and page-world classifiers stay identical and avoid single-token alarms", () => {
  const isolated = read("classifier");
  const rules = isolated.slice(isolated.indexOf("  const scriptType"), isolated.indexOf("  globalThis.silkguardCode"));
  assert.ok(rules.length > 500 && read("code").includes(rules));
  const context = {};
  runInNewContext(isolated, context);
  const { classify } = context.silkguardCode;
  assert.equal(classify("if(false) CoinHive.Anonymous('fixture').start()"), "mining");
  for (const text of ["password", "clipboard.writeText", "CoinHive", "app.start()", "window.fetch()"]) {
    assert.equal(classify(text), "");
  }
});

test("page findings distinguish requests, honor live toggles and ignore unrelated hosts", () => {
  const index = { web: new Set(["bad.test"]), phishing: new Set(["fake.test"]) };
  assert.equal(threat("sub.bad.test", {}, index), "web");
  assert.equal(threat("notbad.test", {}, index), "");
  assert.equal(threat("fake.test", { shields: { phishing: false } }, index), "");
  assert.equal(threat("bad.test", { enabled: false }, index), "");
  const risks = inspectSources({ risks: ["encoded"], sources: [
    { kind: "script", host: "bad.test" }, { kind: "script", host: "coinhive.com" },
    { kind: "form", host: "fake.test" }, { kind: "frame", host: "good.test" },
  ] }, index);
  assert.deepEqual(risks, ["encoded", "scriptSource", "formSource"]);
});

test("journal is bounded by date and count, and ignores old matches after clear", () => {
  const now = 1000000000;
  const entries = Array.from({ length: 200 }, (_, i) => ({ at: now - i }));
  assert.equal(journal(entries, [], now).length, 100);
  assert.deepEqual(journal([], [{ at: 1 }], now), []);
  const matches = [1, 2000, 1, 50, 2001].map((ruleId, i) => ({ timeStamp: i, rule: { ruleId } }));
  assert.deepEqual(networkSummary(matches, 1), [
    { type: "tracking", at: 2 }, { type: "ads", at: 4 },
  ]);
});

test("executable MIME concealed as a document is blocked without flagging ordinary binaries", () => {
  const hosts = new Set();
  const mime = "application/x-msdownload";
  assert.ok(downloadRisk({ filename: "report.pdf", mime }, hosts));
  assert.equal(downloadRisk({ filename: "tool.exe", mime }, hosts), "");
  assert.equal(downloadRisk({ filename: "report.pdf", mime: "application/octet-stream" }, hosts), "");
  assert.ok(downloadRisk({ filename: "temporary", url: "https://example.test/fixture.pdf.url" }, hosts));
});
