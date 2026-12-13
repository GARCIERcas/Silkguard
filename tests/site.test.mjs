import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { threat, inspectSources, journal, networkSummary } from "../engine/events.js";
import { downloadRisk } from "../engine/signatures.js";

const read = file => readFileSync(new URL("../engine/" + file + ".js", import.meta.url), "utf8").replaceAll("\r", "");

test("shared page classifier works without WebAssembly", () => {
  const scope = { WebAssembly: undefined };
  runInNewContext(read("classifier"), scope);
  for (const [text, verdict] of [
    ["if(false) CoinHive.Anonymous('fixture').start()", "mining"],
    ["CoinImp . Client ( ).start ( )", "mining"],
    ["captcha clipboard . writeText ( ) PowerShell.exe", "clickfix"],
    ["НЕ РОБОТ clipboard.writeText( ) wscript", "clickfix"],
    ["password.value fetch( ) api.telegram.org/bot", "capture"],
    ["cc-number.value sendBeacon( ) discord.com/api/webhooks/", "capture"],
    ["eval( window.atob ( ))", "encoded"],
    ["password", ""], ["clipboard.writeText", ""], ["CoinHive", ""],
    ["app.start()", ""], ["window.fetch()", ""], ["fooCoinHive.Client().start()", ""],
    ["password.value fetch( ) example.test", ""], ["eval(atobx())", ""],
  ]) {
    assert.equal(scope.silkguardCode.classify(text), verdict, text);
  }
});

test("MAIN uses the shared classifier without exposing a global, even under restrictive CSP", () => {
  for (const allow of [true, false]) {
    class Node { appendChild(child) { return child; } }
    class HTMLScriptElement {}
    const scope = { HTMLScriptElement, Node, Element: class {}, TextEncoder, atob };
    if (!allow) scope.WebAssembly = undefined;
    runInNewContext(read("insert"), scope);
    assert.equal(scope.silkguardCode, undefined);
    const script = Object.assign(new HTMLScriptElement(), { type: "", textContent: "CoinImp.Client().start()" });
    new Node().appendChild(script);
    assert.equal(script.type, "application/x-silkguard-blocked");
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

test("deep analyzer is lazy and reused across injections in the same document", async () => {
  class Element {
    get shadowRoot() { return null; }
    getAttributeNames() { return []; }
  }
  class HTMLScriptElement extends Element {}
  let node;
  const window = {};
  window.top = window;
  const scope = {
    window, atob, TextEncoder, Element, HTMLScriptElement, NodeFilter: { SHOW_ELEMENT: 1 },
    document: { createTreeWalker() {
      let next = node;
      return { nextNode() { const n = next; next = null; return n; } };
    } },
  };
  const inject = () => {
    runInNewContext(read("classifier"), scope);
    runInNewContext(read("site"), scope);
    return scope.silkguardSite;
  };
  const bytes = readFileSync(new URL("../engine/deep.wasm", import.meta.url)).toString("base64");
  assert.equal((await inject().inspect(bytes)).rust, false);
  assert.equal(scope.silkguardCode.deep, undefined);
  node = Object.assign(new HTMLScriptElement(), { type: "", textContent: "stratum WebAssembly" });
  assert.ok((await inject().inspect(bytes)).risks.includes("mining"));
  const instance = scope.silkguardCode.deep;
  assert.ok(instance);
  node.textContent = "ordinary";
  const report = await inject().inspect("");
  assert.equal(report.rust, true);
  assert.equal(report.risks.length, 0);
  assert.equal(instance, scope.silkguardCode.deep);
});
