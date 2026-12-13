import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { aggregate } from "../engine/probe.js";

const binary = readFileSync(new URL("../engine/deep.wasm", import.meta.url));
const mod = new WebAssembly.Module(binary);
const rust = new WebAssembly.Instance(mod).exports;
const memory = new Uint8Array(rust.memory.buffer, rust.input(), rust.capacity());
function scan(text) {
  const { written } = new TextEncoder().encodeInto(text, memory);
  return rust.scan(written);
}

test("packaged Rust analyzer runs offline, never reads previous samples or out of bounds", () => {
  assert.deepEqual(WebAssembly.Module.imports(mod), []);
  assert.equal(scan("WebAssembly stratum"), 2);
  assert.equal(scan("ordinary form"), 0);
  assert.equal(scan(""), 0);
  assert.equal(rust.scan(memory.length + 1), 0);
  assert.equal(scan("a".repeat(memory.length)), 0);
});

test("Rust checks combined indicators and one layer of literal Base64 without executing input", () => {
  assert.equal(scan("CoinHive START"), 0);
  assert.equal(scan("eval"), 0);
  assert.equal(scan("function normal() { return atob('YQ==') }"), 0);
  assert.equal(scan("eval atob"), 1);
  const marker = Buffer.from("CoinHive START").toString("base64");
  assert.equal(scan("atob('" + marker + "')"), 2);
  assert.equal(scan("atob('not_a_literal' + variable)"), 0);
  assert.equal(scan("stratum " + " ".repeat(12000) + " WebAssembly"), 0);
  assert.equal(scan(" ".repeat(8188) + "stratum WebAssembly"), 2);
});

test("frame aggregation deduplicates results and marks unavailable children", () => {
  const index = { web: new Set(["bad.test"]), phishing: new Set() };
  const doc = { scripts: 2, inline: 1, frames: 1, forms: 0, handlers: 2, rust: true, shadowRoots: 1,
    bytes: 42, external: 1, cached: 0, limited: false, risks: ["encoded"],
    sources: [{ kind: "redirect", host: "bad.test" }] };
  assert.ok(aggregate([doc], index).limited);
  const result = aggregate([doc, { ...doc, frames: 0 }], index);
  assert.equal(result.documents, 2);
  assert.equal(result.bytes, 84);
  assert.equal(result.limited, false);
  assert.deepEqual(result.risks, ["encoded", "redirectSource"]);
  assert.ok(!JSON.stringify(result).includes("bad.test"));
});
