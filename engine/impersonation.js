import { filters, write, readText } from "./worker-wasm.js";

// Rust enumerates variants. Chrome's URL parser provides the same IDNA
// normalization for DNR and for URLs later inspected by the extension.
const lookalikes = new Set(readText(filters.login_variants()).split("\n")
  .map(domain => new URL("https://" + domain).hostname));
if (!filters.set_variants(write([...lookalikes].join("\n")))) throw new Error("Invalid lookalike index");
const patterns = readText(filters.login_patterns()).split("\n");

export function loginRules() {
  const resourceTypes = ["main_frame", "sub_frame"];
  const rules = [];
  for (const regexFilter of patterns) {
    rules.push({ id: 90 + rules.length, condition: { regexFilter, resourceTypes } });
    if (rules.length === 1) rules.push({ id: 91, condition: { requestDomains: [...lookalikes], resourceTypes } });
  }
  return rules;
}

export function impersonatesLogin(host) {
  return !!filters.impersonates(write(host));
}
