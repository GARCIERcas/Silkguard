import metrics from "./metrics.wasm.js";

export const categories = ["other", "ads", "tracking", "phishing", "web", "form", "mining"];
export function ruleCategory(rule) {
  return metrics.rule_kind(rule?.ruleId || 0, rule?.rulesetId === "ads");
}

export function category(rule) {
  return categories[ruleCategory(rule)];
}
