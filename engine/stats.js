import metrics from "./metrics.wasm.js";

const names = new Uint8Array(metrics.memory.buffer, metrics.category_names());
export const categories = new TextDecoder().decode(names.subarray(0, names.indexOf(0))).split(",");
export function ruleCategory(rule) {
  return metrics.rule_kind(rule?.ruleId || 0, rule?.rulesetId === "ads");
}

export function category(rule) {
  return categories[ruleCategory(rule)];
}

export function networkSummary(matches, cursor) {
  metrics.reset_summary();
  for (const { rule, timeStamp } of matches) {
    metrics.observe(rule.ruleId, rule.rulesetId === "ads", timeStamp, cursor);
  }
  const groups = [];
  for (let i = 0; metrics.summary_kind(i); i++) {
    groups.push({ type: categories[metrics.summary_kind(i)], at: metrics.summary_time(i) });
  }
  return groups;
}
