export const categories = ["other", "ads", "tracking", "phishing", "web", "form", "mining"];

export function category(rule) {
  const id = rule?.ruleId;
  if (rule?.rulesetId === "ads") return "ads";
  if (id === 50) return "mining";
  if (id >= 90 && id < 100) return "phishing";
  if (id >= 100 && id < 1000) return "web";
  if (id >= 1 && id <= 4) return "tracking";
  return ["other", "phishing", "ads", "tracking", "ads", "web", "ads", "tracking", "ads"]
    [Math.floor(id / 1000)] || "other";
}

export function ruleCategory(rule) {
  return categories.indexOf(category(rule));
}

export function networkSummary(matches, cursor) {
  const latest = new Map();
  for (const { rule, timeStamp } of matches) {
    const type = category(rule);
    if ((type === "ads" || type === "tracking") && timeStamp > (latest.get(type) ?? cursor)) {
      latest.set(type, timeStamp);
    }
  }
  return Array.from(latest, ([type, at]) => ({ type, at }));
}
