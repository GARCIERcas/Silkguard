import { filters, write } from "./worker-wasm.js";

// Chrome may reorder domains and resource types. Compare the entire condition,
// including unexpected exclusions, without serializing the multi-MB rule set.
function matches(expected, actual, script = false) {
  if (!actual) return false;
  for (const [key, value] of Object.entries(expected)) {
    const stored = actual[key];
    if (!Array.isArray(value)) {
      if (value !== stored) return false;
      continue;
    }
    if (!Array.isArray(stored) || stored.length !== value.length) return false;
    if (value.every((entry, i) => entry === stored[i])) continue;
    if ([...value, ...stored].some(s => typeof s !== "string" || s.includes("\0"))) return false;
    const left = value.join("\0"), right = stored.join("\0");
    if (left.length !== right.length) return false;
    const split = write(left);
    const size = split + write(right, split);
    if (!filters.same_entries(size, split, script && key === "js")) return false;
  }
  return true;
}

export function ruleChanges(expected, installed) {
  const remove = new Map(installed.map(rule => [rule.id, rule]));
  const addRules = [];
  for (const rule of expected) {
    const current = remove.get(rule.id);
    if (current?.action.type === rule.action.type &&
        (current.priority ?? 1) === (rule.priority ?? 1) &&
        matches(rule.condition, current.condition) &&
        Object.keys(rule.condition).length === Object.keys(current.condition).length) {
      remove.delete(rule.id);
    } else {
      addRules.push(rule);
    }
  }
  return { removeRuleIds: [...remove.keys()], addRules };
}

export function scriptMatches(script, installed) {
  return matches(script, installed, true) && !installed.excludeMatches?.length;
}
