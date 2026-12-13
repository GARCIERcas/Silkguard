// Chrome may reorder domains and resource types. Compare the entire condition,
// including unexpected exclusions, without serializing the multi-MB rule set.
function matches(expected, actual) {
  if (!actual) return false;
  for (const [key, value] of Object.entries(expected)) {
    const stored = actual[key];
    if (!Array.isArray(value)) {
      if (value !== stored) return false;
      continue;
    }
    if (!Array.isArray(stored) || stored.length !== value.length) return false;
    if (value.every((entry, i) => entry === stored[i])) continue;
    const remaining = new Set(stored);
    if (!value.every(entry => remaining.delete(entry))) return false;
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
  return matches(script, installed) && !installed.excludeMatches?.length &&
    (!script.js || script.js.every((path, i) => path === installed.js[i]));
}
