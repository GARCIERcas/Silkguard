// The same classifier runs in the isolated scanner and in the page-world guard.
(() => {
  const scriptType = /^(?:module|(?:text|application)\/(?:java|ecma)script(?:\s*;.*)?)?$/i;
  function classify(text) {
    // Require combinations, not single occurrences of eval, clipboard or password.
    if (/\b(?:coinhive|cryptoloot|coinimp)\s*\.\s*(?:anonymous|user|client)\s*\(/i.test(text) &&
        /\.start\s*\(/i.test(text)) return "mining";
    if (/clipboard\s*\.\s*writeText\s*\(/i.test(text) &&
        /\b(?:powershell(?:\.exe)?|mshta(?:\.exe)?|wscript(?:\.exe)?)\b/i.test(text) &&
        /(?:captcha|human verification|verify you|не робот)/i.test(text)) return "clickfix";
    if (/\b(?:password|current-password|cc-number)\b/i.test(text) && /\.value\b/.test(text) &&
        /\b(?:fetch|sendBeacon|XMLHttpRequest)\s*\(/.test(text) &&
        /(?:api\.telegram\.org\/bot|discord(?:app)?\.com\/api\/webhooks\/)/i.test(text)) return "capture";
    if (/\beval\s*\(\s*(?:window\.)?atob\s*\(/.test(text)) return "encoded";
    return "";
  }

  // Parser-created scripts are not inserted via these methods. For direct DOM
  // insertions make a high-confidence match inert before handing it to Chrome.
  const apply = Reflect.apply;
  function check(node) {
    if (!(node instanceof HTMLScriptElement) || node.src || !scriptType.test(node.type.trim())) return;
    const reason = classify(node.textContent.slice(0, 262144));
    if (reason && reason !== "encoded") node.type = "application/x-silkguard-blocked";
  }
  function guard(prototype, method, multiple) {
    const original = Object.getOwnPropertyDescriptor(prototype, method);
    if (!original?.configurable || typeof original.value !== "function") return;
    Object.defineProperty(prototype, method, { ...original, value: function (...nodes) {
      if (multiple) nodes.forEach(check);
      else check(nodes[0]);
      return apply(original.value, this, nodes);
    } });
  }
  for (const name of ["appendChild", "insertBefore", "replaceChild"]) guard(Node.prototype, name, false);
  for (const name of ["append", "prepend", "replaceChildren", "before", "after", "replaceWith"]) {
    guard(Element.prototype, name, true);
  }
})();
