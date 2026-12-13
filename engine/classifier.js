// Isolated copy of the page-world rules. The parity test keeps both in sync.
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
  globalThis.silkguardCode = { classify, scriptType };
})();
