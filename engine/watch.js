// Network rules block known sources before delivery. This observer is a
// fallback for dangerous inline code; it cannot undo previously executed JS.
(() => {
  const { classify, scriptType } = globalThis.silkguardCode;
  let sent = false;
  function inspect(node) {
    if (sent || !(node instanceof HTMLScriptElement) || node.src ||
        !(node.type === "application/x-silkguard-blocked" || scriptType.test(node.type.trim()))) return;
    const reason = classify(node.textContent.slice(0, 262144));
    if (!reason || reason === "encoded") return;
    sent = true;
    observer.disconnect();
    chrome.runtime.sendMessage({ type: "inlineRisk", reason }).catch(() => {});
  }
  const observer = new MutationObserver(records => {
    for (const record of records) {
      if (sent) return;
      if (record.target instanceof HTMLScriptElement) inspect(record.target);
      for (const node of record.addedNodes) {
        if (node.nodeType !== Node.ELEMENT_NODE) continue;
        if (node instanceof HTMLScriptElement) inspect(node);
        else if (node.firstElementChild) {
          for (const script of Element.prototype.querySelectorAll.call(node, "script:not([src])")) inspect(script);
        }
      }
    }
  });
  observer.observe(document, { childList: true, subtree: true });
  for (const node of document.scripts) inspect(node);
})();
