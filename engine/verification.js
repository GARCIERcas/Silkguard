// ClickFix warning. Inspect a bounded text sample on load and after interaction.
// No clipboard, input values, persistent observer or messages to the worker.
(() => {
  const challenge = /captcha|капч[ауи]|не робот|вы (?:— )?человек|проверк[ау] безопасности|verify (?:that )?you(?: are|'re) (?:a )?human|human verification|security check/i;
  const steps = /(?:\bwin(?:dows)?(?: key)?|⊞|🪟)\s*(?:\+|и|and)\s*[rк](?!\p{L}).{0,240}?(?:ctrl|control)\s*(?:\+|и|and)\s*[vм](?!\p{L}).{0,160}?(?:enter|ввод)/iu;
  const skip = "script,style,noscript,template,input,textarea,select,pre,code,[hidden],[aria-hidden=true],[contenteditable]";

  function suspicious(root) {
    if (!root || root.closest(skip)) return false;
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
      acceptNode(node) {
        if (node.nodeType === Node.ELEMENT_NODE && node.matches(skip)) return NodeFilter.FILTER_REJECT;
        return NodeFilter.FILTER_ACCEPT;
      },
    });
    let text = "";
    for (let i = 0; i < 500 && text.length < 8192; i++) {
      const node = walker.nextNode();
      if (!node) break;
      if (node.nodeType === Node.TEXT_NODE) text += " " + node.substringData(0, 1024);
    }
    text = text.normalize("NFKC").replace(/\p{Cf}/gu, "").replace(/\s+/g, " ");
    const match = steps.exec(text);
    if (!match) return false;
    const sample = text.slice(Math.max(0, match.index - 600), match.index + match[0].length + 300);
    return !!(globalThis.silkguardCode.analyze(sample.toLowerCase(), "challenge") ?? challenge.test(sample));
  }

  let first, later, warned = false;
  function check(target) {
    if (warned || document.hidden || document.designMode === "on") return;
    const panel = target?.closest('dialog,[role="dialog"],[aria-modal="true"],section,main');
    if (!suspicious(panel) && !suspicious(document.body)) return;
    warned = true;
    window.removeEventListener("click", clicked, true);
    window.alert("Silkguard · Похоже на поддельную проверку человека (ClickFix).\n\n" +
      "Не вставляйте и не запускайте команды из буфера обмена. Закройте эту вкладку.");
  }
  function schedule(target) {
    clearTimeout(first);
    clearTimeout(later);
    first = setTimeout(() => check(target), 100);
    later = setTimeout(() => check(target), 1500);
  }
  function clicked(event) {
    if (event.isTrusted && event.target instanceof Element) schedule(event.target);
  }
  window.addEventListener("click", clicked, true);
  window.addEventListener("DOMContentLoaded", () => schedule(), { once: true });
})();
