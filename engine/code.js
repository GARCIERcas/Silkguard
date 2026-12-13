// Runs in MAIN. Bundled with the shared classifier by tools/build-wasm.ps1.
function guardInsertions({ classify, scriptType }) {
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
}
