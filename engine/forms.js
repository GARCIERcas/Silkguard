// Only inspect control metadata and destinations. Never access input values.
(() => {
  // Named controls can shadow form.action, form.method and even form.elements.
  const getter = key => Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, key).get;
  const action = getter("action"), method = getter("method"), elements = getter("elements");
  const sensitive = /(?:^|\s)(?:current-password|new-password|one-time-code|cc-number|cc-csc)(?:\s|$)/i;

  window.addEventListener("submit", event => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || !event.cancelable) return;
    const button = event.submitter;
    const verb = button?.hasAttribute("formmethod") ? button.formMethod : method.call(form);
    if (verb === "dialog") return;
    let found = false, named = false;
    for (const field of elements.call(form)) {
      if (!(field instanceof HTMLInputElement) || field.matches(":disabled") || field.type === "hidden") continue;
      if (field.type !== "password" && !sensitive.test(field.getAttribute("autocomplete") || "")) continue;
      found = true;
      if (field.name) { named = true; break; }
    }
    if (!found) return;
    const destination = button?.hasAttribute("formaction") ? button.formAction : action.call(form);
    let url;
    try { url = new URL(destination, document.baseURI); } catch { /* block invalid actions */ }
    const http = url?.protocol === "http:";
    const blocked = !url || (!http && url.protocol !== "https:") ||
      (http && location.protocol === "https:") || url.username || url.password;
    if (!blocked) {
      const risks = [];
      if (http && !(window.isSecureContext && url.origin === location.origin)) {
        risks.push("Соединение с получателем не зашифровано.");
      }
      if (url.origin !== location.origin) risks.push("Данные получит другой сайт или порт.");
      if (named && verb === "get") risks.push("Данные могут попасть в адресную строку и историю.");
      if (!risks.length || window.confirm(
        "Silkguard · В форме есть конфиденциальные данные.\n" + risks.join("\n") +
        "\n\nСтраница: " + location.origin + "\nПолучатель: " + url.origin +
        "\n\nПродолжить отправку?"
      )) return;
    }
    event.preventDefault();
    event.stopImmediatePropagation();
    if (blocked && event.isTrusted) {
      chrome.runtime.sendMessage({ type: "blockedForm", origin: url?.origin }).catch(() => {});
    }
    if (blocked) window.alert("Silkguard заблокировал отправку конфиденциальных данных. " +
      (http ? "Незащищённый адрес получателя: " + url.origin : "Небезопасный адрес получателя."));
  }, true);
})();
