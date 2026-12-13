// Only inspect control metadata and destinations. Never access input values.
(() => {
  const { wasm } = globalThis.silkguardCode;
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
    const https = url?.protocol === "https:", secure = location.protocol === "https:";
    const credentials = !!(url?.username || url?.password);
    const external = url?.origin !== location.origin, get = named && verb === "get";
    const flags = wasm?.form(http, https, secure, credentials, window.isSecureContext, external, get);
    const blocked = wasm ? flags & 8 : (!http && !https) || (http && secure) || credentials;
    if (!blocked) {
      const risks = [];
      if (wasm ? flags & 1 : http && !(window.isSecureContext && !external)) {
        risks.push("Соединение с получателем не зашифровано.");
      }
      if (wasm ? flags & 2 : external) risks.push("Данные получит другой сайт или порт.");
      if (wasm ? flags & 4 : get) risks.push("Данные могут попасть в адресную строку и историю.");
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
