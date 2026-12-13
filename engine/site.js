// Manual inspection in the extension's isolated world. Only counters, risk keys
// and hostnames leave this document. Do not execute code or read input values.
(() => {
  const { classify, scriptType } = globalThis.silkguardCode;
  const secret = /(?:password|current-password|one-time-code|cc-number|cc-csc)/i;
  const flags = ["encoded", "mining", "capture", "clickfix", "keyCapture", "wallet"];
  const get = (node, name) => Element.prototype.getAttribute.call(node, name);

  async function inspect(binary) {
    const main = window === window.top;
    const result = { scripts: 0, inline: 0, forms: 0, frames: 0, handlers: 0, shadowRoots: 0,
      external: 0, cached: 0, bytes: 0, rust: false, limited: false, sources: [], risks: [] };
    const seen = new Set(), risks = new Set(), resources = new Map();
    const encoder = new TextEncoder();
    let remaining = main ? 4194304 : 524288;
    let wasm, buffer, attempted = false;
    // No compile for empty frames. Reuse exports across manual scans of this document.
    function prepare() {
      attempted = true;
      try {
        wasm = globalThis.silkguardCode.deep ??= new WebAssembly.Instance(
          new WebAssembly.Module(Uint8Array.from(atob(binary), ch => ch.charCodeAt(0)))).exports;
        buffer = new Uint8Array(wasm.memory.buffer, wasm.input(), wasm.capacity());
        result.rust = true;
      } catch { result.limited = true; }
    }

    function source(raw, kind) {
      try {
        const url = new URL(raw, document.baseURI);
        if (!/^https?:$/.test(url.protocol)) return;
        if (location.protocol === "https:" && url.protocol === "http:" && kind === "script") risks.add("mixed");
        const key = kind + ":" + url.hostname;
        if (seen.has(key)) return;
        if (seen.size >= 300) { result.limited = true; return; }
        seen.add(key);
        result.sources.push({ kind, host: url.hostname });
      } catch { /* malformed URL */ }
    }
    function check(code) {
      if (!code) return;
      if (!remaining) { result.limited = true; return; }
      if (!attempted) prepare();
      const limit = Math.min(remaining, buffer?.length || 262144);
      const sample = code.slice(0, limit);
      const risk = classify(sample);
      if (risk) risks.add(risk);
      if (!wasm) { remaining -= sample.length; return; }
      const { read, written } = encoder.encodeInto(sample, buffer.subarray(0, limit));
      if (read < code.length) result.limited = true;
      const bits = wasm.scan(written);
      for (let i = 0; i < flags.length; i++) if (bits & (1 << i)) risks.add(flags[i]);
      result.bytes += written;
      remaining -= written;
    }

    function form(node) {
      result.forms++;
      // Named controls can mask the form's getters.
      const property = key => Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, key).get.call(node);
      const elements = property("elements");
      const targets = new Set([property("action")]);
      let sensitive = false;
      if (elements.length > 200) result.limited = true;
      for (let n = 0; n < Math.min(elements.length, 200); n++) {
        const field = elements[n];
        if (field.matches(":disabled")) continue;
        if (field instanceof HTMLInputElement && secret.test(field.type + " " + get(field, "autocomplete"))) sensitive = true;
        if (field.formAction && get(field, "formaction") !== null) targets.add(field.formAction);
      }
      for (const action of targets) {
        source(action, "form");
        if (!sensitive) continue;
        try {
          const to = new URL(action, document.baseURI);
          if (to.protocol !== "https:" || location.protocol === "http:") risks.add("insecureForm");
          if (to.origin !== location.origin) risks.add("externalForm");
        } catch { risks.add("insecureForm"); }
      }
    }

    function visit(node) {
      if (node instanceof HTMLScriptElement && scriptType.test(node.type.trim())) {
        result.scripts++;
        if (node.src) {
          source(node.src, "script");
          result.external++;
          if (resources.size < 100) resources.set(node.src, (resources.get(node.src) || 0) + 1);
          else result.limited = true;
        } else { result.inline++; check(node.textContent); }
      } else if (node instanceof HTMLIFrameElement || node instanceof HTMLFrameElement) {
        result.frames++;
        if (node.src) source(node.src, "frame");
      } else if (node instanceof HTMLFormElement) form(node);
      else if (node instanceof HTMLObjectElement && node.data) source(node.data, "embed");
      else if (node instanceof HTMLEmbedElement && node.src) source(node.src, "embed");
      else if (node instanceof HTMLMetaElement && node.httpEquiv.toLowerCase() === "refresh") {
        const target = /;\s*(?:url\s*=\s*)?["']?([^"']+)/i.exec(node.content);
        if (target) source(target[1], "redirect");
      }
      const attrs = Element.prototype.getAttributeNames.call(node);
      if (attrs.length > 100) result.limited = true;
      for (let i = 0; i < Math.min(attrs.length, 100); i++) {
        const name = attrs[i];
        if (/^on[a-z]+$/i.test(name)) {
          result.handlers++;
          check(get(node, name));
        } else if (name === "href" || name === "xlink:href") {
          const link = get(node, name);
          if (/^\s*javascript:/i.test(link)) { result.handlers++; check(link); }
        }
      }
    }

    if (!main) source(location.href, "frame");
    const roots = [document];
    let left = main ? 25000 : 4000;
    const shadow = Object.getOwnPropertyDescriptor(Element.prototype, "shadowRoot").get;
    outer: for (const root of roots) {
      const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
      for (let node; (node = walker.nextNode());) {
        if (--left < 0) { result.limited = true; break outer; }
        const nested = shadow.call(node);
        if (nested) { roots.push(nested); result.shadowRoots++; }
        visit(node);
      }
    }

    // Only try same-origin HTTP cache hits. Never re-request a remote script,
    // follow a redirect, pass credentials or contact a site's service worker.
    if (main && resources.size && !navigator.serviceWorker?.controller) {
      const loaded = new Set(performance.getEntriesByType("resource")
        .filter(entry => entry.initiatorType === "script").map(entry => entry.name));
      const signal = AbortSignal.timeout(1800);
      let attempts = 0;
      for (const [raw, count] of resources) {
        if (!remaining || attempts >= 20 || signal.aborted) break;
        try {
          const url = new URL(raw);
          if (!/^https?:$/.test(url.protocol) || url.origin !== location.origin ||
              url.username || url.password || !loaded.has(raw)) continue;
          attempts++;
          const response = await fetch(url, { signal, mode: "same-origin", cache: "only-if-cached",
            redirect: "error", credentials: "omit", referrerPolicy: "no-referrer" });
          if (!response.ok || !response.body ||
              !/^(?:text|application)\/(?:x-)?(?:java|ecma)script\b/i.test(response.headers.get("content-type") || "")) {
            await response.body?.cancel();
            continue;
          }
          const reader = response.body.getReader(), decoder = new TextDecoder();
          const max = Math.min(remaining, 524288);
          let size = 0, code = "";
          while (true) {
            const { value, done } = await reader.read();
            if (done) { code += decoder.decode(); result.cached += count; break; }
            code += decoder.decode(value.subarray(0, max - size), { stream: true });
            size += value.byteLength;
            if (size > max) { result.limited = true; await reader.cancel(); break; }
          }
          check(code);
        } catch { /* cache miss or restricted document: report URL-only coverage */ }
      }
    }
    result.risks = [...risks];
    return result;
  }

  globalThis.silkguardSite = { inspect };
  return true;
})();
