// Isolated profile. Only feed providers are used online. No listed URL is opened.
const { chromium } = require("playwright-core");
const assert = require("node:assert/strict");
const path = require("node:path");
const http = require("node:http");

async function checkCache(context, scan) {
  const hits = [];
  const server = http.createServer((request, response) => {
    if (request.url === "/") {
      response.setHeader("Content-Type", "text/html");
      response.end('<script src="/cached.js"></script><script src="/private.js"></script>');
      return;
    }
    if (!request.url.endsWith(".js")) { response.writeHead(404).end(); return; }
    hits.push(request.url);
    response.writeHead(200, {
      "Content-Type": "application/javascript",
      "Cache-Control": request.url === "/cached.js" ? "public, max-age=3600" : "no-store",
    });
    response.end(request.url === "/cached.js" ? "/* WebAssembly stratum */" : "/* normal */");
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const site = await context.newPage();
  try {
    await site.goto("http://127.0.0.1:" + server.address().port + "/");
    await site.bringToFront();
    const report = (await scan()).site;
    console.log("HTTP cache", report, hits);
    assert.deepEqual(hits.sort(), ["/cached.js", "/private.js"]);
    // Security software may insert additional script tags into a loopback response.
    const external = await site.evaluate(() => Array.from(document.scripts).filter(s => s.src).length);
    assert.ok(external >= 2);
    assert.equal(report.external, external);
    assert.equal(report.cached, 1);
    assert.ok(report.risks.includes("mining"));
  } finally {
    await site.close();
    server.closeAllConnections();
    server.close();
  }
}

// Keep a harmless text attachment in flight long enough for a real Chrome cancellation.
async function checkDownload(worker) {
  const server = http.createServer((request, response) => {
    console.log("Loopback attachment requested");
    const body = "Silkguard inert test document. ".repeat(1000);
    response.writeHead(200, {
      "Content-Type": "application/octet-stream",
      "Content-Length": body.length * 2,
      "Content-Disposition": 'attachment; filename="fixture.pdf.url"',
    });
    response.write(body);
    const timer = setTimeout(() => response.end(body), 6000);
    response.on("close", () => clearTimeout(timer));
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  try {
    const result = await worker.evaluate(async port => {
      const url = "http://127.0.0.1:" + port + "/fixture.pdf.url";
      chrome.downloads.download({ url, saveAs: false }).catch(console.error);
      for (let n = 0; n < 80; n++) {
        const [item] = await chrome.downloads.search({ url });
        if (item?.state === "interrupted") return item.error;
        if (item?.state === "complete") return "completed";
        await new Promise(resolve => setTimeout(resolve, 100));
      }
      return "timeout";
    }, server.address().port);
    console.log("Download cancellation", result);
    assert.equal(result, "USER_CANCELED");
  } finally {
    server.closeAllConnections();
    server.close();
  }
}

(async () => {
  const release = process.env.SILKGUARD_RELEASE;
  const root = release || path.resolve(__dirname, "..");
  const offline = process.argv.includes("--offline");
  const args = ["--disable-extensions-except=" + root, "--load-extension=" + root];
  if (offline) args.push("--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1");
  const context = await chromium.launchPersistentContext("", { channel: "chromium", executablePath: process.env.CHROMIUM_PATH, headless: true, args });
  try {
    const errors = [];
    context.on("console", message => {
      if (message.type() === "error") errors.push(message.text());
    });
    const worker = context.serviceWorkers()[0] || await context.waitForEvent("serviceworker");
    const result = await worker.evaluate(async () => {
      const db = chrome.storage.local;
      const dnr = chrome.declarativeNetRequest;
      for (let i = 0; i < 180; i++) {
        const state = await db.get(["failed", "ruleError", "sigUpdated"]);
        if (state.failed || state.ruleError) break;
        await new Promise(resolve => setTimeout(resolve, 250));
      }
      const state = await db.get(["failed", "ruleError", "feedCount"]);
      const rules = await dnr.getDynamicRules();
      if (!chrome.runtime.getManifest().permissions.includes("declarativeNetRequestFeedback")) {
        return { ...state, release: true, count: rules.length };
      }
      const hit = async (url, type = "main_frame") =>
        (await dnr.testMatchOutcome({ url, type, initiator: "https://example.test" })).matchedRules.length > 0;
      const host = rules.find(r => r.id === 5000)?.condition.requestDomains[0];
      return { ...state, count: rules.length, bundledOrLive: !!host && await hit("https://" + host + "/"),
        fake: await hit("https://accounts.google.com.example.test/"),
        nested: await hit("https://www.esia.gosuslugi.ru.example.test/"),
        lookalike: await hit(new URL("https://id.g\u043e\u043egle.com/").href, "sub_frame"),
        authentic: await hit("https://esia.gosuslugi.ru/"),
        real: await hit("https://accounts.google.com/"),
        popupAd: await hit("https://onclickads.net/"), ads: await hit("https://yandex.ru/ads/system/context.js", "script") };
    });
    console.log(result);
    if (result.ruleError) console.error(errors);
    if (release) assert.ok(result.release && result.count && !result.ruleError);
    else assert.ok(result.bundledOrLive && result.fake && !result.real && result.ads && result.popupAd);
    if (!release) assert.ok(result.nested && result.lookalike && !result.authentic);
    if (!offline) assert.equal(result.feedCount, 6);
    else assert.equal(result.failed.length, 6);
    let page = await context.newPage();
    const extension = "chrome-extension://" + new URL(worker.url()).hostname;
    const snapshot = async name => {
      if (process.env.SILKGUARD_PREVIEW) await page.screenshot({
        path: path.join(process.env.SILKGUARD_PREVIEW, name + ".png"),
        clip: name === "blocked" ? undefined : { x: 0, y: 0, width: 400, height: 625 },
      });
    };
    const sample = await context.newPage();
    await sample.route("**/*", route => {
      if (route.request().url() === "https://fixture.test/page") {
        return route.fulfill({ contentType: "text/html", body:
          '<script src="https://coinhive.com/test.js"></script>' +
          '<script src="https://doubleclick.net/banner.js?token=redacted"></script>' +
          '<script src="https://doubleclick.net/other.js"></script>' +
          '<script src="https://google-analytics.com/tag.js"></script>' });
      }
      return route.fulfill({ contentType: "text/html", body: "<p>Other page</p>" });
    });
    await sample.goto("https://fixture.test/page");
    await sample.bringToFront();
    await page.goto(extension + "/popup.html");
    await page.waitForTimeout(500);
    const tabsLog = await worker.evaluate(() => chrome.storage.session.get(null));
    console.log("Site session", JSON.stringify(tabsLog));
    assert.ok(!JSON.stringify(tabsLog).includes("redacted"));
    if (release) {
      assert.ok(!Object.keys(tabsLog).some(k => k.startsWith("site:")));
      await page.locator("#site-link").click();
      const items = await page.locator("#site-items").innerText();
      const empty = await page.locator("#site-empty").innerText();
      console.log("Release journal", items || empty);
      assert.ok(items.includes("Трекер") || empty.includes("не предоставил"));
      assert.ok(!items.includes("google-analytics.com"));
      return;
    }
    // Check the production category mapping against Chrome's actual match data.
    const categories = await page.evaluate(async () => {
      const { summary } = await import("./src/site-log.js");
      const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
      return (await summary(tab.id)).map(row => row.kind).sort();
    });
    assert.deepEqual(categories, [1, 2, 6]);
    await page.locator("#site-link").waitFor({ timeout: 5000 });
    assert.equal(await page.locator("#site-link").innerText(), "Блокировки");
    await snapshot("site-link");
    await page.locator("#site-link").click();
    await page.bringToFront();
    await page.waitForTimeout(800);
    await snapshot("site-detail");
    const items = await page.locator("#site-items").innerText();
    assert.equal(await page.locator("#site-total,#stats,#daily-counts,.st-chart,#site-items small").count(), 0);
    assert.equal(await page.locator("#site-items li").count(), 3);
    assert.match(items, /doubleclick.net/);
    assert.doesNotMatch(items, /×/);
    assert.match(items, /coinhive.com/);
    assert.match(items, /google-analytics.com/);
    sample.once("dialog", dialog => dialog.accept());
    await sample.evaluate(() => {
      document.body.innerHTML = '<form action="http://receiver.test/path?token=redacted">' +
        '<input type="password"><button>Test</button></form>';
    });
    await sample.locator("button").click();
    await page.locator("#site-items").getByText("receiver.test").waitFor({ timeout: 4000 });
    await page.waitForFunction(async () => (await chrome.storage.local.get("blocks")).blocks?.some(item => item.type === "form"), null, { timeout: 4000 });
    await page.locator("#site-more").click();
    assert.equal(await page.locator("#site-items li").count(), 4);
    assert.ok(!JSON.stringify(await worker.evaluate(() => chrome.storage.session.get(null))).includes("redacted"));
    await sample.goto("https://fixture.test/clean");
    await page.waitForFunction(() => !document.querySelector("#site-items").childElementCount, null, { timeout: 4000 });
    await sample.close();
    await page.close();
    page = await context.newPage();
    await page.goto("https://accounts.google.com.example.test/private?token=redacted").catch(() => {});
    await page.waitForURL(extension + "/blocked.html**", { timeout: 5000 });
    assert.equal(await page.locator("#host").innerText(), "accounts.google.com.example.test");
    assert.ok(!page.url().includes("redacted"));
    console.log("Blocked navigation", page.url());
    await snapshot("blocked");
    await page.locator("#leave").click();
    await page.waitForURL(url => !url.href.startsWith(extension), { timeout: 5000, waitUntil: "commit" })
      .catch(error => { console.log(page.url(), errors); throw error; });
    await page.route("https://example.test/**", route => route.fulfill({ contentType: "text/html",
      body: '<form action="http://example.test/"><input type="password"></form><div class="ad-slot">ad</div>' }));
    await page.goto("https://example.test/");
    const dialogs = [];
    let accept = false;
    page.on("dialog", dialog => {
      dialogs.push([dialog.type(), dialog.message()]);
      return accept ? dialog.accept() : dialog.dismiss();
    });
    assert.equal(await page.locator("form").evaluate(form =>
      form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))), false);
    assert.equal(await page.locator(".ad-slot").isVisible(), false);
    assert.equal(dialogs.at(-1)[0], "alert");
    const submit = (field, overrides = "") => page.evaluate(({ field, overrides }) => {
      document.body.innerHTML = '<form id="f" action="/login" method="post">' +
        '<input name="elements"><input name="method"><input name="action">' +
        '<button ' + overrides + '>Send</button></form><input form="f" name="check" ' + field + '>';
      return document.querySelector("form").dispatchEvent(new SubmitEvent("submit", {
        submitter: document.querySelector("button"), bubbles: true, cancelable: true,
      }));
    }, { field, overrides });
    const other = 'formaction="https://other.test/process?private=123"';
    assert.equal(await submit('type="password"'), true);
    assert.equal(await submit('type="text"', other), true);
    assert.equal(await submit('type="password" disabled', other), true);
    assert.equal(await submit('type="password"', 'formmethod="dialog"'), true);
    assert.equal(dialogs.length, 1);
    assert.equal(await submit('autocomplete="one-time-code"', other), false);
    assert.equal(dialogs.at(-1)[0], "confirm");
    assert.match(dialogs.at(-1)[1], /https:\/\/other.test/);
    assert.doesNotMatch(dialogs.at(-1)[1], /private/);
    assert.equal(await submit('autocomplete="billing cc-number"', 'formmethod="get"'), false);
    assert.match(dialogs.at(-1)[1], /историю/);
    accept = true;
    assert.equal(await submit('type="password"', other), true);
    assert.equal(await submit('autocomplete="cc-csc"', 'formaction="http://other.test/"'), false);
    assert.equal(dialogs.at(-1)[0], "alert");
    const before = dialogs.length;
    await page.evaluate(() => {
      document.body.innerHTML = '<button>Проверка</button>' +
        '<p>Windows + R, Ctrl + V, Enter</p><pre>CAPTCHA</pre><textarea>CAPTCHA</textarea>' +
        '<section hidden>Вы не робот</section><div contenteditable>Security check</div>';
    });
    await page.locator("button").click();
    await page.waitForTimeout(300);
    assert.equal(dialogs.length, before);
    await page.evaluate(() => {
      document.querySelector("button").onclick = () => {
        document.querySelector("p").innerHTML =
          'Подтвердите, что вы не робот. <kbd>Win</kbd> + R, затем Ctrl + V и Enter';
      };
    });
    const warning = page.waitForEvent("dialog", { timeout: 3000 });
    await page.locator("button").click();
    assert.match((await warning).message(), /ClickFix/);
    await page.locator("button").click();
    await page.waitForTimeout(300);
    assert.equal(dialogs.length, before + 1);
    await worker.evaluate(() => chrome.storage.local.set({ theme: "light" }));
    await page.goto(extension + "/popup.html");
    await page.locator("#scan button").waitFor();
    assert.equal(await page.locator("#theme").count(), 0);
    assert.equal(await page.evaluate(() => getComputedStyle(document.documentElement).colorScheme), "dark");
    const layout = () => page.evaluate(() => [".hero-stage", ".art", "#power", "#nav"].map(selector => {
      const { width, height, y } = document.querySelector(selector).getBoundingClientRect();
      return [width, height, y];
    }));
    const header = await layout();
    const scanLayout = () => page.evaluate(() =>
      [".sp-track", ".sp-names", "#scan button"].map(selector => {
        const { x, y, width, height } = document.querySelector(selector).getBoundingClientRect();
        return [x, y, width, height];
      }));
    const beforeScan = await scanLayout();
    assert.equal(await page.locator(".sp-dot:visible").count(), 4);
    assert.ok(header[0][1] === 162 && header[2][1] === 78);
    await snapshot("idle");
    const scan = () => page.evaluate(async () => (await chrome.runtime.sendMessage({ type: "scan" })).data);
    await checkCache(context, scan);
    const site = await context.newPage();
    let escaped = false;
    await site.route("https://coinhive.com/**", route => { escaped = true; return route.abort(); });
    await site.route("https://example.test/**", route => route.fulfill({ contentType: "text/html",
      body: '<form action="http://example.test"><input type=password></form>' +
        '<script>window.ok = true</script><script src="https://coinhive.com/test.js"></script>' }));
    await site.goto("https://example.test/");
    assert.equal(escaped, false);
    await site.bringToFront();
    const current = await scan();
    console.log("Site scan", current.site);
    assert.ok(current.site.risks.includes("scriptSource") && current.site.risks.includes("insecureForm"));
    assert.equal(current.site.scripts, 2);
    assert.ok(current.site.rust && current.site.bytes > 0);
    await site.evaluate(() => {
      const part = document.createElement("section");
      document.body.append(part);
      part.attachShadow({ mode: "open" }).innerHTML = '<button onpointerdown="void 0">Test</button>';
      const frame = document.createElement("iframe");
      frame.srcdoc = '<script>/* stratum WebAssembly */</script><form></form>';
      const ready = new Promise(resolve => frame.onload = () => resolve(true));
      document.body.append(frame);
      return ready;
    });
    const deeper = await scan();
    console.log("Deep inspection", deeper.site);
    assert.ok(deeper.site.documents === 2 && deeper.site.risks.includes("mining"));
    assert.ok(deeper.site.handlers === 1 && deeper.site.shadowRoots === 1 && deeper.site.forms === 2);
    await page.locator("#scan button").click();
    assert.deepEqual(await scanLayout(), beforeScan);
    assert.deepEqual(await layout(), header);
    await page.locator("#report").waitFor({ timeout: 5000 });
    assert.equal(await page.locator(".sp-dot:visible").count(), 4);
    assert.ok(await page.locator("#report summary").isVisible());
    await page.bringToFront();
    await page.waitForTimeout(900);
    assert.deepEqual(await layout(), header);
    assert.deepEqual(await scanLayout(), beforeScan);
    await snapshot("overview");
    await page.locator("#scan button:not([aria-disabled])").waitFor({ timeout: 8000 });
    await site.bringToFront();
    const restarting = await page.evaluate(() => {
      const button = document.querySelector("#scan button");
      button.click();
      return {
        busy: button.getAttribute("aria-busy"),
        report: document.querySelector("#report").getBoundingClientRect().height,
        buttonY: button.getBoundingClientRect().y,
      };
    });
    assert.equal(restarting.busy, "true");
    assert.ok(restarting.report > 0);
    assert.equal(restarting.buttonY, beforeScan[2][1]);
    await page.locator("#report:not([aria-busy]) summary").waitFor({ timeout: 5000 });
    await page.bringToFront();
    assert.deepEqual(await scanLayout(), beforeScan);
    assert.equal(await page.locator(".sp-names .on").count(), 4);
    await page.locator("#tab-1").click();
    await page.waitForTimeout(900);
    assert.ok(await page.locator("#site-log").isVisible());
    assert.equal(await page.locator("#blocks, #filter, #clear, #empty").count(), 0);
    await snapshot("blocks");
    assert.deepEqual(await layout(), header);
    const executed = await site.evaluate(() => {
      const fixture = document.createElement("script");
      fixture.textContent = "window.fixtureRan = true; if (false) CoinHive.Anonymous('fixture').start()";
      document.body.append(fixture);
      return { ran: !!window.fixtureRan, type: fixture.type };
    });
    console.log("Inline guard", executed);
    assert.equal(executed.ran, false);
    await site.waitForURL(extension + "/blocked.html**", { timeout: 5000 });
    assert.equal(new URL(site.url()).searchParams.get("reason"), "mining");
    await page.bringToFront();
    await checkDownload(worker);
    await page.waitForFunction(async () => (await chrome.storage.local.get("blocks")).blocks?.some(item => item.type === "downloads"), null, { timeout: 5000 });
    assert.deepEqual(await worker.evaluate(() => chrome.storage.local.get("history")), {});
    assert.equal(await worker.evaluate(async () => !!(await chrome.alarms.get("stats"))), false);
    await page.locator("#tab-2").click();
    assert.deepEqual(await layout(), header);
    await page.waitForTimeout(700);
    await snapshot("shields");
    await worker.evaluate(() => chrome.storage.session.set({ downloadCheck: { id: 100000, at: Date.now(), status: "scanning" } }));
    await page.waitForFunction(() => document.getElementById("file-result").textContent.includes("Идёт проверка"));
    await worker.evaluate(() => chrome.storage.session.set({ downloadCheck: { id: 100000, at: Date.now(), status: "quarantined" } }));
    await page.waitForFunction(() => document.getElementById("file-result").textContent.includes("карантин"));
    await worker.evaluate(() => chrome.storage.session.remove("downloadCheck"));
    assert.equal(await page.locator("#shields .ts-sw").count(), 5);
    const options = new URL(worker.url()).hostname + " --amsi --quarantine";
    assert.equal(await page.locator("#command").textContent(), ".\\silkguard-scanner.exe " + options);
    assert.equal(await page.locator("#build-command").textContent(),
      "cargo run --release --locked --manifest-path native/Cargo.toml -- " + options);
    const ads = page.locator('[data-key="ads"]');
    await page.locator("#ts-ads").click();
    assert.equal(await ads.getAttribute("aria-checked"), "false");
    await ads.press("Space");
    assert.equal(await ads.getAttribute("aria-checked"), "true");
    await page.locator("#tab-2").press("Home");
    assert.ok(await page.locator("#view-0").isVisible());
    await page.locator("#sources summary").click();
    assert.equal(await page.locator("#feeds li").count(), 6);
    await page.locator("#sources summary").click();
    if (!offline) {
      const previous = await worker.evaluate(async () => (await chrome.storage.local.get("sigUpdated")).sigUpdated);
      await page.locator("#sig-btn").click();
      await page.waitForFunction(() => !document.querySelector("#sig-btn").hasAttribute("aria-busy"), null, { timeout: 35000 });
      const meta = await worker.evaluate(async () => chrome.storage.local.get(["feedSizes", "sigUpdated", "changed", "failed"]));
      console.log("Update button", meta);
      assert.ok(meta.sigUpdated > previous && Object.keys(meta.feedSizes).length === 6 && !meta.failed.length);
    }
    assert.equal((await scan()).site.unavailable, true);
    assert.equal((await scan()).repaired, false);
    await worker.evaluate(async () => {
      await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [91, 5001] });
      await chrome.scripting.updateContentScripts([{ id: "silkguard-forms", js: ["engine/forms.js"] }]);
    });
    assert.equal((await scan()).repaired, true);
    assert.equal((await scan()).repaired, false);
    assert.ok(await worker.evaluate(async () => {
      const actual = await chrome.declarativeNetRequest.getDynamicRules();
      return [91, 5001].every(id => actual.some(rule => rule.id === id)) &&
        (await chrome.scripting.getRegisteredContentScripts()).some(s => s.id === "silkguard-forms" &&
          s.js.includes("engine/verification.js"));
    }));
    await worker.evaluate(async () => {
      await chrome.storage.local.set({ enabled: false });
      for (let i = 0; i < 80; i++) {
        const dnr = chrome.declarativeNetRequest;
        if (!(await dnr.getDynamicRules()).length && !(await dnr.getEnabledRulesets()).length &&
            !(await chrome.scripting.getRegisteredContentScripts()).length) return;
        await new Promise(resolve => setTimeout(resolve, 125));
      }
      throw Error("Protection failed to turn off");
    });
    console.log("Forms, ClickFix warning, filters, recovery, popup and power switch OK");
  } finally { await context.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
