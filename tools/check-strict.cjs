// Local, inert test fixture. No requests reach the Internet.
const { chromium } = require("playwright-core");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

(async () => {
  global.chrome = { storage: { local: {} } };
  const { strictPolicy, permissionsPolicy } = await import("../engine/controls.js");
  const css = fs.readFileSync(path.join(__dirname, "../engine/cosmetic.css"), "utf8");
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
  try {
    for (const strict of [false, true]) {
      const page = await browser.newPage();
      await page.route("**/*", route => {
        const url = new URL(route.request().url());
        if (url.pathname === "/") {
          return route.fulfill({
            contentType: "text/html",
            headers: strict ? { "content-security-policy": strictPolicy, "permissions-policy": permissionsPolicy } : {},
            body: `<!doctype html><body><p>Article</p><div class="ad-slot">Ad</div>
              <script>window.inlineLoaded=true</script>
              <script src="/local.js"></script><script src="https://other.test/library.js"></script>`,
          });
        }
        const body = url.hostname === "example.test" ? "window.localLoaded=true" : "window.externalLoaded=true";
        return route.fulfill({ contentType: "text/javascript", body });
      });
      await page.goto("https://example.test/");
      await page.addStyleTag({ content: css });
      assert.deepEqual(await page.evaluate(() => [!!window.inlineLoaded, !!window.localLoaded, !!window.externalLoaded]),
        [!strict, true, !strict]);
      if (strict) {
        assert.equal(await page.evaluate(() => document.featurePolicy.allowsFeature("geolocation")), false);
      }
      assert.equal(await page.locator("p").isVisible(), true);
      assert.equal(await page.locator(".ad-slot").isVisible(), false);
      await page.close();
    }
    console.log("CSP and cosmetic filtering passed");
  } finally { await browser.close(); }
})();
