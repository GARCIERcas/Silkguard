// Optional browser smoke test. Run with Playwright and CHROMIUM_PATH set.
const { chromium } = require("playwright-core");
const assert = require("node:assert/strict");
const path = require("node:path");

async function probe(browser, protectedPage) {
  const page = await browser.newPage();
  if (protectedPage) await page.addInitScript({ path: path.join(__dirname, "../engine/privacy.wasm.js") });
  await page.route("https://example.test/", route => route.fulfill({
    contentType: "text/html", body: "<!doctype html><body></body>",
  }));
  await page.goto("https://example.test/");
  const result = await page.evaluate(async () => {
    const make = () => {
      const c = document.createElement("canvas");
      c.width = c.height = 64;
      const ctx = c.getContext("2d");
      ctx.fillStyle = "#808080";
      ctx.fillRect(0, 0, 64, 64);
      return c;
    };
    const c = make();
    const hidden = c.toDataURL();
    const equal = hidden === make().toDataURL();
    const blob = await new Promise(resolve => c.toBlob(resolve));
    const pixels = c.getContext("2d").getImageData(0, 0, 64, 64).data;
    const maxChange = pixels.reduce((max, v, i) => Math.max(max, Math.abs(v - (i % 4 === 3 ? 255 : 128))), 0);
    document.body.appendChild(c);
    const gl = document.createElement("canvas").getContext("webgl");
    async function render(channels) {
      const ctx = new OfflineAudioContext(channels, 1024, 44100);
      const osc = ctx.createOscillator();
      osc.connect(ctx.destination);
      osc.start();
      const audio = await ctx.startRendering();
      return Array.from(audio.getChannelData(0));
    }
    return {
      hidden, equal, visible: c.toDataURL(), maxChange, blobSize: blob.size,
      gpu: !!gl?.getExtension("WEBGL_debug_renderer_info"),
      cpu: navigator.hardwareConcurrency,
      mono: await render(1), stereo: await render(2),
    };
  });
  await page.close();
  return result;
}

(async () => {
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
  try {
    const base = await probe(browser, false);
    const a = await probe(browser, true);
    const b = await probe(browser, true);
    assert.ok(a.equal && b.equal);
    assert.notEqual(a.hidden, b.hidden);
    assert.equal(a.visible, base.visible);
    assert.equal(a.maxChange, 1);
    assert.ok(a.blobSize > 0);
    assert.equal(a.gpu, false);
    assert.ok(a.cpu > 0 && a.cpu <= base.cpu);
    assert.notDeepEqual(a.mono, b.mono);
    assert.deepEqual(a.stereo, base.stereo);
    console.log("Privacy smoke test passed");
  } finally {
    await browser.close();
  }
})();
