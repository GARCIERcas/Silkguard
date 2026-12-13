// Compare the same pixel transform, including all WASM memory copies.
const { chromium } = require("playwright-core");
const { execFileSync } = require("node:child_process");
(async () => {
  const browser = await chromium.launch({executablePath: process.env.CHROMIUM_PATH});
  try {
    const page = await browser.newPage();
    const source = execFileSync("git", ["show", "3ec36a6:engine/privacy.wasm.js"], {encoding:"utf8"});
    const load = source.slice(source.indexOf("function load"), source.indexOf("// Runs"));
    const transform = source.slice(source.indexOf("function perturb"), source.indexOf("context.getImageData ="));
    console.log(browser.version());
    console.table(await page.evaluate(({load, transform}) => {
      const create = new Function("wasm", "const seed=123456; " + transform + " return perturb");
      const js = create(null), cpp = create(new Function(load + "return load()")());
      return [ [300,150], [512,512], [1024,1024] ].map(([width,height]) => {
        const image = new ImageData(width,height);
        image.data.fill(255);
        js(image); cpp(image);
        if (!image.data.every(x => x === 255)) throw Error("Pixel mismatch");
        const times = [[],[]], n = Math.ceil(4000000/(width*height));
        for (let i=0;i<14;i++) for (const k of [i%2,1-i%2]) {
          const fn = k ? cpp : js, start = performance.now();
          for (let j=0;j<n;j++) fn(image);
          if (i>=3) times[k].push((performance.now()-start)/n);
        }
        const [jsMs,cppMs] = times.map(t=>t.sort((a,b)=>a-b)[5]);
        return {width,height,jsMs,cppMs};
      });
    }, {load,transform}));
  } finally { await browser.close(); }
})().catch(err=>{console.error(err);process.exitCode=1;});
