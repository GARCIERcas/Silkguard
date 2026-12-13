// Runs in the page world before site scripts. No storage, network or extension APIs.
function protectPrivacy(wasm) {
  const canvas = HTMLCanvasElement.prototype;
  const context = CanvasRenderingContext2D.prototype;
  const read = context.getImageData;
  // One independent seed per document. Repeated probes within the same page
  // cannot average away the changes by drawing the same image on new canvases.
  const [seed, audioSeed, cpuSeed] = crypto.getRandomValues(new Uint32Array(3));

  // Protect small off-screen drawings, without rewriting the source canvas or
  // changing visible editors, video frames and large image exports.
  function protect(source) {
    return source.width > 0 && source.height > 0 && source.width * source.height <= 1048576 &&
      (!source.isConnected || source.getClientRects().length === 0);
  }

  function perturb(image, left = 0, top = 0) {
    const { data, width, height } = image;
    if (!(data instanceof Uint8ClampedArray) || width * height > 1048576) return;
    if (wasm) {
      const capacity = wasm.pixel_capacity();
      const chunk = new Uint8Array(wasm.memory.buffer, wasm.pixel_buffer(), capacity * 4);
      for (let start = 0; start < width * height; start += capacity) {
        const count = Math.min(capacity, width * height - start);
        chunk.set(data.subarray(start * 4, (start + count) * 4));
        wasm.perturb(seed, start, count, width, left, top);
        data.set(chunk.subarray(0, count * 4), start * 4);
      }
      return;
    }
    // MAIN-world CSP can disallow compilation on some pages.
    for (let y = 0; y < height; y++) {
      for (let x = 0; x < width; x++) {
        const i = (y * width + x) * 4;
        if (data[i + 3] !== 255) continue;
        let h = seed ^ Math.imul(y + top, 0x9e3779b1) ^ Math.imul(x + left, 0x85ebca6b);
        h = Math.imul(h ^ (h >>> 16), 0x7feb352d);
        h ^= h >>> 15;
        if ((h & 15) === 0) data[i + ((h >>> 4) % 3)] ^= 1;
      }
    }
  }

  context.getImageData = function getImageData(x, y, w, h) {
    const image = Reflect.apply(read, this, arguments);
    if (protect(this.canvas)) {
      perturb(image, (x | 0) + Math.min(0, w | 0), (y | 0) + Math.min(0, h | 0));
    }
    return image;
  };

  function snapshot(source) {
    if (!protect(source)) return source;
    const copy = document.createElement("canvas");
    copy.width = source.width;
    copy.height = source.height;
    const ctx = copy.getContext("2d");
    if (!ctx) return source;
    ctx.drawImage(source, 0, 0);
    // Native reads still enforce the cross-origin image security check.
    const image = read.call(ctx, 0, 0, copy.width, copy.height);
    perturb(image);
    ctx.putImageData(image, 0, 0);
    return copy;
  }
  const exportURL = canvas.toDataURL;
  const exportBlob = canvas.toBlob;
  canvas.toDataURL = function toDataURL() {
    return Reflect.apply(exportURL, snapshot(this), arguments);
  };
  canvas.toBlob = function toBlob(callback) {
    return Reflect.apply(exportBlob, snapshot(this), arguments);
  };

  // Model a limited parallelism budget. Never tell a site to start more
  // workers than the browser recommended, or change the value mid-page.
  const concurrency = Object.getOwnPropertyDescriptor(Navigator.prototype, "hardwareConcurrency");
  if (concurrency?.get && concurrency.configurable) {
    Object.defineProperty(Navigator.prototype, "hardwareConcurrency", {
      ...concurrency,
      get() {
        const available = Math.min(8, concurrency.get.call(this));
        const minimum = available > 2 ? 2 : 1;
        return minimum + cpuSeed % (available - minimum + 1);
      },
    });
  }

  // Limit precision of short, offline mono renders. No microphone, media
  // playback, live AudioContext or multichannel buffer is intercepted.
  if (window.OfflineAudioContext) {
    const start = OfflineAudioContext.prototype.startRendering;
    const processed = new WeakSet();
    function dither(buffer) {
      if (processed.has(buffer) || buffer.numberOfChannels !== 1 || buffer.duration > 2) return;
      processed.add(buffer);
      const samples = buffer.getChannelData(0);
      let state = audioSeed;
      for (let i = 0; i < samples.length; i++) {
        state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
        if (samples[i] !== 0) samples[i] += (state / 4294967296 - 0.5) * 2e-7;
      }
    }
    OfflineAudioContext.prototype.startRendering = function startRendering() {
      const result = start.call(this);
      this.addEventListener("complete", event => dither(event.renderedBuffer), { capture: true, once: true });
      return result.then(buffer => {
        dither(buffer);
        return buffer;
      });
    };
  }

  // Withhold the optional GPU debug strings, leaving WebGL rendering enabled.
  for (const gl of [window.WebGLRenderingContext, window.WebGL2RenderingContext]) {
    if (!gl) continue;
    const { getExtension, getSupportedExtensions } = gl.prototype;
    const debug = "webgl_debug_renderer_info";
    gl.prototype.getExtension = function getExtensionByName(name) {
      if (String(name).toLowerCase() === debug) return null;
      return Reflect.apply(getExtension, this, arguments);
    };
    gl.prototype.getSupportedExtensions = function supportedExtensions() {
      const names = Reflect.apply(getSupportedExtensions, this, arguments);
      return names && names.filter(name => name.toLowerCase() !== debug);
    };
  }
}
