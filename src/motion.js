// Spring runtime ported from the designbookmark.com/motion stage host.
// A spring is { x, v, t, k, c }: position, velocity, target, stiffness, damping.
export const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");

export const S = (x, k = 400, c = 30) => ({ x, v: 0, t: x, k, c });

const step = (s, dt) => {
  const a = -s.k * (s.x - s.t) - s.c * s.v;
  s.v += a * dt;
  s.x += s.v * dt;
};

export const clamp = (v, a, b) => Math.max(a, Math.min(b, v));

// Call after changing a target. Each component sleeps once its springs settle.
export function animate(springs, render) {
  let pending = false, last;
  function frame(now) {
    const dt = clamp((now - last) / 1000, 0, 1 / 30);
    last = now;
    pending = false;
    for (const s of springs) {
      for (let i = 0; i < 4; i++) step(s, dt / 4);
      if (reducedMotion.matches || (Math.abs(s.x - s.t) < 0.0001 && Math.abs(s.v) < 0.001)) {
        s.x = s.t;
        s.v = 0;
      } else {
        pending = true;
      }
    }
    render();
    if (pending) requestAnimationFrame(frame);
  }
  render();
  return () => {
    if (pending) return;
    pending = true;
    last = performance.now();
    requestAnimationFrame(frame);
  };
}
