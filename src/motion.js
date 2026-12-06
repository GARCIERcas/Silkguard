// Spring runtime ported from the designbookmark.com/motion stage host.
// A spring is { x, v, t, k, c }: position, velocity, target, stiffness, damping.
// Every registered part gets four physics substeps per frame, then one render.

export const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;

// With reduced motion every spring is critically damped: it still moves, but never overshoots.
export const S = (x, k = 400, c = 30) => ({ x, v: 0, t: x, k, c: reducedMotion ? 2 * Math.sqrt(k) : c });

export const step = (s, dt) => {
  const a = -s.k * (s.x - s.t) - s.c * s.v;
  s.v += a * dt;
  s.x += s.v * dt;
};

export const clamp = (v, a, b) => Math.max(a, Math.min(b, v));

const timers = [];
const parts = [];

/** Run fn after `t` seconds of animation time. */
export const after = (t, fn) => {
  const o = { t, fn };
  timers.push(o);
  return o;
};

export const cancel = (o) => {
  const i = timers.indexOf(o);
  if (i > -1) timers.splice(i, 1);
};

/** part: { frame(dt), render() } */
export const register = (part) => parts.push(part);

let last = performance.now();
function loop(now) {
  const dt = Math.min((now - last) / 1000, 1 / 30);
  last = now;
  for (let i = timers.length - 1; i >= 0; i--) {
    if ((timers[i].t -= dt) <= 0) timers.splice(i, 1)[0].fn();
  }
  for (let n = 0; n < 4; n++) for (const p of parts) p.frame(dt / 4);
  for (const p of parts) p.render();
  requestAnimationFrame(loop);
}
requestAnimationFrame(loop);
