/* Silkguard landing: motion.
   Hero and footer play "Camel Caravan Dusk" (ascii-magic.com, MIT) through the
   same runtime the popup uses. Everything else is scroll reveals, a glyph
   scramble on the headline, counters, parallax and a tilting device. */
import { play } from "../vendor/ascii-magic/runtime/player.js";
import * as caravan from "../vendor/ascii-magic/pieces/camel-caravan-dusk.js";

const CELL_W = 0.602; // cell width in em, from the ASCII Magic runtime
const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
const $ = (id) => document.getElementById(id);
const { cols, rows } = caravan.meta;

/* ---------- ASCII art: hero covers the first screen, footer fits the width ---------- */
const hero = $("hero"), heroArt = $("hero-art"), art = $("art"), foot = $("art-foot");
const fit = () => {
  // like background-size: cover, plus a little overscan for the parallax
  const cell = Math.max(heroArt.clientWidth / cols, heroArt.clientHeight / rows) * 1.02;
  art.style.fontSize = cell / CELL_W + "px";
  foot.style.fontSize = foot.parentElement.clientWidth / cols / CELL_W + "px";
};
fit();
addEventListener("resize", fit);
play(art, caravan);
play(foot, caravan, { t0: 40, speed: 0.6 });

/* ---------- headline: glyphs from the art settle into letters ---------- */
const GLYPHS = "▁▂▃▄▅▆▇█░▒▓";
function scramble(el, delay) {
  const text = el.dataset.text;
  el.setAttribute("aria-label", text);
  if (reduce) { el.textContent = text; return; }
  const chars = [...text];
  const at = chars.map((_, i) => i * 34 + Math.random() * 240);
  const HOLD = 260;
  const start = performance.now() + delay;
  let lastTick = -1;
  const tick = (now) => {
    const t = now - start, frame = Math.floor(t / 55);
    if (frame === lastTick) return requestAnimationFrame(tick);
    lastTick = frame;
    let html = "", done = true;
    chars.forEach((c, i) => {
      if (c === " ") { html += " "; return; }
      if (t >= at[i] + HOLD) { html += c; return; }
      done = false;
      if (t < at[i]) html += `<span class="h">${c}</span>`;
      else html += `<span class="g" data-g="${GLYPHS[(Math.random() * GLYPHS.length) | 0]}">${c}</span>`;
    });
    el.innerHTML = html;
    if (!done) requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
}
document.querySelectorAll(".scramble").forEach((el) => scramble(el, 500));

/* ---------- scroll reveals ---------- */
const io = new IntersectionObserver((entries) => {
  for (const e of entries) {
    if (!e.isIntersecting) continue;
    e.target.classList.add("in");
    io.unobserve(e.target);
  }
}, { threshold: 0.15, rootMargin: "0px 0px -8% 0px" });
document.querySelectorAll("main .reveal").forEach((el) => io.observe(el));
// hero copy comes in on load, after the art has started to fade up
requestAnimationFrame(() => requestAnimationFrame(() =>
  document.querySelectorAll(".hero .reveal").forEach((el) => el.classList.add("in"))));

if (!reduce) {
  /* ---------- hero parallax: scroll pushes the art down and in, the copy fades ---------- */
  const copy = document.querySelector(".hero-copy");
  let ticking = false;
  const onScroll = () => {
    ticking = false;
    const y = scrollY, h = innerHeight;
    if (y > h * 1.2) return;
    heroArt.style.setProperty("--py", y * 0.35 + "px");
    heroArt.style.setProperty("--zoom", 1.04 + (y / h) * 0.08);
    copy.style.opacity = Math.max(0, 1 - y / (h * 0.55));
    copy.style.transform = `translateY(${y * 0.18}px)`;
  };
  addEventListener("scroll", () => { if (!ticking) { ticking = true; requestAnimationFrame(onScroll); } }, { passive: true });

  /* the art leans gently away from the pointer */
  hero.addEventListener("pointermove", (e) => {
    const r = hero.getBoundingClientRect();
    heroArt.style.setProperty("--mx", ((e.clientX - r.left) / r.width - 0.5) * -24 + "px");
    heroArt.style.setProperty("--my", ((e.clientY - r.top) / r.height - 0.5) * -14 + "px");
  });
  hero.addEventListener("pointerleave", () => {
    heroArt.style.setProperty("--mx", "0px");
    heroArt.style.setProperty("--my", "0px");
  });

  /* ---------- feature cards: a warm spotlight follows the pointer ---------- */
  document.querySelectorAll(".feature").forEach((card) => {
    card.addEventListener("pointermove", (e) => {
      const r = card.getBoundingClientRect();
      card.style.setProperty("--x", e.clientX - r.left + "px");
      card.style.setProperty("--y", e.clientY - r.top + "px");
    });
  });

  /* ---------- demo device tilts toward the pointer ---------- */
  const demo = $("demo"), device = $("device");
  demo.addEventListener("pointermove", (e) => {
    const r = device.getBoundingClientRect();
    const dx = (e.clientX - (r.left + r.width / 2)) / innerWidth;
    const dy = (e.clientY - (r.top + r.height / 2)) / innerHeight;
    device.style.setProperty("--ry", (dx * 14).toFixed(2) + "deg");
    device.style.setProperty("--rx", (dy * -10).toFixed(2) + "deg");
  });
  demo.addEventListener("pointerleave", () => {
    device.style.setProperty("--ry", "0deg");
    device.style.setProperty("--rx", "0deg");
  });
}
