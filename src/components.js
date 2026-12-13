// Components ported from designbookmark.com/motion (DesignBookmark in-house set):
// Segmented control, Step progress, Loading to success, Toggle switch,
// Power button. Markup, spring constants and render math follow the originals;
// the autoplay demo loops are replaced by real state and callbacks.
import { S, clamp, animate, reducedMotion } from "./motion.js";

const CHECK = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>';
const pct = (v) => (100 * v).toFixed(1) + "%";

/* ---------- Segmented control: the highlight squashes as it slides ---------- */
export function segmented(root, { tabs, caption, captionElement: cw, onChange }) {
  root.innerHTML =
    `<div class="sg"><div class="sg-seg" role="tablist" aria-label="Разделы"><span class="sg-hl"></span>` +
    tabs.map((t, i) => `<button type="button" role="tab" id="tab-${i}" aria-controls="view-${i}" aria-selected="false" tabindex="-1">${t}</button>`).join("") +
    `</div></div>`;
  const hl = root.querySelector(".sg-hl");
  const btns = [...root.querySelectorAll("[role=tab]")];
  const d = S(0, 300, 20), h = S(1, 300, 26);
  let cur = -1, captionTimer;
  let width = 0, left = 0, right = 0;
  const update = animate([d, h], () => {
    const e = clamp(Math.abs(d.v) / 1400, 0, 0.22);
    const extra = width * e / 2;
    const x = clamp(d.x, left + extra, right - width - extra);
    hl.style.transform = `translateX(${x}px) scale(${1 + e},${1 - 0.5 * e})`;
    const n = clamp(h.x, 0, 1);
    cw.style.opacity = n;
    cw.style.transform = `translateY(${h.x < 0 ? -10 * h.x : -(1 - n) * 6}px)`;
    cw.style.filter = `blur(${(1 - n) * 4}px)`;
  });

  function measure(snap) {
    const last = btns.at(-1);
    left = btns[0].offsetLeft;
    right = last.offsetLeft + last.offsetWidth;
    width = btns[cur].offsetWidth;
    hl.style.width = width + "px";
    d.t = btns[cur].offsetLeft;
    if (snap) { d.x = d.t; d.v = 0; }
    update();
  }
  const observer = new ResizeObserver(() => measure(true));
  btns.forEach(btn => observer.observe(btn));

  function select(i, focus = false) {
    if (i === cur) return;
    const first = cur === -1;
    cur = i;
    btns.forEach((b, n) => { b.setAttribute("aria-selected", n === i); b.tabIndex = n === i ? 0 : -1; });
    if (focus) btns[i].focus();
    onChange(i);
    measure(first);
    clearTimeout(captionTimer);
    if (first || reducedMotion.matches) { h.t = 1; cw.textContent = caption(i); return; }
    h.t = 0;
    captionTimer = setTimeout(() => {
      cw.textContent = caption(cur);
      h.x = -0.4;
      h.t = 1;
      update();
    }, 140);
  }
  btns.forEach((b, i) => b.addEventListener("click", () => select(i)));
  root.querySelector("[role=tablist]").addEventListener("keydown", (e) => {
    const k = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    if (k) { e.preventDefault(); select((cur + k + btns.length) % btns.length, true); }
    else if (e.key === "Home") { e.preventDefault(); select(0, true); }
    else if (e.key === "End") { e.preventDefault(); select(btns.length - 1, true); }
  });

  return { select, refresh: () => { cw.textContent = caption(cur); } };
}

/* ---------- Timed progress animation ---------- */
export function stepProgress(root, { steps, idleLabel, doneLabel }) {
  root.innerHTML =
    `<div class="sp"><div class="sp-track"><span class="sp-bar"></span><div class="sp-dots"></div></div>` +
    `<div class="sp-names"></div><div class="sp-act"></div>` +
    `<p class="sr" role="status" aria-live="polite"></p></div>`;
  const bar = root.querySelector(".sp-bar"), dotsEl = root.querySelector(".sp-dots"), namesEl = root.querySelector(".sp-names");
  const live = root.querySelector(".sr"), n = steps.length;

  const dots = steps.map((name, i) => {
    const d = document.createElement("span");
    d.className = "sp-dot";
    d.style.left = (i / (n - 1)) * 100 + "%";
    const num = document.createElement("b");
    num.textContent = i + 1;
    d.append(num);
    d.insertAdjacentHTML("beforeend", CHECK);
    const path = d.querySelector("path");
    path.style.strokeDasharray = 22;
    dotsEl.append(d);
    const nm = document.createElement("span");
    nm.textContent = name;
    nm.style.left = (i / (n - 1)) * 100 + "%";
    namesEl.append(nm);
    return { d, num, path, nm, f: S(0, 260, 24), c: S(0, 140, 20), p: S(1, 500, 14), on: S(0, 300, 26) };
  });
  const u = S(0, 160, 22);

  root.querySelector(".sp-act").insertAdjacentHTML("beforeend",
    `<button type="button" class="ls"><span class="ls-txt"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 8V5q0-2 2-2h3m8 0h3q2 0 2 2v3m0 8v3q0 2-2 2h-3m-8 0H5q-2 0-2-2v-3M3 12h18"/></svg>${idleLabel}</span><span class="ls-spin" aria-hidden="true"></span>` +
    `<span class="ls-done" aria-hidden="true">${CHECK}<b>${doneLabel}</b></span></button>`);
  const btn = root.querySelector(".ls");
  const springs = [u, ...dots.flatMap(e => [e.f, e.c, e.p, e.on])];
  const update = animate(springs, () => {
    bar.style.width = (100 * clamp(u.x, 0, 1)).toFixed(3) + "%";
    dots.forEach((e) => {
      const f = clamp(e.f.x, 0, 1), on = clamp(e.on.x, 0, 1);
      e.d.style.background =
        f > 0.01 ? `color-mix(in srgb, var(--green) ${pct(f)}, var(--surface))` :
        on > 0.01 ? `color-mix(in srgb, var(--inverse) ${pct(on)}, var(--surface))` : "";
      e.d.style.color = on > 0.5 ? "var(--on-inverse)" : "";
      e.num.style.opacity = (1 - f).toFixed(3);
      e.path.style.strokeDashoffset = (22 * (1 - clamp(e.c.x, 0, 1))).toFixed(2);
      e.d.style.transform = `scale(${e.p.x.toFixed(4)})`;
    });
  });

  const timers = [];
  function later(ms, fn) {
    timers.push(setTimeout(fn, ms));
  }

  function reset() {
    timers.forEach(clearTimeout);
    timers.length = 0;
    btn.removeAttribute("aria-busy");
    btn.removeAttribute("aria-disabled");
    live.textContent = "";
    for (const s of springs) s.x = s.v = s.t = 0;
    for (const e of dots) {
      e.p.x = e.p.t = 1;
      e.nm.classList.remove("on");
    }
    update();
  }

  function setStep(t) {
    u.t = t / (n - 1);
    dots.forEach((e, i) => {
      const done = i < t || t === n - 1;
      if (done && !e.f.t) {
        e.f.t = 1;
        later(120, () => { e.c.t = 1; update(); });
      }
      e.on.t = +(i === t && !done);
      e.nm.classList.toggle("on", i <= t);
    });
    dots[t].p.x = 0.7;
    dots[t].p.v = 6;
    update();
  }

  btn.addEventListener("click", () => {
    if (btn.disabled || btn.hasAttribute("aria-disabled")) return;
    reset();
    btn.setAttribute("aria-disabled", "true");
    btn.setAttribute("aria-busy", "true");
    live.textContent = "Демонстрация запущена";
    setStep(0);
    const interval = 900;
    for (let i = 1; i < n; i++) later(interval * i, () => setStep(i));
    later(interval * (n - 1) + 500, () => {
      btn.removeAttribute("aria-busy");
      live.textContent = doneLabel;
      later(2400, () => btn.removeAttribute("aria-disabled"));
    });
  });
  return { reset };
}

/* ---------- Toggle switch: the knob stretches as it travels ---------- */
export function toggleList(root, { items, state, onChange }) {
  root.innerHTML = `<div class="ts">` + items.map((it) =>
    `<label class="ts-row"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="${it.icon}"/></svg>` +
    `<span><b id="ts-${it.key}">${it.name}</b><span id="desc-${it.key}">${it.desc}</span></span>` +
    `<button type="button" class="ts-sw" role="switch" aria-checked="false" aria-labelledby="ts-${it.key}" aria-describedby="desc-${it.key}" data-key="${it.key}"><i></i></button></label>`
  ).join("") + `</div>`;
  const sws = [...root.querySelectorAll(".ts-sw")].map((el) => {
    const on = !!state[el.dataset.key];
    const s = { el, k: el.firstElementChild, key: el.dataset.key, p: S(+on, 320, 18), w: S(0, 300, 20), on };
    el.setAttribute("aria-checked", on);
    el.addEventListener("click", () => {
      s.on = !s.on;
      el.setAttribute("aria-checked", s.on);
      s.p.t = +s.on; s.w.t = 0; s.w.v = 60;
      update();
      onChange(s.key, s.on);
    });
    return s;
  });
  const update = animate(sws.flatMap(s => [s.p, s.w]), () => {
    sws.forEach((s) => {
      const t = 10 * clamp(s.w.x, 0, 1), i = 20 * s.p.x, a = clamp(s.p.x, 0, 1);
      s.k.style.width = (26 + t).toFixed(2) + "px";
      s.k.style.transform = `translateX(${(s.on ? i - t * a : i).toFixed(2)}px)`;
      s.el.style.background = `color-mix(in srgb, var(--green) ${pct(a)}, var(--fill-3))`;
    });
  });
}

/* ---------- Round power button: Toggle switch colour spring + Checkbox pop ---------- */
const POWER = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/></svg>';
export function powerButton(btn, { on, onChange }) {
  btn.innerHTML = POWER;
  const p = S(+on, 320, 18), s = S(1, 520, 13);
  btn.setAttribute("aria-pressed", on);
  btn.addEventListener("click", () => {
    on = !on;
    btn.setAttribute("aria-pressed", on);
    p.t = +on; s.x = 0.85; s.v = 5;
    update();
    onChange(on);
  });
  const update = animate([p, s], () => {
    const a = clamp(p.x, 0, 1);
    btn.style.background = `color-mix(in srgb, var(--green) ${pct(a)}, var(--fill-2))`;
    btn.style.color = `color-mix(in srgb, var(--on-green) ${pct(a)}, var(--white))`;
    btn.style.transform = `scale(${s.x.toFixed(4)})`;
    btn.style.setProperty("--glow", (0.16 * a).toFixed(3));
  });
}
