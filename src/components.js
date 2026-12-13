// Components ported from designbookmark.com/motion (DesignBookmark in-house set):
// Segmented control, Step progress, Loading to success, Toggle switch,
// Power button. Markup, spring constants and render math follow the originals;
// the autoplay demo loops are replaced by real state and callbacks.
import { S, step, clamp, after, register } from "./motion.js";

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
  let cur = -1, first = true, snap = true;

  function select(i, focus = false) {
    if (i === cur) return;
    cur = i;
    btns.forEach((b, n) => { b.setAttribute("aria-selected", n === i); b.tabIndex = n === i ? 0 : -1; });
    if (focus) btns[i].focus();
    onChange(i);
    if (first) { cw.textContent = caption(i); first = false; return; }
    h.t = 0;
    after(0.14, () => { cw.textContent = caption(cur); h.x = -0.4; h.t = 1; });
  }
  btns.forEach((b, i) => b.addEventListener("click", () => select(i)));
  root.querySelector("[role=tablist]").addEventListener("keydown", (e) => {
    const k = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    if (k) { e.preventDefault(); select((cur + k + btns.length) % btns.length, true); }
    else if (e.key === "Home") { e.preventDefault(); select(0, true); }
    else if (e.key === "End") { e.preventDefault(); select(btns.length - 1, true); }
  });

  register({
    frame(dt) {
      d.t = btns[cur].offsetLeft;
      if (snap) { d.x = d.t; snap = false; }
      step(d, dt); step(h, dt);
    },
    render() {
      const e = clamp(Math.abs(d.v) / 1400, 0, 0.22);
      hl.style.width = btns[cur].offsetWidth + "px";
      hl.style.transform = `translateX(${d.x.toFixed(2)}px) scale(${(1 + e).toFixed(4)},${(1 - 0.5 * e).toFixed(4)})`;
      const n = h.x;
      cw.style.opacity = clamp(n, 0, 1).toFixed(3);
      cw.style.transform = `translateY(${(n < 0 ? -10 * n : -(1 - clamp(n, 0, 1)) * 6).toFixed(2)}px)`;
      cw.style.filter = `blur(${((1 - clamp(n, 0, 1)) * 4).toFixed(2)}px)`;
    },
  });
  return { select, refresh: () => { if (!first) cw.textContent = caption(cur); } };
}

/* ---------- Step progress + Loading to success: the scan ---------- */
export function scanner(root, { steps, idleLabel, doneLabel, onDone, runScan }) {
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

  // t = -1: nothing started. t = n - 1: every step finished.
  function setStep(t) {
    // Restart at the first step instead of animating backwards from 100%.
    if (t === 0) u.x = u.v = 0;
    u.t = Math.max(0, t) / (n - 1);
    dots.forEach((e, i) => {
      if (t === 0) e.f.x = e.f.v = e.c.x = e.c.v = 0;
      const done = i < t || (t === n - 1 && i === n - 1);
      e.f.t = +done;
      e.on.t = +(i === t && !done);
      e.nm.classList.toggle("on", i <= t);
      if (done) after(0.12, () => { e.c.t = e.f.t; }); else e.c.t = 0;
    });
    if (t >= 0) { dots[t].p.x = 0.7; dots[t].p.v = 6; }
  }

  loadingButton(root.querySelector(".sp-act"), {
    idleLabel, doneLabel, live,
    operation: runScan && (() => runScan(setStep)),
    duration: 0.9 * (n - 1) + 0.5,
    busyText: "Проверка запущена",
    doneText: "Проверка завершена. " + doneLabel,
    onStart: () => { setStep(0); if (runScan) return; for (let i = 1; i < n; i++) after(0.9 * i, () => setStep(i)); },
    onDone,
  });

  register({
    frame(dt) {
      step(u, dt);
      dots.forEach((e) => { step(e.f, dt); step(e.c, dt); step(e.p, dt); step(e.on, dt); });
    },
    render() {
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
    },
  });
  return { setStep };
}

/* ---------- Loading to success: fixed-size button with progress and verdict ---------- */
export function loadingButton(root, { idleLabel, doneLabel, duration, operation, busyText, doneText, live, onStart = () => {}, onDone = () => {} }) {
  root.insertAdjacentHTML("beforeend",
    `<button type="button" class="ls"><span class="ls-txt"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 8V5q0-2 2-2h3m8 0h3q2 0 2 2v3m0 8v3q0 2-2 2h-3m-8 0H5q-2 0-2-2v-3M3 12h18"/></svg>${idleLabel}</span><span class="ls-spin" aria-hidden="true"></span>` +
    `<span class="ls-done" aria-hidden="true">${CHECK}<b>${doneLabel}</b></span></button>`);
  if (!live) { root.insertAdjacentHTML("beforeend", `<p class="sr" role="status" aria-live="polite"></p>`); live = root.lastElementChild; }
  const btn = root.querySelector(".ls"), txt = btn.querySelector(".ls-txt");
  const spin = btn.querySelector(".ls-spin"), done = btn.querySelector(".ls-done"), tick = done.querySelector("path");
  tick.style.strokeDasharray = 22;
  const tx = S(1, 400, 30), sp = S(0, 300, 28), dn = S(0, 220, 20), gr = S(0, 200, 30), tk = S(0, 120, 20);
  let state = "idle", rot = 0;

  function run() {
    if (state !== "idle") return;
    state = "load";
    btn.setAttribute("aria-disabled", "true");
    btn.setAttribute("aria-busy", "true");
    live.textContent = busyText;
    tx.t = 0; sp.t = 1;
    onStart();
    const finish = (result) => {
      if (result) {
        done.querySelector("b").textContent = result.label;
        done.querySelector("svg").style.display = result.warning ? "none" : "";
        done.style.color = result.warning ? "var(--on-inverse)" : "";
      }
      state = "done";
      btn.removeAttribute("aria-busy");
      sp.t = 0; gr.t = result?.warning ? 0 : 1; dn.t = 1;
      after(0.15, () => { tk.t = 1; });
      live.textContent = result?.label || doneText;
      onDone();
      after(2.4, () => {
        state = "idle";
        btn.removeAttribute("aria-disabled");
        dn.t = 0; gr.t = 0; tk.t = 0;
        after(0.12, () => { tx.t = 1; });
      });
    };
    if (operation) operation().then(finish, () => finish({ label: "Ошибка", warning: true }));
    else after(duration, finish);
  }
  btn.addEventListener("click", run);

  register({
    frame(dt) {
      rot += 360 * dt * 1.4;
      [tx, sp, dn, gr, tk].forEach((s) => step(s, dt));
    },
    render() {
      const k = clamp(gr.x, 0, 1);
      btn.style.background = k > 0.01 ? `color-mix(in srgb, var(--green) ${pct(k)}, var(--inverse))` : "";
      txt.style.opacity = clamp(tx.x, 0, 1).toFixed(3);
      txt.style.transform = `translateY(${((1 - tx.x) * 14).toFixed(2)}px)`;
      spin.style.opacity = clamp(sp.x, 0, 1).toFixed(3);
      spin.style.transform = `rotate(${rot % 360}deg) scale(${(0.6 + 0.4 * clamp(sp.x, 0, 1.2)).toFixed(3)})`;
      done.style.opacity = clamp(dn.x, 0, 1).toFixed(3);
      done.style.transform = `translateY(${((1 - dn.x) * 12).toFixed(2)}px)`;
      tick.style.strokeDashoffset = (22 * (1 - clamp(tk.x, 0, 1))).toFixed(2);
    },
  });
  return { btn };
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
      onChange(s.key, s.on);
    });
    return s;
  });
  register({
    frame(dt) { sws.forEach((s) => { step(s.p, dt); step(s.w, dt); }); },
    render() {
      sws.forEach((s) => {
        const t = 10 * clamp(s.w.x, 0, 1), i = 20 * s.p.x, a = clamp(s.p.x, 0, 1);
        s.k.style.width = (26 + t).toFixed(2) + "px";
        s.k.style.transform = `translateX(${(s.on ? i - t * a : i).toFixed(2)}px)`;
        s.el.style.background = `color-mix(in srgb, var(--green) ${pct(a)}, var(--fill-3))`;
      });
    },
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
    onChange(on);
  });
  register({
    frame(dt) { step(p, dt); step(s, dt); },
    render() {
      const a = clamp(p.x, 0, 1);
      btn.style.background = `color-mix(in srgb, var(--green) ${pct(a)}, var(--fill-2))`;
      btn.style.color = `color-mix(in srgb, var(--on-green) ${pct(a)}, var(--white))`;
      btn.style.transform = `scale(${s.x.toFixed(4)})`;
      btn.style.setProperty("--glow", (0.16 * a).toFixed(3));
    },
  });
}
