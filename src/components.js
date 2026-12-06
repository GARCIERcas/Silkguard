// Components ported from designbookmark.com/motion (DesignBookmark in-house set):
// Segmented control, Step progress, Loading to success, Stat card, Toggle switch,
// Checkbox list. Markup, spring constants and render math follow the originals;
// the autoplay demo loops are replaced by real state and callbacks.
import { S, step, clamp, after, register } from "./motion.js";

const CHECK = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>';
const pct = (v) => (100 * v).toFixed(1) + "%";

/* ---------- Segmented control: the highlight squashes as it slides ---------- */
export function segmented(root, { tabs, caption, onChange }) {
  root.innerHTML =
    `<div class="sg"><div class="sg-seg" role="tablist" aria-label="Разделы"><span class="sg-hl"></span>` +
    tabs.map((t, i) => `<button type="button" role="tab" id="tab-${i}" aria-controls="view-${i}" aria-selected="false" tabindex="-1">${t}</button>`).join("") +
    `</div><div class="sg-cap"><span class="sg-cw"></span></div></div>`;
  const hl = root.querySelector(".sg-hl"), cw = root.querySelector(".sg-cw");
  const btns = [...root.querySelectorAll("[role=tab]")];
  const d = S(0, 300, 20), h = S(1, 300, 26);
  let cur = -1, first = true, snap = true;

  function select(i, focus = false) {
    if (i === cur) return;
    cur = i;
    btns.forEach((b, n) => { b.setAttribute("aria-selected", n === i); b.tabIndex = n === i ? 0 : -1; });
    if (focus) btns[i].focus();
    onChange(i);
    if (first) { cw.innerHTML = caption(i); first = false; return; }
    h.t = 0;
    after(0.14, () => { cw.innerHTML = caption(cur); h.x = -0.4; h.t = 1; });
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
  return { select, refresh: () => { if (!first) cw.innerHTML = caption(cur); } };
}

/* ---------- Step progress + Loading to success: the scan ---------- */
export function scanner(root, { steps, idleLabel, doneLabel, onDone }) {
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
    u.t = Math.max(0, t) / (n - 1);
    dots.forEach((e, i) => {
      const done = i < t || (t === n - 1 && i === n - 1);
      e.f.t = +done;
      e.on.t = +(i === t && !done);
      e.nm.classList.toggle("on", i <= t);
      if (done) after(0.12, () => { e.c.t = 1; }); else e.c.t = 0;
    });
    if (t >= 0) { dots[t].p.x = 0.7; dots[t].p.v = 6; }
  }

  loadingButton(root.querySelector(".sp-act"), {
    idleLabel, doneLabel, live,
    duration: 0.9 * (n - 1) + 0.5,
    busyText: "Проверка запущена",
    doneText: "Проверка завершена. " + doneLabel,
    onStart: () => { setStep(0); for (let i = 1; i < n; i++) after(0.9 * i, () => setStep(i)); },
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

/* ---------- Loading to success: pill shrinks to a spinner, grows back green ---------- */
export function loadingButton(root, { idleLabel, doneLabel, duration, busyText, doneText, live, onStart = () => {}, onDone = () => {} }) {
  root.insertAdjacentHTML("beforeend",
    `<button type="button" class="ls"><span class="ls-txt">${idleLabel}</span><span class="ls-spin" aria-hidden="true"></span>` +
    `<span class="ls-done">${CHECK}<b>${doneLabel}</b></span></button>`);
  if (!live) { root.insertAdjacentHTML("beforeend", `<p class="sr" role="status" aria-live="polite"></p>`); live = root.lastElementChild; }
  const btn = root.querySelector(".ls"), txt = btn.querySelector(".ls-txt");
  const spin = btn.querySelector(".ls-spin"), done = btn.querySelector(".ls-done"), tick = done.querySelector("path");
  tick.style.strokeDasharray = 22;
  const g = S(168, 300, 22), tx = S(1, 400, 30), sp = S(0, 300, 28), dn = S(0, 220, 20), gr = S(0, 200, 30), tk = S(0, 120, 20);
  let state = "idle", rot = 0;

  function run() {
    if (state !== "idle") return;
    state = "load";
    btn.setAttribute("aria-busy", "true");
    live.textContent = busyText;
    tx.t = 0; g.t = 56; sp.t = 1;
    onStart();
    after(duration, () => {
      state = "done";
      btn.removeAttribute("aria-busy");
      sp.t = 0; g.t = 140; gr.t = 1; dn.t = 1;
      after(0.15, () => { tk.t = 1; });
      live.textContent = doneText;
      onDone();
      after(2.4, () => {
        state = "idle";
        dn.t = 0; gr.t = 0; tk.t = 0; g.t = 168;
        after(0.12, () => { tx.t = 1; });
      });
    });
  }
  btn.addEventListener("click", run);

  register({
    frame(dt) {
      rot += 360 * dt * 1.4;
      [g, tx, sp, dn, gr, tk].forEach((s) => step(s, dt));
    },
    render() {
      btn.style.width = g.x.toFixed(2) + "px";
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

/* ---------- Stat card: number rolls, chart points spring one after another ---------- */
export function statCard(root, { label, ranges, format }) {
  root.innerHTML =
    `<div class="st"><div class="st-top"><div><p class="st-lab">${label}</p><p class="st-big"></p></div><span class="st-delta"></span></div>` +
    `<div class="st-cw"><svg class="st-chart" aria-hidden="true"><defs><linearGradient id="st-area" x1="0" y1="0" x2="0" y2="1">` +
    `<stop offset="0" stop-color="#34d17a" stop-opacity=".32"/><stop offset="1" stop-color="#34d17a" stop-opacity="0"/></linearGradient></defs>` +
    `<path class="st-fill" fill="url(#st-area)"/><path class="st-line" fill="none" stroke="#34d17a" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>` +
    `<span class="st-dot"></span></div><div class="st-seg" role="group" aria-label="Период"><span class="st-pill"></span>` +
    ranges.map((r) => `<button type="button" aria-pressed="false">${r.name}</button>`).join("") + `</div></div>`;
  const chart = root.querySelector(".st-chart"), line = root.querySelector(".st-line"), fill = root.querySelector(".st-fill");
  const dot = root.querySelector(".st-dot"), big = root.querySelector(".st-big"), delta = root.querySelector(".st-delta");
  const pill = root.querySelector(".st-pill"), btns = [...root.querySelectorAll(".st-seg button")];
  const pts = ranges[0].pts.map(() => S(0, 200, 17));
  const val = S(0, 160, 22), dv = S(0, 160, 22), px = S(0, 380, 30), pw = S(0, 380, 30);
  let cur = -1;

  function select(t) {
    cur = t;
    btns.forEach((b, i) => { b.classList.toggle("on", i === t); b.setAttribute("aria-pressed", i === t); });
    val.t = ranges[t].v; dv.t = ranges[t].d;
    big.setAttribute("aria-label", format(ranges[t].v));
    pts.forEach((s, i) => after(0.03 * i, () => { if (cur === t) s.t = ranges[t].pts[i]; }));
  }
  btns.forEach((b, i) => b.addEventListener("click", () => select(i)));
  select(0);

  register({
    frame(dt) {
      const b = btns[cur];
      if (b.offsetWidth) {
        px.t = b.offsetLeft; pw.t = b.offsetWidth;
        if (!pw.x) { px.x = px.t; pw.x = pw.t; }
      }
      pts.forEach((s) => step(s, dt));
      [val, dv, px, pw].forEach((s) => step(s, dt));
    },
    render() {
      const W = chart.clientWidth, n = pts.length;
      if (!W) return; // view is hidden
      chart.setAttribute("viewBox", `0 0 ${W} 96`);
      const P = pts.map((s, i) => [4 + (i / (n - 1)) * (W - 8), 8 + (1 - clamp(s.x, -0.05, 1.05)) * 80]);
      let d = `M${P[0][0].toFixed(2)} ${P[0][1].toFixed(2)}`;
      for (let i = 0; i < n - 1; i++) {
        const a = P[i - 1] || P[i], b = P[i], c = P[i + 1], e = P[i + 2] || c;
        d += ` C${(b[0] + (c[0] - a[0]) / 6).toFixed(2)} ${(b[1] + (c[1] - a[1]) / 6).toFixed(2)} ${(c[0] - (e[0] - b[0]) / 6).toFixed(2)} ${(c[1] - (e[1] - b[1]) / 6).toFixed(2)} ${c[0].toFixed(2)} ${c[1].toFixed(2)}`;
      }
      line.setAttribute("d", d);
      fill.setAttribute("d", `${d} L${P[n - 1][0].toFixed(2)} 96 L${P[0][0].toFixed(2)} 96 Z`);
      const [lx, ly] = P[n - 1];
      dot.style.transform = `translate(${(lx - 4.5).toFixed(2)}px,${(ly - 4.5).toFixed(2)}px)`;
      big.textContent = format(Math.max(0, val.x));
      delta.textContent = "+" + Math.max(0, dv.x).toFixed(1).replace(".", ",") + "%";
      pill.style.transform = `translateX(${px.x.toFixed(2)}px)`;
      pill.style.width = pw.x.toFixed(2) + "px";
    },
  });
}

/* ---------- Toggle switch: the knob stretches as it travels ---------- */
export function toggleList(root, { items, state, onChange }) {
  root.innerHTML = `<div class="ts">` + items.map((it) =>
    `<div class="ts-row"><div><b id="ts-${it.key}">${it.name}</b><span>${it.desc}</span></div>` +
    `<button type="button" class="ts-sw" role="switch" aria-checked="false" aria-labelledby="ts-${it.key}" data-key="${it.key}"><i></i></button></div>`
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

/* ---------- Checkbox list: fill pops, check draws, a line strikes the task ---------- */
export function checklist(root, { title, items, state, onChange }) {
  root.innerHTML =
    `<div class="cl"><div class="cl-hd"><b>${title}</b><span class="cl-cnt"><span class="cl-col" aria-hidden="true"></span><span class="cl-of"> из ${items.length} выполнено</span></span></div><ul>` +
    items.map((it) =>
      `<li data-key="${it.key}"><button type="button" class="cl-cb" role="checkbox" aria-checked="false" aria-label="${it.name}">` +
      `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 12.5l4 4L18 8"/></svg></button><span class="cl-t">${it.name}<i class="cl-strike"></i></span></li>`
    ).join("") + `</ul></div>`;
  const col = root.querySelector(".cl-col");
  for (let i = 0; i <= items.length; i++) { const s = document.createElement("span"); s.textContent = i; col.append(s); }
  const rows = [...root.querySelectorAll("li")].map((li) => {
    const on = !!state[li.dataset.key];
    const path = li.querySelector("path");
    path.style.strokeDasharray = 18;
    const r = { li, key: li.dataset.key, cb: li.querySelector(".cl-cb"), path, strike: li.querySelector(".cl-strike"), on,
      f: S(+on, 300, 24), p: S(1, 520, 13), c: S(+on, 160, 20), k: S(+on, 140, 22) };
    r.cb.setAttribute("aria-checked", on);
    li.classList.toggle("done", on);
    return r;
  });
  const count = () => rows.filter((r) => r.on).length;
  const cnt = S(count(), 260, 22);
  const cntLabel = () => root.querySelector(".cl-cnt").setAttribute("aria-label", `${count()} из ${items.length} выполнено`);
  cntLabel();

  function toggle(r) {
    r.on = !r.on;
    r.cb.setAttribute("aria-checked", r.on);
    r.li.classList.toggle("done", r.on);
    r.f.t = +r.on;
    r.p.x = r.on ? 0.7 : 0.85; r.p.v = 5;
    if (r.on) { after(0.08, () => { if (r.on) r.c.t = 1; }); after(0.16, () => { if (r.on) r.k.t = 1; }); }
    else { r.c.t = 0; r.k.t = 0; }
    cnt.t = count();
    cntLabel();
    onChange(r.key, r.on);
  }
  rows.forEach((r) => r.li.addEventListener("click", () => toggle(r)));

  register({
    frame(dt) { step(cnt, dt); rows.forEach((r) => { step(r.f, dt); step(r.p, dt); step(r.c, dt); step(r.k, dt); }); },
    render() {
      for (const s of col.children) s.style.transform = `translateY(${(-16 * cnt.x).toFixed(2)}px)`;
      rows.forEach((r) => {
        const f = clamp(r.f.x, 0, 1);
        r.cb.style.background = f > 0.01 ? `color-mix(in srgb, var(--green) ${pct(f)}, var(--fill-3))` : "";
        r.cb.style.transform = `scale(${r.p.x.toFixed(4)})`;
        r.path.style.strokeDashoffset = (18 * (1 - clamp(r.c.x, 0, 1))).toFixed(2);
        r.strike.style.width = (100 * clamp(r.k.x, 0, 1)).toFixed(2) + "%";
      });
    },
  });
  return { count };
}
