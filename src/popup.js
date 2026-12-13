import { play } from "../vendor/ascii-magic/runtime/player.js";
import * as caravan from "../vendor/ascii-magic/pieces/camel-caravan-dusk.js";
import { segmented, stepProgress, toggleList, powerButton } from "./components.js";
import { reducedMotion } from "./motion.js";

const SHIELDS = [
  { key: "ads", name: "Блокировка рекламы", desc: "Баннеры и рекламные скрипты",
    icon: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM6 6l12 12" },
  { key: "web", name: "Веб-защита", desc: "Опасные сайты и скрипты",
    icon: "M12 2 4 5v6q0 7 8 11 8-4 8-11V5ZM8.5 11.5l2.5 2.5 5-5" },
  { key: "downloads", name: "Загрузки", desc: "Адреса, типы и имена файлов",
    icon: "M12 3v12m-5-5 5 5 5-5M4 16v3q0 2 2 2h12q2 0 2-2v-3" },
  { key: "phishing", name: "Антифишинг", desc: "Сайты-двойники и защита форм",
    icon: "M7 10V7a5 5 0 0 1 10 0v3M4 12q0-2 2-2h12q2 0 2 2v7q0 2-2 2H6q-2 0-2-2ZM12 14v3" },
  { key: "tracking", name: "Защита от трекеров", desc: "Счётчики и скрипты слежения",
    icon: "M3 3l18 18M9 5.5Q17 4 22 12q-1 2-3 4M6 6.5Q3 9 2 12q6 10 16 6M10 10a3 3 0 0 0 4 4" },
];
const $ = id => document.getElementById(id);
const art = $("art");
function fit() {
  art.style.fontSize = art.parentElement.clientWidth / caravan.meta.cols / 0.602 + "px";
}
fit();
window.addEventListener("resize", fit);

const key = "silkguard-ui";
let saved;
try { saved = JSON.parse(localStorage.getItem(key)); } catch {}
const state = {
  enabled: saved?.enabled !== false,
  shields: Object.fromEntries(SHIELDS.map(({ key }) => [key, saved?.shields?.[key] !== false])),
};

// Keep the last frame visible while the popup is idle, hidden or switched off.
let stopArt, idleTimer, artTime = 0;
function pauseArt() {
  clearTimeout(idleTimer);
  stopArt?.();
  stopArt = null;
}
function resumeArt() {
  if (!state.enabled || document.hidden || reducedMotion.matches) {
    pauseArt();
    return;
  }
  stopArt ??= play(art, caravan, { t0: artTime, onFrame: (_, t) => { artTime = t; } });
  clearTimeout(idleTimer);
  idleTimer = setTimeout(pauseArt, 8000);
}
resumeArt();
if (!stopArt) play(art, caravan, { still: true });
for (const event of ["pointermove", "pointerdown", "keydown", "wheel", "visibilitychange"]) {
  document.addEventListener(event, resumeArt, { passive: true });
}
reducedMotion.addEventListener("change", resumeArt);

const count = () => SHIELDS.filter(item => state.shields[item.key]).length;
const nav = segmented($("nav"), {
  tabs: ["Обзор", "Блокировки", "Щиты"],
  captionElement: $("caption"),
  caption: i => !state.enabled ? "Для включения нажмите кнопку питания" :
    ["Предпросмотр интерфейса", "Пример журнала сайта", "Выбрано " + count() + " из " + SHIELDS.length][i],
  onChange(i) {
    document.querySelectorAll(".view").forEach((view, n) => view.hidden = n !== i);
    $("views").scrollTop = 0;
  },
});
nav.select(0);
$("site-link").onclick = () => nav.select(1, true);
$("settings-link").onclick = () => nav.select(2, true);

function render() {
  document.body.classList.toggle("off", !state.enabled);
  $("status-text").textContent = state.enabled ? "Деморежим" : "Демо выключено";
  $("shield-count").textContent = "Выбрано " + count() + " из " + SHIELDS.length;
  document.querySelectorAll("#shields button, #progress button").forEach(b => b.disabled = !state.enabled);
  nav.refresh();
  try { localStorage.setItem(key, JSON.stringify(state)); } catch {}
}

const progress = stepProgress($("progress"), {
  steps: ["Код", "Загрузки", "Правила", "Готово"],
  idleLabel: "Демо проверки",
  doneLabel: "Демо завершено",
});
toggleList($("shields"), {
  items: SHIELDS, state: state.shields,
  onChange(key, on) { state.shields[key] = on; render(); },
});
powerButton($("power"), {
  on: state.enabled,
  onChange(on) {
    state.enabled = on;
    if (!on) progress.reset();
    resumeArt();
    render();
  },
});
render();
