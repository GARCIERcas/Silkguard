import { reasons } from "./reasons.js";

const params = new URLSearchParams(location.search);
const host = params.get("host") || "";
const reason = params.get("reason");
document.querySelector("#host").textContent = /^[a-z0-9._:-]{1,253}$/i.test(host) ? host : "";
document.querySelector("#reason").textContent = Object.hasOwn(reasons, reason) ? reasons[reason] : "Подозрительный адрес";
if (["capture", "mining", "clickfix"].includes(reason)) {
  document.querySelector("#detail").textContent =
    "Silkguard прервал работу страницы после обнаружения подозрительного кода. Часть скриптов могла выполниться.";
}
document.querySelector("#leave").onclick = async () => {
  const tab = await chrome.tabs.getCurrent();
  await chrome.tabs.update(tab.id, { url: "chrome://newtab/" });
};

// Text cells form a stippled shield with a folded rim and a central warning.
const art = document.querySelector("#shield");
for (let row = 0; row <= 20; row++) {
  let line = "";
  for (let x = -30; x <= 30; x++) {
    const d = Math.abs(x);
    const top = 4 * (1 - (1 - Math.min(1, d / 18)) ** 2);
    const width = 18 * Math.sqrt(Math.max(0, 1 - (Math.max(0, row - 7) / 13) ** 2));
    const rim = Math.min(row - top, (width - d) / 2);
    let cell = " ";
    if (rim >= 0) cell = rim < 1 ? "#" : rim < 2 ? "+" : (x < 0 ? ":." : ". ")[(x + row + 30) % 2];
    else if ((x * x + row * 73 + 29 * x) % 43 === 0) cell = ".";
    if ((row >= 5 && row < 12 && d <= (row < 9 ? 2 : 1)) || (row >= 14 && row <= 15 && d <= 2)) cell = "@";
    line += cell;
  }
  for (const part of line.split(/(@+)/)) {
    const node = document.createElement(part.startsWith("@") ? "span" : "b");
    node.textContent = part;
    art.append(node);
  }
  art.append("\n");
}
