// Generate a bounded set once per worker. No fuzzy matching on arbitrary sites.
const brands = [
  "google.com", "gmail.com", "microsoft.com", "microsoftonline.com", "live.com",
  "outlook.com", "apple.com", "icloud.com", "paypal.com", "github.com",
  "telegram.org", "whatsapp.com", "discord.com", "steamcommunity.com",
  "yandex.ru", "mail.ru", "gosuslugi.ru", "sberbank.ru", "tbank.ru", "ozon.ru",
];

const similar = {
  a: "а", c: "с", e: "е", i: "і", j: "ј", k: "к", o: "о0", p: "р",
  s: "ѕ", x: "х", y: "у",
};

function variants() {
  const hosts = new Set();
  function visit(label, suffix, start, remaining) {
    for (let i = start; i < label.length; i++) {
      for (const replacement of similar[label[i]] || "") {
        const next = label.slice(0, i) + replacement + label.slice(i + 1);
        // URL converts mixed-script labels to the ASCII representation DNR expects.
        hosts.add(new URL("https://" + next + "." + suffix).hostname);
        if (remaining > 1) visit(next, suffix, i + 1, remaining - 1);
      }
    }
  }
  for (const domain of brands) visit(...domain.split("."), 0, 2);
  for (const domain of brands) hosts.delete(domain);
  return hosts;
}

const lookalikes = variants();
const loginHosts = [
  "accounts.google.com", "login.microsoftonline.com", "login.live.com",
  "appleid.apple.com", "account.apple.com", "id.vk.com", "passport.yandex.ru",
  "id.yandex.ru", "esia.gosuslugi.ru", "online.sberbank.ru",
];
function pattern(hosts) {
  return "^https?://([a-z0-9_-]+[.])*(" +
    hosts.map(host => host.replaceAll(".", "[.]")).join("|") +
    ")[.][a-z0-9-]+[.][a-z0-9-]+";
}
const impersonation = new RegExp(pattern(loginHosts));

export function loginRules() {
  const resourceTypes = ["main_frame", "sub_frame"];
  // Keep each compiled expression under Chrome's 2 KiB RE2 budget.
  const rules = [];
  for (let i = 0; i < loginHosts.length; i += 4) {
    const regexFilter = pattern(loginHosts.slice(i, i + 4));
    rules.push({ id: 90 + rules.length, condition: { regexFilter, resourceTypes } });
    if (i === 0) rules.push({ id: 91, condition: { requestDomains: [...lookalikes], resourceTypes } });
  }
  return rules;
}

export function impersonatesLogin(host) {
  if (impersonation.test("https://" + host)) return true;
  const last = host.lastIndexOf(".");
  return last > 0 && lookalikes.has(host.slice(host.lastIndexOf(".", last - 1) + 1));
}
