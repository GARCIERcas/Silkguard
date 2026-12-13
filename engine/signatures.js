import { filters, write, readText } from "./worker-wasm.js";
import { instantiate } from "./filters.wasm.js";
import { impersonatesLogin, loginRules } from "./impersonation.js";

export const sources = {
  tif: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt",
  regional: "https://easylist-downloads.adblockplus.org/ruadlist.txt",
  web: "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt",
  phishing: "https://phishing.army/download/phishing_army_blocklist.txt",
  ads: "https://easylist.to/easylist/easylist.txt",
  tracking: "https://easylist.to/easylist/easyprivacy.txt",
};

const trackers = [
  "google-analytics.com", "analytics.google.com", "mc.yandex.ru", "mc.yandex.com",
  "top-fwz1.mail.ru", "counter.yadro.ru", "stats.wp.com", "scorecardresearch.com",
  "hotjar.com", "hotjar.io", "clarity.ms", "fullstory.com", "mouseflow.com",
  "cdn.segment.com", "api.segment.io", "api.mixpanel.com", "cdn.mxpnl.com",
  "api2.amplitude.com", "cdn.amplitude.com", "bat.bing.com", "analytics.tiktok.com",
  "px.ads.linkedin.com", "snap.licdn.com", "analytics.twitter.com", "static.ads-twitter.com",
  "static.cloudflareinsights.com", "cdn.matomo.cloud", "plausible.io", "stats.g.doubleclick.net",
  "googleanalytics.com", "analyticsengine.s3.amazonaws.com", "analytics.s3.amazonaws.com",
  "freshmarketer.com", "luckyorange.com", "luckyorange.net", "clicktale.net", "crazyegg.com",
  "bugsnag.com", "bugsnagcdn.com", "d2wy8f7a9ursnm.cloudfront.net",
  "sentry-cdn.com", "ingest.sentry.io", "ingest.us.sentry.io", "ingest.de.sentry.io",
  "pixel.facebook.com", "analytics.pointdrive.linkedin.com", "log.pinterest.com",
  "trk.pinterest.com", "events.reddit.com", "events.redditmedia.com",
  "analytics-sg.tiktok.com", "log.byteoversea.com",
  "analytics.yahoo.com", "analytics.query.yahoo.com", "geo.yahoo.com", "udcm.yahoo.com",
  "log.fc.yahoo.com", "appmetrica.yandex.ru", "adfstat.yandex.ru", "metrika.yandex.ru",
  "appmetrica.yandex.com", "mc.yandex.net",
  "iot-eu-logser.realme.com", "iot-logser.realme.com",
  "mistat.xiaomi.com", "mistat.india.xiaomi.com", "mistat.rus.xiaomi.com",
  "tracking.rus.miui.com", "tracking.miui.com", "metrics.data.hicloud.com",
  "metrics2.data.hicloud.com", "logservice.hicloud.com", "logservice1.hicloud.com",
  "logbak.hicloud.com", "click.oneplus.cn", "smetrics.samsung.com", "nmetrics.samsung.com",
  "112.2o7.net", "analytics-api.samsunghealthcn.com", "metrics.icloud.com", "metrics.mzstatic.com",
  "books-analytics-events.apple.com", "weather-analytics-events.apple.com",
  "notes-analytics-events.apple.com",
  // Cross-site identifiers, fingerprinting and audience measurement.
  "fpjs.io", "fpjscdn.net", "fingerprintjs.com", "ipfingerprint.com",
  "c.fingerprint.com", "fpc.fingerprint.com", "fingerprint.blockifyapp.com",
  "api.fingerprint.com", "api.eu.fingerprint.com", "api.ap.fingerprint.com",
  "id5-sync.com", "uidapi.com", "adnxs-simple.com", "tapad.com", "rlcdn.com",
  "demdex.net", "omtrdc.net", "quantserve.com", "quantcount.com", "bluekai.com",
  "adsymptotic.com", "chartbeat.net", "parsely.com", "heapanalytics.com",
  "analytics.pinterest.com", "pxl.tiktok.com",
  "decide.mixpanel.com", "api-eu.mixpanel.com", "api-in.mixpanel.com",
  "api.amplitude.com", "i.posthog.com", "app.appsflyer.com", "control.kochava.com",
  "tr.facebook.com", "sc-analytics.appspot.com", "d.reddit.com", "mon.byteoversea.com",
  "pixel.quora.com", "xp.apple.com", "device-metrics-us.amazon.com", "device-metrics-us-2.amazon.com",
  "app-measurement.com", "munchkin.marketo.net", "g.jwpsrv.com", "s.youtube.com",
  "track.linksynergy.com", "ad.linksynergy.com", "s.skimresources.com", "api.viglink.com",
  "cdn.viglink.com", "cdn.dynamicyield.com",
  // EFF's published third-party tracking hosts, also listed in EasyPrivacy.
  "trackersimulator.org", "eviltracker.net", "do-not-tracker.org",
];

// Mining libraries and pools embedded in pages. Do not block normal navigation.
export const miners = [
  "coinimp.com", "coinimp.net", "crypto-loot.org", "crypto-loot.com", "cryptoloot.pro",
  "coinhive.com", "coin-hive.com", "jsecoin.com", "webminepool.com", "webmine.cz",
  "mineralt.io", "minero.cc", "authedmine.com", "monerominer.rocks", "webminerpool.com",
];

// Accept domain data only. Never interpret downloaded filter expressions or code.
const encoder = new TextEncoder(), decoder = new TextDecoder();
export function feedSize(value) {
  return filters.row_count(write(value));
}
const protectedHosts = [
  ...Object.values(sources).map(url => new URL(url).hostname),
  "google.com", "microsoft.com", "apple.com", "github.com", "github.io", "pages.dev",
  "amazonaws.com", "cloudfront.net", "blogspot.com", "co.uk", "com.au",
  "netlify.app", "azurewebsites.net", "web.app", "firebaseapp.com", "vercel.app",
  "workers.dev", "cloudflare.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
  "jsdelivr.net", "unpkg.com", "githubusercontent.com", "gitlab.io", "storage.googleapis.com",
  "com.br", "co.in", "co.jp", "org.uk", "co.nz", "co.za",
];
if (!filters.set_protected(write(protectedHosts.join("\n")))) throw new Error("Cannot initialize protected domains");
const formats = { ads: 1, tracking: 2, regional: 3 };
const MAX_BYTES = filters.capacity();

export function parseFeed(text, key) {
  const format = Object.hasOwn(formats, key) ? formats[key] : 0;
  const length = filters.parse(write(format ? text.replaceAll("\r", "") : text), format);
  if (length === -2) throw new Error("Unrecognized filter list");
  if (length <= 0) throw new Error("Invalid domain list");
  return readText(length);
}

export async function fetchFeed(url, key) {
  try {
    return await readFeed(url, key);
  } catch (error) {
    if (error.name !== "TimeoutError" && !(error instanceof TypeError)) throw error;
    return readFeed(url, key);
  }
}

// Check both byte length (normalized feeds are ASCII) and record count.
// A much smaller list of long domains can otherwise replace a working feed.
export function truncatedFeed(next, previous) {
  if (!previous) return false;
  return !!filters.truncated(next.length, previous.length, feedSize(next), feedSize(previous));
}

async function readFeed(url, key) {
  const response = await fetch(url, {
    credentials: "omit", redirect: "error", cache: "no-store", signal: AbortSignal.timeout(12000),
  });
  if (response.status !== 200) throw new Error("Feed HTTP " + response.status);
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let size = 0, text = "";
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_BYTES) {
      await reader.cancel();
      throw new Error("Oversized feed");
    }
    text += decoder.decode(value, { stream: true });
  }
  return parseFeed(text + decoder.decode(), key);
}

export function enabled(settings, key) {
  return settings.enabled !== false && settings.shields?.[key] !== false;
}

// Dynamic rule groups occupy disjoint ID ranges. Each feed has <=110 batches.
export const ruleBases = { web: 100, phishing: 1000, ads: 2000, tracking: 3000, regional: 4000, tif: 5000 };
export const shieldFor = key => ({ regional: "ads", tif: "web" })[key] || key;
const pathBases = { ads: 6000, tracking: 7000, regional: 8000 };

export function buildRules(settings, feeds) {
  const rules = [];
  function block(id, condition) {
    rules.push({ id, action: { type: "block" }, condition });
  }
  if (enabled(settings, "tracking")) {
    block(1, { requestDomains: trackers, domainType: "thirdParty" });
    block(2, { urlFilter: "||facebook.com/tr?", domainType: "thirdParty" });
    block(3, { urlFilter: "||googletagmanager.com/gtag/js^", domainType: "thirdParty" });
    block(4, { urlFilter: "||googletagmanager.com/gtm.js^", domainType: "thirdParty" });
  }
  if (enabled(settings, "web")) {
    block(50, {
      requestDomains: miners, domainType: "thirdParty",
      resourceTypes: ["script", "xmlhttprequest", "sub_frame", "websocket", "other"],
    });
  }
  if (enabled(settings, "phishing")) {
    for (const { id, condition } of loginRules()) block(id, condition);
  }
  for (const [key, base] of Object.entries(ruleBases)) {
    if (!enabled(settings, shieldFor(key)) || !feeds[key]) continue;
    const length = write(feeds[key]);
    const ads = Object.hasOwn(formats, key);
    if (!filters.batches(length, ads)) throw new Error("Invalid stored feed: " + key);
    let pathId = pathBases[key], id = base;
    for (const group of readText(length).split("\0")) {
      if (ads && group.startsWith("||")) {
        block(pathId++, { urlFilter: group, domainType: "thirdParty" });
        continue;
      }
      const requestDomains = group.split("\n");
      if (ads) {
        block(id++, { requestDomains, domainType: "thirdParty" });
        continue;
      }
      // Only security lists can block top-level navigation.
      block(id++, {
        requestDomains,
        resourceTypes: [
          "main_frame", "sub_frame", "stylesheet", "script", "image", "font", "object",
          "xmlhttprequest", "ping", "media", "websocket", "webtransport", "webbundle", "other",
        ],
      });
    }
  }
  return rules;
}

function domainIndex(list) {
  const module = instantiate();
  const buffer = module.memory.buffer;
  const data = new Uint8Array(buffer, module.input(), module.capacity());
  const { written, read } = encoder.encodeInto(list, data);
  const size = read === list.length && module.build_index(written);
  if (!size) throw new Error("Invalid security feed index");
  const query = new Uint8Array(buffer, module.query(), 253);
  return {
    size,
    lookup(host, suffixes) {
      const { read, written } = encoder.encodeInto(host, query);
      return read === host.length && !!module.lookup(size, written, suffixes);
    },
    entries: () => decoder.decode(data.subarray(0, written)).split("\n"),
  };
}

export function indexFeeds(feeds) {
  // Ad and analytics endpoints must never be treated as malicious downloads.
  const indexes = [feeds.web, feeds.phishing, feeds.tif].filter(Boolean).map(domainIndex);
  return {
    size: indexes.reduce((sum, index) => sum + index.size, 0),
    has: name => indexes.some(index => index.lookup(name, false)),
    matches: host => indexes.some(index => index.lookup(host, true)),
    [Symbol.iterator]() { return new Set(indexes.flatMap(index => index.entries())).values(); },
  };
}

export function unsafeUrl(url, hosts) {
  let parsed;
  try { parsed = new URL(url); } catch { return false; }
  if (parsed.protocol === "blob:") return unsafeUrl(parsed.origin, hosts);
  if (!["http:", "https:"].includes(parsed.protocol)) return false;
  const host = parsed.hostname.replace(/\.$/, "");
  return impersonatesLogin(host) || listedHost(host, hosts);
}

export function listedHost(host, hosts) {
  if (hosts.matches && host.length <= 253) return hosts.matches(host);
  while (host.includes(".")) {
    if (hosts.has(host)) return true;
    host = host.slice(host.indexOf(".") + 1);
  }
  return false;
}

const directionControls = /[\u202a-\u202e\u2066-\u2069]/;
const invisible = /[\p{Cf}\p{Cc}\u034f\ufe00-\ufe0f]/gu;

export function displayFilename(filename) {
  // Keep the extension visible and don't replay bidi overrides in notifications.
  return (filename || "").split(/[\\/]/).pop().replace(invisible, "").trimEnd().slice(-96);
}

export function disguisedDownload(item) {
  // Chrome can supply a generated temporary name or sanitize the final name.
  // Check URL basenames independently; never use query or fragment text.
  if (item.filename && disguisedName(item.filename)) return true;
  for (const raw of new Set([item.finalUrl, item.url])) {
    if (!raw) continue;
    try {
      const url = new URL(raw);
      if (["http:", "https:"].includes(url.protocol) &&
          disguisedName(decodeURIComponent(url.pathname.split("/").pop()))) return true;
    } catch { /* still check the other URL */ }
  }
  return false;
}

function disguisedName(name) {
  // Restrict decisions to the basename. A plain executable is not a detection.
  const base = name.split(/[\\/]/).pop().normalize("NFKC").trimEnd();
  const cleaned = base.replace(invisible, "").replace(/\s/gu, " ").toLowerCase();
  return filters.filename(write(cleaned.slice(-2048)), directionControls.test(base)) === 1;
}

export function downloadRisk(item, hosts) {
  if (filters.dangerous(write(item.danger || ""))) return "Chrome сообщил об опасности.";
  if (disguisedDownload(item)) return "Имя файла скрывает его тип.";
  const mime = (item.mime || "").split(";", 1)[0].toLowerCase().trim();
  if (filters.executable_mime(write(mime)) &&
      filters.filename(write(displayFilename(item.filename).toLowerCase()), false) === 2) {
    return "Тип исполняемого файла не соответствует имени.";
  }
  if (unsafeUrl(item.url, hosts) || unsafeUrl(item.finalUrl, hosts) || unsafeUrl(item.referrer, hosts)) {
    return "Обнаружен подозрительный источник.";
  }
  return "";
}

export function unsafeDownload(item, hosts) {
  return !!downloadRisk(item, hosts);
}
