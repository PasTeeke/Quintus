// Danger réel d'une CVE : liste CISA KEV (déjà exploitée) et score EPSS (probabilité d'exploitation sous 30 jours).
// Tout est gardé en base : sans Internet, Quintus continue avec les dernières valeurs connues.
import { fetchJson } from "../recon/scanners.js";
import { getOptions, getThreats, setSetting } from "../settings.js";

const KEV_URLS = [
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
  "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json", // copie tenue par la CISA
];
const EPSS_URL = "https://api.first.org/data/v1/epss";
const HOUR = 3600000, DAY = 24 * HOUR, BATCH = 100;

export const parseKev = (doc) => {
  if (!doc?.vulnerabilities?.length) throw new Error("liste KEV vide");
  return Object.fromEntries(doc.vulnerabilities.map((v) => [v.cveID.toUpperCase(), { added: v.dateAdded, ransomware: v.knownRansomwareCampaignUse === "Known" }]));
};
// Une CVE sans score EPSS vaut null, pour ne pas la redemander à chaque scan.
export const parseEpss = (doc, asked) => {
  if (!Array.isArray(doc?.data)) throw new Error("réponse EPSS illisible");
  return { ...Object.fromEntries(asked.map((c) => [c, null])), ...Object.fromEntries(doc.data.map((d) => [d.cve, Number(d.epss)])) };
};

async function fetchKev() {
  let error;
  for (const url of KEV_URLS) try { return parseKev(await fetchJson(url)); } catch (e) { error = e; }
  throw error;
}

let queue = Promise.resolve();
const failedAt = {};
// Complète le cache pour ces CVE. Rend true si quelque chose a changé. Une source en panne n'est rappelée qu'une heure plus tard.
export function refreshThreats(cves) {
  const job = queue.then(async () => {
    if (!(await getOptions()).threats) return false;
    const cache = await getThreats(), now = Date.now();
    let changed = false;
    const attempt = async (name, fn) => {
      if (now - (failedAt[name] || 0) < HOUR) return;
      try { await fn(); changed = true; } catch (e) { failedAt[name] = now; console.error(`[menaces] ${name} : ${e.message}`); }
    };
    if (now - (cache.kevAt || 0) >= DAY) await attempt("KEV", async () => { cache.kev = await fetchKev(); cache.kevAt = now; });
    const stale = now - (cache.epssAt || 0) >= DAY;
    const wanted = [...new Set(cves)].filter((c) => stale || cache.epss[c] === undefined);
    if (stale || wanted.length) await attempt("EPSS", async () => {
      const got = {};
      for (let i = 0; i < wanted.length; i += BATCH) { const part = wanted.slice(i, i + BATCH); Object.assign(got, parseEpss(await fetchJson(`${EPSS_URL}?cve=${part.join(",")}`), part)); }
      // Au renouvellement, les anciens scores sont oubliés : chaque actif redemande les siens.
      cache.epss = stale ? got : { ...cache.epss, ...got };
      if (stale) cache.epssAt = now;
    });
    if (changed) await setSetting("threats_cache", JSON.stringify(cache));
    return changed;
  });
  queue = job.catch(() => {});
  return job;
}
export const threatsStale = ({ kevAt = 0, epssAt = 0 }) => Date.now() - Math.min(kevAt, epssAt) >= DAY;
