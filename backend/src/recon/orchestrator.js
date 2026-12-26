// Orchestration ASM : contrôle de portée, exécution des modules par phases (avec
// dépendances), enrichissement automatique (exploits d'après les technos,
// réputation d'après l'IP) puis calcul du score de risque.
import net from "node:net";
import path from "node:path";
import { domainToASCII } from "node:url";
import * as scanners from "./scanners.js";
import { assess } from "./findings.js";

export class ScopeError extends Error {}

const ipv4ToInt = (ip) => {
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((x) => Number.isNaN(x) || x < 0 || x > 255)) return null;
  return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
};
function inCidr(ip, cidr) {
  const [base, bitsStr] = cidr.split("/");
  const bits = parseInt(bitsStr, 10);
  const ipI = ipv4ToInt(ip), baseI = ipv4ToInt(base);
  if (ipI == null || baseI == null || Number.isNaN(bits)) return false;
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (ipI & mask) === (baseI & mask);
}
export function inScope(target, scope) {
  if (!scope.length) return true;
  const t = hostPart(target).toLowerCase();
  for (const e0 of scope) {
    const e = e0.trim().toLowerCase();
    if (!e) continue;
    if (e.includes("/")) { if (net.isIP(t) === 4 && inCidr(t, e)) return true; continue; }
    if (net.isIP(t)) { if (t === e) return true; continue; }
    if (t === e || t.endsWith("." + e)) return true;
  }
  return false;
}

export const isAllowed = (target, { scope, exclude }) => inScope(target, scope) && !(exclude.length && inScope(target, exclude));

// Hôte "nu" d'une cible (une URL est ramenée à son hôte pour la résolution/portée).
export function hostPart(target) {
  const t = (target || "").trim();
  if (/^https?:\/\//i.test(t)) { try { return new URL(t).hostname; } catch { return t; } }
  return t;
}

// Hôte à scanner, ou ScopeError. Il finit en argument de nmap, whois, nikto… : ni option (« -… »), ni caractère inattendu.
export function checkTarget(target, cfg) {
  if (!target) throw new ScopeError("cible vide");
  const raw = hostPart(target).replace(/^\[|\]$/g, "");
  const host = net.isIP(raw) ? raw : domainToASCII(raw);
  if (!net.isIP(host) && !/^[a-z0-9_][a-z0-9_.-]*$/i.test(host)) throw new ScopeError(`'${target}' n'est ni un domaine ni une adresse IP`);
  if (!isAllowed(host, cfg)) throw new ScopeError(`'${target}' est hors du périmètre autorisé ou exclu`);
  return host;
}

const disabled = (reason) => ({ status: "disabled", error: reason });
const okData = (m) => (m && m.status === "ok" ? m.data : null);

/**
 * @param {string} target  domaine / IP / URL
 * @param {string[]} modules  sous-ensemble de ALL_MODULES
 * @param {object} cfg  voir buildScanConfig() dans settings.js
 * @param {object} [known]  état déjà connu : un module lancé seul y lit ce que les autres ont trouvé
 * @param {(module: string, state: "running"|"done") => void} onProgress
 */
export async function runScan(target, modules, cfg, onProgress = () => {}, known = null) {
  target = (target || "").trim();
  const host = checkTarget(target, cfg);

  const want = (m) => modules.includes(m) && (onProgress(m, "running"), true);
  const settle = async (obj) => Object.fromEntries(await Promise.all(Object.entries(obj).map(async ([k, v]) => { const r = await v; onProgress(k, "done"); return [k, r]; })));
  const report = { target, host, started_at: new Date().toISOString(), modules_requested: modules, modules: {} };

  // Lance une étape et range son résultat. « Un module à la fois » les met à la file.
  const signal = scanners.stopSignal.getStore();
  let queue = Promise.resolve();
  const section = (step) => {
    const run = async () => {
      try {
        signal?.throwIfAborted();
        if (cfg.one_by_one && cfg.module_pause && report.resolution) await scanners.pause(cfg.module_pause * 1000);
        const result = await step();
        signal?.throwIfAborted(); // une étape coupée en route n'est pas un résultat : elle ferait croire à des disparitions
        return { status: "ok", data: result };
      } catch (e) {
        if (signal?.aborted) return { status: "error", error: signal.reason.message };
        if (e instanceof scanners.ToolUnavailable) return { status: "unavailable", error: e.message };
        return { status: "error", error: String(e?.message || e).slice(0, 300) };
      }
    };
    return cfg.one_by_one ? (queue = queue.then(run)) : run();
  };

  // Résolution (préalable indispensable)
  const resolution = await section(() => scanners.resolve(host));
  report.resolution = resolution;
  if (resolution.status !== "ok") { report.finished_at = new Date().toISOString(); report.risk = assess(report, cfg, undefined, cfg.threats).risk; return report; }
  const data = (m) => okData(report.modules[m]) || okData(known?.modules?.[m]);
  const isDomain = resolution.data.type === "domain";
  const ips = resolution.data.ips || [];

  // Phase A — indépendants
  const a = {};
  if (want("whois")) a.whois = section(() => scanners.whoisLookup(host));
  if (want("dns") && isDomain) a.dns = section(() => scanners.dnsRecords(host));
  if (want("ports")) a.ports = section(() => scanners.portScan(host, cfg));
  if (want("crtsh") && isDomain) a.crtsh = section(() => scanners.crtsh(host));
  if (want("subdomains") && isDomain) a.subdomains = section(() => scanners.subdomainsEnum(host, { wordlistPath: cfg.wordlists.sub, o: cfg }));
  if (want("typosquat") && isDomain) a.typosquat = section(() => scanners.typosquatDomains(host, { o: cfg }));
  Object.assign(report.modules, await settle(a));
  if (report.modules.ports) report.modules.ports.tested = [cfg.nmap_ports, { top: cfg.nmap_top_ports, custom: cfg.nmap_port_list }[cfg.nmap_ports]].join(" ");

  if (report.modules.typosquat) report.modules.typosquat.tested = [cfg.typo_tlds, cfg.typo_max, cfg.typo_names, cfg.typo_techniques].join(" ");
  if (report.modules.subdomains) report.modules.subdomains.tested = `${cfg.sub_brute} ${cfg.sub_brute_limit}`;

  // Dérivation des ports web/TLS
  const expand = (list) => list.flatMap((r) => r.split(",")).map((r) => r.split("-").map(Number));
  const within = (list) => { const ranges = expand(list); return (p) => ranges.some(([a, b = a]) => p >= a && p <= b); };
  const isWeb = within(cfg.web_ports), isTls = within(cfg.tls_ports);
  const openPorts = new Set((data("ports") || []).map((p) => p.port));
  let webPorts = [...openPorts].filter(isWeb).sort((x, y) => x - y);
  if (!webPorts.length) webPorts = [80, 443];
  let tlsPorts = [...openPorts].filter(isTls);
  if (!tlsPorts.length) tlsPorts = [443];

  // Phase B — web / tls
  const b = {};
  if (want("web")) b.web = section(() => scanners.webProbe(host, webPorts, { tlsPorts: webPorts.filter((p) => isTls(p)), o: cfg }));
  if (want("tls")) b.tls = section(async () => {
    const out = [];
    for (const [i, port] of tlsPorts.entries()) { if (i && cfg.tls_delay) await scanners.pause(cfg.tls_delay); try { out.push(await scanners.tlsCert(host, port, cfg.tls_wait * 1000)); } catch (e) { if (e instanceof scanners.ToolUnavailable) throw e; } }
    if (!out.length) throw new Error("aucun service TLS n'a répondu");
    return out;
  });
  Object.assign(report.modules, await settle(b));

  // Cibles web dérivées (pour dirbust / screenshots / vulns)
  const webData = data("web") || [];
  // Une redirection peut sortir de la portée : les outils actifs restent alors sur l'adresse de départ.
  const webUrls = webData.length
    ? webData.map((w) => (w.final_url && isAllowed(w.final_url, cfg) ? w.final_url : w.url))
    : webPorts.map((p) => `${isTls(p) ? "https" : "http"}://${net.isIPv6(host) ? `[${host}]` : host}:${p}`); // module web absent : adresses déduites des ports
  const primaryUrl = webUrls[0];

  // Phase C — dirbust / screenshots
  const c = {};
  if (want("dirbust")) c.dirbust = cfg.wordlists?.dir
    ? section(() => scanners.dirbust(primaryUrl, { wordlistPath: cfg.wordlists.dir, o: cfg, limit: 500 }))
    : Promise.resolve(disabled("Aucune wordlist de répertoires configurée."));
  if (want("screenshots")) {
    const shotUrls = [...new Set([...webUrls, ...(data("subdomains") || []).filter((s) => s.ip && isAllowed(s.name, cfg)).map((s) => `https://${s.name}`)])].slice(0, cfg.screenshots_max);
    c.screenshots = section(() => scanners.screenshots(shotUrls, { outDir: path.join(cfg.dataDir || "/data", "screenshots"), o: cfg }));
  }
  Object.assign(report.modules, await settle(c));

  // Vulnérabilités : nuclei + nikto
  if (want("vulns")) {
    if (!cfg.enable_vulns) report.modules.vulns = disabled("Le module de vulnérabilités est désactivé (à activer dans les réglages).");
    else {
      const findings = [];
      const errors = [];
      const nu = await section(() => scanners.vulnScan(webUrls, cfg));
      if (nu.status !== "ok") errors.push(`nuclei: ${nu.error}`);
      else {
        findings.push(...nu.data.findings);
        if (nu.data.timedOut) errors.push(`nuclei: arrêté après ${cfg.nuclei_timeout} min, résultat incomplet`);
      }
      const nikUrl = webUrls.find((u) => u.startsWith("https:")) || primaryUrl;
      if (cfg.nikto && nikUrl) {
        const nk = await section(() => scanners.niktoScan(nikUrl, cfg));
        if (nk.status === "ok") findings.push(...nk.data); else errors.push(`nikto: ${nk.error}`);
      }
      const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
      findings.sort((x, y) => (order[x.severity] ?? 9) - (order[y.severity] ?? 9));
      report.modules.vulns = findings.length || !errors.length
        ? { status: "ok", data: findings, sources_errors: errors.length ? errors : undefined }
        : { status: "error", error: errors.join(" ; ") };
      report.modules.vulns.tested = [cfg.nuclei_severities, cfg.nuclei_tags, cfg.nuclei_exclude_tags, cfg.nikto].join(" ");
    }
    onProgress("vulns", "done");
  }

  // Enrichissement — exploits (ExploitDB + NVD) d'après produits/technos/CPE
  if (want("exploits")) {
    const terms = new Set();
    const cpes = new Set();
    for (const p of data("ports") || []) {
      if (p.product) terms.add(`${p.product} ${p.version || ""}`.trim());
      if (p.cpe) cpes.add(p.cpe);
    }
    for (const w of webData) for (const t of w.technologies || []) terms.add(t.name);
    for (const cp of data("reputation")?.internetdb?.cpes || []) cpes.add(cp);
    const findings = [];
    const errs = [];
    const se = await section(() => scanners.searchsploitLookup([...terms]));
    if (se.status === "ok") findings.push(...se.data); else if (se.status !== "unavailable") errs.push(`exploitdb: ${se.error}`);
    if (cpes.size) {
      const nv = await section(() => scanners.nvdLookup([...cpes], { apiKey: cfg.keys?.nvd }));
      if (nv.status === "ok") findings.push(...nv.data); else errs.push(`nvd: ${nv.error}`);
    }
    report.modules.exploits = findings.length || !errs.length
      ? { status: "ok", data: findings, sources_errors: errs.length ? errs : undefined }
      : (se.status === "unavailable" && !cpes.size ? se : { status: "error", error: errs.join(" ; ") });
    report.modules.exploits.tested = `${cfg.nmap_versions}`;
    onProgress("exploits", "done");
  }

  // Enrichissement — réputation (abuse.ch + Shodan InternetDB)
  if (want("reputation")) {
    report.modules.reputation = await section(() => scanners.reputationLookup(host, ips, { abusechKey: cfg.keys?.abusech }));
    onProgress("reputation", "done");
  }
  // Shodan complet (clé) / Censys (id+secret) — sur la 1re IP
  if (want("shodan")) report.modules.shodan = cfg.keys?.shodan
    ? await section(() => scanners.shodanHost(ips[0], { apiKey: cfg.keys.shodan }))
    : disabled("Clé Shodan absente (Administration, Clés API).");
  if (want("censys")) report.modules.censys = cfg.keys?.censysId && cfg.keys?.censysSecret
    ? await section(() => scanners.censysHost(ips[0], { id: cfg.keys.censysId, secret: cfg.keys.censysSecret }))
    : disabled("Identifiants Censys absents (Administration, Clés API).");

  if (signal?.aborted) report.stopped = signal.reason.message;
  report.finished_at = new Date().toISOString();
  report.risk = assess(report, cfg, undefined, cfg.threats).risk;
  return report;
}
