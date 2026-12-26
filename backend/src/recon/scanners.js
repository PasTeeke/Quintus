// Sondes de reconnaissance. Outils CLI (nmap, nuclei, whois) lancés en
// sous-processus ; DNS/TLS/HTTP via les modules natifs de Node. Chaque sonde
// lève ToolUnavailable si le binaire est absent (dégradation propre).
import { spawn } from "node:child_process";
import { AsyncLocalStorage } from "node:async_hooks";
import { setTimeout as sleep } from "node:timers/promises";
import net from "node:net";
import dns from "node:dns/promises";
import tls from "node:tls";
import http from "node:http";
import https from "node:https";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { XMLParser } from "fast-xml-parser";
import { domainToASCII, domainToUnicode } from "node:url";
import { ALL_TLDS, COMMON_TLDS } from "./tlds.js";

// Récupération JSON avec délai (pour les API en ligne : crt.sh, NVD, abuse.ch…).
export async function fetchJson(url, { method = "GET", headers = {}, body, timeout = 20000 } = {}) {
  const ctrl = new AbortController();
  const to = setTimeout(() => ctrl.abort(), timeout);
  try {
    const res = await fetch(url, { method, headers, body, signal: ctrl.signal });
    if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
    return await res.json();
  } finally {
    clearTimeout(to);
  }
}

// Signal d'arrêt du scan en cours, lu par les outils sans passer par chaque fonction.
export const stopSignal = new AsyncLocalStorage();
export const pause = (ms) => sleep(ms, undefined, { signal: stopSignal.getStore() });

// Pool de concurrence simple (pour le brute DNS de sous-domaines).
async function pool(items, size, worker, delay = 0) {
  const out = [];
  let i = 0;
  const runners = Array.from({ length: Math.min(size, items.length) }, async () => {
    while (i < items.length) {
      const idx = i++;
      try { const r = await worker(items[idx]); if (r != null) out.push(r); } catch { /* ignore */ }
      stopSignal.getStore()?.throwIfAborted();
      if (delay && i < items.length) await pause(delay);
    }
  });
  await Promise.all(runners);
  return out;
}

export class ToolUnavailable extends Error {}

function runCmd(cmd, args, { input, timeout = 180000, partial = false, maxBuffer = 12 * 1024 * 1024 } = {}) {
  return new Promise((resolve, reject) => {
    const signal = stopSignal.getStore();
    if (signal?.aborted) return reject(signal.reason);
    let p;
    try {
      p = spawn(cmd, args);
    } catch {
      return reject(new ToolUnavailable(`${cmd} indisponible`));
    }
    let out = Buffer.alloc(0);
    let err = "";
    // partial : à l'échéance, rend ce que l'outil a déjà écrit au lieu d'échouer.
    let timedOut = false;
    const to = setTimeout(() => { timedOut = true; p.kill("SIGKILL"); if (!partial) reject(new Error(`${cmd} : délai dépassé`)); }, timeout);
    const stop = () => { p.kill("SIGKILL"); reject(signal.reason); };
    signal?.addEventListener("abort", stop, { once: true });
    p.on("error", (e) =>
      e.code === "ENOENT"
        ? (clearTimeout(to), reject(new ToolUnavailable(`${cmd} indisponible (binaire absent)`)))
        : (clearTimeout(to), reject(e)));
    p.stdout.on("data", (d) => { out = Buffer.concat([out, d]); if (out.length > maxBuffer) p.kill("SIGKILL"); });
    p.stderr.on("data", (d) => { err += d.toString(); });
    p.on("close", (code) => { clearTimeout(to); signal?.removeEventListener("abort", stop); resolve({ stdout: out.toString("utf8"), stderr: err, code, timedOut }); });
    p.stdin.on("error", () => {}); // l'outil peut se fermer avant d'avoir tout lu
    p.stdin.end(input); // toujours fermée : nuclei attend la fin de son entrée avant de démarrer
  });
}

// --- Résolution -------------------------------------------------------------
export async function resolve(target) {
  const type = net.isIP(target) ? "ip" : "domain";
  let ips = [];
  if (type === "ip") {
    ips = [target];
  } else {
    const a = await dns.resolve4(target).catch(() => []);
    const aaaa = await dns.resolve6(target).catch(() => []);
    ips = [...a, ...aaaa];
    if (!ips.length) {
      const r = await dns.lookup(target, { all: true }).catch(() => []);
      ips = r.map((x) => x.address);
    }
    if (!ips.length) throw new Error("résolution DNS impossible");
  }
  const reverse = {};
  for (const ip of ips) {
    const ptr = await dns.reverse(ip).catch(() => null);
    if (ptr && ptr.length) reverse[ip] = ptr[0];
  }
  return { host: target, type, ips, reverse };
}

// --- WHOIS ------------------------------------------------------------------
const WHOIS_FIELDS = [
  ["registrar", /Registrar:\s*(.+)/i],
  ["org", /(?:Registrant Organization|OrgName|org-name|organisation):\s*(.+)/i],
  ["netname", /netname:\s*(.+)/i],
  ["asn", /(?:origin(?:as)?|aut-num|OriginAS):\s*(.+)/i],
  ["country", /country:\s*(.+)/i],
  ["created", /(?:Creation Date|created|RegDate):\s*(.+)/i],
  ["expires", /(?:Registry Expiry Date|Expiry Date|paid-till):\s*(.+)/i],
  ["updated", /(?:Updated Date|last-modified|changed):\s*(.+)/i],
];
export async function whoisLookup(target) {
  const { stdout } = await runCmd("whois", [target], { timeout: 30000 });
  const parsed = {};
  for (const [key, re] of WHOIS_FIELDS) {
    const m = stdout.match(re);
    if (m) parsed[key] = m[1].trim();
  }
  const ns = [...stdout.matchAll(/(?:Name Server|nserver):\s*(.+)/gi)].map((m) => m[1].trim().toLowerCase());
  if (ns.length) parsed.name_servers = [...new Set(ns)];
  return { parsed, raw: stdout.slice(0, 6000) };
}

// --- DNS --------------------------------------------------------------------
export async function dnsRecords(host) {
  const out = { A: [], AAAA: [], MX: [], NS: [], TXT: [], CNAME: [], SOA: [], CAA: [] };
  const safe = async (fn) => { try { return await fn(); } catch { return null; } };
  out.A = (await safe(() => dns.resolve4(host))) || [];
  out.AAAA = (await safe(() => dns.resolve6(host))) || [];
  out.NS = (await safe(() => dns.resolveNs(host))) || [];
  out.CNAME = (await safe(() => dns.resolveCname(host))) || [];
  const mx = (await safe(() => dns.resolveMx(host))) || [];
  out.MX = mx.map((r) => `${r.priority} ${r.exchange}`);
  const txt = (await safe(() => dns.resolveTxt(host))) || [];
  out.TXT = txt.map((chunks) => chunks.join(""));
  const soa = await safe(() => dns.resolveSoa(host));
  if (soa) out.SOA = [`${soa.nsname} ${soa.hostmaster} (serial ${soa.serial})`];
  // Absent (false) et « pas de réponse » (null) sont distincts : une panne DNS n'est pas un défaut de configuration.
  const txtHas = async (name, start) => {
    try { return (await dns.resolveTxt(name)).some((c) => c.join("").toLowerCase().startsWith(start)); }
    catch (e) { return ["ENODATA", "ENOTFOUND"].includes(e.code) ? false : null; }
  };
  if (out.MX.length) out.mail = {
    spf: await txtHas(host, "v=spf1"),
    dmarc: (await txtHas(`_dmarc.${host}`, "v=dmarc1")) || (await txtHas(`_dmarc.${registrableDomain(host)}`, "v=dmarc1")),
  };
  const caa = (await safe(() => dns.resolveCaa(host))) || [];
  out.CAA = caa.map((r) => { const k = Object.keys(r).find((x) => x !== "critical"); return `${r.critical || 0} ${k} "${r[k]}"`; });
  return out;
}

// --- Ports (nmap) -----------------------------------------------------------
const xml = new XMLParser({ ignoreAttributes: false, attributeNamePrefix: "@_" });
export async function portScan(host, o) {
  const args = [o.nmap_scan_type === "syn" ? "-sS" : "-sT", `-T${o.nmap_timing}`, "--open"];
  if (o.nmap_versions) args.push("-sV");
  if (net.isIPv6(host)) args.push("-6");
  if (o.nmap_ports === "full") args.push("-p-");
  else if (o.nmap_ports === "custom") args.push("-p", o.nmap_port_list);
  else args.push("--top-ports", String(o.nmap_top_ports));
  args.push("--max-retries", String(o.nmap_retries));
  if (o.nmap_max_rate) args.push("--max-rate", String(o.nmap_max_rate));
  if (o.nmap_delay) args.push("--scan-delay", `${o.nmap_delay}ms`);
  args.push("-oX", "-", host);
  const { stdout, stderr, code } = await runCmd("nmap", args, { timeout: o.nmap_timeout * 60000 });
  if (code) throw new Error(`nmap a échoué : ${stderr.trim().slice(0, 200) || `code ${code}`}`); // sinon « 0 port » masquerait la panne
  const doc = xml.parse(stdout);
  let host0 = doc?.nmaprun?.host;
  host0 = Array.isArray(host0) ? host0[0] : host0;
  let ports = host0?.ports?.port;
  ports = ports ? (Array.isArray(ports) ? ports : [ports]) : [];
  const result = [];
  for (const p of ports) {
    if (p?.state?.["@_state"] !== "open") continue;
    const s = p.service || {};
    let cpe = s.cpe;
    if (Array.isArray(cpe)) cpe = cpe[0];
    result.push({
      port: parseInt(p["@_portid"], 10),
      protocol: p["@_protocol"] || "tcp",
      service: s["@_name"] || "",
      product: s["@_product"] || "",
      version: s["@_version"] || "",
      extra: s["@_extrainfo"] || "",
      cpe: typeof cpe === "string" ? cpe : "",
    });
  }
  return result;
}

// --- TLS --------------------------------------------------------------------
export function tlsCert(host, port, timeout = 10000) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host, port, servername: host, rejectUnauthorized: false, timeout }, () => {
      try {
        const c = socket.getPeerCertificate(true);
        if (!c || !c.subject) { socket.end(); return reject(new Error("aucun certificat")); }
        const fmtDN = (o) => Object.entries(o || {}).map(([k, v]) => `${k}=${Array.isArray(v) ? v.join("/") : v}`).join(", ");
        const sans = (c.subjectaltname || "").split(",").map((s) => s.trim().replace(/^DNS:/, "").replace(/^IP Address:/, "")).filter(Boolean);
        const out = {
          port,
          subject: fmtDN(c.subject),
          issuer: fmtDN(c.issuer),
          sans,
          not_before: new Date(c.valid_from).toISOString(),
          not_after: new Date(c.valid_to).toISOString(),
          tls_version: socket.getProtocol() || "",
          cipher: socket.getCipher()?.name || "",
        };
        socket.end();
        resolve(out);
      } catch (e) { socket.destroy(); reject(e); }
    });
    socket.on("timeout", () => socket.destroy(new Error("délai TLS dépassé")));
    socket.on("error", reject);
  });
}

// --- Web / technologies -----------------------------------------------------
function httpGet(url, { maxRedirects = 4, timeout = 12000, userAgent } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const lib = u.protocol === "https:" ? https : http;
    const req = lib.request(
      u,
      { method: "GET", timeout, rejectUnauthorized: false, headers: { "User-Agent": userAgent } },
      (res) => {
        if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location && maxRedirects > 0) {
          res.resume();
          const next = new URL(res.headers.location, url).toString();
          return resolve(httpGet(next, { maxRedirects: maxRedirects - 1, timeout, userAgent }));
        }
        let body = "", len = 0;
        res.on("data", (d) => { len += d.length; if (len <= 131072) body += d; });
        res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body, finalUrl: url }));
      }
    );
    req.on("error", reject);
    req.on("timeout", () => req.destroy(new Error("délai HTTP dépassé")));
    req.end();
  });
}

const SEC_HEADERS = [
  "Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options",
  "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy",
];
// [nom, catégorie, [ {header, pattern?} | {body} ]]
const FINGERPRINTS = [
  ["nginx", "Serveur web", [{ header: "server", pattern: "nginx" }]],
  ["Apache", "Serveur web", [{ header: "server", pattern: "apache" }]],
  ["Microsoft-IIS", "Serveur web", [{ header: "server", pattern: "iis" }]],
  ["Caddy", "Serveur web", [{ header: "server", pattern: "caddy" }]],
  ["Cloudflare", "CDN / WAF", [{ header: "server", pattern: "cloudflare" }, { header: "cf-ray" }]],
  ["Varnish", "Cache", [{ header: "via", pattern: "varnish" }, { header: "x-varnish" }]],
  ["WordPress", "CMS", [{ body: "wp-content|wp-includes" }, { body: 'name="generator" content="WordPress' }]],
  ["Drupal", "CMS", [{ header: "x-generator", pattern: "drupal" }, { body: "Drupal.settings|sites/default/files" }]],
  ["Next.js", "Framework", [{ header: "x-powered-by", pattern: "next" }, { body: "/_next/static" }]],
  ["React", "Framework", [{ body: "data-reactroot|__REACT_DEVTOOLS" }]],
  ["Vue.js", "Framework", [{ body: "data-v-|__VUE__" }]],
  ["Express", "Framework", [{ header: "x-powered-by", pattern: "express" }]],
  ["PHP", "Langage", [{ header: "x-powered-by", pattern: "php" }, { header: "set-cookie", pattern: "PHPSESSID" }]],
  ["Laravel", "Framework", [{ header: "set-cookie", pattern: "laravel_session" }]],
  ["Django", "Framework", [{ header: "set-cookie", pattern: "csrftoken|sessionid" }]],
];

function detectTech(headers, body) {
  const H = {};
  for (const [k, v] of Object.entries(headers)) H[k.toLowerCase()] = Array.isArray(v) ? v.join(" ") : String(v);
  const found = [];
  for (const [name, category, matchers] of FINGERPRINTS) {
    for (const m of matchers) {
      if (m.header) {
        const hv = H[m.header.toLowerCase()];
        if (hv && (!m.pattern || new RegExp(m.pattern, "i").test(hv))) { found.push({ name, category }); break; }
      } else if (m.body && new RegExp(m.body, "i").test(body)) { found.push({ name, category }); break; }
    }
  }
  return found;
}

export async function webProbe(host, ports, { tlsPorts, o }) {
  const results = [];
  for (const [i, port] of ports.entries()) {
    if (i && o.web_delay) await pause(o.web_delay);
    const scheme = tlsPorts.includes(port) ? "https" : "http";
    const url = `${scheme}://${host}${[80, 443].includes(port) ? "" : ":" + port}/`;
    let r;
    try { r = await httpGet(url, { userAgent: o.user_agent, timeout: o.web_wait * 1000 }); } catch { continue; }
    const titleM = r.body.match(/<title[^>]*>([^<]*)<\/title>/i);
    const headerHas = (name) => name.toLowerCase() in Object.fromEntries(Object.keys(r.headers).map((k) => [k.toLowerCase(), 1]));
    const security_headers = {};
    for (const h of SEC_HEADERS) security_headers[h] = headerHas(h);
    results.push({
      url,
      final_url: r.finalUrl,
      status: r.status,
      title: titleM ? titleM[1].trim().slice(0, 200) : "",
      server: r.headers["server"] || "",
      security_headers,
      technologies: detectTech(r.headers, r.body),
    });
  }
  return results;
}

// --- Vulnérabilités (nuclei) ------------------------------------------------
export async function vulnScan(urls, o) {
  const args = ["-silent", "-jsonl", "-disable-update-check", "-rate-limit", String(o.nuclei_rate), "-rate-limit-duration", `${o.nuclei_period}s`,
    "-concurrency", String(o.nuclei_concurrency), "-timeout", String(o.nuclei_wait), "-retries", String(o.nuclei_retries), "-H", `User-Agent: ${o.user_agent}`];
  if (o.nuclei_severities.length) args.push("-severity", o.nuclei_severities.join(","));
  if (o.nuclei_tags.length) args.push("-tags", o.nuclei_tags.join(","));
  if (o.nuclei_exclude_tags.length) args.push("-exclude-tags", o.nuclei_exclude_tags.join(","));
  if (process.env.NUCLEI_TEMPLATES) args.push("-t", process.env.NUCLEI_TEMPLATES);
  for (const u of urls) args.push("-u", u);
  const { stdout, stderr, code, timedOut } = await runCmd("nuclei", args, { timeout: o.nuclei_timeout * 60000, partial: true });
  const findings = [];
  for (const line of stdout.split("\n")) {
    const s = line.trim();
    if (!s) continue;
    try {
      const j = JSON.parse(s);
      findings.push({
        source: "nuclei",
        template: j["template-id"] || j.templateID || "",
        name: j.info?.name || j["template-id"] || "",
        severity: (j.info?.severity || "info").toLowerCase(),
        matched_at: j["matched-at"] || j.host || j.matched || "",
      });
    } catch { /* ligne non-JSON : ignorée */ }
  }
  // Remonter une vraie erreur si nuclei a échoué (sinon "0 résultat" masque le problème).
  if (!findings.length && code && code !== 0)
    throw new Error(`nuclei a échoué (code ${code}) : ${(stderr || "").trim().slice(0, 200) || "voir logs"}`);
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  findings.sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9));
  return { findings, timedOut };
}

// ============================================================================
//  Sondes ASM additionnelles
// ============================================================================

// « faux-exemple.fr » ne fait pas partie de « exemple.fr ».
const isUnder = (h, domain) => h === domain.toLowerCase() || h.endsWith("." + domain.toLowerCase());

// --- crt.sh : certificats + sous-domaines (passif, sans clé) ----------------
export async function crtsh(domain) {
  const rows = await fetchJson(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`, { timeout: 30000 });
  const subdomains = new Set();
  const certs = [];
  const seen = new Set();
  for (const r of Array.isArray(rows) ? rows : []) {
    for (const n of String(r.name_value || "").split("\n")) {
      const h = n.trim().toLowerCase().replace(/^\*\./, "");
      if (isUnder(h, domain)) subdomains.add(h);
    }
    const key = `${r.issuer_name}|${r.not_after}|${r.common_name}`;
    if (!seen.has(key) && certs.length < 40) {
      seen.add(key);
      certs.push({ issuer: r.issuer_name, common_name: r.common_name, not_before: r.not_before, not_after: r.not_after });
    }
  }
  return { subdomains: [...subdomains].sort(), certs };
}

// --- Sous-domaines : subfinder (passif) + brute DNS (wordlist) --------------
export async function subdomainsEnum(domain, { wordlistPath, o }) {
  const found = new Map(); // name -> source
  // Passif via subfinder si disponible
  try {
    const { stdout } = await runCmd("subfinder", ["-silent", "-d", domain], { timeout: o.sub_timeout * 60000 });
    for (const l of stdout.split("\n")) { const h = l.trim().toLowerCase(); if (isUnder(h, domain)) found.set(h, "subfinder"); }
  } catch (e) { if (!(e instanceof ToolUnavailable)) throw e; }

  // Brute DNS via wordlist (résolution native, concurrence limitée)
  if (o.sub_brute) {
    // DNS « joker » : un nom au hasard répond, donc tous les noms testés répondraient.
    const wildcard = new Set(await dns.resolve4(`q${Math.random().toString(36).slice(2, 12)}.${domain}`).catch(() => []));
    let words = [];
    try { words = (await fs.readFile(wordlistPath, "utf8")).split("\n").map((w) => w.trim()).filter((w) => w && !w.startsWith("#")); } catch { words = []; }
    words = [...new Set([...o.sub_words, ...words])].slice(0, o.sub_brute_limit);
    const hits = await pool(words, o.sub_parallel, async (w) => {
      const host = `${w}.${domain}`;
      const a = await dns.resolve4(host).catch(() => null);
      return a?.some((ip) => !wildcard.has(ip)) ? host : null;
    }, o.sub_delay);
    for (const h of hits) if (!found.has(h)) found.set(h, "dns-brute");
  }

  // Résolution finale (1re IP) pour l'affichage
  const list = [];
  for (const [name, source] of found) {
    const a = await dns.resolve4(name).catch(() => []);
    list.push({ name, source, ip: a[0] || null });
  }
  return list.sort((x, y) => x.name.localeCompare(y.name));
}

// --- Dirbusting via ffuf ----------------------------------------------------
export async function dirbust(baseUrl, { wordlistPath, o, limit }) {
  if (!wordlistPath) throw new Error("wordlist manquante");
  const base = baseUrl.replace(/\/$/, "");
  const outFile = path.join(os.tmpdir(), `ffuf-${Date.now()}-${Math.random().toString(16).slice(2)}.json`);
  const listed = await fs.readFile(wordlistPath, "utf8");
  const words = [...o.dir_words, ...(o.dir_limit ? listed.split("\n").slice(0, o.dir_limit) : [listed])].join("\n");
  const args = ["-w", "-", "-u", `${base}/FUZZ`, "-of", "json", "-o", outFile, "-s", "-t", String(o.dir_threads), "-timeout", String(o.dir_wait), "-maxtime", String(o.dir_timeout * 60), "-H", `User-Agent: ${o.user_agent}`];
  if (o.dir_codes.length) args.push("-mc", o.dir_codes.join(","));
  if (o.dir_delay) args.push("-p", String(o.dir_delay / 1000));
  if (o.dir_rate) args.push("-rate", String(o.dir_rate));
  if (o.dir_extensions.length) args.push("-e", o.dir_extensions.join(","));
  try {
    const { stderr, code } = await runCmd("ffuf", args, { input: words, timeout: (o.dir_timeout + 1) * 60000 });
    const raw = await fs.readFile(outFile, "utf8").catch(() => "");
    if (!raw && code && code !== 0)
      throw new Error(`ffuf a échoué (code ${code}) : ${(stderr || "").trim().slice(0, 200) || "voir logs"}`);
    const data = raw ? JSON.parse(raw) : {};
    let results = (data.results || []).map((r) => ({ url: r.url, status: r.status, length: r.length, words: r.words, lines: r.lines }));
    results.sort((a, b) => a.status - b.status || b.length - a.length);
    if (limit) results = results.slice(0, limit);
    return results;
  } finally {
    await fs.unlink(outFile).catch(() => {});
  }
}

// --- Captures d'écran via gowitness -----------------------------------------
export async function screenshots(urls, { outDir, o }) {
  if (!urls.length) return [];
  await fs.mkdir(outDir, { recursive: true }).catch(() => {});
  const listFile = path.join(os.tmpdir(), `urls-${Date.now()}.txt`);
  await fs.writeFile(listFile, urls.join("\n"));
  let runErr = null, code = 0, stderr = "";
  try {
    // gowitness v3 : scan à partir d'un fichier d'URLs, PNG écrits dans outDir.
    const args = ["scan", "file", "-f", listFile, "--screenshot-path", outDir, "--write-none", "--timeout", String(o.screenshots_wait), "--threads", String(o.screenshots_parallel)];
    if (process.env.CHROME_PATH) args.push("--chrome-path", process.env.CHROME_PATH);
    const r = await runCmd("gowitness", args, { timeout: o.screenshots_timeout * 60000 });
    code = r.code; stderr = r.stderr;
  } catch (e) {
    if (e instanceof ToolUnavailable) { await fs.unlink(listFile).catch(() => {}); throw e; }
    runErr = e;
  } finally {
    await fs.unlink(listFile).catch(() => {});
  }
  const files = await fs.readdir(outDir).catch(() => []);
  const out = [];
  for (const u of urls) {
    const host = (() => { try { return new URL(u).hostname; } catch { return u; } })();
    const match = files.find((f) => f.toLowerCase().includes(host.toLowerCase()) && /\.(png|jpe?g)$/i.test(f));
    if (match) out.push({ url: u, file: match });
  }
  // Aucune capture + échec => remonter l'erreur (souvent Chromium sans --no-sandbox).
  if (!out.length && (runErr || (code && code !== 0)))
    throw new Error(`gowitness a échoué : ${(runErr?.message || stderr || "").toString().trim().slice(0, 200) || "Chromium n'a pas pu démarrer"}`);
  return out;
}

// --- Vulnérabilités web : nikto ---------------------------------------------
export async function niktoScan(target, o) {
  const url = new URL(target);
  const ssl = url.protocol === "https:";
  const host = url.hostname.replace(/^\[|\]$/g, ""), port = url.port || (ssl ? 443 : 80);
  const outFile = path.join(os.tmpdir(), `nikto-${Date.now()}.json`);
  const args = ["-host", host, "-port", String(port), "-Format", "json", "-output", outFile, "-nointeractive", "-maxtime", String(o.nikto_timeout * 60), "-useragent", o.user_agent];
  if (o.nikto_delay) args.push("-Pause", String(o.nikto_delay));
  if (ssl) args.push("-ssl");
  // Config explicite si présente (évite les soucis de résolution via le wrapper).
  const conf = process.env.NIKTO_CONF || "/opt/nikto/program/nikto.conf";
  if (await fs.access(conf).then(() => true).catch(() => false)) args.push("-config", conf);
  try {
    const { stdout, stderr, code } = await runCmd("nikto", args, { timeout: (o.nikto_timeout + 1) * 60000 });
    const raw = await fs.readFile(outFile, "utf8").catch(() => "");
    // nikto écrit toujours un fichier, même sans résultat : son absence est une panne.
    if (!raw) throw new Error(`nikto n'a rien écrit (code ${code}) : ${`${stderr} ${stdout}`.trim().slice(0, 200) || "voir logs"}`);
    let doc;
    try { doc = JSON.parse(raw); } catch { return []; }
    const vulns = (Array.isArray(doc) ? doc[0]?.vulnerabilities : doc.vulnerabilities) || [];
    const down = vulns.find((v) => /^Unable to connect/i.test(v.msg || ""));
    if (down) throw new Error(down.msg);
    return vulns.map((v) => ({
      source: "nikto",
      name: (v.msg || v.id || "finding").slice(0, 300),
      severity: "info",
      matched_at: `${host}:${port}${v.url || ""}`,
      references: v.references || v.OSVDB || "",
    }));
  } finally {
    await fs.unlink(outFile).catch(() => {});
  }
}

// --- Exploits : searchsploit (ExploitDB hors-ligne) -------------------------
export async function searchsploitLookup(terms) {
  const out = [];
  const seen = new Set();
  for (const term of terms.slice(0, 12)) {
    if (!term || term.length < 3) continue;
    let res;
    try { res = await runCmd("searchsploit", ["--json", "--nocolour", term], { timeout: 30000 }); }
    catch (e) { if (e instanceof ToolUnavailable) throw e; else continue; }
    let doc;
    try { doc = JSON.parse(res.stdout); } catch { continue; }
    for (const e of doc.RESULTS_EXPLOIT || []) {
      const id = e["EDB-ID"] || e.Path;
      if (seen.has(id)) continue;
      seen.add(id);
      out.push({
        source: "exploitdb",
        id: `EDB-${e["EDB-ID"]}`,
        title: e.Title,
        cve: (e.Codes || "").split(";").find((c) => c.startsWith("CVE")) || null,
        url: e["EDB-ID"] ? `https://www.exploit-db.com/exploits/${e["EDB-ID"]}` : null,
        query: term,
      });
    }
  }
  return out;
}

// --- CVE : NVD (clé optionnelle pour le quota) ------------------------------
export async function nvdLookup(cpes, { apiKey } = {}) {
  const out = [];
  const seen = new Set();
  const headers = apiKey ? { apiKey } : {};
  for (const cpe of cpes.slice(0, 8)) {
    if (!cpe) continue;
    // Normalise un CPE 2.2 (cpe:/a:vendor:product:version) vers un préfixe 2.3
    let cpeName = cpe;
    const m = /^cpe:\/([aoh]):([^:]+):([^:]+):?([^:]*)/.exec(cpe);
    if (m) cpeName = `cpe:2.3:${m[1]}:${m[2]}:${m[3]}:${m[4] || "*"}:*:*:*:*:*:*:*`;
    let data;
    try { data = await fetchJson(`https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=${encodeURIComponent(cpeName)}&resultsPerPage=15`, { headers, timeout: 25000 }); }
    catch { continue; }
    for (const item of data.vulnerabilities || []) {
      const c = item.cve;
      if (!c || seen.has(c.id)) continue;
      seen.add(c.id);
      const metrics = c.metrics?.cvssMetricV31?.[0]?.cvssData || c.metrics?.cvssMetricV30?.[0]?.cvssData;
      out.push({
        source: "nvd",
        id: c.id,
        cve: c.id,
        severity: (metrics?.baseSeverity || "unknown").toLowerCase(),
        score: metrics?.baseScore ?? null,
        url: `https://nvd.nist.gov/vuln/detail/${c.id}`,
      });
    }
    if (out.length > 60) break;
  }
  return out;
}

// --- Réputation : abuse.ch (URLhaus + ThreatFox) + Shodan InternetDB --------
export async function reputationLookup(target, ips, { abusechKey } = {}) {
  const result = { urlhaus: [], threatfox: [], internetdb: null };

  // Shodan InternetDB (gratuit, sans clé) sur la 1re IP
  const ip = ips?.[0];
  if (ip && net.isIP(ip)) {
    try {
      const d = await fetchJson(`https://internetdb.shodan.io/${ip}`, { timeout: 15000 });
      result.internetdb = { ip, ports: d.ports || [], cpes: d.cpes || [], hostnames: d.hostnames || [], tags: d.tags || [], vulns: d.vulns || [] };
    } catch { /* pas d'entrée ou indisponible */ }
  }

  result.failed = !abusechKey; // rien de vérifié chez abuse.ch : ne prouve pas qu'une alerte est levée
  if (abusechKey) {
    const headers = { "Content-Type": "application/x-www-form-urlencoded", "Auth-Key": abusechKey };
    // URLhaus : hôte
    try {
      const d = await fetchJson("https://urlhaus-api.abuse.ch/v1/host/", { method: "POST", headers, body: `host=${encodeURIComponent(target)}`, timeout: 15000 });
      if (d.query_status === "ok") result.urlhaus = (d.urls || []).slice(0, 20).map((u) => ({ url: u.url, status: u.url_status, threat: u.threat, date: u.date_added }));
    } catch { result.failed = true; }
    // ThreatFox : IOC
    try {
      const d = await fetchJson("https://threatfox-api.abuse.ch/api/v1/", { method: "POST", headers, body: JSON.stringify({ query: "search_ioc", search_term: target }), timeout: 15000 });
      if (d.query_status === "ok") result.threatfox = (d.data || []).slice(0, 20).map((x) => ({ ioc: x.ioc, threat: x.threat_type, malware: x.malware_printable, confidence: x.confidence_level, date: x.first_seen }));
    } catch { result.failed = true; }
  }
  return result;
}

// --- Enrichissement passif optionnel : Shodan (clé) -------------------------
export async function shodanHost(ip, { apiKey }) {
  if (!apiKey) throw new Error("clé Shodan absente");
  const d = await fetchJson(`https://api.shodan.io/shodan/host/${ip}?key=${encodeURIComponent(apiKey)}`, { timeout: 20000 });
  return {
    ip, org: d.org, os: d.os, isp: d.isp, country: d.country_name,
    ports: d.ports || [], hostnames: d.hostnames || [], tags: d.tags || [],
    vulns: d.vulns || [],
    services: (d.data || []).slice(0, 30).map((s) => ({ port: s.port, transport: s.transport, product: s.product, version: s.version })),
  };
}

// --- Enrichissement passif optionnel : Censys (ID + secret) -----------------
export async function censysHost(ip, { id, secret }) {
  if (!id || !secret) throw new Error("identifiants Censys absents");
  const auth = "Basic " + Buffer.from(`${id}:${secret}`).toString("base64");
  const d = await fetchJson(`https://search.censys.io/api/v2/hosts/${ip}`, { headers: { Authorization: auth }, timeout: 20000 });
  const r = d.result || {};
  return {
    ip, autonomous_system: r.autonomous_system?.name, country: r.location?.country,
    services: (r.services || []).slice(0, 40).map((s) => ({ port: s.port, service: s.service_name, transport: s.transport_protocol })),
  };
}

// Vérifie la présence et la version d'un outil externe (pour le panneau de diagnostic).
export async function commandVersion(cmd, args = ["--version"]) {
  try {
    const { stdout, stderr } = await runCmd(cmd, args, { timeout: 15000 });
    const line = (stdout || stderr || "").split("\n").map((s) => s.trim()).filter(Boolean)[0] || "";
    return { ok: true, version: line.slice(0, 120) };
  } catch (e) {
    if (e instanceof ToolUnavailable) return { ok: false, error: "binaire absent" };
    return { ok: false, error: String(e?.message || e).slice(0, 120) };
  }
}

// ============================================================================
//  Typosquatting / détection de domaines sosies (natif + RDAP, sans clé)
// ============================================================================

// Quelques TLD à deux niveaux fréquents (pour isoler le domaine enregistrable).
const TWO_LEVEL_TLD = new Set([
  "co.uk", "org.uk", "gov.uk", "ac.uk", "co.jp", "com.au", "net.au", "org.au",
  "com.br", "co.nz", "co.za", "com.mx", "com.tr", "co.in", "com.cn", "com.fr",
]);
// Adjacence clavier (QWERTY) pour les fautes de frappe.
const KEYBOARD = {
  a: "qwsz", b: "vghn", c: "xdfv", d: "serfcx", e: "wsdr", f: "drtgvc", g: "ftyhbv",
  h: "gyujnb", i: "ujko", j: "huikmn", k: "jiolm", l: "kop", m: "njk", n: "bhjm",
  o: "iklp", p: "ol", q: "wa", r: "edft", s: "awedxz", t: "rfgy", u: "yhji",
  v: "cfgb", w: "qase", x: "zsdc", y: "tghu", z: "asx",
  "1": "2q", "2": "13w", "3": "24e", "4": "35r", "5": "46t", "6": "57y",
  "7": "68u", "8": "79i", "9": "80o", "0": "9p",
};
// Homoglyphes ASCII valides en nom de domaine.
const HOMOGLYPH = {
  o: ["0"], "0": ["o"], l: ["1", "i"], i: ["1", "l", "j"], j: ["i"], "1": ["l", "i"],
  e: ["3"], "3": ["e"], a: ["4"], "4": ["a"], s: ["5", "z"], "5": ["s"],
  z: ["2", "s"], "2": ["z"], b: ["8", "6"], "8": ["b"], "6": ["b", "g"],
  g: ["9", "q", "6"], "9": ["g"], q: ["g", "9"], t: ["7"], "7": ["t"],
  n: ["m", "h"], m: ["n"], u: ["v"], v: ["u"],
};
// Homoglyphes Unicode/IDN : caractères visuellement identiques (cyrillique, grec…)
// → convertis en punycode (xn--). C'est la classe d'attaque « аpple.com ».
const IDN_HOMOGLYPH = {
  a: ["\u0430", "\u03b1"], c: ["\u0441", "\u03f2"], e: ["\u0435"], o: ["\u043e", "\u03bf", "\u0585"],
  p: ["\u0440", "\u03c1"], x: ["\u0445", "\u03c7"], y: ["\u0443", "\u04af"], i: ["\u0456", "\u0131"],
  j: ["\u0458"], s: ["\u0455"], h: ["\u04bb", "\u0570"], k: ["\u043a"], m: ["\u043c"], t: ["\u0442"],
  n: ["\u0578"], d: ["\u0501"], l: ["\u04cf"], g: ["\u0261"], q: ["\u051b"],
  u: ["\u057d"], v: ["\u03bd"], w: ["\u0461"], r: ["\u0433"], f: ["\u0192"], z: ["\u0290"],
};
// Sélection des TLD alternatifs : liste embarquée (tlds.js) fusionnée avec la liste
// IANA complète si /opt/tlds.txt est présent.
let _tldCache = null;
async function getTypoTlds(which) {
  if (which === "common") return COMMON_TLDS;
  if (_tldCache) return _tldCache;
  let extra = [];
  try {
    const raw = await fs.readFile(process.env.QUINTUS_TYPOSQUAT_TLD_FILE || "/opt/tlds.txt", "utf8");
    extra = raw.split("\n").map((l) => l.trim().toLowerCase()).filter((l) => /^[a-z]{2,}$/.test(l));
  } catch { /* fichier absent : liste embarquée seule */ }
  _tldCache = [...new Set([...ALL_TLDS, ...extra])];
  return _tldCache;
}
function safeUnicode(d) { try { const u = domainToUnicode(d); return u && u !== d ? u : null; } catch { return null; } }

function validLabel(s) {
  return /^[a-z0-9-]{1,63}$/.test(s) && !s.startsWith("-") && !s.endsWith("-");
}
export function registrableDomain(host) {
  const parts = String(host).toLowerCase().replace(/^www\./, "").split(".");
  if (parts.length <= 2) return parts.join(".");
  const last2 = parts.slice(-2).join(".");
  if (TWO_LEVEL_TLD.has(last2) && parts.length >= 3) return parts.slice(-3).join(".");
  return last2;
}
function splitDomain(host) {
  const reg = registrableDomain(host);
  const parts = reg.split(".");
  return { sld: parts[0], tld: parts.slice(1).join("."), registrable: reg };
}

// Génère un ensemble de variantes candidates → Map(domaine → technique).
export function generateVariants(sld, tld, tldList, comboWords, techniques) {
  const out = new Map();
  const orig = `${sld}.${tld}`;
  const add = (label, technique, useTld = tld) => {
    if (!validLabel(label) || !techniques.includes(technique)) return;
    const d = `${label}.${useTld}`;
    if (d !== orig && !out.has(d)) out.set(d, technique);
  };
  const c = sld.split("");
  const VOWELS = "aeiouy";
  for (let i = 0; i < c.length; i++) add(sld.slice(0, i) + sld.slice(i + 1), "omission");
  for (let i = 0; i < c.length; i++) add(sld.slice(0, i) + c[i] + c[i] + sld.slice(i + 1), "répétition");
  for (let i = 0; i < c.length - 1; i++) { const a = c.slice(); [a[i], a[i + 1]] = [a[i + 1], a[i]]; add(a.join(""), "inversion"); }
  for (let i = 0; i < c.length; i++) for (const r of KEYBOARD[c[i]] || "") add(sld.slice(0, i) + r + sld.slice(i + 1), "faute de frappe");
  for (let i = 0; i < c.length; i++) for (const r of KEYBOARD[c[i]] || "") add(sld.slice(0, i) + r + sld.slice(i), "insertion");
  for (let i = 0; i < c.length; i++) for (const g of HOMOGLYPH[c[i]] || []) add(sld.slice(0, i) + g + sld.slice(i + 1), "homoglyphe");
  add(sld.replace(/rn/g, "m"), "homoglyphe"); add(sld.replace(/vv/g, "w"), "homoglyphe");
  add(sld.replace(/m/g, "rn"), "homoglyphe"); add(sld.replace(/w/g, "vv"), "homoglyphe");
  add(sld.replace(/cl/g, "d"), "homoglyphe"); add(sld.replace(/nn/g, "m"), "homoglyphe");
  // Homoglyphes IDN (Unicode → punycode)
  for (let i = 0; i < c.length; i++) for (const g of IDN_HOMOGLYPH[c[i]] || []) {
    let ascii = ""; try { ascii = domainToASCII(`${sld.slice(0, i)}${g}${sld.slice(i + 1)}.${tld}`); } catch { ascii = ""; }
    if (ascii && ascii.includes("xn--")) add(ascii.split(".")[0], "homoglyphe IDN");
  }
  for (let i = 0; i < c.length; i++) if (VOWELS.includes(c[i])) for (const v of VOWELS) if (v !== c[i]) add(sld.slice(0, i) + v + sld.slice(i + 1), "voyelle");
  for (let i = 1; i < c.length; i++) add(sld.slice(0, i) + "-" + sld.slice(i), "tiret");
  for (let i = 0; i < c.length; i++) { const cc = sld.charCodeAt(i); for (let b = 0; b < 7; b++) { const f = String.fromCharCode(cc ^ (1 << b)); if (/[a-z0-9-]/.test(f)) add(sld.slice(0, i) + f + sld.slice(i + 1), "bitsquatting"); } }
  for (const l of "abcdefghijklmnopqrstuvwxyz") add(sld + l, "ajout");
  for (const t of tldList) if (t !== tld) add(sld, "TLD alternatif", t);
  for (const kw of comboWords) for (const useT of [tld, "com"]) { add(`${sld}-${kw}`, "mot-clé", useT); add(`${sld}${kw}`, "mot-clé", useT); add(`${kw}-${sld}`, "mot-clé", useT); }
  return out;
}

// RDAP : date d'enregistrement + registrar + serveurs de noms (via le bootstrap rdap.org).
async function rdapDomain(domain) {
  const d = await fetchJson(`https://rdap.org/domain/${encodeURIComponent(domain)}`, { headers: { Accept: "application/rdap+json" }, timeout: 12000 });
  const events = d.events || [];
  const ev = (a) => (events.find((e) => e.eventAction === a) || {}).eventDate || null;
  let registrar = null;
  for (const e of d.entities || []) {
    if ((e.roles || []).includes("registrar")) {
      const v = Array.isArray(e.vcardArray) ? e.vcardArray[1] : null;
      if (Array.isArray(v)) { const fn = v.find((x) => x[0] === "fn"); if (fn) registrar = fn[3]; }
      registrar = registrar || e.handle || null;
      break;
    }
  }
  return { created: ev("registration"), changed: ev("last changed"), registrar, nameservers: (d.nameservers || []).map((n) => n.ldhName).filter(Boolean) };
}

/**
 * Détecte les domaines sosies enregistrés (et signale les plus récents).
 * @param {string} host  domaine cible
 */
export async function typosquatDomains(host, { o }) {
  const { sld, tld, registrable } = splitDomain(host);
  if (!sld || !tld) return { base: registrable, checked: 0, registered: 0, fresh: 0, results: [] };
  const tldList = await getTypoTlds(o.typo_tlds);
  const variantsMap = new Map();
  for (const name of new Set([sld, ...o.typo_names.map((n) => n.toLowerCase())]))
    for (const [d, technique] of [...generateVariants(name, tld, tldList, o.typo_words, o.typo_techniques)].slice(0, o.typo_max))
      if (d !== registrable && !variantsMap.has(d)) variantsMap.set(d, technique);
  const variants = [...variantsMap.keys()];

  // Résolution DNS (concurrence bornée + délai par requête)
  const resolveOne = (d) => Promise.race([
    dns.resolve4(d).then((a) => (a && a[0] ? { domain: d, ip: a[0] } : null)).catch(() => null),
    new Promise((r) => setTimeout(() => r(null), 4000)),
  ]);
  const resolved = (await pool(variants, o.typo_parallel, resolveOne, o.typo_delay)).filter(Boolean);

  // RDAP (date de création) sur un sous-ensemble
  const subset = resolved.slice(0, o.typo_rdap_max);
  const enriched = await pool(subset, 5, async (r) => {
    const info = await rdapDomain(r.domain).catch(() => null);
    const created = info?.created || null;
    const ageDays = created ? Math.max(0, Math.round((Date.now() - new Date(created)) / 86400000)) : null;
    return { domain: r.domain, display: safeUnicode(r.domain), technique: variantsMap.get(r.domain) || "", ip: r.ip, registrar: info?.registrar || null, created, age_days: ageDays, fresh: ageDays != null && ageDays <= o.typo_fresh_days, nameservers: info?.nameservers || [] };
  }, o.typo_rdap_delay);
  for (const r of resolved.slice(o.typo_rdap_max))
    enriched.push({ domain: r.domain, display: safeUnicode(r.domain), technique: variantsMap.get(r.domain) || "", ip: r.ip, registrar: null, created: null, age_days: null, fresh: false, nameservers: [] });

  enriched.sort((a, b) => (b.fresh ? 1 : 0) - (a.fresh ? 1 : 0) || (a.age_days ?? 1e9) - (b.age_days ?? 1e9) || a.domain.localeCompare(b.domain));
  return { base: registrable, checked: variants.length, registered: resolved.length, fresh: enriched.filter((x) => x.fresh).length, results: enriched };
}
