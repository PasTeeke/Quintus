// Constats et score de risque. Un constat a une clé stable : elle permet de l'ignorer et de le suivre d'un scan à l'autre.
const okData = (m) => (m && m.status === "ok" ? m.data : null);
export const exploitKey = (e) => `exploit:${e.cve || e.id || e.title}`;
export const vulnKey = (v) => `vuln:${v.name}@${v.matched_at || ""}`;
// Module qui a produit un constat.
const MODULE = { vuln: "vulns", port: "ports", mail: "dns", exploit: "exploits" };
export const moduleOf = (f) => (f.key.startsWith("shodan:") ? "reputation" : MODULE[f.kind] || f.kind);
const cveOf = (s) => /CVE-\d{4}-\d{4,}/i.exec(s || "")?.[0].toUpperCase() || null;
export const daysLeft = (cert, from = Date.now()) => Math.floor((new Date(cert.not_after) - from) / 86400000);

// État connu d'un actif : pour chaque module, le résultat le plus récent qui a abouti.
// Un scan partiel ou un outil en panne n'efface donc pas ce qu'on savait déjà.
export function mergeReports(reports) {
  const [latest, ...older] = reports;
  // `at` : date du relevé de chaque module, qui n'est pas toujours celle du dernier scan.
  const dated = (r) => Object.fromEntries(Object.entries(r.modules || {}).map(([k, m]) => [k, { ...m, at: r.started_at }]));
  const merged = { ...latest, modules: dated(latest) };
  for (const r of older) {
    if (merged.resolution?.status !== "ok" && r.resolution?.status === "ok") merged.resolution = r.resolution;
    for (const [k, m] of Object.entries(dated(r)))
      if (!merged.modules[k] || (merged.modules[k].status !== "ok" && m.status === "ok")) merged.modules[k] = m;
  }
  return merged;
}

// threats : { kev: { CVE: {added, ransomware} }, epss: { CVE: 0 à 1 } }
export function assess(report, o, ignored = new Set(), threats = { kev: {}, epss: {} }) {
  const mods = report.modules || {};
  const findings = [];
  const factors = [];
  const exploited = new Set();
  const add = (key, kind, severity, title, detail, advice, cveText) => {
    const cve = cveOf(cveText), kev = threats.kev[cve] || null, epss = threats.epss[cve] ?? null;
    // Une faille vue sur place et déjà exploitée passe en critique. Un simple rapprochement de version peut être faux : il s'arrête à « élevée ».
    if (kev && kind === "vuln") severity = "critical";
    else if ((kev || (epss != null && epss * 100 >= o.epss_min)) && severity !== "critical") severity = "high";
    const f = { key, kind, severity, title, detail: detail || null, advice, ignored: ignored.has(key), cve, kev, epss };
    if (kev && !f.ignored) exploited.add(cve);
    findings.push(f);
    return !f.ignored;
  };
  const score = (points, label) => { if (points > 0) factors.push({ points, label }); };

  const ports = okData(mods.ports) || [];
  const risky = new Map(o.risky_ports.map((l) => { const [, port, pts, label] = /^(\d+)=(\d+) (.+)$/.exec(l); return [+port, { pts: +pts, label }]; }));
  for (const p of ports) {
    const r = risky.get(p.port);
    if (r && add(`port:${p.port}`, "port", "high", `${r.label} (port ${p.port})`, [p.product, p.version].filter(Boolean).join(" "), "Fermez ce port sur Internet, ou limitez-le à un VPN ou à une liste d'adresses.")) score(r.pts, `${r.label} (port ${p.port})`);
  }
  if (ports.length > o.many_ports && add("ports:many", "port", "medium", `${ports.length} ports ouverts`, null, "Vérifiez que chaque service doit être joignable depuis Internet.")) score(o.score_many_ports, `Surface étendue : ${ports.length} ports ouverts`);

  for (const w of okData(mods.web) || []) {
    const missing = Object.entries(w.security_headers || {}).filter(([, v]) => !v).map(([k]) => k);
    if (missing.length >= o.headers_min && add(`headers:${w.url}`, "web", "low", `En-têtes de sécurité absents sur ${w.url}`, missing.join(", "), "Ajoutez ces en-têtes dans la configuration du serveur web.")) score(o.score_headers, `En-têtes de sécurité absents sur ${w.url} (${missing.length})`);
  }

  for (const c of okData(mods.tls) || []) {
    const days = daysLeft(c);
    if (days < 0) { if (add(`cert:${c.port}`, "tls", "high", `Certificat expiré (port ${c.port})`, `depuis ${-days} j`, "Renouvelez le certificat.")) score(o.score_cert_expired, `Certificat expiré (${c.port})`); }
    else if (days < o.cert_warn_days && add(`cert:${c.port}`, "tls", "medium", `Certificat valable encore ${days} j (port ${c.port})`, c.issuer, "Renouvelez le certificat ou vérifiez le renouvellement automatique.")) score(o.score_cert_soon, `Certificat expire dans ${days} j (${c.port})`);
    if (/TLSv1(\.0|\.1)?$/.test(c.tls_version || "") && add(`tls:${c.port}`, "tls", "medium", `Version TLS obsolète : ${c.tls_version} (port ${c.port})`, null, "N'autorisez que TLS 1.2 et TLS 1.3.")) score(o.score_tls_old, `Version TLS obsolète : ${c.tls_version}`);
  }

  // mail.* vaut null quand le DNS n'a pas répondu : on ne conclut rien.
  const mail = okData(mods.dns)?.mail;
  if (mail?.spf === false && add("mail:spf", "mail", "medium", "SPF absent", null, "Publiez un enregistrement TXT « v=spf1 … » qui liste vos serveurs d'envoi.")) score(o.score_mail, "SPF absent");
  if (mail?.dmarc === false && add("mail:dmarc", "mail", "medium", "DMARC absent", null, "Publiez un enregistrement TXT sur _dmarc, en commençant par « v=DMARC1; p=none ».")) score(o.score_mail, "DMARC absent");

  const count = {};
  for (const v of okData(mods.vulns) || [])
    if (add(vulnKey(v), "vuln", v.severity, v.name, v.matched_at, "Consultez la référence de cette faille, puis mettez à jour ou reconfigurez le service.", `${v.template || ""} ${v.name}`)) count[v.severity] = (count[v.severity] || 0) + 1;
  for (const [sev, n] of Object.entries(count)) { const w = o[`score_${sev}`] || 0; score(w && Math.min(w * n, w * 3 + n), `${n} vulnérabilité(s) ${sev}`); }

  let exploits = 0;
  for (const e of okData(mods.exploits) || [])
    if (add(exploitKey(e), "exploit", "medium", e.cve || e.title, e.cve ? e.title : e.id, "Vérifiez la version installée : ce rapprochement se fait sur le nom du logiciel et peut être un faux positif.", e.cve)) exploits++;
  if (exploits) score(Math.min(10 + exploits * 2, o.score_exploits_max), `${exploits} exploit(s)/CVE public(s) correspondant(s)`);

  const rep = okData(mods.reputation);
  const hits = (rep?.urlhaus?.length || 0) + (rep?.threatfox?.length || 0);
  if (hits && add("reputation:abusech", "reputation", "critical", `Présence sur abuse.ch (${hits} indicateur(s))`, null, "Le serveur a pu être compromis : cherchez des fichiers ajoutés, puis demandez le retrait à abuse.ch.")) score(o.score_reputation, `Présence sur abuse.ch (${hits} indicateur(s))`);
  let known = 0;
  for (const cve of rep?.internetdb?.vulns || []) if (add(`shodan:${cve}`, "exploit", "medium", cve, "Shodan InternetDB", "Vérifiez la version installée, puis appliquez le correctif.", cve)) known++;
  score(Math.min(known * 3, 18), `Shodan InternetDB : ${known} CVE connue(s)`);

  if (exploited.size) score(Math.min(exploited.size * o.score_kev, o.score_kev * 2), `${exploited.size} faille(s) déjà exploitée(s) (CISA KEV)`);

  const own = new Set(o.typo_ignore.map((d) => d.toLowerCase()));
  let fresh = 0;
  for (const t of okData(mods.typosquat)?.results || []) {
    if (own.has(t.domain)) continue;
    const isFresh = t.age_days != null && t.age_days <= o.typo_fresh_days;
    if (add(`typo:${t.domain}`, "typosquat", isFresh ? "high" : "info", `Domaine sosie : ${t.domain}`, t.created ? `enregistré le ${String(t.created).slice(0, 10)}` : t.ip, "Vérifiez à qui il appartient. S'il est malveillant, signalez-le au bureau d'enregistrement.") && isFresh) fresh++;
  }
  if (fresh) score(Math.min(fresh * o.score_typosquat, Math.max(18, o.score_typosquat)), `${fresh} domaine(s) sosie récemment enregistré(s)`);

  const total = Math.min(100, factors.reduce((n, f) => n + f.points, 0));
  const level = total >= o.level_critical ? "critique" : total >= o.level_high ? "élevé" : total >= o.level_medium ? "moyen" : "faible";
  factors.sort((a, b) => b.points - a.points);
  return { findings, risk: { score: total, level, factors: factors.slice(0, 12) } };
}
