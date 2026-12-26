// Extrait des compteurs de synthèse d'un rapport (stockés sur le ScanRun et
// affichés dans la carto récap de l'actif).
const okData = (m) => (m && m.status === "ok" ? m.data : null);

export function subdomainSet(report) {
  const mods = report.modules || {};
  const set = new Set();
  for (const s of okData(mods.subdomains) || []) set.add(String(s.name).toLowerCase());
  const crt = okData(mods.crtsh);
  for (const d of crt?.subdomains || []) set.add(String(d).toLowerCase());
  return set;
}

export function extractSummary(report) {
  const mods = report.modules || {};
  const ports = okData(mods.ports) || [];
  const web = okData(mods.web) || [];
  const tls = okData(mods.tls) || [];
  const vulns = okData(mods.vulns) || [];
  const techs = new Set();
  for (const w of web) for (const t of w.technologies || []) techs.add(t.name);
  const vbs = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const v of vulns) vbs[v.severity] = (vbs[v.severity] || 0) + 1;
  let certMinDays = null;
  for (const c of tls) {
    const d = Math.round((new Date(c.not_after) - Date.now()) / 86400000);
    certMinDays = certMinDays == null ? d : Math.min(certMinDays, d);
  }
  const rep = okData(mods.reputation);
  const typo = okData(mods.typosquat);
  return {
    hosts: (report.resolution?.data?.ips || []).length,
    open_ports: ports.length,
    subdomains: subdomainSet(report).size,
    technologies: techs.size,
    vulns_total: vulns.length,
    vulns_by_sev: vbs,
    exploits: (okData(mods.exploits) || []).length,
    reputation_hits: rep ? (rep.urlhaus?.length || 0) + (rep.threatfox?.length || 0) : 0,
    typosquat: typo?.results?.length || 0,
    typosquat_fresh: typo?.fresh || 0,
    cert_min_days: certMinDays,
    risk_score: report.risk?.score ?? 0,
    risk_level: report.risk?.level ?? "inconnu",
  };
}
