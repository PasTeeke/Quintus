// Détection des changements entre deux rapports d'un même actif. Alimente le
// récap quotidien (les modifications sont mises en avant).
import { subdomainSet } from "./summary.js";
import { daysLeft, exploitKey, vulnKey } from "./findings.js";

const okData = (m) => (m && m.status === "ok" ? m.data : null);
const portSet = (r) => new Set((okData(r.modules?.ports) || []).map((p) => p.port));
const techSet = (r) => { const s = new Set(); for (const w of okData(r.modules?.web) || []) for (const t of w.technologies || []) s.add(t.name); return s; };
const vulnKeys = (r) => new Set((okData(r.modules?.vulns) || []).map(vulnKey));
const exploitKeys = (r) => new Set((okData(r.modules?.exploits) || []).map(exploitKey));
const diffSets = (a, b) => ({ added: [...b].filter((x) => !a.has(x)), removed: [...a].filter((x) => !b.has(x)) });

export function diffReports(prev, curr, o, ignored = new Set()) {
  const changes = [];
  const push = (type, severity, title, detail, key) => { if (!ignored.has(key)) changes.push({ key, type, severity, title, detail: detail || null }); };
  // Un module absent ou en panne d'un côté ferait croire que tout est apparu, ou que tout a disparu.
  const both = Object.keys(curr.modules || {}).filter((k) => okData(curr.modules[k]) && okData(prev.modules?.[k]));
  const only = (r) => ({ ...r, modules: Object.fromEntries(both.map((k) => [k, r.modules[k]])) });
  prev = only(prev); curr = only(curr);

  // Ports
  {
    const { added, removed } = diffSets(portSet(prev), portSet(curr));
    for (const p of added) push("port_new", "medium", `Nouveau port ouvert : ${p}`, null, `port:${p}`);
    // Avec une autre liste de ports testés, un port manquant n'est pas forcément fermé.
    if (prev.modules.ports?.tested === curr.modules.ports?.tested) for (const p of removed) push("port_gone", "info", `Port fermé : ${p}`);
  }
  // Sous-domaines
  {
    const { added, removed } = diffSets(subdomainSet(prev), subdomainSet(curr));
    for (const d of added.slice(0, 50)) push("subdomain_new", "medium", `Nouveau sous-domaine : ${d}`);
    if (prev.modules.subdomains?.tested === curr.modules.subdomains?.tested) for (const d of removed.slice(0, 50)) push("subdomain_gone", "info", `Sous-domaine disparu : ${d}`);
  }
  // Technologies
  {
    const { added } = diffSets(techSet(prev), techSet(curr));
    for (const t of added) push("tech_new", "low", `Nouvelle technologie détectée : ${t}`);
  }
  // Vulnérabilités
  {
    const prevK = vulnKeys(prev);
    for (const v of okData(curr.modules?.vulns) || []) {
      const k = vulnKey(v);
      if (!prevK.has(k)) {
        const sev = ["critical", "high"].includes(v.severity) ? v.severity : "medium";
        push("vuln_new", sev, `Nouvelle vulnérabilité (${v.severity}) : ${v.name}`, v.matched_at, k);
      }
    }
  }
  // Exploits / CVE
  {
    const prevK = exploitKeys(prev);
    for (const e of okData(curr.modules?.exploits) || []) {
      const k = exploitKey(e);
      if (!prevK.has(k)) push("exploit_new", "high", `Nouvel exploit/CVE correspondant : ${e.cve || e.title}`, e.url, k);
    }
  }
  // Certificats
  {
    const prevByPort = Object.fromEntries((okData(prev.modules?.tls) || []).map((c) => [c.port, c]));
    for (const c of okData(curr.modules?.tls) || []) {
      const days = daysLeft(c);
      const before = prevByPort[c.port];
      // Une alerte à chaque seuil franchi, pas une par jour.
      const last = before ? daysLeft(before, new Date(prev.modules.tls.at || prev.started_at)) : Infinity;
      if ([o.cert_warn_days, 7, 1, 0].some((t) => days < t && last >= t))
        push("cert_expiring", days < 7 ? "high" : "medium", days < 0 ? `Certificat expiré (port ${c.port})` : `Certificat expire dans ${days} j (port ${c.port})`, null, `cert:${c.port}`);
      if (before && before.issuer !== c.issuer) push("cert_changed", "low", `Émetteur du certificat modifié (port ${c.port})`, `${before.issuer} → ${c.issuer}`);
    }
  }
  // Réputation abuse.ch
  {
    const hits = (okData(curr.modules?.reputation)?.urlhaus?.length || 0) + (okData(curr.modules?.reputation)?.threatfox?.length || 0);
    const prevHits = (okData(prev.modules?.reputation)?.urlhaus?.length || 0) + (okData(prev.modules?.reputation)?.threatfox?.length || 0);
    if (hits > prevHits) push("reputation_new", "critical", `Nouvelle présence sur abuse.ch (${hits} indicateur(s))`, null, "reputation:abusech");
  }
  // Web (statut / titre)
  {
    const prevWeb = Object.fromEntries((okData(prev.modules?.web) || []).map((w) => [w.url, w]));
    for (const w of okData(curr.modules?.web) || []) {
      const b = prevWeb[w.url];
      if (b && b.status !== w.status) push("web_changed", "low", `Code HTTP modifié sur ${w.url}`, `${b.status} → ${w.status}`);
      if (b && (b.title || "") !== (w.title || "")) push("web_changed", "info", `Titre de page modifié sur ${w.url}`);
    }
  }
  // Typosquatting (domaines sosies)
  {
    const prevSet = new Set((okData(prev.modules?.typosquat)?.results || []).map((r) => r.domain));
    for (const r of okData(curr.modules?.typosquat)?.results || []) {
      if (!prevSet.has(r.domain) && !o.typo_ignore.includes(r.domain))
        push("typosquat_new", r.fresh ? "high" : "medium", `Nouveau domaine sosie : ${r.domain}`,
          r.created ? `enregistré le ${String(r.created).slice(0, 10)}${r.registrar ? " · " + r.registrar : ""}` : (r.ip ? `résout vers ${r.ip}` : null), `typo:${r.domain}`);
    }
  }
  return changes;
}

// ── Diff STRUCTURÉ entre deux rapports (affichage côte-à-côte A vs B) ────────
// Retourne des catégories { key, label, a:[...], b:[...], added:[...], removed:[...] }.
export function diffReportsStructured(prev, curr) {
  const listers = {
    ports: (r) => (okData(r.modules?.ports) || []).map((p) => `${p.port}${p.service ? "/" + p.service : ""}`),
    subdomains: (r) => [...subdomainSet(r)],
    technologies: (r) => [...techSet(r)],
    vulns: (r) => (okData(r.modules?.vulns) || []).map((v) => `${v.severity ? "[" + v.severity + "] " : ""}${v.name}${v.matched_at ? " @ " + v.matched_at : ""}`),
    exploits: (r) => (okData(r.modules?.exploits) || []).map((e) => `${e.cve || e.id || ""} ${e.title || ""}`.trim()),
    dns: (r) => Object.entries(okData(r.modules?.dns) || {}).flatMap(([type, v]) => (Array.isArray(v) ? v.map((x) => `${type} ${x}`) : [])),
    typosquat: (r) => (okData(r.modules?.typosquat)?.results || []).map((t) => t.domain),
    web: (r) => (okData(r.modules?.web) || []).map((w) => `${w.url}${w.status ? " (" + w.status + ")" : ""}`),
  };
  const labels = { ports: "Ports ouverts", subdomains: "Sous-domaines", technologies: "Technologies", vulns: "Vulnérabilités", exploits: "Exploits / CVE", dns: "Enregistrements DNS", typosquat: "Domaines sosies", web: "Services web" };
  const cats = [];
  for (const [key, fn] of Object.entries(listers)) {
    const a = [...new Set(fn(prev).filter(Boolean).map(String))];
    const b = [...new Set(fn(curr).filter(Boolean).map(String))];
    const sa = new Set(a), sb = new Set(b);
    const added = b.filter((x) => !sa.has(x));
    const removed = a.filter((x) => !sb.has(x));
    cats.push({ key, label: labels[key], a, b, added, removed, changed: added.length + removed.length });
  }
  return { categories: cats, totalAdded: cats.reduce((s, c) => s + c.added.length, 0), totalRemoved: cats.reduce((s, c) => s + c.removed.length, 0) };
}
