// Suivi des constats : à faire, corrigé, revenu.
import { moduleOf } from "./findings.js";

export const statusOf = (row) => (row?.fixedAt ? "fixed" : row?.returnedAt ? "back" : "todo");

// Le scan a-t-il vraiment pu revérifier ce constat ? Un outil en panne ou une autre liste de tests ne prouve rien.
export function rechecked(row, modules, before = {}) {
  const name = moduleOf(row), m = modules[name];
  if (m?.status !== "ok" || m.sources_errors || m.tested !== before[name]?.tested) return false;
  if (row.kind === "mail") return m.data.mail?.[row.key.slice(5)] != null;
  if (row.kind === "tls") return m.data.some((c) => `${c.port}` === row.key.split(":")[1]);
  if (row.kind === "web") return m.data.some((w) => `headers:${w.url}` === row.key);
  if (row.key.startsWith("shodan:")) return !!m.data.internetdb;
  if (row.kind === "reputation") return !m.data.failed;
  return true;
}

// rows : suivi en base ; findings : constats de l'actif après ce scan ; report : ce scan seul ; before : modules connus avant.
export function syncFollowups(rows, findings, report, before) {
  const byKey = new Map(rows.map((r) => [r.key, r])), seen = new Set(findings.map((f) => f.key));
  const ran = (f) => report.modules[moduleOf(f)]?.status === "ok";
  return {
    fresh: findings.filter((f) => !byKey.has(f.key)),
    fixed: rows.filter((r) => !r.fixedAt && !seen.has(r.key) && rechecked(r, report.modules, before)),
    // Marqué corrigé pendant le scan : c'est le scan suivant qui tranchera.
    back: findings.filter((f) => ran(f) && byKey.get(f.key)?.fixedAt && byKey.get(f.key).fixedAt < new Date(report.started_at)).map((finding) => ({ finding, row: byKey.get(finding.key) })),
  };
}

// Constats + suivi, pour l'écran. `gone` : le scan ne voit plus le problème.
export function withFollowup(findings, rows) {
  const byKey = new Map(rows.map((r) => [r.key, r])), seen = new Set(findings.map((f) => f.key));
  const track = (r) => ({ status: statusOf(r), owner: r?.owner || null, dueDate: r?.dueDate || null, firstSeen: r?.firstSeen || null, fixedAt: r?.fixedAt || null, fixedBy: r?.fixedBy || null, returnedAt: r?.returnedAt || null });
  return [
    ...findings.map((f) => ({ ...f, ...track(byKey.get(f.key)), gone: false })),
    ...rows.filter((r) => r.fixedAt && !seen.has(r.key)).map((r) => ({ key: r.key, kind: r.kind, severity: r.severity, title: r.title, detail: null, advice: "", ignored: false, kev: null, epss: null, ...track(r), gone: true })),
  ];
}
