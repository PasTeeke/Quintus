// Lance un scan en arrière-plan, l'enregistre, met à jour l'état de l'actif et relève les changements.
import net from "node:net";
import { runScan, checkTarget, isAllowed, hostPart, ScopeError } from "../recon/orchestrator.js";
import { buildScanConfig, getContext, getOptions } from "../settings.js";
import { effective } from "../options.js";
import { registrableDomain, stopSignal } from "../recon/scanners.js";
import { extractSummary } from "../recon/summary.js";
import { diffReports } from "../recon/diff.js";
import { assess, mergeReports } from "../recon/findings.js";
import { syncFollowups } from "../recon/followup.js";
import * as scans from "../store/scans.js";
import * as assets from "../store/assets.js";
import * as changes from "../store/changes.js";
import * as followups from "../store/followups.js";
import { audit } from "../store/audit.js";
import { pushAsset } from "./louloute.js";
import { refreshThreats } from "./threats.js";

export class BusyError extends Error {}
export class StoppedError extends Error {}

// shortcut: file et suivi en mémoire, à passer en base si Quintus tourne un jour en plusieurs exemplaires.
const running = new Map(); // cible → { runId, modules: { nom: "waiting" | "running" | "done" } }
const waiting = [];
let active = 0;
const takeSlot = (max, signal) => (active < max ? void active++ : new Promise((go, fail) => {
  waiting.push(go);
  signal.addEventListener("abort", () => { const i = waiting.indexOf(go); if (i >= 0) { waiting.splice(i, 1); fail(signal.reason); } });
}));
const freeSlot = () => { const next = waiting.shift(); if (next) next(); else active--; };

export const isBusy = (target) => running.has(target);
// Arrête un scan parti ou en attente. Les modules déjà finis sont gardés.
export function stopRun(runId, reason) {
  const job = [...running.values()].find((r) => r.runId === runId);
  job?.stop.abort(new StoppedError(reason));
  return !!job;
}
export const progressOf = (runId) => [...running.values()].find((r) => r.runId === runId)?.modules || null;

// État d'un actif d'après ses derniers rapports, constats ignorés compris.
export async function assetState(asset, context) {
  const options = effective(context, asset);
  const [runs, ignored] = await Promise.all([scans.latestRunsForAsset(asset.id), assets.ignoredKeys(asset.id)]);
  const reports = runs.map((r) => r.report).filter(Boolean);
  if (!reports.length) return null;
  const report = mergeReports(reports);
  // Un module décoché pour cet actif ne pèse plus sur son score. Son dernier rapport reste dans l'historique.
  if (asset.modules) report.modules = Object.fromEntries(Object.entries(report.modules).filter(([m]) => options.modules.includes(m)));
  return { report, ...assess(report, options, ignored, context.threats) };
}
export async function rescore(asset, context) {
  const state = await assetState(asset, context);
  if (state) await assets.updateAsset(asset.id, { riskScore: state.risk.score, riskLevel: state.risk.level });
}

// Le typosquatting porte sur le domaine enregistré : inutile de le refaire pour chaque sous-domaine déjà couvert.
// Rend l'actif qui s'en charge à la place de celui-ci, ou null.
export function typosquatOwner(asset, all, context) {
  const host = hostPart(asset.target).toLowerCase();
  const base = registrableDomain(host);
  if (net.isIP(host) || base === host) return null;
  return all.find((a) => a.monitored && a.target === base && effective(context, a).modules.includes("typosquat")) || null;
}

// Un module compte comme passé même en échec, sinon il repartirait en boucle.
export const markRuns = async (asset, modules, at = new Date()) =>
  assets.updateAsset(asset.id, { lastScanAt: at, moduleRuns: { ...asset.moduleRuns, ...Object.fromEntries(modules.map((m) => [m, at.toISOString()])) } });

// Renvoie { run, done } : `run` tout de suite, `done` quand le scan est fini.
export async function startScan({ target, modules, profile, trigger = "manual", user, asset = null }) {
  target = String(target || "").trim();
  const cfg = await buildScanConfig(asset, profile);
  checkTarget(target, cfg);
  modules = modules?.length ? modules : cfg.modules;
  if (running.has(target)) throw new BusyError(`Un scan de ${target} est déjà en cours.`);
  const job = { runId: null, stop: new AbortController(), modules: Object.fromEntries(modules.map((m) => [m, "waiting"])) };
  running.set(target, job);
  let run;
  try { run = await scans.createRun({ assetId: asset?.id, target, trigger, modules, userId: user?.sub }); }
  catch (e) { running.delete(target); throw e; }
  job.runId = run.id;
  return { run, done: execute({ run, job, target, modules, cfg, trigger, user, asset }) };
}

async function execute({ run, job, target, modules, cfg, trigger, user, asset }) {
  const { signal } = job.stop;
  let startedAt = new Date(), slot = false, limit;
  try {
    await takeSlot(cfg.max_parallel, signal);
    slot = true;
    startedAt = new Date();
    if (cfg.scan_max) limit = setTimeout(() => job.stop.abort(new StoppedError(`Arrêté après ${cfg.scan_max} min (durée maximale d'un scan)`)), cfg.scan_max * 60000);
    const older = asset ? (await scans.latestRunsForAsset(asset.id)).map((r) => r.report).filter(Boolean) : [];
    const known = older.length ? mergeReports(older) : null;
    const report = await stopSignal.run(signal, () => runScan(target, modules, cfg, (m, state) => { job.modules[m] = state; }, known));
    let found = [], added = 0;
    if (asset) {
      const ignored = await assets.ignoredKeys(asset.id);
      if (known) found = diffReports(known, report, cfg, ignored);
      const merged = mergeReports([report, ...older]);
      await refreshThreats(assess(merged, cfg).findings.map((f) => f.cve).filter(Boolean)).catch((e) => console.error(`[menaces] ${e.message}`));
      const { risk, findings } = assess(merged, cfg, ignored, (await getContext()).threats);
      report.risk = risk; // score de l'actif entier, même si un seul module a tourné
      const sync = syncFollowups(await followups.listFollowups(asset.id), findings, report, known?.modules);
      await followups.applySync(asset.id, sync, startedAt);
      found = describeChanges(found, findings, sync.back);
    }
    await scans.finishRun(run.id, { report, summary: extractSummary(report), riskScore: report.risk.score, riskLevel: report.risk.level });
    if (asset) {
      await changes.createChanges(asset.id, run.id, found);
      await markRuns(asset, modules, startedAt);
      const context = await getContext(), state = await assetState(asset, context);
      if (state) await assets.updateAsset(asset.id, { riskScore: state.risk.score, riskLevel: state.risk.level });
      pushAsset(asset.target, state, context.options); // sans attendre : Louloute en panne ne retient pas le scan
      added = await followSubdomains(report, asset, cfg);
    }
    await audit({ user, action: trigger === "scheduled" ? "scan.scheduled" : "scan.run", target, meta: { modules, profile: cfg.profile.id, risk: report.risk.score, changes: found.length, added } });
    return { report, changes: found };
  } catch (e) {
    if (asset) await markRuns(asset, modules, startedAt).catch(() => {});
    await scans.finishRun(run.id, { status: "error", error: String(e.message || e).slice(0, 300) }).catch(() => {});
    throw e;
  } finally {
    clearTimeout(limit);
    running.delete(target);
    if (slot) setTimeout(freeSlot, cfg.scan_pause * 1000);
  }
}

// Ajoute aux changements ce que l'on sait du danger réel et des constats qu'on croyait réglés.
export function describeChanges(changes, findings, back) {
  const byKey = new Map(findings.map((f) => [f.key, f])), known = new Set(changes.map((c) => c.key)), returned = new Set(back.map((b) => b.finding.key));
  return [
    ...changes.map((c) => {
      const f = byKey.get(c.key), notes = [returned.has(c.key) && "revenu après correction", f?.kev && "déjà exploitée par des pirates"].filter(Boolean);
      return { ...c, severity: f && notes.length ? f.severity : c.severity, title: [c.title, ...notes].join(", ") };
    }),
    ...back.filter(({ finding: f }) => !f.ignored && !known.has(f.key)).map(({ finding: f, row }) => ({ key: f.key, type: "finding_back", severity: f.severity, title: `${row.fixedBy ? "Marqué corrigé, mais toujours vu" : "Constat revenu"} : ${f.title}`, detail: f.detail })),
  ];
}

async function followSubdomains(report, asset, cfg) {
  if (!cfg.auto_add || !cfg.scope.length || report.modules.subdomains?.status !== "ok") return 0;
  const known = new Set((await assets.listAssets()).map((a) => a.target));
  const names = report.modules.subdomains.data.filter((s) => s.ip && !known.has(s.name) && isAllowed(s.name, cfg)).slice(0, cfg.auto_add_max);
  for (const s of names) await assets.createAsset({ target: s.name, label: `Trouvé depuis ${asset.target}`, profile: asset.profile, frequency: asset.frequency, modules: asset.modules, overrides: asset.overrides }).catch(() => {});
  return names.length;
}

export async function purgeRuns() {
  const { keep_days } = await getOptions();
  if (keep_days) await scans.deleteOldRuns(new Date(Date.now() - keep_days * 86400000));
}
export { ScopeError };
