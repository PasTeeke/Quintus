import { prisma } from "../db.js";

export const createRun = ({ assetId, target, trigger = "manual", modules, userId }) =>
  prisma.scanRun.create({ data: { assetId: assetId || null, target, trigger, modules: (modules || []).join(","), userId: userId || null, status: "running" } });

export const finishRun = (id, { report, summary, riskScore, riskLevel, status = "done", error }) =>
  prisma.scanRun.update({ where: { id }, data: { report, summary, riskScore: riskScore ?? 0, riskLevel: riskLevel || "inconnu", status, error: error || null, finishedAt: new Date() } });

// Rapports à relire pour connaître l'état d'un actif : pour chaque module, les `n` derniers qui l'ont lancé.
// Un module mensuel reste ainsi connu entre des centaines de scans horaires.
// shortcut: après `n` pannes de suite, l'ancien résultat d'un module n'est plus repris ; augmenter `n` au besoin.
export function usefulRuns(runs, n = 10) {
  const seen = {};
  return runs.filter((r) => r.modules.split(",").filter((m) => (seen[m] = (seen[m] || 0) + 1) <= n).length);
}
export async function latestRunsForAsset(assetId) {
  const all = await prisma.scanRun.findMany({ where: { assetId, status: "done" }, orderBy: { startedAt: "desc" }, select: { id: true, modules: true } });
  return prisma.scanRun.findMany({ where: { id: { in: usefulRuns(all).map((r) => r.id) } }, orderBy: { startedAt: "desc" } });
}

export function listRuns({ assetId, limit = 50 } = {}) {
  return prisma.scanRun.findMany({
    where: assetId ? { assetId } : {},
    orderBy: { startedAt: "desc" },
    take: limit,
    select: { id: true, target: true, trigger: true, status: true, modules: true, summary: true, riskScore: true, riskLevel: true, startedAt: true, finishedAt: true, assetId: true },
  });
}

export const getRun = (id) => prisma.scanRun.findUnique({ where: { id } });

// Supprime les rapports trop vieux, sauf ceux qui donnent encore l'état d'un actif.
export async function deleteOldRuns(before) {
  const all = await prisma.scanRun.findMany({ where: { status: { not: "running" } }, orderBy: { startedAt: "desc" }, select: { id: true, assetId: true, status: true, modules: true, startedAt: true } });
  const byAsset = {};
  for (const r of all) if (r.assetId && r.status === "done") (byAsset[r.assetId] ||= []).push(r);
  const keep = new Set(Object.values(byAsset).flatMap((runs) => usefulRuns(runs)).map((r) => r.id));
  const old = all.filter((r) => r.startedAt < before && !keep.has(r.id)).map((r) => r.id);
  for (let i = 0; i < old.length; i += 1000) await prisma.scanRun.deleteMany({ where: { id: { in: old.slice(i, i + 1000) } } });
}

export const failInterrupted = () =>
  prisma.scanRun.updateMany({ where: { status: "running" }, data: { status: "error", error: "Interrompu par un redémarrage de Quintus", finishedAt: new Date() } });
