import { prisma } from "../db.js";

export async function createChanges(assetId, scanRunId, changes) {
  if (!changes.length) return 0;
  await prisma.change.createMany({
    data: changes.map((c) => ({ assetId, scanRunId: scanRunId || null, type: c.type, severity: c.severity || "info", title: c.title, detail: c.detail || null })),
  });
  return changes.length;
}

export const recentChanges = ({ since, limit = 200 } = {}) =>
  prisma.change.findMany({ where: since ? { createdAt: { gte: since } } : {}, orderBy: { createdAt: "desc" }, take: limit, include: { asset: { select: { target: true, label: true } } } });

export const changesForAsset = (assetId, limit = 100) =>
  prisma.change.findMany({ where: { assetId }, orderBy: { createdAt: "desc" }, take: limit });

export const markChangesSeen = (ids) => prisma.change.updateMany({ where: { id: { in: ids } }, data: { seen: true } });
