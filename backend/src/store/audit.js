import { prisma } from "../db.js";

export function audit({ user, action, target, meta } = {}) {
  return prisma.auditLog.create({
    data: { userId: user?.sub || null, actor: user?.email || null, action, target: target || null, meta: meta || undefined },
  }).catch(() => {});
}

export const listAudit = (limit = 200) =>
  prisma.auditLog.findMany({ orderBy: { createdAt: "desc" }, take: limit });
