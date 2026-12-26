import { prisma } from "../db.js";

const withOwner = { include: { owner: { select: { id: true, displayName: true } } } };
export const listFollowups = (assetId) => prisma.followup.findMany({ where: assetId ? { assetId } : {}, ...withOwner });
export const getFollowup = (assetId, key) => prisma.followup.findUnique({ where: { assetId_key: { assetId, key } } });
export const saveFollowup = (assetId, key, seen, data) =>
  prisma.followup.upsert({ where: { assetId_key: { assetId, key } }, update: data, create: { assetId, key, ...seen, ...data } });

export const applySync = (assetId, { fresh, fixed, back }, at) => prisma.$transaction([
  prisma.followup.createMany({ data: fresh.map(({ key, kind, severity, title }) => ({ assetId, key, kind, severity, title, firstSeen: at })), skipDuplicates: true }),
  prisma.followup.updateMany({ where: { id: { in: fixed.map((r) => r.id) } }, data: { fixedAt: at, fixedBy: null } }),
  prisma.followup.updateMany({ where: { id: { in: back.map((b) => b.row.id) } }, data: { fixedAt: null, fixedBy: null, returnedAt: at } }),
]);
