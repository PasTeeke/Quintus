import { prisma } from "../db.js";
import { classifyTarget } from "../recon/dorks.js";

export const listAssets = () => prisma.asset.findMany({ orderBy: [{ riskScore: "desc" }, { createdAt: "asc" }] });

export const getAsset = (id) => prisma.asset.findUnique({ where: { id } });
export const getAssetByTarget = (target) => prisma.asset.findUnique({ where: { target } });

export async function createAsset({ target, label, tags, monitored = true, profile, frequency, modules, overrides }) {
  const t = String(target || "").trim().toLowerCase();
  return prisma.asset.create({ data: { target: t, type: classifyTarget(t), label: label || null, tags: tags || null, monitored: !!monitored, profile: profile || null, frequency: frequency || null, modules: modules || "", overrides: overrides || {} } });
}

export const updateAsset = (id, data) => prisma.asset.update({ where: { id }, data });
export const deleteAsset = (id) => prisma.asset.delete({ where: { id } }).catch(() => null);

export const listIgnored = () => prisma.ignored.findMany();
export const ignoredKeys = async (assetId) => new Set((await prisma.ignored.findMany({ where: { assetId }, select: { key: true } })).map((i) => i.key));
export const ignore = ({ assetId, key, reason, actor }) =>
  prisma.ignored.upsert({ where: { assetId_key: { assetId, key } }, update: { reason, actor }, create: { assetId, key, reason, actor } });
export const unignore = (assetId, key) => prisma.ignored.deleteMany({ where: { assetId, key } });
