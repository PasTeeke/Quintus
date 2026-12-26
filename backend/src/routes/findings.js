import { Router } from "express";
import { requireAuth } from "../auth/middleware.js";
import { getContext } from "../settings.js";
import { assetState, rescore } from "../services/scanner-service.js";
import * as assets from "../store/assets.js";
import * as followups from "../store/followups.js";
import { withFollowup } from "../recon/followup.js";
import { prisma } from "../db.js";
import { audit } from "../store/audit.js";

const router = Router();
router.use(requireAuth);

// GET /api/findings — constats de tous les actifs, ignorés et corrigés compris
// shortcut: relit les rapports à chaque appel, à stocker en table au-delà de quelques centaines d'actifs.
router.get("/", async (_req, res, next) => {
  try {
    const [context, list, ignored, tracked] = await Promise.all([getContext(), assets.listAssets(), assets.listIgnored(), followups.listFollowups()]);
    const reason = new Map(ignored.map((i) => [`${i.assetId} ${i.key}`, i]));
    const out = [];
    for (const asset of list) {
      const state = await assetState(asset, context);
      for (const f of withFollowup(state?.findings || [], tracked.filter((t) => t.assetId === asset.id))) {
        const i = f.ignored && reason.get(`${asset.id} ${f.key}`);
        out.push({ ...f, assetId: asset.id, target: asset.target, ...(i ? { reason: i.reason, actor: i.actor } : {}) });
      }
    }
    res.json(out);
  } catch (e) { next(e); }
});

// POST /api/findings/ignore  { assetId, key, reason } ; reason vide = remettre dans la liste
router.post("/ignore", async (req, res, next) => {
  try {
    const { assetId, key, reason } = req.body || {};
    const asset = typeof assetId === "string" && await assets.getAsset(assetId);
    if (!asset || typeof key !== "string" || !key || key.length > 1000) return res.status(400).json({ error: "Constat inconnu" });
    const why = String(reason || "").trim().slice(0, 300);
    if (why) await assets.ignore({ assetId, key, reason: why, actor: req.user.email });
    else await assets.unignore(assetId, key);
    await rescore(asset, await getContext());
    await audit({ user: req.user, action: why ? "finding.ignore" : "finding.restore", target: asset.target, meta: { key, reason: why } });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

// GET /api/findings/people — comptes à qui confier un constat
router.get("/people", async (_req, res, next) => {
  try { res.json(await prisma.user.findMany({ where: { status: "Actif" }, select: { id: true, displayName: true }, orderBy: { displayName: "asc" } })); }
  catch (e) { next(e); }
});

const isDay = (v) => /^\d{4}-\d{2}-\d{2}$/.test(v) && new Date(`${v}T00:00:00Z`).toJSON()?.slice(0, 10) === v;
// PUT /api/findings/followup  { assetId, key, ownerId?, dueDate?, fixed? } ; ownerId ou dueDate vide = effacer
router.put("/followup", async (req, res, next) => {
  try {
    const { assetId, key, ownerId, dueDate, fixed } = req.body || {};
    const asset = typeof assetId === "string" && typeof key === "string" && await assets.getAsset(assetId);
    const row = asset && await followups.getFollowup(assetId, key);
    const seen = row || (asset && (await assetState(asset, await getContext()))?.findings.find((f) => f.key === key));
    if (!seen) return res.status(400).json({ error: "Constat inconnu" });
    const data = {};
    if (ownerId !== undefined) {
      if (ownerId && !(typeof ownerId === "string" && await prisma.user.findFirst({ where: { id: ownerId, status: "Actif" } }))) return res.status(400).json({ error: "Personne inconnue" });
      data.ownerId = ownerId || null;
    }
    if (dueDate !== undefined) {
      if (dueDate && !(typeof dueDate === "string" && isDay(dueDate))) return res.status(400).json({ error: "Date refusée (AAAA-MM-JJ attendu)" });
      data.dueDate = dueDate || null;
    }
    if (fixed !== undefined) Object.assign(data, fixed ? { fixedAt: new Date(), fixedBy: req.user.email } : { fixedAt: null, fixedBy: null });
    await followups.saveFollowup(assetId, key, { kind: seen.kind, severity: seen.severity, title: seen.title }, data);
    await audit({ user: req.user, action: "finding.followup", target: asset.target, meta: { key, ...data } });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

export default router;
