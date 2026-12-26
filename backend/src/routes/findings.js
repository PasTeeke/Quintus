import { Router } from "express";
import { requireAuth } from "../auth/middleware.js";
import { getContext } from "../settings.js";
import { assetState, rescore } from "../services/scanner-service.js";
import * as assets from "../store/assets.js";
import { audit } from "../store/audit.js";

const router = Router();
router.use(requireAuth);

// GET /api/findings — constats de tous les actifs, ignorés compris
// shortcut: relit les rapports à chaque appel, à stocker en table au-delà de quelques centaines d'actifs.
router.get("/", async (_req, res, next) => {
  try {
    const [context, list, ignored] = await Promise.all([getContext(), assets.listAssets(), assets.listIgnored()]);
    const reason = new Map(ignored.map((i) => [`${i.assetId} ${i.key}`, i]));
    const out = [];
    for (const asset of list) {
      const state = await assetState(asset, context);
      for (const f of state?.findings || []) {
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

export default router;
