import { Router } from "express";
import { requireAuth } from "../auth/middleware.js";
import { ALL_MODULES } from "../options.js";
import { startScan, ScopeError, BusyError } from "../services/scanner-service.js";
import { getAssetByTarget } from "../store/assets.js";
import { assist } from "../recon/ai.js";

const router = Router();

export function scanError(e, res, next) {
  if (e instanceof ScopeError) return res.status(403).json({ error: e.message });
  if (e instanceof BusyError) return res.status(409).json({ error: e.message });
  next(e);
}
export const cleanModules = (m) => (Array.isArray(m) ? m.filter((x) => ALL_MODULES.includes(x)) : []);
// Le scan continue sans la requête : son échec est lu dans l'historique.
export const inBackground = ({ run, done }) => { done.catch((e) => console.error(`[scan] ${run.target} : ${e.message}`)); return { id: run.id }; };

// POST /api/scan  { target, profile?, modules?[], authorized } → { id } ; suivi par GET /api/scans/:id
router.post("/scan", requireAuth, async (req, res, next) => {
  const { target, modules, profile, authorized } = req.body || {};
  if (!target) return res.status(400).json({ error: "La cible est requise." });
  if (!authorized) return res.status(400).json({ error: "Vous devez confirmer être autorisé à analyser cette cible." });
  try {
    const asset = await getAssetByTarget(String(target).trim().toLowerCase());
    res.status(202).json(inBackground(await startScan({ target: asset?.target || target, modules: cleanModules(modules), profile, user: req.user, asset })));
  } catch (e) { scanError(e, res, next); }
});

// POST /api/ai/assist  { report, question? }
router.post("/ai/assist", requireAuth, async (req, res) => {
  try {
    res.json({ text: await assist(req.body?.report || {}, req.body?.question) });
  } catch (e) {
    res.status(400).json({ error: String(e.message || e).slice(0, 300) });
  }
});

export default router;
