import { Router } from "express";
import { requireAuth, requireRole, ADMIN } from "../auth/middleware.js";
import * as assets from "../store/assets.js";
import * as scans from "../store/scans.js";
import { listFollowups } from "../store/followups.js";
import { withFollowup } from "../recon/followup.js";
import * as changes from "../store/changes.js";
import { startScan, assetState, rescore, typosquatOwner } from "../services/scanner-service.js";
import { getContext, getOptions, getProfiles } from "../settings.js";
import { parseAssetSettings, effective } from "../options.js";
import { cleanModules, inBackground, scanError } from "./scan.js";
import { audit } from "../store/audit.js";
import { pushAsset } from "../services/louloute.js";
import { checkTarget, ScopeError } from "../recon/orchestrator.js";

const router = Router();
router.use(requireAuth);

// GET /api/assets — liste (triée par risque)
router.get("/", async (_req, res) => res.json(await assets.listAssets()));

const FREQUENCIES = ["daily", "weekly", "monthly"];
// Champs modifiables d'un actif ; lève une erreur lisible si le profil ou la fréquence n'existe pas.
async function assetFields({ monitored, label, tags, profile, frequency }) {
  const data = {};
  if (monitored !== undefined) data.monitored = !!monitored;
  if (label !== undefined) data.label = String(label || "").slice(0, 200) || null;
  if (tags !== undefined) data.tags = String(tags || "").slice(0, 200) || null;
  if (profile !== undefined) { if (profile && !(await getProfiles()).some((p) => p.id === profile)) throw new Error("Profil inconnu"); data.profile = profile || null; }
  if (frequency !== undefined) { if (frequency && !FREQUENCIES.includes(frequency)) throw new Error("Fréquence inconnue"); data.frequency = frequency || null; }
  return data;
}

// POST /api/assets  { targets: [], label?, tags?, monitored?, profile?, frequency? }
// → { added: [actifs], refused: [{ target, error }] }
router.post("/", async (req, res, next) => {
  try {
    const targets = [...new Set((Array.isArray(req.body?.targets) ? req.body.targets : []).map((t) => String(t).trim().toLowerCase()).filter(Boolean))];
    if (!targets.length || targets.length > 500) return res.status(400).json({ error: "Entre 1 et 500 cibles." });
    let fields;
    try { fields = await assetFields(req.body); } catch (e) { return res.status(400).json({ error: e.message }); }
    const options = await getOptions();
    const added = [], refused = [];
    for (const target of targets) {
      try {
        checkTarget(target, options);
        if (await assets.getAssetByTarget(target)) throw new ScopeError("déjà suivi");
        added.push(await assets.createAsset({ target, ...fields }));
      } catch (e) {
        if (!(e instanceof ScopeError)) throw e;
        refused.push({ target, error: e.message });
      }
    }
    if (added.length) await audit({ user: req.user, action: "asset.create", target: added.map((a) => a.target).join(", ").slice(0, 500) });
    res.status(added.length ? 201 : 400).json({ added, refused, ...(added.length ? {} : { error: refused.map((r) => `${r.target} : ${r.error}`).join(" ; ").slice(0, 500) }) });
  } catch (e) { next(e); }
});

// GET /api/assets/:id — carto récap : actif + état connu + changements récents
router.get("/:id", async (req, res) => {
  const asset = await assets.getAsset(req.params.id);
  if (!asset) return res.status(404).json({ error: "Actif introuvable" });
  const context = await getContext();
  const state = await assetState(asset, context);
  const recent = await changes.changesForAsset(asset.id, 100);
  const history = await scans.listRuns({ assetId: asset.id, limit: 30 });
  res.json({ asset, modules: effective(context, asset).modules, typosquatBy: typosquatOwner(asset, await assets.listAssets(), context)?.target || null, report: state && { ...state.report, risk: state.risk }, findings: withFollowup(state?.findings || [], await listFollowups(asset.id)).filter((f) => !f.gone), changes: recent, history });
});

// PATCH /api/assets/:id  { monitored?, label?, tags?, profile?, frequency? }
router.patch("/:id", async (req, res) => {
  let data;
  try { data = await assetFields(req.body || {}); } catch (e) { return res.status(400).json({ error: e.message }); }
  const asset = await assets.updateAsset(req.params.id, data).catch(() => null);
  asset ? res.json(asset) : res.status(404).json({ error: "Introuvable" });
});

// PUT /api/assets/:id/settings  { modules: [] | null, overrides: {} } (admin) — réglages propres à l'actif
// Réservé aux administrateurs, comme les réglages généraux : ces valeurs décident de la charge envoyée aux serveurs.
router.put("/:id/settings", requireRole(ADMIN), async (req, res, next) => {
  try {
    const asset = await assets.getAsset(req.params.id);
    if (!asset) return res.status(404).json({ error: "Introuvable" });
    let data;
    try { data = parseAssetSettings(req.body || {}); } catch (e) { return res.status(400).json({ error: e.message }); }
    const updated = await assets.updateAsset(asset.id, data);
    await rescore(updated, await getContext());
    await audit({ user: req.user, action: "asset.settings", target: asset.target, meta: data });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

// DELETE /api/assets/:id (admin)
router.delete("/:id", requireRole(ADMIN), async (req, res) => {
  const asset = await assets.getAsset(req.params.id);
  await assets.deleteAsset(req.params.id);
  if (asset) {
    pushAsset(asset.target, null, await getOptions());
    await audit({ user: req.user, action: "asset.delete", target: asset.target });
  }
  res.status(204).end();
});

// POST /api/assets/:id/scan  { profile?, modules?[] } → { id } ; suivi par GET /api/scans/:id
router.post("/:id/scan", async (req, res, next) => {
  try {
    const asset = await assets.getAsset(req.params.id);
    if (!asset) return res.status(404).json({ error: "Actif introuvable" });
    res.status(202).json(inBackground(await startScan({ target: asset.target, modules: cleanModules(req.body?.modules), profile: req.body?.profile, user: req.user, asset })));
  } catch (e) { scanError(e, res, next); }
});

export default router;
