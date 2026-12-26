// Demandes de Louloute. Elles ne portent que sur des actifs déjà suivis : l'accord pour les scanner a été donné ici.
import { Router } from "express";
import { linkAuth } from "../link.js";
import { getContext, getOptions } from "../settings.js";
import { SEVERITIES } from "../options.js";
import { assetState, startScan, isBusy } from "../services/scanner-service.js";
import * as assets from "../store/assets.js";
import { audit } from "../store/audit.js";
import { scanError, inBackground } from "./scan.js";

const router = Router();
router.use(linkAuth(async () => (await getOptions()).louloute_key));
const find = (t) => assets.getAssetByTarget(String(t || "").trim().toLowerCase());

router.get("/", (_req, res) => res.json({ app: "quintus" }));

// GET /api/link/asset?target= — ce que Quintus sait de cet actif
router.get("/asset", async (req, res) => {
  const asset = await find(req.query.target);
  if (!asset) return res.json({ known: false });
  const state = await assetState(asset, await getContext());
  const findings = (state?.findings || []).filter((f) => !f.ignored).sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  res.json({ known: true, target: asset.target, score: asset.riskScore, level: asset.riskLevel, lastScanAt: asset.lastScanAt, scanning: isBusy(asset.target),
    total: findings.length, findings: findings.slice(0, 15).map(({ severity, title }) => ({ severity, title })) });
});

// POST /api/link/scan  { target, user?, auto? } — auto : failles et exploits, au prochain créneau permis
router.post("/scan", async (req, res, next) => {
  const { target, user, auto } = req.body || {};
  const who = { email: `Louloute${user ? ` (${String(user).slice(0, 100)})` : ""}` };
  try {
    const asset = await find(target);
    if (!asset) return res.status(404).json({ error: "Quintus ne suit pas cet actif." });
    if (!auto) return res.status(202).json(inBackground(await startScan({ target: asset.target, user: who, asset })));
    if (!asset.monitored || !(await getOptions()).monitor_enabled) return res.status(409).json({ error: "La surveillance automatique est coupée pour cet actif." });
    // Un passage daté de 1970 rend le module dû : la surveillance le lance en respectant plage horaire et autorisations.
    const never = new Date(0).toISOString();
    await assets.updateAsset(asset.id, { moduleRuns: { ...asset.moduleRuns, vulns: never, exploits: never } });
    await audit({ user: who, action: "scan.requested", target: asset.target });
    res.status(202).json({ queued: true });
  } catch (e) { scanError(e, res, next); }
});

export default router;
