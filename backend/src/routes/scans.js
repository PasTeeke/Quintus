import { Router } from "express";
import { requireAuth } from "../auth/middleware.js";
import { audit } from "../store/audit.js";
import * as scans from "../store/scans.js";
import { progressOf, stopRun } from "../services/scanner-service.js";

const router = Router();
router.use(requireAuth);

// GET /api/scans?assetId=&limit=  — historique (synthèses)
router.get("/", async (req, res) => {
  const assetId = req.query.assetId ? String(req.query.assetId) : undefined;
  const limit = Math.min(parseInt(req.query.limit || "50", 10) || 50, 200);
  res.json(await scans.listRuns({ assetId, limit }));
});

// GET /api/scans/:id — rapport complet, ou avancement si le scan tourne encore
router.get("/:id", async (req, res) => {
  const run = await scans.getRun(req.params.id);
  run ? res.json({ ...run, progress: progressOf(run.id) }) : res.status(404).json({ error: "Scan introuvable" });
});

// POST /api/scans/:id/stop — arrête un scan parti ou en attente
router.post("/:id/stop", async (req, res) => {
  if (!stopRun(req.params.id, "Arrêté à la demande")) return res.status(409).json({ error: "Ce scan est déjà terminé." });
  await audit({ user: req.user, action: "scan.stop", target: req.params.id });
  res.json({ ok: true });
});

// GET /api/scans/:a/diff/:b — diff structuré côte-à-côte entre deux scans
router.get("/:a/diff/:b", async (req, res) => {
  const [ra, rb] = await Promise.all([scans.getRun(req.params.a), scans.getRun(req.params.b)]);
  if (!ra || !rb) return res.status(404).json({ error: "Scan introuvable" });
  if (!ra.report || !rb.report) return res.status(400).json({ error: "Rapport détaillé absent pour l'un des scans" });
  const { diffReportsStructured } = await import("../recon/diff.js");
  const diff = diffReportsStructured(ra.report, rb.report);
  res.json({
    a: { id: ra.id, startedAt: ra.startedAt, riskScore: ra.riskScore, riskLevel: ra.riskLevel },
    b: { id: rb.id, startedAt: rb.startedAt, riskScore: rb.riskScore, riskLevel: rb.riskLevel },
    diff,
  });
});

export default router;
