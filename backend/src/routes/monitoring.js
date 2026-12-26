import { Router } from "express";
import { requireAuth, requireRole, ADMIN } from "../auth/middleware.js";
import * as changes from "../store/changes.js";
import * as assets from "../store/assets.js";
import { runMonitoring, isRunning } from "../services/scheduler.js";
import { getOptions } from "../settings.js";

const router = Router();
router.use(requireAuth);

// GET /api/monitoring/recap?hours=24 — récap (changements mis en avant)
router.get("/recap", async (req, res) => {
  const hours = Math.min(parseInt(req.query.hours || "24", 10) || 24, 24 * 30);
  const since = new Date(Date.now() - hours * 3600000);
  const list = await changes.recentChanges({ since, limit: 500 });
  const monitored = (await assets.listAssets()).filter((a) => a.monitored);
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const c of list) bySeverity[c.severity] = (bySeverity[c.severity] || 0) + 1;
  const o = await getOptions();
  res.json({
    since,
    schedule: { enabled: o.monitor_enabled, time: o.monitor_time, frequency: o.monitor_frequency },
    running: isRunning(),
    monitored_count: monitored.length,
    total_changes: list.length,
    by_severity: bySeverity,
    changes: list,
  });
});

// POST /api/monitoring/changes/seen  { ids: [] }
router.post("/changes/seen", async (req, res) => {
  const ids = Array.isArray(req.body?.ids) ? req.body.ids : [];
  await changes.markChangesSeen(ids);
  res.json({ ok: true, updated: ids.length });
});

// POST /api/monitoring/run — lance le scan de tous les actifs maintenant (admin)
router.post("/run", requireRole(ADMIN), async (_req, res) => {
  if (isRunning()) return res.status(409).json({ error: "Un scan de surveillance est déjà en cours." });
  runMonitoring("manual-all").catch((e) => console.error("[monitor]", e));
  res.json({ ok: true, message: "Scan de surveillance lancé en arrière-plan." });
});

export default router;
