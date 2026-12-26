import { Router } from "express";
import { requireAuth, requireRole, ADMIN } from "../auth/middleware.js";
import { listAudit } from "../store/audit.js";

const router = Router();
router.use(requireAuth, requireRole(ADMIN));

// GET /api/audit — journal (admin)
router.get("/", async (req, res) => {
  const limit = Math.min(parseInt(req.query.limit || "200", 10) || 200, 1000);
  res.json(await listAudit(limit));
});

export default router;
