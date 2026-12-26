import { Router } from "express";
import { requireAuth, requireRole, ADMIN } from "../auth/middleware.js";
import { runDiagnostics } from "../recon/diagnostics.js";

const router = Router();
router.use(requireAuth, requireRole(ADMIN));

// GET /api/diagnostics — état des outils / wordlists / templates
router.get("/", async (_req, res) => res.json(await runDiagnostics()));

export default router;
