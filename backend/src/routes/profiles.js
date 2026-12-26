import { Router } from "express";
import { requireAuth } from "../auth/middleware.js";
import { getOptions, getProfiles } from "../settings.js";

const router = Router();

// GET /api/profiles — profils proposés au lancement d'un scan (modification : PUT /api/settings)
router.get("/", requireAuth, async (_req, res, next) => {
  try { res.json({ profiles: await getProfiles(), default: (await getOptions()).default_profile }); } catch (e) { next(e); }
});

export default router;
