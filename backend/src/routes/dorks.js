import { Router } from "express";
import { requireAuth } from "../auth/middleware.js";
import { generateDorks } from "../recon/dorks.js";

const router = Router();

// GET /api/dorks?target=exemple.fr
router.get("/", requireAuth, (req, res) => {
  const target = (req.query.target || "").toString().trim();
  if (!target) return res.status(400).json({ error: "Paramètre 'target' requis." });
  res.json(generateDorks(target));
});

export default router;
