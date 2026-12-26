import { Router } from "express";
import { requireAuth, requireRole, ADMIN } from "../auth/middleware.js";
import { getSettings, setSetting } from "../settings.js";
import { assist } from "../recon/ai.js";

const router = Router();
router.use(requireAuth, requireRole(ADMIN));

const publicAi = (s) => ({
  enabled: s.ai_enabled === "true",
  provider: s.ai_provider || "anthropic",
  base_url: s.ai_base_url || "",
  model: s.ai_model || "claude-sonnet-4-6",
  has_key: !!s.ai_api_key,
});

// GET /api/ai
router.get("/", async (_req, res) => {
  const s = await getSettings(["ai_enabled", "ai_provider", "ai_base_url", "ai_model", "ai_api_key"]);
  res.json(publicAi(s));
});

// PUT /api/ai  { enabled, provider, base_url, model, api_key? }
router.put("/", async (req, res) => {
  const { enabled = false, provider = "anthropic", base_url = "", model = "claude-sonnet-4-6", api_key } = req.body || {};
  await setSetting("ai_enabled", enabled ? "true" : "false");
  await setSetting("ai_provider", provider === "openai" ? "openai" : "anthropic");
  await setSetting("ai_base_url", String(base_url));
  await setSetting("ai_model", String(model));
  if (api_key) await setSetting("ai_api_key", String(api_key)); // n'écrase que si une clé est fournie
  const s = await getSettings(["ai_enabled", "ai_provider", "ai_base_url", "ai_model", "ai_api_key"]);
  res.json(publicAi(s));
});

// POST /api/ai/test
router.post("/test", async (_req, res) => {
  try {
    const txt = await assist({ target: "test", modules: {} }, "Réponds simplement 'OK'.");
    res.json({ ok: true, sample: (txt || "").slice(0, 200) });
  } catch (e) {
    res.status(400).json({ error: String(e.message || e).slice(0, 300) });
  }
});

export default router;
