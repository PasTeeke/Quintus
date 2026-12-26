import { Router } from "express";
import { requireAuth, requireRole, ADMIN } from "../auth/middleware.js";
import { getContext, getOptions, saveOptions, getProfiles, setSetting } from "../settings.js";
import { OPTIONS, GROUPS, LEVELS, parseChanges, parseProfiles } from "../options.js";
import { startScheduler, updateThreats } from "../services/scheduler.js";
import { rescore } from "../services/scanner-service.js";
import { notify } from "../services/notifier.js";
import { listAssets } from "../store/assets.js";
import { audit } from "../store/audit.js";
import { syncAll } from "../services/louloute.js";

const router = Router();
router.use(requireAuth, requireRole(ADMIN));

// Description des réglages et valeurs. Une clé secrète n'est jamais renvoyée, seulement sa présence.
async function view() {
  const values = await getOptions();
  return {
    groups: GROUPS,
    levels: LEVELS,
    options: OPTIONS.map(({ check, sep, default: def, ...o }) =>
      o.type === "secret" ? { ...o, set: !!values[o.key] } : { ...o, default: def, value: values[o.key] }),
    profiles: await getProfiles(),
  };
}

// GET /api/settings
router.get("/", async (_req, res) => res.json(await view()));

// PUT /api/settings  { values: { clé: valeur | null }, profiles?: [] } ; null rétablit le défaut.
router.put("/", async (req, res, next) => {
  try {
    const { values, errors } = parseChanges(req.body?.values);
    const before = await getOptions();
    const after = { ...before, ...Object.fromEntries(Object.entries(values).map(([k, v]) => [k, v ?? OPTIONS.find((o) => o.key === k).default])) };
    if (!(after.level_medium < after.level_high && after.level_high < after.level_critical)) errors.level_medium = "Les trois seuils doivent être croissants";
    if (after.auto_add && !after.scope.length) errors.auto_add = "Renseignez d'abord un périmètre";
    let profiles;
    if (req.body?.profiles !== undefined) try { profiles = parseProfiles(req.body.profiles); } catch (e) { errors.profiles = e.message; }
    if (!(profiles || await getProfiles()).some((p) => p.id === after.default_profile)) errors.default_profile = "Ce profil n'existe pas";
    // Rien n'est enregistré tant qu'une valeur est refusée.
    if (Object.keys(errors).length) return res.status(400).json({ error: "Certaines valeurs sont refusées.", errors });

    await saveOptions(values);
    if (profiles) await setSetting("profiles", JSON.stringify(profiles));
    await audit({ user: req.user, action: "settings.update", target: [...Object.keys(values), ...(profiles ? ["profiles"] : [])].join(", ").slice(0, 500) });
    const changed = OPTIONS.filter((o) => o.key in values).map((o) => o.group);
    if (changed.includes("monitor")) await startScheduler();
    if (profiles || ["score", "typosquat", "vulns"].some((g) => changed.includes(g))) { const context = await getContext(); for (const a of await listAssets()) await rescore(a, context); }
    if (values.threats) updateThreats().catch((e) => console.error("[menaces]", e.message));
    res.json(await view());
  } catch (e) { next(e); }
});

// POST /api/settings/test-alert — envoie un message d'essai avec les réglages enregistrés
router.post("/test-alert", async (_req, res, next) => {
  try {
    const o = await getOptions();
    const results = await notify(o, `${o.org_name} : message d'essai`, [{ target: "exemple.fr", severity: "info", title: "les alertes arrivent bien ici" }]);
    if (!results.length) return res.status(400).json({ error: "Aucun canal configuré : enregistrez un webhook ou un destinataire." });
    const bad = results.filter((r) => r.error);
    if (bad.length) return res.status(400).json({ error: bad.map((r) => `${r.channel} : ${r.error}`).join(" ; ") });
    res.json({ sent: results.map((r) => r.channel) });
  } catch (e) { next(e); }
});

// POST /api/settings/louloute-sync — vérifie la liaison et envoie l'état de tous les actifs
router.post("/louloute-sync", async (req, res) => {
  try {
    const sent = await syncAll();
    await audit({ user: req.user, action: "louloute.sync", meta: sent });
    res.json(sent);
  } catch (e) { res.status(400).json({ error: e.message }); }
});

export default router;
