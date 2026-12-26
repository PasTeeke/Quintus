import { prisma } from "./db.js";
import { env } from "./env.js";
import { OPTIONS, DEFAULT_PROFILES, resolveOptions, serializeOption, parseProfiles, effective } from "./options.js";

export async function getSetting(key, def = null) {
  const s = await prisma.setting.findUnique({ where: { key } });
  return s ? s.value : def;
}

export async function setSetting(key, value) {
  return prisma.setting.upsert({
    where: { key },
    update: { value: String(value) },
    create: { key, value: String(value) },
  });
}

export async function getSettings(keys) {
  const rows = await prisma.setting.findMany({ where: { key: { in: keys } } });
  const out = {};
  for (const r of rows) out[r.key] = r.value;
  return out;
}

// Tous les réglages, clés API comprises : ne jamais renvoyer tel quel à l'interface.
export const getOptions = async () => resolveOptions(await getSettings(OPTIONS.map((o) => o.key)));

// { clé: valeur validée | null } ; null supprime la ligne, donc rétablit le défaut.
export const saveOptions = (values) => prisma.$transaction(Object.entries(values).map(([key, v]) => {
  if (v === null) return prisma.setting.deleteMany({ where: { key } });
  const value = serializeOption(v);
  return prisma.setting.upsert({ where: { key }, update: { value }, create: { key, value } });
}));

export async function getProfiles() {
  const raw = await getSetting("profiles");
  if (!raw) return DEFAULT_PROFILES;
  try { return parseProfiles(JSON.parse(raw)); }
  catch (e) { console.warn(`[réglages] profils illisibles (${e.message}), profils d'origine utilisés`); return DEFAULT_PROFILES; }
}

export async function getContext() {
  const [options, profiles] = await Promise.all([getOptions(), getProfiles()]);
  return { options, profiles };
}

// Configuration d'un scan : valeurs applicables, clés et wordlists.
export async function buildScanConfig(asset, profileId) {
  const cfg = effective(await getContext(), asset, profileId);
  return {
    ...cfg,
    dataDir: env.DATA_DIR,
    wordlists: { dir: env.WORDLIST_DIR, sub: env.WORDLIST_SUB },
    keys: { nvd: cfg.key_nvd, abusech: cfg.key_abusech, shodan: cfg.key_shodan, censysId: cfg.key_censys_id, censysSecret: cfg.key_censys_secret },
  };
}
