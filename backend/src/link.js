// Liaison entre deux outils de la suite : une clé commune, dans l'en-tête Authorization.
import { createHash, timingSafeEqual } from "node:crypto";

export const LINK_KEY_MIN = 20;
const digest = (v) => createHash("sha256").update(String(v)).digest();
export const sameSecret = (a, b) => timingSafeEqual(digest(a), digest(b));

// getKey : clé enregistrée. Vide ou trop courte, la porte reste fermée.
export const linkAuth = (getKey) => async (req, res, next) => {
  try {
    const key = await getKey();
    if (!key || key.length < LINK_KEY_MIN) return res.status(503).json({ error: "La liaison n'est pas réglée de ce côté." });
    if (!sameSecret((req.headers.authorization || "").replace(/^Bearer\s+/i, ""), key)) return res.status(401).json({ error: "Clé de liaison refusée. Elle doit être la même des deux côtés." });
    next();
  } catch (e) { next(e); }
};

// L'adresse vient d'un administrateur et désigne souvent le réseau privé : publicFetch ne convient pas ici.
// Une redirection est refusée, pour ne pas porter la clé ailleurs.
export async function linkFetch({ url, key }, path, body) {
  if (!url || !key) throw new Error("La liaison n'est pas réglée : adresse ou clé manquante.");
  let res;
  try {
    res = await fetch(`${url.replace(/\/+$/, "")}/api/link${path}`, {
      method: body ? "POST" : "GET", redirect: "error", signal: AbortSignal.timeout(30000),
      headers: { Authorization: `Bearer ${key}`, ...(body ? { "Content-Type": "application/json" } : {}) }, body: body && JSON.stringify(body),
    });
  } catch (e) { throw new Error(`Pas de réponse à cette adresse (${e.cause?.code || e.cause?.message || e.message})`); }
  const data = await res.json().catch(() => null);
  if (!res.ok || !data) throw Object.assign(new Error(data?.error || `Réponse inattendue (${res.status})`), { status: res.status });
  return data;
}
