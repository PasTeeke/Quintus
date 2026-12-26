import { verifyToken } from "./jwt.js";
import { prisma } from "../db.js";

export const ADMIN = "admin";

// Vérifie le jeton PUIS revalide le compte en base : rôle et statut toujours à
// jour (un compte suspendu/rétrogradé perd l'accès sans attendre l'expiration).
export async function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: "Authentification requise" });

  let payload;
  try {
    payload = verifyToken(token);
  } catch {
    return res.status(401).json({ error: "Jeton invalide ou expiré" });
  }

  try {
    const user = await prisma.user.findUnique({ where: { id: payload.sub } });
    if (!user || user.status !== "Actif")
      return res.status(401).json({ error: "Session invalide" });
    req.user = { sub: user.id, role: user.role, provider: user.provider, email: user.email };
    next();
  } catch (e) {
    next(e);
  }
}

export const requireRole =
  (...roles) =>
  (req, res, next) =>
    roles.includes(req.user?.role)
      ? next()
      : res.status(403).json({ error: "Droits insuffisants" });
