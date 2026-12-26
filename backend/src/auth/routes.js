import { Router } from "express";
import bcrypt from "bcryptjs";
import { prisma } from "../db.js";
import { env } from "../env.js";
import { signToken } from "./jwt.js";
import { requireAuth } from "./middleware.js";
import { ldapAuthenticate } from "./ldap.js";

const router = Router();
const publicUser = (u) => ({ id: u.id, email: u.email, displayName: u.displayName, role: u.role, provider: u.provider, status: u.status });

// POST /api/auth/login  { username, password, provider?: "local" | "ldap" }
router.post("/login", async (req, res) => {
  const { username, password, provider } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: "username et password sont requis" });
  try {
    let user;
    if (provider === "ldap") {
      if (!env.LDAP_ENABLED) return res.status(400).json({ error: "Authentification LDAP désactivée" });
      const ldap = await ldapAuthenticate(username, password);
      const known = await prisma.user.findUnique({ where: { email: ldap.email } });
      // L'e-mail vient de l'annuaire : il ne doit pas donner les droits d'un compte local.
      if (known && known.provider !== "ldap") return res.status(403).json({ error: "Un compte local utilise déjà cet e-mail. Un administrateur doit d'abord le supprimer." });
      user = await prisma.user.upsert({
        where: { email: ldap.email },
        update: { displayName: ldap.displayName, provider: "ldap", lastLogin: new Date() },
        create: { email: ldap.email, displayName: ldap.displayName, role: ldap.role, provider: "ldap", status: "Actif", lastLogin: new Date() },
      });
    } else {
      user = await prisma.user.findUnique({ where: { email: username } });
      if (!user || user.provider !== "local" || !user.passwordHash) return res.status(401).json({ error: "Identifiants invalides" });
      if (!(await bcrypt.compare(password, user.passwordHash))) return res.status(401).json({ error: "Identifiants invalides" });
      user = await prisma.user.update({ where: { id: user.id }, data: { lastLogin: new Date() } });
    }
    if (user.status !== "Actif") return res.status(403).json({ error: "Compte suspendu" });
    const token = signToken({ sub: user.id, role: user.role, provider: user.provider, email: user.email });
    res.json({ token, user: publicUser(user) });
  } catch (e) {
    res.status(401).json({ error: e.message || "Échec de l'authentification" });
  }
});

// GET /api/auth/me
router.get("/me", requireAuth, async (req, res) => {
  const user = await prisma.user.findUnique({ where: { id: req.user.sub } });
  if (!user) return res.status(404).json({ error: "Utilisateur introuvable" });
  res.json(publicUser(user));
});

export default router;
