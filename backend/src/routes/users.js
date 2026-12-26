import { Router } from "express";
import bcrypt from "bcryptjs";
import { prisma } from "../db.js";
import { env } from "../env.js";
import { requireAuth, requireRole, ADMIN } from "../auth/middleware.js";

const router = Router();
const publicUser = (u) => ({ id: u.id, email: u.email, displayName: u.displayName, role: u.role, provider: u.provider, status: u.status, lastLogin: u.lastLogin });

router.use(requireAuth, requireRole(ADMIN));

router.get("/", async (_req, res) => {
  const users = await prisma.user.findMany({ orderBy: { createdAt: "asc" } });
  res.json(users.map(publicUser));
});

router.post("/", async (req, res) => {
  if (env.LDAP_ENABLED)
    return res.status(403).json({ error: "La création de comptes locaux est désactivée : l'authentification Active Directory (LDAP) est active. Les utilisateurs sont provisionnés automatiquement à leur première connexion." });
  const { email, displayName, role, password } = req.body || {};
  if (!email || !displayName || !password) return res.status(400).json({ error: "email, displayName et password sont requis" });
  if (await prisma.user.findUnique({ where: { email } })) return res.status(409).json({ error: "Cet email est déjà utilisé" });
  const user = await prisma.user.create({
    data: { email, displayName, role: role || "analyst", provider: "local", passwordHash: await bcrypt.hash(password, env.BCRYPT_ROUNDS) },
  });
  res.status(201).json(publicUser(user));
});

router.patch("/:id/role", async (req, res) => {
  const user = await prisma.user.update({ where: { id: req.params.id }, data: { role: req.body?.role } }).catch(() => null);
  user ? res.json(publicUser(user)) : res.status(404).json({ error: "Introuvable" });
});

router.patch("/:id/status", async (req, res) => {
  const cur = await prisma.user.findUnique({ where: { id: req.params.id } });
  if (!cur) return res.status(404).json({ error: "Introuvable" });
  const user = await prisma.user.update({ where: { id: cur.id }, data: { status: cur.status === "Actif" ? "Suspendu" : "Actif" } });
  res.json(publicUser(user));
});

router.delete("/:id", async (req, res) => {
  if (req.params.id === req.user.sub) return res.status(400).json({ error: "Vous ne pouvez pas supprimer votre propre compte" });
  await prisma.user.delete({ where: { id: req.params.id } }).catch(() => {});
  res.status(204).end();
});

export default router;
