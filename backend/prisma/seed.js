import bcrypt from "bcryptjs";
import { prisma } from "../src/db.js";
import { env } from "../src/env.js";
import { assertAdminPassword, PUBLISHED_PASSWORDS } from "../src/check-secrets.js";

// Réglages initiaux de l'assistant IA ; ceux des scans ont leur défaut dans src/options.js. On ne crée que les clés absentes : les choix
// faits ensuite dans l'interface sont préservés lors des redéploiements.
const DEFAULT_SETTINGS = {
  ai_enabled: "false",
  ai_provider: "anthropic",
  ai_base_url: "",
  ai_model: "claude-sonnet-4-6",
  ai_api_key: "",
};

async function main() {
  for (const [key, value] of Object.entries(DEFAULT_SETTINGS)) {
    const existing = await prisma.setting.findUnique({ where: { key } });
    if (!existing) await prisma.setting.create({ data: { key, value: String(value) } });
  }
  console.log("Réglages initiaux en place.");

  if ((await prisma.user.count()) === 0) {
    assertAdminPassword(env.SEED_ADMIN_PASSWORD);
    await prisma.user.create({
      data: {
        email: env.SEED_ADMIN_EMAIL,
        displayName: "Administrateur",
        role: "admin",
        provider: "local",
        passwordHash: await bcrypt.hash(env.SEED_ADMIN_PASSWORD, env.BCRYPT_ROUNDS),
      },
    });
    console.log(`Compte admin local créé : ${env.SEED_ADMIN_EMAIL}`);
  }
  // Installation antérieure : un mot de passe d'exemple encore en base est remplacé par celui de .env.
  const admin = await prisma.user.findUnique({ where: { email: env.SEED_ADMIN_EMAIL } });
  if (admin?.passwordHash && PUBLISHED_PASSWORDS.some((p) => bcrypt.compareSync(p, admin.passwordHash))) {
    assertAdminPassword(env.SEED_ADMIN_PASSWORD);
    await prisma.user.update({ where: { id: admin.id }, data: { passwordHash: await bcrypt.hash(env.SEED_ADMIN_PASSWORD, env.BCRYPT_ROUNDS) } });
    console.log(`Mot de passe d'exemple remplacé pour ${admin.email}`);
  }
  console.log("Seed terminé.");
}

main()
  .then(() => prisma.$disconnect())
  .catch(async (e) => { console.error(e); await prisma.$disconnect(); process.exit(1); });
