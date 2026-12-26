import express from "express";
import "./async-routes.js";
import cors from "cors";
import helmet from "helmet";
import compression from "compression";
import morgan from "morgan";
import rateLimit from "express-rate-limit";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { env } from "./env.js";
import { prisma } from "./db.js";
import { getSetting, getOptions } from "./settings.js";
import { ALL_MODULES } from "./options.js";
import { failInterrupted } from "./store/scans.js";
import findingsRoutes from "./routes/findings.js";
import profilesRoutes from "./routes/profiles.js";
import authRoutes from "./auth/routes.js";
import { requireAuth } from "./auth/middleware.js";
import usersRoutes from "./routes/users.js";
import settingsRoutes from "./routes/settings.js";
import aiRoutes from "./routes/ai.js";
import scanRoutes from "./routes/scan.js";
import dorksRoutes from "./routes/dorks.js";
import assetsRoutes from "./routes/assets.js";
import scansRoutes from "./routes/scans.js";
import monitoringRoutes from "./routes/monitoring.js";
import auditRoutes from "./routes/audit.js";
import diagnosticsRoutes from "./routes/diagnostics.js";
import { startScheduler, startThreats } from "./services/scheduler.js";
import fs from "node:fs";
import linkRoutes from "./routes/link.js";
import { notFound, errorHandler } from "./middleware/errors.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const isProd = env.NODE_ENV === "production";

function validateConfig() {
  if (isProd && env.LDAP_ENABLED && !env.LDAP_TLS_REJECT_UNAUTHORIZED)
    console.warn("[config] LDAP_TLS_REJECT_UNAUTHORIZED=false : le certificat LDAPS n'est pas vérifié.");
}
validateConfig();

const app = express();
if (env.TRUST_PROXY) app.set("trust proxy", 1);
app.disable("x-powered-by");

// CSP : protections Helmet par défaut + scripts inline de la page.
const csp = helmet.contentSecurityPolicy.getDefaultDirectives();
csp["script-src"] = ["'self'", "'unsafe-inline'"];
csp["script-src-attr"] = ["'unsafe-inline'"];
csp["style-src"] = ["'self'", "'unsafe-inline'"];
csp["connect-src"] = ["'self'"];
csp["img-src"] = ["'self'", "data:", "blob:"]; // blob: captures chargées avec le jeton
delete csp["upgrade-insecure-requests"];
app.use(helmet({ contentSecurityPolicy: { directives: csp } }));
app.use(compression());
app.use(cors({ origin: env.CORS_ORIGIN }));
app.use(express.json({ limit: "1mb" }));
app.use(morgan(isProd ? "combined" : "dev"));

const loginLimiter = rateLimit({
  windowMs: env.LOGIN_RATE_WINDOW_MS,
  max: env.LOGIN_RATE_MAX,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Trop de tentatives de connexion, réessayez plus tard." },
});

// Seuls les refus comptent : une clé juste n'est jamais freinée.
const linkLimiter = rateLimit({ windowMs: 900000, max: 30, skipSuccessfulRequests: true, requestWasSuccessful: (_req, res) => res.statusCode !== 401, standardHeaders: true, legacyHeaders: false, message: { error: "Trop de clés refusées, réessayez plus tard." } });

app.get("/api/health", async (_req, res) => {
  try { await prisma.$queryRaw`SELECT 1`; res.json({ status: "ok" }); }
  catch { res.status(503).json({ status: "db_error" }); }
});

// Configuration publique consommée par la page de connexion et l'app.
app.get("/api/config", async (_req, res) => {
  const ai = await getSetting("ai_enabled", "false");
  res.json({ orgName: (await getOptions()).org_name, ldapEnabled: env.LDAP_ENABLED, modules: ALL_MODULES, ai_enabled: ai === "true" });
});

app.use("/api/auth/login", loginLimiter);
app.use("/api/auth", authRoutes);
app.use("/api/users", usersRoutes);
app.use("/api/settings", settingsRoutes);
app.use("/api/ai", aiRoutes);     // config IA (admin) : GET/PUT /, POST /test
app.use("/api/findings", findingsRoutes);  // constats de tous les actifs
app.use("/api/profiles", profilesRoutes);  // profils de scan (lecture)
app.use("/api/link", linkLimiter, linkRoutes); // demandes de Louloute, avec la clé de liaison
app.use("/api/dorks", dorksRoutes);        // GET / (générateur de dorks)
app.use("/api/assets", assetsRoutes);      // actifs + carto récap
app.use("/api/scans", scansRoutes);        // historique des scans
app.use("/api/monitoring", monitoringRoutes); // récap de surveillance
app.use("/api/audit", auditRoutes);        // journal d'audit (admin)
app.use("/api/diagnostics", diagnosticsRoutes); // état des outils (admin)
app.use("/api", scanRoutes);               // POST /scan, POST /ai/assist (authentifié)

// Captures d'écran (gowitness) servies depuis le volume de données.
const shotsDir = path.join(env.DATA_DIR, "screenshots");
try { fs.mkdirSync(shotsDir, { recursive: true }); } catch { /* ignore */ }
app.use("/screenshots", requireAuth, express.static(shotsDir));

// Interface (SPA) servie par le back-end.
app.use(express.static(path.join(__dirname, "..", "public")));

app.use("/api", notFound);
app.use(errorHandler);

await failInterrupted();
const server = app.listen(env.PORT, () => {
  console.log(`Quintus API (${env.NODE_ENV}) → http://localhost:${env.PORT}`);
  startScheduler().catch((e) => console.error("[monitor]", e));
  startThreats();
});

async function shutdown(signal) {
  console.log(`\n${signal} reçu, arrêt en cours…`);
  server.close(async () => { await prisma.$disconnect().catch(() => {}); process.exit(0); });
  setTimeout(() => process.exit(1), 10000).unref();
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
