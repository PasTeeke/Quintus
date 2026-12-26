import "dotenv/config";
import { assertJwtSecret } from "./check-secrets.js";

const bool = (v, d = false) =>
  v == null ? d : ["1", "true", "yes", "on"].includes(String(v).toLowerCase());

let groupRoleMap = {};
try {
  groupRoleMap = JSON.parse(process.env.LDAP_GROUP_ROLE_MAP || "{}");
} catch {
  groupRoleMap = {};
}

export const env = {
  NODE_ENV: process.env.NODE_ENV || "development",
  PORT: parseInt(process.env.PORT || "8000", 10),
  CORS_ORIGIN: process.env.CORS_ORIGIN || false,
  TRUST_PROXY: bool(process.env.TRUST_PROXY, false),
  ORG_NAME: process.env.ORG_NAME || "Quintus",
  BCRYPT_ROUNDS: parseInt(process.env.BCRYPT_ROUNDS || "12", 10),
  LOGIN_RATE_WINDOW_MS: parseInt(process.env.LOGIN_RATE_WINDOW_MS || "900000", 10),
  LOGIN_RATE_MAX: parseInt(process.env.LOGIN_RATE_MAX || "10", 10),

  JWT_SECRET: process.env.JWT_SECRET || (process.env.NODE_ENV === "development" ? "dev-secret" : ""),
  JWT_EXPIRES: process.env.JWT_EXPIRES || "12h",

  SEED_ADMIN_EMAIL: process.env.SEED_ADMIN_EMAIL || "admin@quintus.local",
  SEED_ADMIN_PASSWORD: process.env.SEED_ADMIN_PASSWORD || (process.env.NODE_ENV === "development" ? "admin123" : ""),

  // --- Valeurs initiales d'analyse (la base fait foi ensuite, via l'UI) ---
  SEED_SCOPE: process.env.QUINTUS_SCOPE || "",
  SEED_NMAP_PORTS: process.env.QUINTUS_NMAP_PORTS || "top",
  SEED_NMAP_SCAN_TYPE: process.env.QUINTUS_NMAP_SCAN_TYPE || "connect",
  SEED_ENABLE_VULNS: bool(process.env.QUINTUS_ENABLE_VULNS, false),

  // --- Chemins données & wordlists (embarquées dans l'image par défaut) ---
  DATA_DIR: process.env.DATA_DIR || "/data",
  WORDLIST_DIR: process.env.QUINTUS_WORDLIST_DIR || "/opt/wordlists/dir-fr-en.txt",
  WORDLIST_SUB: process.env.QUINTUS_WORDLIST_SUB || "/opt/wordlists/sub-fr-en.txt",

  // --- Clés API d'enrichissement (toutes OPTIONNELLES — voir docs/CONFIGURATION.md) ---
  NVD_API_KEY: process.env.NVD_API_KEY || "",
  ABUSECH_API_KEY: process.env.ABUSECH_API_KEY || "",
  SHODAN_API_KEY: process.env.SHODAN_API_KEY || "",
  CENSYS_API_ID: process.env.CENSYS_API_ID || "",
  CENSYS_API_SECRET: process.env.CENSYS_API_SECRET || "",

  // --- Liaison avec Louloute (réglable aussi à l'écran) ---
  LOULOUTE_URL: process.env.LOULOUTE_URL || "",
  LOULOUTE_KEY: process.env.LOULOUTE_KEY || "",

  // --- Surveillance planifiée ---
  MONITOR_ENABLED: bool(process.env.QUINTUS_MONITOR_ENABLED, true),
  MONITOR_HOUR: Math.max(0, Math.min(23, parseInt(process.env.QUINTUS_MONITOR_HOUR || "8", 10))),
  MONITOR_MINUTE: Math.max(0, Math.min(59, parseInt(process.env.QUINTUS_MONITOR_MINUTE || "0", 10))),
  // Modules du scan quotidien (par défaut : tout sauf les captures d'écran).
  MONITOR_MODULES: (process.env.QUINTUS_MONITOR_MODULES ||
    "whois,dns,ports,tls,web,crtsh,subdomains,typosquat,dirbust,vulns,exploits,reputation")
    .split(",").map((m) => m.trim()).filter(Boolean),

  // --- LDAPS (optionnel) ---
  LDAP_ENABLED: bool(process.env.LDAP_ENABLED, false),
  LDAP_URL: process.env.LDAP_URL || "ldaps://ldap:636",
  LDAP_BASE_DN: process.env.LDAP_BASE_DN || "dc=entreprise,dc=local",
  LDAP_BIND_DN: process.env.LDAP_BIND_DN || "cn=admin,dc=entreprise,dc=local",
  LDAP_BIND_PASSWORD: process.env.LDAP_BIND_PASSWORD || "adminpw",
  LDAP_USER_FILTER:
    process.env.LDAP_USER_FILTER ||
    "(|(sAMAccountName={username})(userPrincipalName={username})(uid={username})(mail={username}))",
  LDAP_DEFAULT_ROLE: process.env.LDAP_DEFAULT_ROLE || "analyst",
  LDAP_DEFAULT_DOMAIN: process.env.LDAP_DEFAULT_DOMAIN || "entreprise.local",
  LDAP_TLS_REJECT_UNAUTHORIZED: bool(process.env.LDAP_TLS_REJECT_UNAUTHORIZED, true),
  LDAP_CA: process.env.LDAP_CA || null,
  LDAP_GROUP_BASE_DN: process.env.LDAP_GROUP_BASE_DN || null,
  LDAP_GROUP_NESTED: bool(process.env.LDAP_GROUP_NESTED, false),
  LDAP_GROUP_ROLE_MAP: groupRoleMap,
};

assertJwtSecret(env.JWT_SECRET);
