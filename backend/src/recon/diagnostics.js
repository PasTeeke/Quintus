// Diagnostic d'installation : présence/version des outils externes, wordlists et
// templates nuclei. Alimente le panneau Admin → Diagnostic.
import fs from "node:fs/promises";
import { commandVersion } from "./scanners.js";
import { env } from "../env.js";
import { getOptions } from "../settings.js";

const TOOLS = [
  { key: "nmap", label: "nmap (ports)", args: ["--version"], module: "ports" },
  { key: "nuclei", label: "nuclei (vulnérabilités)", args: ["-version"], module: "vulns" },
  { key: "nikto", label: "nikto (vulnérabilités)", args: ["-Version"], module: "vulns" },
  { key: "ffuf", label: "ffuf (répertoires)", args: ["-V"], module: "dirbust" },
  { key: "subfinder", label: "subfinder (sous-domaines)", args: ["-version"], module: "subdomains" },
  { key: "gowitness", label: "gowitness (captures)", args: ["version"], module: "screenshots" },
  { key: "searchsploit", label: "searchsploit (ExploitDB)", args: ["--version"], module: "exploits" },
  { key: "whois", label: "whois", args: ["--version"], module: "whois" },
];

async function pathExists(p) { return p ? fs.access(p).then(() => true).catch(() => false) : false; }
async function countLines(p) { try { return (await fs.readFile(p, "utf8")).split("\n").filter((l) => l.trim()).length; } catch { return 0; } }

export async function runDiagnostics() {
  const settings = await getOptions();
  const tools = [];
  for (const t of TOOLS) {
    const r = await commandVersion(t.key, t.args);
    tools.push({ key: t.key, label: t.label, module: t.module, installed: r.ok, version: r.version || null, error: r.error || null });
  }
  const chromiumPath = env.CHROME_PATH || process.env.CHROME_PATH || "/usr/bin/chromium-browser";
  const files = {
    wordlist_dir: { path: env.WORDLIST_DIR, present: await pathExists(env.WORDLIST_DIR), entries: await countLines(env.WORDLIST_DIR) },
    wordlist_sub: { path: env.WORDLIST_SUB, present: await pathExists(env.WORDLIST_SUB), entries: await countLines(env.WORDLIST_SUB) },
    nuclei_templates: { path: process.env.NUCLEI_TEMPLATES || null, present: await pathExists(process.env.NUCLEI_TEMPLATES) },
    chromium: { path: chromiumPath, present: await pathExists((chromiumPath || "").split(" ")[0]) },
    data_dir: { path: env.DATA_DIR, present: await pathExists(env.DATA_DIR) },
  };
  return {
    vulns_enabled: !!settings.enable_vulns,
    tools,
    files,
  };
}
