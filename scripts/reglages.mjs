// Écrit docs/REGLAGES.md à partir de backend/src/options.js : node scripts/reglages.mjs
import fs from "node:fs";
process.env.JWT_SECRET ||= "0".repeat(8) + "documentation-uniquement-000000";
process.env.DATABASE_URL ||= "postgresql://documentation";
const { OPTIONS, GROUPS } = await import("../backend/src/options.js");

const cell = (s) => String(s).replace(/\|/g, "\\|").replace(/\s*\n\s*/g, " ");
const start = (o) => {
  if (o.type === "secret") return "vide";
  if (o.type === "bool") return o.default ? "oui" : "non";
  const name = (v) => o.choices?.find(([id]) => id === v)?.[1] ?? v;
  const v = [].concat(o.default ?? "").map(name).join(", ");
  return v === "" ? "vide" : v;
};
const accepts = (o) => o.type === "int" ? `${o.min} à ${o.max}` : o.type === "bool" ? "oui, non"
  : o.choices ? o.choices.map(([, label]) => label).join(", ") : o.type === "list" ? "liste" : o.type === "secret" ? "clé, jamais réaffichée" : "texte";

const groups = Array.isArray(GROUPS) ? GROUPS.map((g) => Array.isArray(g) ? g : [g.id ?? g.key, g.label ?? g.name]) : Object.entries(GROUPS);
let out = `# Tous les réglages\n\nCes ${OPTIONS.length} réglages se changent dans *Administration → Réglages*, sans redémarrer. « Profil » indique ceux qu'un profil ou un actif peut aussi remplacer.\n\nFichier écrit par \`node scripts/reglages.mjs\` à partir de \`backend/src/options.js\`.\n`;
for (const [id, label] of groups) {
  const list = OPTIONS.filter((o) => o.group === id);
  if (!list.length) continue;
  out += `\n## ${typeof label === "string" ? label : label.label ?? label.name}\n\n| Réglage | Au départ | Valeurs | Profil | Précision |\n|---|---|---|---|---|\n`;
  for (const o of list) out += `| ${[o.label, start(o), accepts(o), o.profile ? "oui" : "", o.help ?? ""].map(cell).join(" | ")} |\n`;
}
fs.writeFileSync(new URL("../docs/REGLAGES.md", import.meta.url), out);
