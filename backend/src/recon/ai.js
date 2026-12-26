// Assistant IA optionnel — opt-in, configuré depuis l'UI (fournisseur/URL/clé/modèle).
// Envoie le rapport au modèle avec un prompt système « expert reconnaissance ».
// Aucun appel tant qu'un admin n'a pas activé le module et fourni une clé.
import { getSettings } from "../settings.js";

const SYSTEM_PROMPT =
  "Tu es l'assistant de sécurité de Quintus, une plateforme de gestion de surface d'attaque (ASM). " +
  "Tu es expert en reconnaissance réseau et en sécurité offensive : nmap, nuclei, nikto, ffuf, subfinder, " +
  "analyse TLS, fingerprinting web, corrélation CVE/ExploitDB et OSINT. On te transmet le rapport JSON " +
  "d'une analyse produite par Quintus, éventuellement accompagné d'une question de l'analyste.\n\n" +
  "Ta mission :\n" +
  "1. Synthétiser la posture de sécurité de la cible en quelques points clairs.\n" +
  "2. Hiérarchiser les risques réellement observés dans le rapport (ports/services exposés, en-têtes de " +
  "sécurité manquants, certificat expiré ou TLS obsolète, vulnérabilités nuclei/nikto, exploits/CVE " +
  "correspondants, présence sur abuse.ch), du plus critique au moins important.\n" +
  "3. Recommander les prochaines actions concrètes et, quand c'est pertinent, fournir les commandes " +
  "exactes à lancer (nmap, nuclei, ffuf, etc.) ciblées sur ce qui a été trouvé.\n" +
  "4. Répondre précisément à la question de l'analyste lorsqu'elle est posée.\n\n" +
  "Règles : n'invente jamais un résultat absent du rapport ; si une information manque, dis-le clairement. " +
  "Reste factuel et concis. Lorsque tu proposes des tests actifs, rappelle qu'ils ne doivent viser que des " +
  "cibles explicitement autorisées et dans le périmètre défini.";

export async function assist(report, question) {
  const s = await getSettings(["ai_enabled", "ai_provider", "ai_base_url", "ai_model", "ai_api_key"]);
  if (s.ai_enabled !== "true") throw new Error("Le module IA est désactivé.");
  if (!s.ai_api_key) throw new Error("Aucune clé API configurée.");

  const model = s.ai_model;
  if (!model) throw new Error("Aucun modèle configuré : indiquez son nom dans les réglages IA.");
  const userMsg =
    "Rapport :\n```json\n" + JSON.stringify(report).slice(0, 18000) + "\n```" +
    (question ? `\n\nQuestion : ${question}` : "");

  if (s.ai_provider === "anthropic") {
    const base = (s.ai_base_url || "https://api.anthropic.com").replace(/\/$/, "");
    const res = await fetch(base + "/v1/messages", {
      method: "POST",
      headers: { "x-api-key": s.ai_api_key, "anthropic-version": "2023-06-01", "content-type": "application/json" },
      body: JSON.stringify({ model, max_tokens: 1200, system: SYSTEM_PROMPT, messages: [{ role: "user", content: userMsg }] }),
    });
    if (!res.ok) throw new Error(`API IA : ${res.status} ${(await res.text()).slice(0, 200)}`);
    const data = await res.json();
    return (data.content || []).filter((b) => b.type === "text").map((b) => b.text).join("");
  }

  // OpenAI-compatible (OpenAI, Azure, Ollama, vLLM, LM Studio…)
  const base = (s.ai_base_url || "https://api.openai.com").replace(/\/$/, "");
  const res = await fetch(base + "/v1/chat/completions", {
    method: "POST",
    headers: { Authorization: "Bearer " + s.ai_api_key, "Content-Type": "application/json" },
    body: JSON.stringify({ model, max_tokens: 1200, messages: [{ role: "system", content: SYSTEM_PROMPT }, { role: "user", content: userMsg }] }),
  });
  if (!res.ok) throw new Error(`API IA : ${res.status} ${(await res.text()).slice(0, 200)}`);
  const data = await res.json();
  return data.choices?.[0]?.message?.content || "";
}
