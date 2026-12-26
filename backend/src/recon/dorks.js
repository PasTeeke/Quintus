// Générateur de Google dorks (aucune exécution : uniquement des liens cliquables,
// conformément aux CGU de Google). On substitue la cible dans des dorks parmi les
// plus utilisés (inspirés de la Google Hacking Database), classés par intention.
import net from "node:net";

// {t} = cible. Catégorie, libellé lisible, gabarit de requête.
const TEMPLATES = [
  ["Répertoires ouverts", "Index de répertoires exposés", 'site:{t} intitle:"index of"'],
  ["Répertoires ouverts", "Listings /admin, /backup, /uploads", 'site:{t} intitle:"index of" (admin|backup|uploads|files)'],
  ["Fichiers & sauvegardes", "Archives et dumps", 'site:{t} ext:sql | ext:bak | ext:old | ext:zip | ext:tar | ext:gz'],
  ["Fichiers & sauvegardes", "Fichiers de configuration", 'site:{t} ext:conf | ext:cnf | ext:ini | ext:env | ext:yml | ext:yaml'],
  ["Fichiers & sauvegardes", "Journaux (logs)", 'site:{t} ext:log'],
  ["Secrets & identifiants", "Mots de passe / identifiants", 'site:{t} (intext:"password" | intext:"passwd" | intext:"pwd" | intext:"mot de passe")'],
  ["Secrets & identifiants", "Fichiers .env exposés", 'site:{t} filetype:env "DB_PASSWORD"'],
  ["Secrets & identifiants", "Clés privées", 'site:{t} intext:"BEGIN RSA PRIVATE KEY" | intext:"BEGIN OPENSSH PRIVATE KEY"'],
  ["Secrets & identifiants", "Fichiers .git exposés", 'site:{t} inurl:".git"'],
  ["Pages d'authentification", "Pages de connexion", 'site:{t} (inurl:login | inurl:connexion | intitle:"login" | intitle:"connexion")'],
  ["Pages d'authentification", "Interfaces d'administration", 'site:{t} (inurl:admin | inurl:administrator | inurl:administration | intitle:"admin")'],
  ["Pages d'authentification", "Panneaux (phpMyAdmin, cPanel…)", 'site:{t} (inurl:phpmyadmin | inurl:cpanel | inurl:webmail | intitle:"phpMyAdmin")'],
  ["Documents sensibles", "Bureautique (PDF, Office)", 'site:{t} ext:pdf | ext:doc | ext:docx | ext:xls | ext:xlsx | ext:ppt'],
  ["Documents sensibles", "Mentions confidentiel/interne", 'site:{t} (intext:"confidentiel" | intext:"confidential" | intext:"interne uniquement" | intext:"internal use")'],
  ["Bases de données & erreurs", "Erreurs SQL", 'site:{t} (intext:"sql syntax near" | intext:"syntax error has occurred" | intext:"mysql_fetch")'],
  ["Bases de données & erreurs", "Traces / débogage", 'site:{t} (intext:"stack trace" | intext:"Warning: " | intext:"Fatal error" | inurl:debug)'],
  ["Endpoints & paramètres", "Paramètres d'URL (potentiels points d'injection)", 'site:{t} (inurl:"id=" | inurl:"page=" | inurl:"file=" | inurl:"cat=")'],
  ["Endpoints & paramètres", "API et documentation", 'site:{t} (inurl:api | inurl:swagger | inurl:graphql | intitle:"swagger ui")'],
  ["Endpoints & paramètres", "Redirections ouvertes", 'site:{t} (inurl:"redirect=" | inurl:"url=" | inurl:"next=" | inurl:"return=")'],
  ["Infrastructure & hôtes", "Sous-domaines (via -www)", 'site:*.{t} -www'],
  ["Infrastructure & hôtes", "Environnements hors-prod", 'site:{t} (inurl:dev | inurl:test | inurl:staging | inurl:preprod | inurl:recette)'],
  ["Infrastructure & hôtes", "Fichiers d'exposition", 'site:{t} (inurl:robots.txt | inurl:sitemap.xml | inurl:".well-known")'],
  ["Fuites externes", "Présence sur Pastebin", 'site:pastebin.com "{t}"'],
  ["Fuites externes", "Présence sur GitHub", 'site:github.com "{t}"'],
  ["Fuites externes", "Buckets S3 / stockage cloud", '"{t}" (site:s3.amazonaws.com | site:blob.core.windows.net | site:storage.googleapis.com)'],
];

// Dorks pertinents surtout hors "site:" (mot-clé / IP) — recherche large.
const KEYWORD_TEMPLATES = [
  ["Recherche large", "Toute mention", '"{t}"'],
  ["Recherche large", "Documents mentionnant la cible", '"{t}" (ext:pdf | ext:xlsx | ext:docx)'],
  ["Fuites externes", "Pastebin", 'site:pastebin.com "{t}"'],
  ["Fuites externes", "GitHub", 'site:github.com "{t}"'],
  ["Infrastructure & hôtes", "Shodan/Censys (référencés)", '"{t}" (site:shodan.io | site:censys.io)'],
];

const gUrl = (q) => "https://www.google.com/search?q=" + encodeURIComponent(q);

export function classifyTarget(target) {
  const t = (target || "").trim();
  if (net.isIP(t)) return "ip";
  if (/^https?:\/\//i.test(t)) return "url";
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(t)) return "domain";
  return "keyword";
}

// Extrait l'hôte d'une URL, sinon renvoie la cible telle quelle.
function hostOf(target) {
  try { return new URL(target).hostname; } catch { return target; }
}

export function generateDorks(target) {
  const type = classifyTarget(target);
  const t = type === "url" ? hostOf(target) : (target || "").trim();
  const templates = type === "domain" || type === "url" ? TEMPLATES : KEYWORD_TEMPLATES;

  const byCategory = {};
  for (const [category, label, tpl] of templates) {
    const query = tpl.replace(/\{t\}/g, t);
    (byCategory[category] ||= []).push({ label, query, url: gUrl(query) });
  }
  const categories = Object.entries(byCategory).map(([name, dorks]) => ({ name, dorks }));
  const total = categories.reduce((n, c) => n + c.dorks.length, 0);
  return { target: t, type, count: total, categories };
}
