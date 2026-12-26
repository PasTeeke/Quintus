// Moteur de réglages. Chaque réglage est décrit une seule fois ici : l'écran d'administration,
// la validation, les profils et les scans lisent tous cette liste.
import { env } from "./env.js";
import { LINK_KEY_MIN } from "./link.js";

export const ALL_MODULES = [
  "whois", "dns", "ports", "tls", "web", "crtsh", "subdomains", "typosquat",
  "dirbust", "screenshots", "vulns", "exploits", "reputation", "shodan", "censys",
];
export const SEVERITIES = ["critical", "high", "medium", "low", "info"];

export const GROUPS = [
  ["general", "Général"], ["scope", "Périmètre"], ["ports", "Ports"], ["web", "Web"], ["discovery", "Sous-domaines"],
  ["vulns", "Vulnérabilités"], ["typosquat", "Domaines sosies"], ["rhythm", "Délais par module"], ["score", "Score de risque"],
  ["monitor", "Surveillance"], ["alerts", "Alertes"], ["louloute", "Louloute"], ["keys", "Clés API"],
];

// Ces valeurs finissent en arguments de nmap, nuclei, ffuf… : chaque motif interdit un « - » initial.
const HOST_OR_CIDR = /^[a-z0-9_][a-z0-9_.:-]*(\/\d{1,3})?$/i;
const PORT_RANGES = /^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$/;
const portsOk = (v) => PORT_RANGES.test(v) && v.split(",").every((r) => { const [a, b = a] = r.split("-").map(Number); return a >= 1 && b <= 65535 && a <= b; });
const zoneOk = (v) => { try { new Intl.DateTimeFormat("fr", { timeZone: v }); return true; } catch { return false; } };
const isHttp = (v) => { try { return /^https?:$/.test(new URL(v).protocol); } catch { return false; } };
const MAIL = /^[^\s@<>]+@[^\s@<>]+$/;

const bool = (key, group, label, def, x) => ({ key, group, label, type: "bool", default: def, ...x });
const int = (key, group, label, def, min, max, x) => ({ key, group, label, type: "int", default: def, min, max, ...x });
const text = (key, group, label, def, x) => ({ key, group, label, type: "text", default: def, ...x });
const list = (key, group, label, def, check, x) => ({ key, group, label, type: "list", default: def, check, ...x });
const choice = (key, group, label, def, choices, x) => ({ key, group, label, type: "choice", default: def, choices, ...x });
const secret = (key, group, label, def, x) => ({ key, group, label, type: "secret", default: def, ...x });
const P = { profile: true }; // modifiable dans un profil de scan
const csv = (s) => s.split(",").map((x) => x.trim()).filter(Boolean);

const LINK_CONTENT = [["alerts", "Constats, en alertes"], ["lookalikes", "Domaines sosies, en IOC"], ["products", "Logiciels vus, dans le parc"]];
const HOUR = /^([01]\d|2[0-3]):[0-5]\d$/;
const WEEK = [["1", "Lundi"], ["2", "Mardi"], ["3", "Mercredi"], ["4", "Jeudi"], ["5", "Vendredi"], ["6", "Samedi"], ["0", "Dimanche"]];
const MODULE_NAMES = { whois: "WHOIS", dns: "DNS", ports: "Ports (nmap)", tls: "Certificats TLS", web: "Technologies web", crtsh: "Certificats publics (crt.sh)", subdomains: "Sous-domaines", typosquat: "Domaines sosies (typosquatting)", dirbust: "Répertoires (ffuf)", screenshots: "Captures d'écran", vulns: "Vulnérabilités (nuclei et nikto)", exploits: "Failles connues", reputation: "Réputation", shodan: "Shodan", censys: "Censys" };
const TECHNIQUES = [["omission", "Lettre oubliée"], ["répétition", "Lettre doublée"], ["inversion", "Lettres inversées"], ["faute de frappe", "Touche voisine"], ["insertion", "Touche voisine en plus"], ["ajout", "Lettre ajoutée à la fin"], ["voyelle", "Voyelle changée"], ["tiret", "Tiret ajouté"], ["homoglyphe", "Caractère ressemblant"], ["homoglyphe IDN", "Alphabet étranger (IDN)"], ["bitsquatting", "Erreur de bit"], ["TLD alternatif", "Autre extension"], ["mot-clé", "Mot associé"]];

export const OPTIONS = [
  text("org_name", "general", "Nom affiché", env.ORG_NAME, { help: "Visible sur la page de connexion." }),
  text("user_agent", "general", "Signature des requêtes (User-Agent)", "Quintus/2.0 (+ASM)", { help: "Aide l'équipe réseau à reconnaître vos scans dans ses journaux." }),
  int("max_parallel", "general", "Scans en même temps", 2, 1, 10, { help: "Les suivants attendent leur tour." }),
  int("scan_pause", "general", "Pause entre deux scans (secondes)", 0, 0, 86400, { help: "Attente après chaque scan avant de laisser partir le suivant." }),
  bool("one_by_one", "general", "Un seul module à la fois", false, { ...P, help: "Sinon, les modules indépendants tournent en même temps." }),
  int("module_pause", "general", "Pause avant chaque module (secondes)", 0, 0, 3600, { ...P, when: ["one_by_one", true] }),
  int("scan_max", "general", "Durée maximale d'un scan (minutes)", 0, 0, 10080, { ...P, help: "0 : sans limite. À l'échéance, les modules déjà finis sont gardés." }),
  int("keep_days", "general", "Garder les rapports (jours)", 0, 0, 3650, { help: "0 : jamais supprimés. Les 10 derniers rapports de chaque actif sont toujours gardés." }),

  list("scope", "scope", "Périmètre autorisé", csv(env.SEED_SCOPE), (v) => HOST_OR_CIDR.test(v), { sep: /[\n,]/, help: "Un domaine, une IP ou un réseau par ligne. Un domaine inclut ses sous-domaines. Vide : aucune limite, déconseillé.", placeholder: "exemple.fr\n192.0.2.0/24" }),
  list("exclude", "scope", "Exclusions", [], (v) => HOST_OR_CIDR.test(v), { help: "Jamais scannés, même s'ils sont dans le périmètre.", placeholder: "production.exemple.fr" }),

  choice("nmap_ports", "ports", "Ports à tester", env.SEED_NMAP_PORTS, [["top", "Les plus courants"], ["full", "Tous (65 535, long)"], ["custom", "Ma liste"]], P),
  int("nmap_top_ports", "ports", "Nombre de ports courants", 1000, 10, 65535, { ...P, when: ["nmap_ports", "top"] }),
  text("nmap_port_list", "ports", "Ma liste de ports", "22,80,443", { ...P, when: ["nmap_ports", "custom"], check: portsOk, help: "Exemple : 22,80,443,8000-8100" }),
  choice("nmap_scan_type", "ports", "Méthode", env.SEED_NMAP_SCAN_TYPE, [["connect", "Connexion complète"], ["syn", "SYN (droits NET_RAW requis)"]], P),
  choice("nmap_timing", "ports", "Vitesse", "4", [["2", "Discrète"], ["3", "Normale"], ["4", "Rapide"], ["5", "Très rapide, moins fiable"]], P),
  bool("nmap_versions", "ports", "Identifier les logiciels et versions", true, { ...P, help: "Nécessaire pour relier les ports aux failles connues." }),
  int("nmap_max_rate", "ports", "Paquets par seconde au maximum", 0, 0, 100000, { ...P, help: "0 : sans limite." }),
  int("nmap_delay", "ports", "Pause entre deux paquets (millisecondes)", 0, 0, 60000, { ...P, help: "0 : aucune. Une longue pause peut faire durer le scan des heures : augmentez aussi la durée maximale." }),
  int("nmap_retries", "ports", "Nouveaux essais par port au maximum", 3, 0, 10, P),
  int("nmap_timeout", "ports", "Durée maximale (minutes)", 25, 1, 1440, P),

  list("web_ports", "web", "Ports web", ["80", "443", "8080", "8443", "8000", "3000", "5000", "8888"], portsOk, { ...P, sep: /[\n,]/ }),
  list("tls_ports", "web", "Ports HTTPS / TLS", ["443", "8443", "9443"], portsOk, { ...P, sep: /[\n,]/ }),
  int("web_delay", "web", "Pause entre deux ports web (millisecondes)", 0, 0, 60000, P),
  int("web_wait", "web", "Attente d'une réponse web (secondes)", 12, 1, 120, P),
  int("tls_delay", "web", "Pause entre deux ports TLS (millisecondes)", 0, 0, 60000, P),
  int("tls_wait", "web", "Attente d'une réponse TLS (secondes)", 10, 1, 120, P),
  int("screenshots_max", "web", "Captures d'écran par scan", 20, 1, 200, P),
  int("screenshots_parallel", "web", "Captures en parallèle", 6, 1, 20, P),
  int("screenshots_wait", "web", "Attente d'une page à capturer (secondes)", 15, 1, 120, P),
  int("screenshots_timeout", "web", "Durée maximale des captures (minutes)", 5, 1, 1440, P),
  list("dir_extensions", "web", "Extensions cherchées", [".php", ".bak", ".old", ".txt", ".zip", ".conf"], (v) => /^\.[a-z0-9.]{1,10}$/i.test(v), { ...P, sep: /[\n,]/, help: "Recherche de fichiers et répertoires." }),
  list("dir_codes", "web", "Codes HTTP retenus", ["200", "204", "301", "302", "307", "401", "403", "405"], (v) => /^[1-5]\d\d$/.test(v), { ...P, sep: /[\n,]/ }),
  list("dir_words", "web", "Mots ajoutés à la liste", [], (v) => /^[\w.~%][\w.~%/-]{0,100}$/.test(v), { ...P, help: "Chemins propres à votre organisation, un par ligne." }),
  int("dir_limit", "web", "Mots testés au maximum", 0, 0, 1000000, { ...P, help: "0 : toute la liste." }),
  int("dir_delay", "web", "Pause entre deux requêtes (millisecondes)", 0, 0, 60000, { ...P, help: "0 : aucune. Appliquée à chacune des requêtes en parallèle." }),
  int("dir_threads", "web", "Requêtes en parallèle", 40, 1, 200, P),
  int("dir_rate", "web", "Requêtes par seconde au maximum", 0, 0, 5000, { ...P, help: "0 : sans limite." }),
  int("dir_wait", "web", "Attente d'une réponse (secondes)", 8, 1, 120, P),
  int("dir_timeout", "web", "Durée maximale (minutes)", 15, 1, 1440, P),

  bool("sub_brute", "discovery", "Tester une liste de noms", true, { ...P, help: "Envoie des milliers de requêtes DNS. Sinon, seules les sources publiques sont lues." }),
  int("sub_brute_limit", "discovery", "Noms testés au maximum", 25000, 100, 200000, { ...P, when: ["sub_brute", true] }),
  list("sub_words", "discovery", "Noms ajoutés à la liste", [], (v) => /^[a-z0-9_]([a-z0-9_.-]{0,61}[a-z0-9])?$/i.test(v), { ...P, placeholder: "intranet\nvpn-paris" }),
  int("sub_parallel", "discovery", "Requêtes DNS en parallèle", 80, 1, 500, P),
  int("sub_delay", "discovery", "Pause entre deux requêtes DNS (millisecondes)", 0, 0, 60000, { ...P, help: "Appliquée à chacune des requêtes en parallèle." }),
  int("sub_timeout", "discovery", "Durée maximale de subfinder (minutes)", 3, 1, 1440, P),
  bool("auto_add", "discovery", "Suivre les sous-domaines trouvés", false, { help: "Chaque sous-domaine qui répond devient un actif surveillé. Demande un périmètre." }),
  int("auto_add_max", "discovery", "Ajouts par scan au maximum", 25, 1, 500, { when: ["auto_add", true] }),

  bool("enable_vulns", "vulns", "Autoriser la recherche de vulnérabilités", env.SEED_ENABLE_VULNS, { help: "Envoie des requêtes intrusives (nuclei et nikto). Valable pour tous les profils." }),
  list("nuclei_severities", "vulns", "Gravités recherchées", SEVERITIES, (v) => SEVERITIES.includes(v), { ...P, choices: [["critical", "Critique"], ["high", "Élevée"], ["medium", "Moyenne"], ["low", "Faible"], ["info", "Information"]] }),
  list("nuclei_tags", "vulns", "Seulement ces étiquettes nuclei", [], (v) => /^[a-z0-9][a-z0-9_-]*$/i.test(v), { ...P, sep: /[\n,]/, help: "Vide : toutes. Exemple : cve, exposure, wordpress" }),
  list("nuclei_exclude_tags", "vulns", "Étiquettes nuclei exclues", ["dos"], (v) => /^[a-z0-9][a-z0-9_-]*$/i.test(v), { ...P, sep: /[\n,]/ }),
  int("nuclei_rate", "vulns", "nuclei : requêtes au maximum par période", 150, 1, 5000, P),
  int("nuclei_period", "vulns", "nuclei : durée de la période (secondes)", 1, 1, 3600, { ...P, help: "Avec 1 requête et 10 secondes, nuclei envoie une requête toutes les 10 secondes." }),
  int("nuclei_concurrency", "vulns", "nuclei : tests en parallèle", 25, 1, 500, P),
  int("nuclei_wait", "vulns", "nuclei : attente d'une réponse (secondes)", 10, 1, 120, P),
  int("nuclei_retries", "vulns", "nuclei : nouveaux essais", 1, 0, 10, P),
  int("nuclei_timeout", "vulns", "nuclei : durée maximale (minutes)", 10, 1, 2880, { ...P, help: "À l'échéance, les failles déjà trouvées sont gardées." }),
  bool("nikto", "vulns", "Lancer aussi nikto", true, P),
  int("nikto_delay", "vulns", "nikto : pause entre deux tests (secondes)", 0, 0, 60, { ...P, when: ["nikto", true] }),
  int("nikto_timeout", "vulns", "nikto : durée maximale (minutes)", 5, 1, 1440, { ...P, when: ["nikto", true] }),

  bool("threats", "vulns", "Repérer les failles déjà exploitées", true, { help: "Télécharge chaque jour la liste CISA KEV, et demande à FIRST le score EPSS des CVE trouvées. Seuls les numéros de CVE sont envoyés." }),
  int("epss_min", "vulns", "Risque d'exploitation jugé élevé à partir de (%)", 10, 1, 100, { when: ["threats", true], help: "Score EPSS : probabilité qu'une faille soit exploitée dans les 30 jours." }),

  choice("typo_tlds", "typosquat", "Extensions testées", (process.env.QUINTUS_TYPOSQUAT_TLDS || "all").toLowerCase() === "common" ? "common" : "all", [["all", "Toutes"], ["common", "Les plus courantes (rapide)"]], P),
  list("typo_names", "typosquat", "Autres noms à protéger", [], (v) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i.test(v), { ...P, help: "Marque ou produit, sans extension. Le nom du domaine est toujours testé.", placeholder: "mamarque\nmonproduit" }),
  list("typo_techniques", "typosquat", "Ressemblances cherchées", TECHNIQUES.map(([id]) => id), (v) => TECHNIQUES.some(([id]) => id === v), { ...P, choices: TECHNIQUES }),
  int("typo_max", "typosquat", "Variantes testées au maximum, par nom", 3000, 50, 20000, P),
  int("typo_parallel", "typosquat", "Requêtes DNS en parallèle", 80, 1, 500, P),
  int("typo_delay", "typosquat", "Pause entre deux requêtes DNS (millisecondes)", 0, 0, 60000, { ...P, help: "Appliquée à chacune des requêtes en parallèle." }),
  int("typo_rdap_delay", "typosquat", "Pause entre deux recherches de date (millisecondes)", 0, 0, 60000, P),
  int("typo_rdap_max", "typosquat", "Domaines dont la date de création est cherchée", 60, 0, 1000, { ...P, help: "Sans date de création, un sosie ne peut pas être signalé comme récent." }),
  int("typo_fresh_days", "typosquat", "Domaine récent : moins de (jours)", 90, 1, 730, P),
  list("typo_words", "typosquat", "Mots associés à votre nom", ["login", "secure", "account", "compte", "connexion", "support", "mail", "webmail", "paiement", "payment", "facture", "billing", "client", "service", "verify", "verification", "update", "confirm", "auth", "portail", "app"], (v) => /^[a-z0-9]{1,30}$/i.test(v), { ...P, sep: /[\n,]/, help: "Quintus teste « exemple-login », « login-exemple », etc." }),
  list("typo_ignore", "typosquat", "Domaines qui sont à vous", [], (v) => HOST_OR_CIDR.test(v), { ...P, help: "Jamais signalés comme sosies.", placeholder: "exemple.com" }),

  ...ALL_MODULES.map((m, i) => int(`every_${m}`, "rhythm", MODULE_NAMES[m], 0, 0, 8760, { ...P, unit: "heures", help: i ? undefined : "Temps entre deux passages automatiques, module par module. 0 : à chaque scan automatique de l'actif. 24, 48, 168… : à l'heure de la surveillance. Les autres valeurs, comme 6, comptent depuis le dernier passage, jour et nuit." })),

  int("score_critical", "score", "Vulnérabilité critique", 40, 0, 100, { unit: "points" }),
  int("score_high", "score", "Vulnérabilité élevée", 22, 0, 100, { unit: "points" }),
  int("score_medium", "score", "Vulnérabilité moyenne", 10, 0, 100, { unit: "points" }),
  int("score_low", "score", "Vulnérabilité faible", 4, 0, 100, { unit: "points" }),
  int("score_info", "score", "Simple information", 1, 0, 100, { unit: "points" }),
  int("score_kev", "score", "Faille déjà exploitée (comptée deux fois au plus)", 20, 0, 100, { unit: "points" }),
  int("score_exploits_max", "score", "Exploits publics, au plus", 30, 0, 100, { unit: "points" }),
  int("score_reputation", "score", "Présence sur abuse.ch", 25, 0, 100, { unit: "points" }),
  int("score_cert_expired", "score", "Certificat expiré", 20, 0, 100, { unit: "points" }),
  int("score_cert_soon", "score", "Certificat bientôt expiré", 8, 0, 100, { unit: "points" }),
  int("cert_warn_days", "score", "Certificat à renouveler : moins de (jours)", 21, 1, 365),
  int("score_tls_old", "score", "Version TLS obsolète", 8, 0, 100, { unit: "points" }),
  int("score_headers", "score", "En-têtes de sécurité absents", 5, 0, 100, { unit: "points" }),
  int("headers_min", "score", "En-têtes absents à partir de", 4, 1, 6),
  int("score_mail", "score", "SPF ou DMARC absent", 4, 0, 100, { unit: "points" }),
  int("score_typosquat", "score", "Domaine sosie récent", 5, 0, 100, { unit: "points" }),
  int("many_ports", "score", "Trop de ports : plus de", 15, 1, 65535),
  int("score_many_ports", "score", "Trop de ports ouverts", 6, 0, 100, { unit: "points" }),
  list("risky_ports", "score", "Ports à risque", ["21=12 FTP exposé", "23=12 Telnet exposé", "139=12 NetBIOS exposé", "445=12 SMB exposé", "1433=12 MSSQL exposé", "2375=12 Docker API exposée", "3306=12 MySQL exposé", "3389=12 RDP exposé", "5432=12 PostgreSQL exposé", "5900=12 VNC exposé", "6379=12 Redis exposé", "9200=12 Elasticsearch exposé", "27017=12 MongoDB exposé"],
    (v) => { const m = /^(\d{1,5})=(\d{1,3}) \S.{0,80}$/.exec(v); return !!m && +m[1] >= 1 && +m[1] <= 65535 && +m[2] <= 100; }, { help: "Un par ligne : port=points nom", placeholder: "8291=15 MikroTik exposé" }),
  int("level_medium", "score", "Risque moyen à partir de", 20, 1, 100),
  int("level_high", "score", "Risque élevé à partir de", 45, 1, 100),
  int("level_critical", "score", "Risque critique à partir de", 70, 1, 100),

  bool("monitor_enabled", "monitor", "Scanner les actifs automatiquement", env.MONITOR_ENABLED),
  text("monitor_time", "monitor", "Heure", `${String(env.MONITOR_HOUR).padStart(2, "0")}:${String(env.MONITOR_MINUTE).padStart(2, "0")}`, { input: "time", check: (v) => HOUR.test(v) }),
  text("timezone", "monitor", "Fuseau horaire", process.env.TZ || "Europe/Paris", { check: zoneOk, help: "Exemple : Europe/Paris, America/Montreal" }),
  choice("monitor_frequency", "monitor", "Fréquence", "daily", [["daily", "Chaque jour"], ["weekly", "Chaque semaine"], ["monthly", "Chaque mois, le 1er"]], { help: "Chaque actif peut avoir la sienne." }),
  choice("monitor_weekday", "monitor", "Jour des scans hebdomadaires", "1", WEEK),
  text("window_from", "monitor", "Ne pas démarrer avant", "", { input: "time", optional: true, check: (v) => HOUR.test(v), help: "Plage permise pour les scans automatiques. 22:00 et 06:00 : la nuit seulement. Un scan en attente part à l'ouverture. Un scan déjà parti va au bout, sauf durée maximale. Vide : aucune limite." }),
  text("window_to", "monitor", "Ne plus démarrer après", "", { input: "time", optional: true, check: (v) => HOUR.test(v) }),
  list("window_days", "monitor", "Jours permis", WEEK.map(([d]) => d), (v) => WEEK.some(([d]) => d === v), { choices: WEEK, help: "Jour où le scan démarre." }),
  text("default_profile", "monitor", "Profil des actifs sans profil", "surveillance", { input: "profile", check: (v) => /^[a-z0-9-]{1,40}$/.test(v) }),

  choice("alert_severity", "alerts", "Prévenir à partir de", "medium", [["critical", "Critique"], ["high", "Élevée"], ["medium", "Moyenne"], ["low", "Faible"], ["info", "Tout"]]),
  bool("alert_errors", "alerts", "Prévenir aussi quand un scan automatique échoue", true),
  choice("webhook_format", "alerts", "Messagerie", "slack", [["slack", "Slack ou Mattermost"], ["discord", "Discord"], ["teams", "Microsoft Teams"], ["json", "Autre (JSON)"]]),
  secret("webhook_url", "alerts", "Adresse du webhook", "", { check: isHttp, help: "Vide : aucun message envoyé." }),
  list("mail_to", "alerts", "Destinataires des e-mails", [], (v) => MAIL.test(v), { sep: /[\n,]/, help: "Vide : aucun e-mail envoyé." }),
  text("smtp_host", "alerts", "Serveur SMTP", "", { check: (v) => HOST_OR_CIDR.test(v), optional: true, placeholder: "smtp.exemple.fr" }),
  int("smtp_port", "alerts", "Port SMTP", 587, 1, 65535),
  text("smtp_user", "alerts", "Compte SMTP", "", { optional: true }),
  secret("smtp_password", "alerts", "Mot de passe SMTP", ""),
  text("mail_from", "alerts", "Expéditeur", "", { check: (v) => MAIL.test(v), optional: true, placeholder: "quintus@exemple.fr" }),

  text("louloute_url", "louloute", "Adresse de Louloute", env.LOULOUTE_URL, { check: isHttp, optional: true, placeholder: "https://louloute.exemple.fr", help: "Vide : rien n'est envoyé." }),
  secret("louloute_key", "louloute", "Clé de liaison", env.LOULOUTE_KEY, { check: (v) => v.length >= LINK_KEY_MIN, help: `La même des deux côtés, ${LINK_KEY_MIN} caractères au moins. Elle permet aussi à Louloute de demander un scan d'un actif déjà suivi.` }),
  list("louloute_send", "louloute", "Envoyer après chaque scan", LINK_CONTENT.map(([d]) => d), (v) => LINK_CONTENT.some(([d]) => d === v), { choices: LINK_CONTENT }),
  choice("louloute_severity", "louloute", "Constats envoyés à partir de", "high", [["critical", "Critique"], ["high", "Élevée"], ["medium", "Moyenne"], ["low", "Faible"]]),

  secret("key_nvd", "keys", "NVD", env.NVD_API_KEY, { help: "Failles connues. Marche sans clé, plus lentement.", link: "https://nvd.nist.gov/developers/request-an-api-key" }),
  secret("key_abusech", "keys", "abuse.ch", env.ABUSECH_API_KEY, { help: "Listes de menaces URLhaus et ThreatFox. Clé gratuite.", link: "https://auth.abuse.ch/" }),
  secret("key_shodan", "keys", "Shodan", env.SHODAN_API_KEY, { help: "Pour le module Shodan complet.", link: "https://account.shodan.io/" }),
  secret("key_censys_id", "keys", "Censys, identifiant", env.CENSYS_API_ID, { link: "https://search.censys.io/account/api" }),
  secret("key_censys_secret", "keys", "Censys, secret", env.CENSYS_API_SECRET),
];
// Module qui se sert du réglage, pour le régler actif par actif.
const PREFIX = { nmap: "ports", dir: "dirbust", screenshots: "screenshots", sub: "subdomains", nuclei: "vulns", nikto: "vulns", typo: "typosquat", web: "web", tls: "tls" };
for (const o of OPTIONS) if (o.profile) o.module = o.key.startsWith("every_") ? o.key.slice(6) : PREFIX[o.key.split("_")[0]];
const BY_KEY = new Map(OPTIONS.map((o) => [o.key, o]));

// Valeur saisie → valeur typée. Lève une erreur lisible si elle est refusée.
export function parseOption(key, raw) {
  const o = BY_KEY.get(key);
  if (!o) throw new Error("Réglage inconnu");
  if (o.type === "bool") {
    if (![true, false, "true", "false"].includes(raw)) throw new Error("Oui ou non attendu");
    return String(raw) === "true";
  }
  if (o.type === "int") {
    const n = typeof raw === "string" && !raw.trim() ? NaN : Number(raw);
    if (!Number.isInteger(n) || n < o.min || n > o.max) throw new Error(`Nombre entier entre ${o.min} et ${o.max}`);
    return n;
  }
  if (o.type === "list") {
    const items = (Array.isArray(raw) ? raw : String(raw ?? "").split(o.sep || /\n/)).map((x) => String(x).trim()).filter(Boolean);
    if (items.length > 5000) throw new Error("5 000 lignes au maximum");
    const bad = items.find((x) => !o.check(x));
    if (bad) throw new Error(`« ${bad.slice(0, 60)} » n'est pas accepté`);
    return [...new Set(items)];
  }
  const v = String(raw ?? "").trim();
  if (/[\x00-\x1f\x7f]/.test(v) || v.length > 500) throw new Error("Texte trop long ou caractère interdit");
  if (o.type === "choice") { if (!o.choices.some(([id]) => id === v)) throw new Error("Choix inconnu"); return v; }
  if (!v && (o.optional || o.type === "secret")) return v;
  if (!v) throw new Error("Valeur requise");
  if (o.check && !o.check(v)) throw new Error("Format refusé");
  return v;
}
export const serializeOption = (v) => (Array.isArray(v) ? v.join("\n") : String(v));

// Lignes de la base → valeurs. Une valeur devenue invalide revient au défaut sans bloquer l'application.
export function resolveOptions(rows) {
  return Object.fromEntries(OPTIONS.map((o) => {
    if (rows[o.key] == null) return [o.key, o.default];
    try { return [o.key, parseOption(o.key, rows[o.key])]; }
    catch (e) { console.warn(`[réglages] ${o.key} : ${e.message}, valeur par défaut utilisée`); return [o.key, o.default]; }
  }));
}

// { clé: valeur | null } → valeurs validées ; null rétablit le défaut.
export function parseChanges(values, { profileOnly = false } = {}) {
  const out = {}, errors = {};
  for (const [key, raw] of Object.entries(values || {})) {
    try {
      if (profileOnly && !BY_KEY.get(key)?.profile) throw new Error("Réglage non modifiable dans un profil");
      if (raw === null && !OPTIONS.some((o) => o.key === key)) throw new Error("Réglage inconnu");
      out[key] = raw === null ? null : parseOption(key, raw);
    } catch (e) { errors[key] = e.message; }
  }
  return { values: out, errors };
}

// ── Niveaux : des valeurs toutes prêtes, module par module. « Sur mesure » dès qu'une valeur s'en écarte. ──
const levels = (keys, ...rows) => ["Léger", "Normal", "Poussé", "Maximum"].map((name, i) => ({ name, values: Object.fromEntries(keys.map((k, j) => [k, rows[i][j]])) }));
const EXT = [".php", ".bak", ".old", ".txt", ".zip", ".conf"], EXT_MORE = [...EXT, ".sql", ".log", ".json", ".xml", ".env", ".tar.gz"];
export const LEVELS = {
  ports: levels(["nmap_ports", "nmap_top_ports", "nmap_versions", "nmap_timeout"], ["top", 100, false, 10], ["top", 1000, true, 25], ["top", 10000, true, 90], ["full", 1000, true, 480]),
  dirbust: levels(["dir_limit", "dir_extensions", "dir_timeout"], [1000, [], 5], [0, EXT, 15], [0, EXT_MORE, 60], [0, [...EXT_MORE, ".asp", ".aspx", ".jsp", ".html", ".inc", ".swp", ".rar", ".7z"], 480]),
  subdomains: levels(["sub_brute", "sub_brute_limit"], [false, 25000], [true, 25000], [true, 100000], [true, 200000]),
  vulns: levels(["nuclei_severities", "nuclei_timeout", "nikto", "nikto_timeout"], [["critical", "high"], 10, false, 5], [SEVERITIES, 10, true, 5], [SEVERITIES, 60, true, 30], [SEVERITIES, 480, true, 120]),
  typosquat: levels(["typo_tlds", "typo_max", "typo_rdap_max"], ["common", 500, 20], ["all", 3000, 60], ["all", 8000, 200], ["all", 20000, 1000]),
};

// ── Profils : une liste de modules et, au besoin, d'autres valeurs que les réglages généraux ──
export const DEFAULT_PROFILES = [
  { id: "discret", name: "Discret", description: "Lit des sources publiques. Aucun scan de la cible.", modules: ["whois", "dns", "crtsh", "subdomains", "typosquat", "reputation"], overrides: { sub_brute: false } },
  { id: "standard", name: "Standard", description: "Ports courants, sites web et certificats. Quelques minutes.", modules: ["whois", "dns", "ports", "tls", "web", "crtsh", "exploits", "reputation"], overrides: {} },
  { id: "approfondi", name: "Approfondi", description: "Tous les ports, répertoires, captures et vulnérabilités. Peut durer plus d'une heure.", modules: ALL_MODULES.filter((m) => !["shodan", "censys"].includes(m)), overrides: { nmap_ports: "full", nmap_timeout: 480 } },
  { id: "lent", name: "Lent", description: "Ports, web et vulnérabilités au ralenti, un module à la fois. Pour un site fragile. Dure des heures.", modules: ["whois", "dns", "ports", "tls", "web", "dirbust", "vulns", "exploits", "reputation"], overrides: {
    one_by_one: true, module_pause: 30, nmap_timing: "2", nmap_max_rate: 5, nmap_timeout: 480, web_delay: 2000, tls_delay: 2000, dir_threads: 1, dir_delay: 1000, dir_limit: 5000, dir_extensions: [], dir_timeout: 480,
    nuclei_rate: 1, nuclei_concurrency: 1, nuclei_timeout: 1440, nikto_delay: 1, nikto_timeout: 480 } },
  { id: "surveillance", name: "Surveillance", description: "Scan automatique des actifs suivis.", modules: env.MONITOR_MODULES.filter((m) => ALL_MODULES.includes(m)), overrides: {} },
];

export function parseProfiles(input) {
  if (!Array.isArray(input) || !input.length || input.length > 30) throw new Error("Entre 1 et 30 profils");
  const ids = new Set();
  return input.map((p) => {
    const name = String(p?.name || "").trim().slice(0, 60);
    const id = String(p?.id || "");
    if (!name) throw new Error("Chaque profil a besoin d'un nom");
    if (!/^[a-z0-9-]{1,40}$/.test(id) || ids.has(id)) throw new Error(`Identifiant de profil refusé : ${name}`);
    ids.add(id);
    const modules = ALL_MODULES.filter((m) => p.modules?.includes?.(m));
    if (!modules.length) throw new Error(`${name} : choisissez au moins un module`);
    const { values, errors } = parseChanges(p.overrides, { profileOnly: true });
    const [bad] = Object.entries(errors);
    if (bad) throw new Error(`${name}, ${BY_KEY.get(bad[0])?.label || bad[0]} : ${bad[1]}`);
    return { id, name, description: String(p.description || "").trim().slice(0, 200), modules, overrides: Object.fromEntries(Object.entries(values).filter(([, v]) => v !== null)) };
  });
}

// Réglages d'un actif : { modules: [] | null, overrides: {} }. null ou liste vide = modules du profil.
export function parseAssetSettings({ modules, overrides }) {
  const { values, errors } = parseChanges(overrides, { profileOnly: true });
  const [bad] = Object.entries(errors);
  if (bad) throw new Error(`${BY_KEY.get(bad[0])?.label || bad[0]} : ${bad[1]}`);
  return { modules: ALL_MODULES.filter((m) => modules?.includes?.(m)).join(","), overrides: Object.fromEntries(Object.entries(values).filter(([, v]) => v !== null)) };
}

// Ce qui s'applique à un scan : réglages généraux, puis profil, puis actif. Les valeurs de l'actif priment
// aussi quand un profil est choisi à la main : un débit réduit pour un site fragile reste réduit.
export function effective({ options, profiles }, asset, profileId) {
  const find = (id) => id && profiles.find((p) => p.id === id);
  const profile = find(profileId) || find(asset?.profile) || find(options.default_profile) || profiles[0];
  const own = Object.fromEntries(Object.entries(parseChanges(asset?.overrides, { profileOnly: true }).values).filter(([, v]) => v !== null));
  const modules = !profileId && asset?.modules ? asset.modules.split(",").filter((m) => ALL_MODULES.includes(m)) : profile.modules;
  return { ...options, ...profile.overrides, ...own, profile, modules };
}
