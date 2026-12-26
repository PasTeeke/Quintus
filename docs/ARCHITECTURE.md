# Architecture

## Vue d'ensemble
Quintus utilise **Express + Prisma + PostgreSQL**, JWT,
LDAPS, conteneur rootless. La différence fonctionnelle tient au domaine métier
(reconnaissance / surface d'attaque) : un module d'orchestration lance des outils
externes et des sondes natives, puis assemble un rapport.

```
Navigateur (SPA statique, Cytoscape)
        │  REST/JSON + JWT (Bearer)
        ▼
Express (Helmet, CORS, rate-limit login)
   ├── /api/auth        login local (bcrypt) / LDAPS (ldapts) → JWT
   ├── /api/users       CRUD comptes (admin)
   ├── /api/settings    réglages et profils (admin)
   ├── /api/profiles    profils de scan (lecture)
   ├── /api/findings    constats de tous les actifs, ignorer ou suivre un constat
   ├── /api/ai          configuration IA (admin) + test
   ├── /api/scan        lancement d'une analyse en arrière-plan ; suivi par /api/scans/:id
   └── /api/ai/assist   analyse IA d'un rapport (authentifié)
        │
        ▼
Orchestrateur (src/recon/orchestrator.js)
   contrôle de portée → résolution → phase 1 (whois/dns/ports)
   → dérivation des ports web/TLS → phase 2 (web/tls) → nuclei (opt-in)
        │
        ├── Sous-processus : nmap, nuclei, whois
        └── Modules natifs Node : dns, tls, http/https
        │
        ▼
PostgreSQL via Prisma  (voir prisma/schema.prisma)
```

## Composants
- **src/index.js** : application Express, CSP (autorise les fichiers locaux + scripts
  inline de la page), montage des routes, `/api/health`, `/api/config`, arrêt propre.
- **src/auth/** : `jwt.js` (signature/vérification), `middleware.js` (revalidation
  du compte en base à chaque requête + `requireRole`), `ldap.js` (bind service →
  recherche → bind utilisateur → rôle via groupes), `routes.js` (login/me).
- **src/recon/scanners.js** : sondes : `resolve`, `whoisLookup`, `dnsRecords`,
  `portScan` (nmap `-oX` + `fast-xml-parser`), `tlsCert`, `webProbe` (empreintes),
  `vulnScan` (nuclei `-jsonl`). `ToolUnavailable` si un binaire manque.
- **src/recon/orchestrator.js** : `inScope` (CIDR IPv4 + suffixe de domaine + IP
  exacte), exécution par phases, montage du rapport (statuts ok/error/unavailable/disabled).
- **src/recon/ai.js** : assistant optionnel (Anthropic ou API OpenAI-compatible).
- **src/options.js** : liste des réglages (type, défaut, limites, texte d'aide), contrôle des valeurs et profils. L'écran Réglages est dessiné d'après cette liste.
- **src/settings.js** : lecture et enregistrement en base, `buildScanConfig()` (réglages, puis valeurs du profil, puis valeurs de l'actif).
- **prisma/** : `schema.prisma`, `seed.js` (admin initial).

## Persistance
Une base PostgreSQL dédiée. Le schéma est appliqué au démarrage par `prisma db push` (voir l'entrypoint).

## Front-end
`backend/public/index.html` : page unique sans étape de build. Authentification
(local/AD), carte construite à partir du JSON du
rapport (cible → IP → ports/services → technologies → certificat → vulnérabilités).

## Modules de reconnaissance (backend/src/recon)

- `orchestrator.js` : pilote les modules par phases (résolution → recon → web/TLS →
  dirbust/captures → vulnérabilités → enrichissement exploits/réputation), applique la
  **portée** et calcule le **score de risque**.
- `scanners.js` : sondes : natives (DNS, TLS, HTTP/fingerprint) et via outils externes
  (nmap, nuclei, nikto, ffuf, subfinder, gowitness, searchsploit) + API en ligne
  (crt.sh, NVD, abuse.ch, Shodan InternetDB/complet, Censys). Chaque outil absent lève
  `ToolUnavailable` → le module est marqué « indisponible » sans interrompre le scan.
- `dorks.js` : génération de Google dorks (liens seulement).
- `findings.js` : constats, conseils et score ; réunit les derniers rapports d'un actif, pour qu'un scan partiel n'efface rien.
- `followup.js` : état d'un constat (à faire, corrigé, revenu) d'après le dernier scan qui a pu le revérifier.
- `summary.js` / `diff.js` : synthèse et **détection de changements**
  entre deux scans (base du récap de surveillance).
- `ai.js` : assistant optionnel (opt-in), prompt système « expert ASM ».

## Persistance (backend/src/store) & services

- Modèles Prisma : `User`, `Setting`, `Asset`, `ScanRun` (rapport + synthèse JSON),
  `Change` (modifications détectées), `Ignored` (constats ignorés), `Followup` (suivi des constats), `AuditLog`.
- `services/scanner-service.js` : file d'attente, exécution et enregistrement d'un scan, comparaison avec l'état connu
  de l'actif, met à jour le risque et journalise.
- `services/threats.js` : listes CISA KEV et EPSS, gardées en base et renouvelées une fois par jour.
- `services/scheduler.js` : chaque minute, lance pour chaque actif les modules dont le délai est écoulé (`dueModules`), puis envoie les alertes.
- `services/notifier.js` : webhook et e-mail.

## Interface

SPA mono-fichier (`backend/public/index.html`, sans étape de build) : tableau de bord,
analyse, actifs + **carto récap** (carte Cytoscape agrégée), surveillance, dorking et
administration. Servie par Express ; les captures d'écran sont exposées sous `/screenshots`.
