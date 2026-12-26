# Sécurité & usage responsable

Quintus effectue de la reconnaissance **active** (nmap, sondes HTTP, nuclei).
Ne l'utilisez que sur des actifs que vous **possédez** ou êtes **explicitement
autorisé** à tester.

## Garde-fous intégrés
- **Authentification obligatoire** : toute l'API (hors `/api/health`, `/api/config`
  et la page de login) exige un **JWT** valide. Comptes locaux (bcrypt) et/ou
  Active Directory (LDAPS).
- **Rôles (RBAC)** : `analyst` ne peut que lancer des analyses ; réglages,
  utilisateurs et IA sont réservés au rôle `admin`. Le rôle est revalidé en base à
  chaque requête (révocation immédiate d'un compte suspendu/rétrogradé).
- **Confirmation d'autorisation** : l'API refuse toute analyse sans `authorized: true`.
- **Liste blanche de portée** : configurable dans l'interface ; une cible hors
  portée renvoie `403` (CIDR IPv4, IP exacte, domaine et sous-domaines). Une portée vide
  n'interdit aucune cible.
- **Vulnérabilités en opt-in** : le module nuclei est désactivé par défaut.
- **IA en opt-in** : aucun appel externe tant qu'un admin ne l'a pas activée et
  configurée. La clé API reste côté serveur et n'est jamais réaffichée.
- **Anti-bruteforce** : limitation du débit sur `/api/auth/login`.
- **En-têtes** : Helmet (CSP restrictive, autorise uniquement les scripts inline de
  la page et les fichiers servis par Quintus).

## Conteneur rootless
- Le back-end s'exécute sous l'utilisateur **non-root** `node` : Node **et** les
  outils (nmap, nuclei, whois, dig) tournent sans privilège.
- Le scan `connect` (-sT) fonctionne rootless (défaut). Le scan `syn` (-sS) /
  détection d'OS exige `NET_RAW` : à n'accorder qu'au besoin via `cap_add`.
- Pour un durcissement supplémentaire, exécutez aussi le démon Docker en mode rootless.

## Exposition
- N'exposez pas le port `8000` directement sur Internet sans protection. Préférez un
  reverse proxy TLS (Caddy fourni) et restreignez l'accès (filtrage IP, VPN), ou un
  tunnel SSH pour un usage personnel.
- Définissez un `JWT_SECRET` fort et stable, et un mot de passe admin solide, avant
  toute mise en ligne. En production, `JWT_SECRET` par défaut fait échouer le démarrage.

## Secrets
- `.env` (mots de passe base/admin, `JWT_SECRET`, bind LDAP) ne doit **jamais** être
  committé. `install.sh` génère des secrets aléatoires et les protège (`chmod 600`).
- La clé API du module IA vit en base (table `Setting`) : protégez le volume
  PostgreSQL comme une donnée sensible.

## Données collectées
Quintus n'envoie aucune donnée à des tiers, **sauf** si vous activez l'assistant IA
(le rapport est alors transmis au fournisseur que vous configurez) ou lors des
analyses (trafic vers les cibles autorisées et, au 1er lancement de nuclei,
téléchargement des templates depuis ProjectDiscovery).

## Reconnaissance active & autorisation

Quintus réalise des scans intrusifs (ports, fuzzing ffuf, nuclei/nikto). Deux garde-fous
applicatifs :
- **Case d'autorisation** obligatoire avant tout scan manuel ;
- **Portée** (domaines / IP / CIDR) : toute cible hors périmètre est refusée (HTTP 403),
  y compris pour les scans planifiés et les re-scans d'actifs.

Ces contrôles ne remplacent pas une autorisation écrite du propriétaire des systèmes.

## Comptes

- Le compte administrateur local initial (`SEED_ADMIN_*`) sert d'accès garanti / de secours.
- Avec LDAP activé, la **création de comptes locaux est bloquée** côté API et masquée dans
  l'interface ; les rôles proviennent des groupes AD.
- Rôles : `admin` (réglages, utilisateurs, IA, intégrations, audit, suppression d'actifs)
  et `analyst` (analyse, actifs, surveillance, dorking).

## Enrichissement & vie privée

Les modules d'enrichissement (crt.sh, NVD, abuse.ch, Shodan, Censys) envoient la **cible**
(domaine/IP) aux services correspondants. Ils sont désactivables par sélection de modules ;
les intégrations à clé ne s'activent que si la clé est fournie.

## Assistant IA

Désactivé par défaut, activable/désactivable par un administrateur. Lorsqu'il est actif, le
**rapport** est transmis au fournisseur configuré (Anthropic ou compatible OpenAI). La clé
est stockée côté serveur et n'est jamais renvoyée à l'interface. Pour une confidentialité
totale, pointez un modèle local (Ollama/vLLM) via l'URL compatible OpenAI.
