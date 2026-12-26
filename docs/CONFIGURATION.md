# Configuration

Quintus se règle depuis l'interface, dans *Administration → Réglages*. Le fichier `.env` ne sert qu'au démarrage (secrets, base, port) et à l'annuaire LDAP.

## Variables essentielles

| Variable | Rôle |
|---|---|
| `JWT_SECRET` | Secret de signature des sessions. Générer : `openssl rand -base64 48` |
| `POSTGRES_PASSWORD` | Mot de passe de la base (lettres/chiffres) |
| `SEED_ADMIN_EMAIL` / `SEED_ADMIN_PASSWORD` | Compte administrateur local initial |
| `ORG_NAME` | Nom affiché dans l'interface |
| `PORT` | Port d'écoute (8000 par défaut) |
| `TZ` | Fuseau horaire (heure du scan quotidien) |

## Réglages dans l'interface

| Groupe | Ce qu'on y change |
|---|---|
| Général | nom affiché, signature des requêtes, scans en parallèle, durée de conservation |
| Périmètre | cibles autorisées, exclusions |
| Ports | ports testés, méthode, vitesse, durée maximale |
| Web | ports web et TLS, mots et extensions cherchés, débit, captures |
| Sous-domaines | liste de noms, noms ajoutés, suivi automatique de ce qui est trouvé |
| Vulnérabilités | autorisation, gravités et étiquettes nuclei, débit, nikto, failles déjà exploitées (KEV) et seuil EPSS |
| Domaines sosies | extensions, autres noms à protéger, ressemblances cherchées, mots associés, domaines qui vous appartiennent |
| Délais par module | temps entre deux passages automatiques de chaque module |
| Score de risque | points de chaque constat, ports à risque, seuils des niveaux |
| Surveillance | heure, fuseau, fréquence, profil par défaut |
| Alertes | gravité minimale, Slack, Mattermost, Discord, Teams, JSON, e-mail |
| Clés API | NVD, abuse.ch, Shodan, Censys |

Un changement s'applique au scan suivant, sans redémarrage. Changer les points ou les seuils recalcule tout de suite le score des actifs. « Exporter » produit un fichier JSON avec les réglages modifiés et les profils, sans les clés ni les mots de passe.

Les réglages sont décrits dans `backend/src/options.js`. Une ligne ajoutée à cette liste apparaît à l'écran avec son contrôle de saisie.

Les clés et mots de passe saisis à l'écran sont enregistrés en clair dans la base et ne sont jamais renvoyés au navigateur. Protégez les sauvegardes de la base.

### Profils de scan

Un profil choisit les modules à lancer et peut remplacer certains réglages généraux. Cinq sont fournis : Discret, Lent, Standard, Approfondi et Surveillance. *Administration → Profils* permet d'en créer. Chaque actif peut avoir son profil et sa fréquence.

L'autorisation de chercher des vulnérabilités reste un réglage général : un profil ne peut pas la lever.

### Ralentir un scan

Ces réglages existent en général, par profil et par actif :

- un seul module à la fois, avec une pause entre deux modules ;
- pause entre deux scans d'une même file ;
- durée maximale du scan entier : au bout du temps, Quintus garde ce qui est trouvé ;
- pause entre requêtes et délai d'attente pour le web, TLS, les captures, les sous-domaines et les domaines sosies ;
- débit de nuclei, pauses de nmap, ffuf et nikto, dans les réglages de chaque module.

La plage horaire (heures et jours autorisés) est un réglage général. Elle vaut pour les scans automatiques : un scan lancé à la main part tout de suite. « Arrêter ce scan » coupe les outils en cours et garde les modules déjà terminés.

### Régler un actif à la carte

La fiche d'un actif a une rubrique *Modules, niveaux et délais*, réservée aux administrateurs. Pour chaque module, on y choisit :

- s'il est actif ;
- son niveau (Léger, Normal, Poussé, Maximum) pour les ports, les répertoires, les sous-domaines, les vulnérabilités et les domaines sosies ;
- le délai entre deux passages, en heures, en jours ou en semaines (de 1 heure à 1 an) ;
- chacun de ses réglages, sous « Détails » : débit et pauses de nuclei, noms à protéger du typosquatting, liste de ports.

Une valeur non modifiée suit le profil de l'actif, puis les réglages généraux. Les valeurs de l'actif priment aussi sur un profil choisi à la main au lancement d'un scan.

Un délai vide (0 dans les réglages généraux) suit la fréquence de l'actif. Un délai en jours ronds passe à l'heure de la surveillance. Un délai en heures, comme 6, compte depuis le dernier passage, de jour comme de nuit. Un seul scan tourne à la fois par actif : un module dont l'heure arrive pendant un scan part juste après. Les délais ne jouent que si la surveillance automatique est activée.

Pendant les scans automatiques, le typosquatting n'est pas refait pour un sous-domaine dont le domaine principal est déjà surveillé avec ce module.

Le niveau Maximum fait durer nuclei jusqu'à 8 heures et teste les 65 535 ports. Il garde l'exclusion des tests de déni de service.

### Valeurs de départ dans `.env`

Ces variables fixent la valeur d'origine d'un réglage. Une valeur enregistrée à l'écran passe devant.

| Variable | Réglage |
|---|---|
| `ORG_NAME` | nom affiché |
| `QUINTUS_SCOPE` | périmètre, séparé par des virgules |
| `QUINTUS_NMAP_PORTS` (`top`, `full`), `QUINTUS_NMAP_SCAN_TYPE` (`connect`, `syn`) | ports et méthode |
| `QUINTUS_ENABLE_VULNS` | recherche de vulnérabilités |
| `QUINTUS_MONITOR_ENABLED`, `QUINTUS_MONITOR_HOUR`, `QUINTUS_MONITOR_MINUTE`, `TZ` | surveillance |
| `QUINTUS_MONITOR_MODULES` | modules du profil Surveillance |
| `QUINTUS_TYPOSQUAT_TLDS` (`all`, `common`) | extensions des domaines sosies |
| `NVD_API_KEY`, `ABUSECH_API_KEY`, `SHODAN_API_KEY`, `CENSYS_API_ID`, `CENSYS_API_SECRET` | clés API |

La méthode `syn` demande la capacité `NET_RAW` sur le conteneur.

### Alertes

Après chaque série de scans automatiques, Quintus envoie un seul message qui regroupe les changements à partir de la gravité choisie. Un webhook situé sur votre réseau interne est refusé, sauf avec `ALLOW_PRIVATE_URLS=true` dans `.env`. Les échecs d'envoi sont dans *Administration → Journal*.

### Louloute

Dans *Administration → Réglages → Louloute*, donnez l'adresse de Louloute et une clé de 20 caractères au moins (`openssl rand -hex 24`). Saisissez la même clé dans Louloute. Après chaque scan, Quintus envoie :

- les constats à partir de la gravité choisie, qui deviennent des alertes. Une alerte se clôt quand Quintus ne voit plus le problème, ou quand vous l'ignorez ici ;
- les domaines sosies, qui deviennent des IOC ;
- les logiciels reconnus par nmap, qui entrent dans le parc de Louloute.

« Envoyer » transmet tout de suite l'état de tous les actifs. En retour, Louloute peut lire les constats d'un actif et demander un scan, seulement pour un actif déjà suivi ici. Les échecs d'envoi sont dans le journal. `LOULOUTE_URL` et `LOULOUTE_KEY` donnent les valeurs de départ dans `.env`.

### Assistant IA

La clé se règle dans *Administration → IA* (Anthropic, ou un service compatible OpenAI). L'assistant est désactivé par défaut. Une question lui envoie le contenu du rapport affiché.

## Wordlists (dirbusting & sous-domaines)

Les wordlists moyennes sont **embarquées dans l'image**, fusionnant :
- **anglais** : SecLists `raft-medium-directories` / `raft-medium-files` (répertoires) et
  `subdomains-top1million-20000` (sous-domaines) ;
- **français** : une liste composée par Quintus (chemins et sous-domaines FR courants :
  `connexion`, `administration`, `facturation`, `telechargement`, `intranet`…).

Fichiers résultants : `/opt/wordlists/dir-fr-en.txt` et `/opt/wordlists/sub-fr-en.txt`.
Pour ajouter quelques mots, utilisez les réglages. Pour remplacer les listes, montez un volume et pointez `QUINTUS_WORDLIST_DIR` /
`QUINTUS_WORDLIST_SUB` vers vos fichiers.

## Active Directory (LDAPS) : optionnel

Laissez `LDAP_ENABLED=false` pour n'utiliser que des comptes locaux.

Lorsque `LDAP_ENABLED=true` :
- l'authentification se fait par bind service → recherche → bind utilisateur ;
- le **rôle est déduit des groupes** AD via `LDAP_GROUP_ROLE_MAP` (JSON
  `{"GG-SecOps":"admin","GG-Analystes":"analyst"}`), sinon `LDAP_DEFAULT_ROLE` ;
- la **création de comptes locaux est désactivée** (les utilisateurs sont provisionnés à
  la première connexion) ; le compte admin local initial reste un **accès de secours**.

| Variable | Exemple |
|---|---|
| `LDAP_URL` | `ldaps://dc01.corp.exemple.com:636` |
| `LDAP_BASE_DN` | `DC=corp,DC=exemple,DC=com` |
| `LDAP_BIND_DN` | `svc-quintus@corp.exemple.com` |
| `LDAP_BIND_PASSWORD` | (secret) |
| `LDAP_USER_FILTER` | `(\|(sAMAccountName={username})(userPrincipalName={username})(mail={username}))` |
| `LDAP_GROUP_ROLE_MAP` | `{"GG-SecOps":"admin","GG-Analystes":"analyst"}` |
| `LDAP_TLS_REJECT_UNAUTHORIZED` | `true` (mettre `false` seulement pour une AC interne non fiable) |

## Données persistées

Le volume `quintus_data` (monté sur `/data`) conserve les **captures d'écran** et les
**templates nuclei**. Il est servi en lecture seule sous `/screenshots` dans l'interface.

## Typosquatting (domaines sosies)

Le module `typosquat` génère des variantes du domaine puis vérifie lesquelles sont
**réellement enregistrées** (résolution DNS) et récupère leur **date d'enregistrement via
RDAP** (protocole standard, **sans clé**) pour signaler les domaines **récents** (moins de 90 jours par défaut).

Techniques : omission, répétition, inversion, fautes clavier, insertion, **homoglyphes
ASCII** (l/i/1, o/0, s/5/z, b/8/6, g/9/q, t/7…), **homoglyphes IDN** (caractères Unicode
sosies (cyrillique/grec) convertis en punycode `xn--`, ex. « еxemple.fr »), voyelles,
tiret, bitsquatting, ajout de lettre, **TLD alternatifs** et combosquatting phishing.

- Aucune configuration requise ; nécessite un accès sortant DNS + HTTPS (RDAP via
  `rdap.org`, qui redirige vers le bon serveur, y compris l'AFNIC pour les `.fr`).
- Activez-le en cochant *Typosquatting* dans *Analyser*. Il est **inclus par défaut dans
  la surveillance quotidienne** : tout nouveau sosie déclenche une alerte (mise en avant
  dans le récap).
- **Tous les TLD** sont testés : ~500 embarqués dans l'image, complétés par la **liste
  IANA complète** téléchargée au build (`/opt/tlds.txt`). Réglable dans
  *Réglages → Domaines sosies*.
- Un scan teste ~800 variantes (jusqu'à ~1800 avec la liste IANA complète) ; les requêtes
  DNS/RDAP sont limitées en débit. Choisissez « Les plus courantes » pour accélérer.
