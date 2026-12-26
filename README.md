# Quintus

Quintus liste ce que votre organisation expose sur Internet, le scanne et vous prévient quand quelque chose change : nouveau port, nouveau sous-domaine, certificat qui expire, faille connue, domaine qui imite le vôtre. C'est un outil de gestion de la surface d'attaque externe (EASM), à installer chez vous.

**N'analysez que des systèmes que vous avez l'autorisation de tester.** Quintus scanne des ports et peut envoyer des requêtes intrusives. La case d'autorisation et le périmètre limitent les erreurs. Ils ne remplacent pas un accord écrit.

![Carte de la surface : la cible, son adresse, ses ports, ses services et ses failles](docs/images/quintus-carte.jpg)

## Sommaire

- [Fonctions](#fonctions)
- [Cas d'usage](#cas-dusage)
- [Comment ça marche](#comment-ça-marche)
- [Installer](#installer)
- [Première connexion](#première-connexion)
- [Utiliser](#utiliser)
- [Visite guidée](#visite-guidée)
- [Ouvrir l'accès](#ouvrir-laccès)
- [Configurer](#configurer)
- [Comptes et droits](#comptes-et-droits)
- [Relier à Louloute](#relier-à-louloute)
- [Sauvegarder et restaurer](#sauvegarder-et-restaurer)
- [Mettre à jour](#mettre-à-jour)
- [Arrêter ou désinstaller](#arrêter-ou-désinstaller)
- [API](#api)
- [Dépannage](#dépannage)
- [Questions fréquentes](#questions-fréquentes)
- [Sécurité et limites](#sécurité-et-limites)
- [Commandes utiles](#commandes-utiles)
- [Contenu du dépôt](#contenu-du-dépôt)
- [Glossaire](#glossaire)
- [Documentation](#documentation)
- [Travailler sur le code](#travailler-sur-le-code)
- [Licence](#licence)

## Fonctions

| Module | Ce qu'il fait |
|---|---|
| WHOIS et DNS | Bureau d'enregistrement, dates, enregistrements DNS, SPF et DMARC |
| Ports | Ports ouverts et logiciels qui répondent (nmap) |
| TLS | Certificats, dates d'expiration |
| Web | Technologies, en-têtes de sécurité |
| crt.sh et sous-domaines | Noms trouvés dans les certificats publics, par subfinder et par une liste de mots |
| Répertoires | Pages et fichiers non liés (ffuf) |
| Captures | Image de chaque page web (gowitness) |
| Vulnérabilités | nuclei et nikto, coupés tant que vous ne les autorisez pas |
| Exploits | CVE et exploits connus pour les versions vues (NVD, ExploitDB) |
| Réputation | Shodan InternetDB, et avec une clé : abuse.ch, Shodan, Censys |
| Domaines sosies | Noms proches du vôtre qui sont enregistrés (typosquatting) |

Chaque actif reçoit un score de risque, avec son historique. Un rapport s'exporte en JSON, en CSV, ou en PDF par l'impression du navigateur.

## Cas d'usage

**Une petite entreprise qui veut savoir ce qu'elle expose.** Ajoutez votre domaine, gardez le profil Standard et la fréquence quotidienne. Regardez la page Constats une fois par semaine. Commencez par les étiquettes « Déjà exploitée ».

**Un hébergeur ou une équipe informatique.** Créez un actif par serveur avec des tags. Donnez un responsable à chaque constat. Le filtre « En retard » sert d'ordre du jour.

**Une marque souvent imitée.** Sur la fiche du domaine, montez le niveau du typosquatting. Ajoutez vos autres noms, et déclarez les domaines qui vous appartiennent déjà pour qu'ils ne soient plus signalés.

**Un site fragile ou en production.** Choisissez le profil Lent et une plage horaire de nuit. Prévenez l'exploitant avant le premier passage.

**Avant une mise en ligne.** Lancez une analyse Approfondi depuis *Analyser*, corrigez, puis recommencez.

## Comment ça marche

```mermaid
flowchart LR
  N[Navigateur] -->|port 8000| Q[quintus<br>interface, API, planificateur]
  Q --> B[(quintus-db<br>PostgreSQL)]
  Q --> O[nmap, nuclei, nikto,<br>ffuf, subfinder, gowitness]
  O --> C[Vos actifs]
  Q --> S[Sources publiques]
  Q -. facultatif .-> L[Louloute]
  Q -. facultatif .-> A[Slack, Teams, e-mail]
```

1. Le planificateur regarde quels actifs et quels modules sont à refaire. Un scan lancé à la main passe par la même file.
2. Les modules tournent, en même temps ou un par un selon les réglages.
3. Quintus rassemble les résultats dans un rapport, calcule le score et le compare au rapport précédent.
4. Les différences deviennent des changements, puis une alerte si leur gravité dépasse le seuil choisi.

| Conteneur | Rôle | Port | Données |
|---|---|---|---|
| `quintus` | Interface, API, outils de scan | 8000, sur la machine seulement | Volume `quintus_data` : captures et fichiers des outils |
| `quintus-db` | Base PostgreSQL 16 | aucun port publié | Volume `quintus_db_data` |

L'image contient tous les outils de scan. Elle se construit sur les processeurs x86-64 et ARM64.

### Ce que voit la cible

| Module | Contact avec la cible |
|---|---|
| WHOIS, crt.sh, réputation, Shodan, Censys, exploits | Aucun : seules des bases publiques sont lues |
| DNS, domaines sosies | Requêtes DNS |
| Sous-domaines | Sources publiques, puis des milliers de requêtes DNS si « Tester une liste de noms » est actif |
| Ports, TLS, web, captures | Connexions à vos serveurs, visibles dans leurs journaux |
| Répertoires (ffuf) | Des milliers de requêtes web |
| Vulnérabilités (nuclei, nikto) | Requêtes intrusives, coupées au départ |

### Adresses contactées sur Internet

Si votre pare-feu filtre les sorties, voici ce que Quintus appelle, en plus de vos actifs.

| Adresse | Pourquoi | Ce qui part |
|---|---|---|
| Serveurs WHOIS, `rdap.org`, `data.iana.org` | Propriété et dates des domaines | Le domaine |
| `crt.sh` | Certificats publics | Le domaine |
| Sources de subfinder | Sous-domaines | Le domaine |
| `internetdb.shodan.io` | Réputation d'une adresse | L'adresse IP |
| `services.nvd.nist.gov` | Failles d'un logiciel | Le nom et la version du logiciel |
| `www.cisa.gov` | Liste KEV | Rien |
| `api.first.org` | Score EPSS | Les numéros de CVE |
| `threatfox-api.abuse.ch`, `urlhaus-api.abuse.ch` | Réputation, avec une clé | La cible |
| `api.shodan.io`, `search.censys.io` | Avec une clé | L'adresse IP |

La construction de l'image télécharge aussi des paquets Debian et npm, et depuis GitHub des programmes et les modèles nuclei.

## Installer

Il faut une machine Linux ou macOS avec Docker, son plugin `docker compose`, `git` et `openssl`. Sous Linux, si Docker manque : `curl -fsSL https://get.docker.com | sudo sh`. Prévoyez 2 Go de mémoire et 6 Go de disque : l'image pèse environ 3 Go et sa première construction prend 10 à 20 minutes.

### Avec le script

```bash
git clone https://github.com/PasTeeke/Quintus.git
cd Quintus
ADMIN_EMAIL=vous@exemple.fr ./install.sh
```

Remplacez l'adresse par la vôtre : elle sert d'identifiant. Le script :

1. crée `.env` à partir de `.env.example` et y écrit des secrets tirés au hasard ;
2. construit l'image et démarre les conteneurs ;
3. attend que l'application réponde ;
4. affiche l'adresse, l'identifiant et le mot de passe.

L'interface est alors sur `http://localhost:8000`. Le mot de passe reste lisible dans `.env`, à la ligne `SEED_ADMIN_PASSWORD`. Relancer le script ne change pas un `.env` déjà présent.

### À la main

```bash
cp .env.example .env
chmod 600 .env
```

Remplissez dans `.env` :

- `JWT_SECRET` : le résultat de `openssl rand -hex 32` ;
- `POSTGRES_PASSWORD` : le résultat de `openssl rand -hex 24` ;
- `SEED_ADMIN_EMAIL` et `SEED_ADMIN_PASSWORD` : votre premier compte.

Puis démarrez :

```bash
docker compose up -d --build
```

Pendant la construction, l'image télécharge nmap, nuclei, ffuf, nikto, gowitness et ExploitDB. Un outil qui ne s'installe pas est marqué « indisponible » dans l'interface. Le reste marche.

## Première connexion

L'écran « Mise en route » demande :

1. vos domaines et adresses IP ;
2. la profondeur des scans ;
3. l'heure du scan automatique.

Le premier relevé part ensuite. Laissez cochée la case qui interdit les scans hors de votre liste. **Un périmètre vide n'interdit rien**, et tout compte peut lancer une analyse.

nuclei et nikto demandent un accord à part : *Administration → Réglages → Vulnérabilités*.

## Utiliser

| Page | Usage |
|---|---|
| Tableau de bord | Score des actifs et changements des dernières 24 heures |
| Analyser | Lancer un scan à la main, en choisissant les modules ou un profil |
| Actifs | La liste de ce que vous suivez. La fiche d'un actif montre la carte, le rapport, l'historique et ses réglages |
| Constats | Tous les problèmes, avec un conseil et un suivi, les failles déjà exploitées en tête. « Ignorer » sort un faux positif du score et des alertes, avec un motif |
| Surveillance | Ce qui a changé d'un scan à l'autre |
| Dorking | Requêtes Google prêtes, sous forme de liens. Quintus n'en exécute aucune |
| Administration | Réglages, profils, diagnostic, utilisateurs, IA, journal |

Un scan tourne en arrière-plan. Vous pouvez quitter la page, ou l'arrêter depuis son suivi : les modules déjà finis sont gardés.

### Traiter les constats

Quintus compare chaque CVE trouvée à deux sources publiques, renouvelées une fois par jour :

- la liste [KEV de la CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) des failles déjà exploitées. Ces constats passent en tête ;
- le score [EPSS de FIRST](https://www.first.org/epss/), la probabilité qu'une faille soit exploitée dans les 30 jours. À partir de 10 %, la gravité devient au moins « élevée ». Ce seuil se règle.

Quintus envoie à FIRST les numéros des CVE trouvées, sans le nom de vos actifs. Si le serveur n'a pas accès à Internet, il garde les dernières valeurs reçues. Pour tout couper : *Administration → Réglages → Vulnérabilités*.

Ouvrez la ligne « À faire » sous un constat pour choisir un responsable et une échéance. Le filtre « Suivi » montre ensuite ce qui est à traiter, en retard ou confié à vous.

| État | Quand |
|---|---|
| À faire | Le problème est visible |
| Corrigé | Un scan ne le voit plus, ou quelqu'un l'a marqué corrigé. Le scan suivant vérifie |
| Revenu | Un scan le voit de nouveau. Une alerte part si les alertes sont configurées |

Un constat marqué corrigé compte dans le score tant qu'un scan ne l'a pas confirmé. Si un outil tombe en panne ou si vous testez une autre liste de ports, Quintus ne conclut rien.

### Régler les scans

Plus de 100 valeurs se changent à l'écran, sans redémarrer. Trois étages, du plus général au plus précis :

1. *Administration → Réglages* vaut pour tous les actifs. Une recherche retrouve un réglage par son nom.
2. *Administration → Profils* choisit les modules et leurs valeurs. Cinq sont fournis : Discret, Lent, Standard, Approfondi, Surveillance.
3. La fiche d'un actif, bouton « Régler », passe avant tout le reste. Chaque module s'y active, reçoit un niveau (Léger, Normal, Poussé, Maximum) et son propre délai, de 1 heure à 1 an.

Exemple pour un site fragile : ports toutes les 6 heures, nuclei chaque semaine à 5 requêtes par seconde, domaines sosies chaque mois.

Pour aller plus doucement : pause entre les requêtes, pause entre les modules, un module à la fois, durée maximale, plage horaire permise. Le profil Lent réunit des valeurs douces. Le niveau Maximum charge fort le serveur visé et peut durer des heures : commencez par Normal.

### Recevoir les alertes

*Administration → Réglages → Alertes* : Slack, Mattermost, Discord, Teams, un webhook JSON ou l'e-mail. Un message par série de scans regroupe les changements à partir de la gravité choisie.

Le détail de chaque réglage est dans [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

### Comprendre le score

Le score va de 0 à 100. Il additionne des points, tous modifiables dans *Administration → Réglages → Score de risque*. Valeurs d'origine :

| Constat | Points |
|---|---|
| Vulnérabilité critique | 40 |
| Vulnérabilité élevée | 22 |
| Vulnérabilité moyenne | 10 |
| Vulnérabilité faible | 4 |
| Faille déjà exploitée | 20, comptés deux fois au plus |
| Exploits publics | 30 au plus |
| Présence sur abuse.ch | 25 |
| Certificat expiré | 20 |
| Certificat bientôt expiré | 8 |
| Version TLS obsolète | 8 |
| Trop de ports ouverts | 6 |
| En-têtes de sécurité absents | 5 |
| Domaine sosie récent | 5 |
| SPF ou DMARC absent | 4 |

Ignorer un constat retire ses points. Changer une valeur recalcule aussitôt tous les scores.

### Profils fournis

| Profil | Modules | Durée |
|---|---|---|
| Discret | WHOIS, DNS, crt.sh, sous-domaines, domaines sosies, réputation | Courte, sans scan de la cible |
| Standard | WHOIS, DNS, ports, TLS, web, crt.sh, exploits, réputation | Quelques minutes |
| Approfondi | Tout, sauf Shodan et Censys. Les 65 535 ports sont testés | Plus d'une heure possible |
| Lent | Ports, TLS, web, répertoires, vulnérabilités, un module à la fois | Des heures |
| Surveillance | La liste de `QUINTUS_MONITOR_MODULES`, sinon celle d'origine | Selon les actifs |

La liste complète des réglages, avec leurs valeurs d'origine et leurs limites, est dans [docs/REGLAGES.md](docs/REGLAGES.md).

## Visite guidée

Les captures montrent des données fictives.

### Tableau de bord

![Tableau de bord : nombre d'actifs, scores et changements récents](docs/images/quintus-tableau.jpg)

La page d'accueil répond à deux questions : quel actif est le plus à risque, et qu'est-ce qui a changé depuis hier. Le bandeau rappelle si les scans automatiques tournent.

### Analyser une cible

![Formulaire d'analyse : cible, profondeur et autorisation](docs/images/quintus-analyser.jpg)

Tapez un domaine, une adresse IP ou une URL, puis choisissez une profondeur. « Choisir les modules un par un » ouvre la liste complète. La case d'autorisation est obligatoire. Une cible analysée ici n'est pas suivie ensuite : pour cela, ajoutez-la aux actifs.

### Actifs

![Ajout d'actifs et liste des actifs suivis](docs/images/quintus-actifs.jpg)

Collez plusieurs cibles d'un coup, une par ligne. Chaque actif peut avoir un libellé, des tags, un profil et une fréquence. L'interrupteur « Surveillé » le sort des scans automatiques sans effacer son historique.

### Fiche d'un actif

![Fiche d'un actif : score, modules, chiffres et constats](docs/images/quintus-actif.jpg)

La fiche réunit le score, les réglages propres à l'actif, le résumé du dernier scan, les constats, la carte, puis le détail de chaque module. « Scanner maintenant » n'attend pas l'heure prévue.

### Carte de la surface

![Carte : cible, adresse, ports, services et failles](docs/images/quintus-carte.jpg)

La carte part de la cible et descend vers les adresses, les ports, les services et les failles. Un point rouge signale une faille grave. Un clic sur un élément montre son détail. Au-delà de huit éléments du même type, ils sont réunis dans une seule case, qu'un clic ouvre.

### Réglage à la carte

![Modules d'un actif avec leur niveau et leur délai](docs/images/quintus-regler.jpg)

Le bouton « Régler » d'une fiche ouvre ce tableau. Chaque module s'active, reçoit un niveau et son propre délai. « Détails » donne accès à ses réglages fins.

### Constats

![Liste des constats, les failles déjà exploitées en tête](docs/images/quintus-constats.jpg)

Tous les problèmes de tous les actifs, sur une page. L'étiquette rouge « Déjà exploitée » vient de la liste KEV de la CISA. Le pourcentage est le score EPSS. Les filtres portent sur le suivi, la gravité et le type, et la liste s'exporte en CSV.

### Suivi d'un constat

![Un constat ouvert : responsable, échéance et bouton « Marquer corrigé »](docs/images/quintus-suivi.jpg)

Ouvrez « À faire » pour confier le constat à quelqu'un et lui donner une date. Le scan suivant vérifie une correction annoncée.

### Surveillance

![Changements détectés d'un scan à l'autre](docs/images/quintus-surveillance.jpg)

Le fil des changements : port ouvert ou fermé, sous-domaine apparu, certificat proche de sa fin. La période se choisit en haut à droite.

### Dorking

![Requêtes Google prêtes pour un domaine](docs/images/quintus-dorking.jpg)

Des requêtes qui trouvent ce que Google a indexé par erreur : fichiers de configuration, sauvegardes, pages d'administration. Quintus prépare les liens, c'est vous qui les ouvrez.

### Réglages

![Réglages de la recherche de vulnérabilités](docs/images/quintus-reglages.jpg)

Les réglages sont rangés par thème, avec une recherche en haut. « Remettre la valeur d'origine » apparaît sous ce que vous avez changé. « Exporter » et « Importer » copient la configuration d'une installation à l'autre, sans les clés ni les mots de passe.

### Délais par module

![Délai propre à chaque module](docs/images/quintus-delais.jpg)

Un module peut passer moins souvent que les autres. Laissez 0 pour le lancer à chaque scan automatique.

### Profils

![Les profils de scan fournis](docs/images/quintus-profils.jpg)

Un profil est une liste de modules et de valeurs. Modifiez ceux qui sont fournis, copiez-les ou créez les vôtres.

### Alertes

![Réglages des alertes : messagerie, webhook, e-mail](docs/images/quintus-alertes.jpg)

Choisissez la gravité à partir de laquelle prévenir, puis la messagerie ou l'e-mail. Un bouton envoie un message d'essai.

### Utilisateurs

![Comptes locaux et rôles](docs/images/quintus-utilisateurs.jpg)

Création des comptes, rôle et suspension. Une suspension prend effet tout de suite.

### Mode sombre

![Le tableau de bord en mode sombre](docs/images/quintus-sombre.jpg)

Le bouton en bas du menu change de thème. Le choix est gardé dans le navigateur. L'interface s'adapte aussi au téléphone.

## Ouvrir l'accès

Après l'installation, Quintus ne répond que sur la machine elle-même. Trois façons de l'ouvrir :

### Tunnel SSH

Rien à changer sur le serveur. Depuis votre poste :

```bash
ssh -L 8000:127.0.0.1:8000 vous@serveur
```

Ouvrez ensuite `http://localhost:8000`.

### Réseau privé

Mettez l'adresse privée du serveur dans `BIND_IP` (fichier `.env`), puis lancez `docker compose up -d`. Le trafic passe en clair : gardez ce mode pour un réseau de confiance.

### Domaine en HTTPS

Faites pointer le domaine vers le serveur, ouvrez les ports 80 et 443, puis :

```bash
DOMAIN=quintus.exemple.fr ./install.sh --https
```

Caddy demande le certificat à Let's Encrypt et le renouvelle. Le port 8000 n'est plus publié. La commande marche aussi sur une installation locale déjà en place : les données restent. Elle enregistre le domaine dans `.env`, sous le nom `DOMAIN`.

Avec ce mode, toute commande Compose lancée à la main prend les deux fichiers :

```bash
docker compose -f docker-compose.yml -f docker-compose.https.yml up -d
```

### Derrière un proxy que vous avez déjà

Proxy installé sur le serveur (nginx, HAProxy, Caddy) : gardez l'installation locale, envoyez le domaine vers `127.0.0.1:8000` et mettez `TRUST_PROXY=true` dans `.env`.

Proxy en conteneur : lancez `./install.sh --proxy`. Quintus rejoint le réseau Docker `edge` sans publier de port. Raccordez votre proxy à ce réseau et envoyez le domaine vers `quintus:8000`. Avec Caddy :

```
quintus.exemple.fr {
    reverse_proxy quintus:8000
}
```

Avec `--proxy`, les données sont rangées dans d'autres volumes que dans les deux premiers modes. Choisissez-le dès l'installation : y passer plus tard montrerait une application vide.

`docker-compose.solo.yml`, `docker-compose.behind-proxy.yml`, `docker-compose.lan.yml` et `docker-compose.shared.yml` couvrent d'autres montages, décrits dans [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Configurer

Tous les réglages de démarrage sont dans `.env`. Après un changement, lancez `docker compose up -d`. Ne publiez jamais ce fichier : il contient vos secrets, et `.gitignore` l'exclut de git. « Créé » veut dire qu'`install.sh` tire la valeur au hasard.

### À remplir

| Variable | Valeur de départ | Rôle |
|---|---|---|
| `JWT_SECRET` | créé | Signe les connexions. 32 caractères au moins. Le changer déconnecte tout le monde |
| `POSTGRES_PASSWORD` | créé | Mot de passe de la base, en lettres et chiffres. À ne plus changer ensuite |
| `SEED_ADMIN_EMAIL` | `admin@entreprise.com` | Identifiant du premier administrateur |
| `SEED_ADMIN_PASSWORD` | créé | Son mot de passe, lu au premier démarrage seulement |
| `ORG_NAME` | `Quintus` | Nom affiché |

### Réseau

| Variable | Valeur de départ | Rôle |
|---|---|---|
| `BIND_IP` | `127.0.0.1` | Adresse d'écoute. IP du réseau local, ou `0.0.0.0` pour toutes |
| `TRUST_PROXY` | `false` | `true` si un proxy est placé devant. Laissez `false` sinon : un client pourrait mentir sur son adresse IP |
| `DOMAIN` | vide | Domaine servi en HTTPS. Rempli par `./install.sh --https` |
| `PORT` | `8000` | Port dans le conteneur. À laisser |
| `CORS_ORIGIN` | vide | Adresse d'un autre site autorisé à appeler l'API |
| `ALLOW_PRIVATE_URLS` | `false` | `true` permet un webhook d'alerte sur votre réseau interne |

### Valeurs de départ des scans

| Variable | Valeur de départ | Rôle |
|---|---|---|
| `QUINTUS_SCOPE` | vide | Domaines, IP et plages permis, séparés par des virgules. Vide : tout est permis |
| `QUINTUS_NMAP_PORTS` | `top` | `top` (1 000 ports courants) ou `full` (65 535) |
| `QUINTUS_NMAP_SCAN_TYPE` | `connect` | `syn` demande la capacité `NET_RAW` sur le conteneur |
| `QUINTUS_ENABLE_VULNS` | `false` | Autorise nuclei et nikto dès le départ |
| `QUINTUS_MONITOR_ENABLED` | `true` | Scans automatiques |
| `QUINTUS_MONITOR_HOUR`, `QUINTUS_MONITOR_MINUTE` | `8`, `0` | Heure du scan |
| `TZ` | `Europe/Paris` | Fuseau horaire |
| `QUINTUS_MONITOR_MODULES` | tout sauf captures | Modules du profil Surveillance |
| `QUINTUS_TYPOSQUAT_TLDS` | `all` | `common` teste moins d'extensions |
| `QUINTUS_WORDLIST_DIR`, `QUINTUS_WORDLIST_SUB` | listes de l'image | Vos propres listes de répertoires et de sous-domaines |
| `DATA_DIR` | `/data` | Captures et modèles nuclei. À laisser |

### Clés API, toutes facultatives

| Variable | Valeur de départ | Rôle |
|---|---|---|
| `NVD_API_KEY` | vide | [NVD](https://nvd.nist.gov/developers/request-an-api-key), gratuite : corrélation des CVE plus rapide |
| `ABUSECH_API_KEY` | vide | [abuse.ch](https://auth.abuse.ch), gratuite : URLhaus et ThreatFox |
| `SHODAN_API_KEY` | vide | [Shodan](https://account.shodan.io) |
| `CENSYS_API_ID`, `CENSYS_API_SECRET` | vide | [Censys](https://search.censys.io/account/api) |

### Louloute

| Variable | Valeur de départ | Rôle |
|---|---|---|
| `LOULOUTE_URL`, `LOULOUTE_KEY` | vide | Remplies par `./link.sh` |

### Annuaire LDAPS, facultatif

| Variable | Valeur de départ | Rôle |
|---|---|---|
| `LDAP_ENABLED` | `false` | `true` active la connexion par annuaire |
| `LDAP_URL` |  | Contrôleur de domaine, par exemple `ldaps://dc01.exemple.fr:636` |
| `LDAP_BASE_DN` |  | Où chercher les comptes, par exemple `DC=exemple,DC=fr` |
| `LDAP_BIND_DN`, `LDAP_BIND_PASSWORD` |  | Compte de service, en lecture seule |
| `LDAP_USER_FILTER` | sAMAccountName, UPN ou e-mail | Filtre de recherche. `{username}` est remplacé par la saisie |
| `LDAP_DEFAULT_DOMAIN` |  | Domaine ajouté si l'annuaire ne donne pas d'e-mail |
| `LDAP_TLS_REJECT_UNAUTHORIZED` | `true` | Vérifie le certificat de l'annuaire |
| `LDAP_CA` |  | Certificat de votre autorité interne, au format PEM, sur une ligne avec `\n` |
| `LDAP_DEFAULT_ROLE` | `analyst` | Rôle sans groupe reconnu |
| `LDAP_GROUP_NESTED` | `true` | Suit les groupes imbriqués |
| `LDAP_GROUP_BASE_DN` | base générale | Où chercher les groupes |
| `LDAP_GROUP_ROLE_MAP` |  | Groupes et rôles, par exemple `{"GG-SecOps":"admin"}` |

### Technique

| Variable | Valeur de départ | Rôle |
|---|---|---|
| `POSTGRES_USER`, `POSTGRES_DB` | `quintus` | Noms techniques de la base. À laisser |
| `JWT_EXPIRES` | `8h` | Durée d'une session |
| `BCRYPT_ROUNDS` | `12` | Coût du hachage des mots de passe |
| `LOGIN_RATE_MAX`, `LOGIN_RATE_WINDOW_MS` | `10`, `900000` | Essais de connexion permis par adresse IP, et sur quelle durée (15 minutes) |
| `NODE_ENV` | `production` | À laisser : active les contrôles de sécurité |

Les valeurs de scan, les clés API et l'adresse de Louloute ne sont que des valeurs de départ : ce qui est saisi à l'écran passe devant.

## Comptes et droits

| Rôle | Peut |
|---|---|
| Analyste | Lancer des analyses, lire les rapports et les constats |
| Administrateur | Tout, dont les réglages, les actifs à la carte, les comptes et le journal |

Les comptes locaux se créent dans *Administration → Utilisateurs*. Avec un annuaire, chaque compte est créé à sa première connexion et la création de comptes locaux est coupée. Le compte du `.env` reste utilisable en secours.

## Relier à Louloute

[Louloute](https://github.com/PasTeeke/Loulout) regroupe la veille et les alertes d'une équipe de défense. La liaison est facultative, chaque outil marche seul. Une fois reliés :

- un constat grave de Quintus devient une alerte dans Louloute, et se clôt quand le problème disparaît ;
- un domaine sosie devient un indicateur à surveiller ;
- les logiciels vus entrent dans le parc suivi par Louloute ;
- Louloute peut lire les constats d'un actif et demander un nouveau scan.

Les deux sur la même machine, chacun installé dans son dossier :

```bash
./link.sh
```

Le script crée un réseau Docker commun et une clé, puis redémarre les deux applications. Si vous relancez Compose à la main ensuite, ajoutez `-f docker-compose.link.yml`, ou relancez `./link.sh`.

Sur deux machines : *Administration → Réglages* de chaque côté, avec l'adresse de l'autre et la même clé (`openssl rand -hex 24`). Passez par HTTPS, car la clé voyage dans chaque requête. Qui a cette clé peut lire les constats et lancer un scan d'un actif déjà suivi.

## Sauvegarder et restaurer

```bash
./backup.sh                    # dans backups/
./backup.sh /mnt/sauvegardes   # dans un autre dossier
```

L'archive contient la base, les captures d'écran et le fichier `.env`. Quintus continue de tourner. Les 14 dernières archives sont gardées, ou un autre nombre avec `KEEP=30 ./backup.sh`.

Pour une sauvegarde chaque nuit à 2 h 17, ajoutez cette ligne avec `crontab -e`, en adaptant les chemins. Choisissez si possible un autre disque :

```
17 2 * * * /chemin/vers/Quintus/backup.sh /mnt/sauvegardes
```

### Chiffrer les archives

Une archive contient des mots de passe. Pour la chiffrer, créez une fois un fichier de clé :

```bash
(umask 077; openssl rand -hex 32 > ~/.quintus-backup.key)
```

Donnez ensuite son chemin à `backup.sh`, `restore.sh` et `update.sh`, y compris dans la ligne `crontab` :

```bash
BACKUP_KEY_FILE=~/.quintus-backup.key ./backup.sh
```

Gardez une copie de la clé hors du serveur. Sans elle, l'archive est perdue.

### Restaurer

```bash
./restore.sh backups/quintus-2027-01-31_021700.tar.gz
```

Le script sauvegarde les données actuelles, puis les remplace. Sur une machine neuve, clonez le dépôt et lancez la même commande : elle installe d'abord Quintus avec le `.env` de l'archive. Si l'ancienne installation était en HTTPS, lancez ensuite `./install.sh --https`.

## Mettre à jour

```bash
./update.sh
```

Le script sauvegarde, récupère la nouvelle version, reconstruit et vérifie que Quintus répond. Sinon, il remet l'ancienne version avec ses données. Il signale aussi les réglages ajoutés à `.env.example`. Quintus s'arrête quelques secondes au redémarrage.

Les changements de chaque version sont dans [CHANGELOG.md](CHANGELOG.md).

## Arrêter ou désinstaller

```bash
docker compose stop       # arrêter, tout garder
docker compose start      # relancer
docker compose down       # supprimer les conteneurs, garder les données
docker compose down -v    # tout supprimer, données comprises
```

La dernière commande est définitive.

## API

L'interface passe par une API JSON que vous pouvez appeler. Les exemples utilisent `curl` et `jq`. Demandez un jeton, puis envoyez-le dans chaque requête :

```bash
JETON=$(curl -s http://localhost:8000/api/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"vous@exemple.fr","password":"votre mot de passe"}' | jq -r .token)

curl -s http://localhost:8000/api/assets -H "Authorization: Bearer $JETON"
```

| Requête | Effet |
|---|---|
| `GET /api/assets` | Liste des actifs et de leur score |
| `POST /api/assets` | Ajoute des actifs : `{"targets":["exemple.fr"]}` |
| `GET /api/assets/:id` | Fiche d'un actif |
| `POST /api/assets/:id/scan` | Lance un scan de cet actif |
| `POST /api/scan` | Analyse une cible : `{"target":"exemple.fr","profile":"standard","authorized":true}` |
| `GET /api/scans`, `GET /api/scans/:id` | Scans et rapport complet |
| `POST /api/scans/:id/stop` | Arrête un scan et garde ce qui est fini |
| `GET /api/findings` | Tous les constats |
| `PUT /api/findings/followup` | Responsable, échéance, correction |
| `GET /api/monitoring/recap` | Changements récents |
| `GET /api/health` | État du serveur, sans jeton |

Le jeton a les droits du compte et une durée limitée, fixée par `JWT_EXPIRES`.

## Dépannage

Commencez par le journal :

```bash
docker compose ps
docker compose logs --tail 50 backend
```

| Problème | Cause probable | Que faire |
|---|---|---|
| `JWT_SECRET` refusé au démarrage | Valeur vide, trop courte ou recopiée du modèle | Mettez le résultat de `openssl rand -hex 32` dans `.env`, puis `docker compose up -d` |
| `Authentication failed against database` | `POSTGRES_PASSWORD` a changé après l'installation | Remettez l'ancienne valeur : la base a été créée avec elle |
| Page inaccessible depuis un autre poste | L'application n'écoute que sur la machine | Voir [Ouvrir l'accès](#ouvrir-laccès) |
| « port is already allocated » | Un autre programme utilise le port 8000 | Arrêtez-le, ou changez le premier `8000` de la ligne `ports` dans `docker-compose.yml` |
| Certificat HTTPS refusé par le navigateur | Le domaine ne pointe pas vers le serveur, ou le port 80 est fermé | Corrigez, puis lisez `docker compose -f docker-compose.yml -f docker-compose.https.yml logs caddy` |
| Un changement dans `.env` ne fait rien | Le conteneur garde les anciennes valeurs | `docker compose up -d` (pas `restart`) |
| Un module ne renvoie rien | L'outil manque, ou le module n'est pas coché | Ouvrez *Administration → Diagnostic* : chaque outil et sa version y sont listés |
| nuclei ou nikto ne part pas | La recherche de vulnérabilités n'est pas autorisée | *Administration → Réglages → Vulnérabilités* |
| Outil « absent » | Téléchargement raté pendant la construction | `docker compose build --no-cache`, puis `docker compose up -d` |
| Scan refusé (403) | La cible est hors du périmètre | *Administration → Réglages → Périmètre* |
| Le scan automatique ne part pas | Surveillance coupée, ou plage horaire fermée | *Administration → Réglages → Surveillance* |

### Mot de passe oublié

L'interface ne propose pas de le changer, et modifier `SEED_ADMIN_PASSWORD` après le premier démarrage n'a pas d'effet. Cette commande donne un nouveau mot de passe à un compte local :

```bash
docker compose exec backend node -e '
  const { PrismaClient } = require("@prisma/client"), bcrypt = require("bcryptjs"), [email, mdp] = process.argv.slice(1);
  new PrismaClient().user.update({ where: { email }, data: { passwordHash: bcrypt.hashSync(mdp, 12) } })
    .then(() => console.log("Mot de passe changé."), () => console.log("Compte introuvable."))
    .finally(() => process.exit())' vous@exemple.fr 'nouveau mot de passe'
```

## Questions fréquentes

**Ai-je le droit de scanner n'importe quel site ?**
Non. Scannez ce qui vous appartient, ou ce que son propriétaire vous a autorisé par écrit. Un hébergeur peut aussi avoir ses propres règles.

**Un scan peut-il faire tomber mon site ?**
C'est rare avec le profil Standard. Le niveau Maximum, ffuf et nikto envoient beaucoup de requêtes : sur un site fragile, prenez le profil Lent.

**Faut-il des clés API ?**
Non. Elles ajoutent des sources (Shodan, Censys, abuse.ch) ou accélèrent la lecture des failles (NVD).

**Puis-je scanner mon réseau interne ?**
Oui pour les ports, à condition que le conteneur puisse joindre ce réseau. Les modules qui lisent des sources publiques ne trouveront rien.

**Pourquoi une CVE s'affiche alors que mon logiciel est à jour ?**
Le rapprochement se fait sur le nom et la version annoncés. Certaines distributions corrigent sans changer le numéro. Vérifiez, puis utilisez « Ignorer » avec un motif.

**Combien de temps les rapports sont-ils gardés ?**
Sans limite au départ. *Réglages → Général → Garder les rapports* fixe une durée. Les dix derniers de chaque actif restent toujours.

**Un constat est passé en « Corrigé » alors que je n'ai rien fait.**
Le dernier scan ne l'a plus vu. Si le serveur était éteint à ce moment, il reviendra en « Revenu ».

**Peut-on se passer d'Internet ?**
L'installation en a besoin. Ensuite, les ports, TLS, web et répertoires marchent sans. Les modules qui lisent des sources publiques non.

## Sécurité et limites

- Quintus n'a pas reçu d'audit de sécurité externe. Ne l'exposez pas à tout Internet : un VPN ou une liste d'adresses permises suffit à une équipe.
- Les clés API et mots de passe saisis à l'écran sont en clair dans la base. Protégez vos sauvegardes.
- Pas de double authentification.
- L'assistant IA est coupé au départ. Pour l'activer, choisissez un fournisseur, un modèle et une clé dans *Administration → IA*. Activé, il envoie le contenu du rapport au fournisseur choisi.
- Un scan automatique ne remplace pas un test d'intrusion : l'absence de constat ne prouve pas l'absence de faille.

Plus de détails : [docs/SECURITY.md](docs/SECURITY.md).

## Commandes utiles

À lancer depuis le dossier du dépôt.

| Commande | Effet |
|---|---|
| `./install.sh` | Crée `.env`, construit les images, démarre et affiche les identifiants |
| `DOMAIN=quintus.exemple.fr ./install.sh --https` | Pareil, avec un certificat Let's Encrypt |
| `./install.sh --proxy` | Pareil, derrière un proxy en conteneur |
| `./backup.sh [dossier]` | Fait une archive de la base, des fichiers et du `.env` |
| `./restore.sh <archive>` | Remet une archive, après avoir sauvegardé l'état actuel |
| `./update.sh` | Sauvegarde, installe la nouvelle version, et revient en arrière si elle ne répond pas |
| `./link.sh` | Relie Quintus et Louloute installés sur la même machine |
| `docker compose ps` | État des conteneurs |
| `docker compose logs -f backend` | Journal en direct, Ctrl+C pour sortir |
| `docker compose restart backend` | Redémarre sans relire `.env` |
| `docker compose up -d` | Applique un changement du `.env` |
| `curl http://localhost:8000/api/health` | Répond quand l'application tourne |

## Contenu du dépôt

| Chemin | Rôle |
|---|---|
| `backend/src/` | Code du serveur |
| `backend/src/options.js` | Liste des réglages, lue par l'écran, les profils et les scans |
| `backend/src/recon/` | Un appel par outil de scan, le calcul du score et la comparaison des rapports |
| `backend/prisma/schema.prisma` | Tables de la base |
| `backend/public/` | Interface web, polices et bibliothèques, servies sans CDN |
| `docs/` | Guides détaillés |
| `docker-compose.yml` | Installation de base |
| `docker-compose.https.yml`, `Caddyfile` | HTTPS automatique avec Caddy |
| `docker-compose.together.yml` | Installation derrière un proxy en conteneur |
| `docker-compose.solo.yml`, `.shared.yml`, `.lan.yml`, `.behind-proxy.yml` | Autres montages, expliqués dans [Déploiement](docs/DEPLOYMENT.md) |
| `.env.example` | Modèle de configuration, à copier en `.env` |
| `tests/run.sh` | Vérifications lancées aussi par GitHub |
| `CHANGELOG.md` | Ce qui change à chaque version |

## Glossaire

| Mot | Sens |
|---|---|
| Actif | Domaine, adresse IP ou URL que vous suivez |
| CVE | Numéro public d'une faille connue |
| CVSS | Note de gravité d'une faille, de 0 à 10 |
| DMARC, SPF | Enregistrements DNS qui limitent l'usurpation de vos e-mails |
| EASM | Gestion de la surface d'attaque externe |
| EPSS | Probabilité qu'une faille soit exploitée dans les 30 jours |
| KEV | Liste des failles dont l'exploitation est constatée |
| Module | Une étape de scan : ports, TLS, web… |
| Profil | Choix de modules et de réglages, réutilisable |
| Typosquatting | Enregistrement de noms proches du vôtre pour tromper |

## Documentation

- [Configuration](docs/CONFIGURATION.md) : réglages, profils, alertes, annuaire
- [Tous les réglages](docs/REGLAGES.md) : valeurs d'origine et limites
- [Déploiement](docs/DEPLOYMENT.md) : autres montages, diagnostic des outils
- [Architecture](docs/ARCHITECTURE.md)
- [Sécurité](docs/SECURITY.md)

## Travailler sur le code

Le back-end Node.js (Express) sert l'API et une page HTML sans étape de build. Les réglages sont décrits dans `backend/src/options.js` : une ligne ajoutée à cette liste apparaît à l'écran avec son contrôle de saisie. Les outils de scan sont appelés depuis `backend/src/recon/`.

```bash
npm --prefix backend ci
(cd backend && npx prisma generate)
tests/run.sh
```

`tests/run.sh` vérifie les pages, le refus des secrets d'exemple, le blocage des adresses internes, les réglages, les scripts et les fichiers Compose. Il n'a besoin ni de base ni de conteneur. Sur GitHub, chaque proposition lance ces tests, cherche les failles connues dans les dépendances et construit l'image. Dependabot propose les mises à jour chaque semaine.

Pour publier une version : complétez `CHANGELOG.md`, puis `git tag v2.4.0` et `git push --tags`.

## Licence

[MIT](LICENSE). Le dépôt contient aussi les polices Atkinson Hyperlegible Next et Mono, Cytoscape.js, asciinema-player et les icônes Lucide, avec leur licence dans `backend/public/suite/`. nmap, nuclei, nikto, ffuf et les autres outils installés dans l'image gardent la leur.
