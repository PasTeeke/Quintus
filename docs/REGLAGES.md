# Tous les réglages

Ces 138 réglages se changent dans *Administration → Réglages*, sans redémarrer. « Profil » indique ceux qu'un profil ou un actif peut aussi remplacer.

Fichier écrit par `node scripts/reglages.mjs` à partir de `backend/src/options.js`.

## Général

| Réglage | Au départ | Valeurs | Profil | Précision |
|---|---|---|---|---|
| Nom affiché | Quintus | texte |  | Visible sur la page de connexion. |
| Signature des requêtes (User-Agent) | Quintus/2.0 (+ASM) | texte |  | Aide l'équipe réseau à reconnaître vos scans dans ses journaux. |
| Scans en même temps | 2 | 1 à 10 |  | Les suivants attendent leur tour. |
| Pause entre deux scans (secondes) | 0 | 0 à 86400 |  | Attente après chaque scan avant de laisser partir le suivant. |
| Un seul module à la fois | non | oui, non | oui | Sinon, les modules indépendants tournent en même temps. |
| Pause avant chaque module (secondes) | 0 | 0 à 3600 | oui |  |
| Durée maximale d'un scan (minutes) | 0 | 0 à 10080 | oui | 0 : sans limite. À l'échéance, les modules déjà finis sont gardés. |
| Garder les rapports (jours) | 0 | 0 à 3650 |  | 0 : jamais supprimés. Les 10 derniers rapports de chaque actif sont toujours gardés. |

## Périmètre

| Réglage | Au départ | Valeurs | Profil | Précision |
|---|---|---|---|---|
| Périmètre autorisé | vide | liste |  | Un domaine, une IP ou un réseau par ligne. Un domaine inclut ses sous-domaines. Vide : aucune limite, déconseillé. |
| Exclusions | vide | liste |  | Jamais scannés, même s'ils sont dans le périmètre. |

## Ports

| Réglage | Au départ | Valeurs | Profil | Précision |
|---|---|---|---|---|
| Ports à tester | Les plus courants | Les plus courants, Tous (65 535, long), Ma liste | oui |  |
| Nombre de ports courants | 1000 | 10 à 65535 | oui |  |
| Ma liste de ports | 22,80,443 | texte | oui | Exemple : 22,80,443,8000-8100 |
| Méthode | Connexion complète | Connexion complète, SYN (droits NET_RAW requis) | oui |  |
| Vitesse | Rapide | Discrète, Normale, Rapide, Très rapide, moins fiable | oui |  |
| Identifier les logiciels et versions | oui | oui, non | oui | Nécessaire pour relier les ports aux failles connues. |
| Paquets par seconde au maximum | 0 | 0 à 100000 | oui | 0 : sans limite. |
| Pause entre deux paquets (millisecondes) | 0 | 0 à 60000 | oui | 0 : aucune. Une longue pause peut faire durer le scan des heures : augmentez aussi la durée maximale. |
| Nouveaux essais par port au maximum | 3 | 0 à 10 | oui |  |
| Durée maximale (minutes) | 25 | 1 à 1440 | oui |  |

## Web

| Réglage | Au départ | Valeurs | Profil | Précision |
|---|---|---|---|---|
| Ports web | 80, 443, 8080, 8443, 8000, 3000, 5000, 8888 | liste | oui |  |
| Ports HTTPS / TLS | 443, 8443, 9443 | liste | oui |  |
| Pause entre deux ports web (millisecondes) | 0 | 0 à 60000 | oui |  |
| Attente d'une réponse web (secondes) | 12 | 1 à 120 | oui |  |
| Pause entre deux ports TLS (millisecondes) | 0 | 0 à 60000 | oui |  |
| Attente d'une réponse TLS (secondes) | 10 | 1 à 120 | oui |  |
| Captures d'écran par scan | 20 | 1 à 200 | oui |  |
| Captures en parallèle | 6 | 1 à 20 | oui |  |
| Attente d'une page à capturer (secondes) | 15 | 1 à 120 | oui |  |
| Durée maximale des captures (minutes) | 5 | 1 à 1440 | oui |  |
| Extensions cherchées | .php, .bak, .old, .txt, .zip, .conf | liste | oui | Recherche de fichiers et répertoires. |
| Codes HTTP retenus | 200, 204, 301, 302, 307, 401, 403, 405 | liste | oui |  |
| Mots ajoutés à la liste | vide | liste | oui | Chemins propres à votre organisation, un par ligne. |
| Mots testés au maximum | 0 | 0 à 1000000 | oui | 0 : toute la liste. |
| Pause entre deux requêtes (millisecondes) | 0 | 0 à 60000 | oui | 0 : aucune. Appliquée à chacune des requêtes en parallèle. |
| Requêtes en parallèle | 40 | 1 à 200 | oui |  |
| Requêtes par seconde au maximum | 0 | 0 à 5000 | oui | 0 : sans limite. |
| Attente d'une réponse (secondes) | 8 | 1 à 120 | oui |  |
| Durée maximale (minutes) | 15 | 1 à 1440 | oui |  |

## Sous-domaines

| Réglage | Au départ | Valeurs | Profil | Précision |
|---|---|---|---|---|
| Tester une liste de noms | oui | oui, non | oui | Envoie des milliers de requêtes DNS. Sinon, seules les sources publiques sont lues. |
| Noms testés au maximum | 25000 | 100 à 200000 | oui |  |
| Noms ajoutés à la liste | vide | liste | oui |  |
| Requêtes DNS en parallèle | 80 | 1 à 500 | oui |  |
| Pause entre deux requêtes DNS (millisecondes) | 0 | 0 à 60000 | oui | Appliquée à chacune des requêtes en parallèle. |
| Durée maximale de subfinder (minutes) | 3 | 1 à 1440 | oui |  |
| Suivre les sous-domaines trouvés | non | oui, non |  | Chaque sous-domaine qui répond devient un actif surveillé. Demande un périmètre. |
| Ajouts par scan au maximum | 25 | 1 à 500 |  |  |

## Vulnérabilités

| Réglage | Au départ | Valeurs | Profil | Précision |
|---|---|---|---|---|
| Autoriser la recherche de vulnérabilités | non | oui, non |  | Envoie des requêtes intrusives (nuclei et nikto). Valable pour tous les profils. |
| Gravités recherchées | Critique, Élevée, Moyenne, Faible, Information | Critique, Élevée, Moyenne, Faible, Information | oui |  |
| Seulement ces étiquettes nuclei | vide | liste | oui | Vide : toutes. Exemple : cve, exposure, wordpress |
| Étiquettes nuclei exclues | dos | liste | oui |  |
| nuclei : requêtes au maximum par période | 150 | 1 à 5000 | oui |  |
| nuclei : durée de la période (secondes) | 1 | 1 à 3600 | oui | Avec 1 requête et 10 secondes, nuclei envoie une requête toutes les 10 secondes. |
| nuclei : tests en parallèle | 25 | 1 à 500 | oui |  |
| nuclei : attente d'une réponse (secondes) | 10 | 1 à 120 | oui |  |
| nuclei : nouveaux essais | 1 | 0 à 10 | oui |  |
| nuclei : durée maximale (minutes) | 10 | 1 à 2880 | oui | À l'échéance, les failles déjà trouvées sont gardées. |
| Lancer aussi nikto | oui | oui, non | oui |  |
| nikto : pause entre deux tests (secondes) | 0 | 0 à 60 | oui |  |
| nikto : durée maximale (minutes) | 5 | 1 à 1440 | oui |  |
| Repérer les failles déjà exploitées | oui | oui, non |  | Télécharge chaque jour la liste CISA KEV, et demande à FIRST le score EPSS des CVE trouvées. Seuls les numéros de CVE sont envoyés. |
| Risque d'exploitation jugé élevé à partir de (%) | 10 | 1 à 100 |  | Score EPSS : probabilité qu'une faille soit exploitée dans les 30 jours. |

## Domaines sosies

| Réglage | Au départ | Valeurs | Profil | Précision |
|---|---|---|---|---|
| Extensions testées | Toutes | Toutes, Les plus courantes (rapide) | oui |  |
| Autres noms à protéger | vide | liste | oui | Marque ou produit, sans extension. Le nom du domaine est toujours testé. |
| Ressemblances cherchées | Lettre oubliée, Lettre doublée, Lettres inversées, Touche voisine, Touche voisine en plus, Lettre ajoutée à la fin, Voyelle changée, Tiret ajouté, Caractère ressemblant, Alphabet étranger (IDN), Erreur de bit, Autre extension, Mot associé | Lettre oubliée, Lettre doublée, Lettres inversées, Touche voisine, Touche voisine en plus, Lettre ajoutée à la fin, Voyelle changée, Tiret ajouté, Caractère ressemblant, Alphabet étranger (IDN), Erreur de bit, Autre extension, Mot associé | oui |  |
| Variantes testées au maximum, par nom | 3000 | 50 à 20000 | oui |  |
| Requêtes DNS en parallèle | 80 | 1 à 500 | oui |  |
| Pause entre deux requêtes DNS (millisecondes) | 0 | 0 à 60000 | oui | Appliquée à chacune des requêtes en parallèle. |
| Pause entre deux recherches de date (millisecondes) | 0 | 0 à 60000 | oui |  |
| Domaines dont la date de création est cherchée | 60 | 0 à 1000 | oui | Sans date de création, un sosie ne peut pas être signalé comme récent. |
| Domaine récent : moins de (jours) | 90 | 1 à 730 | oui |  |
| Mots associés à votre nom | login, secure, account, compte, connexion, support, mail, webmail, paiement, payment, facture, billing, client, service, verify, verification, update, confirm, auth, portail, app | liste | oui | Quintus teste « exemple-login », « login-exemple », etc. |
| Domaines qui sont à vous | vide | liste | oui | Jamais signalés comme sosies. |

## Délais par module

| Réglage | Au départ | Valeurs | Profil | Précision |
|---|---|---|---|---|
| WHOIS | 0 | 0 à 8760 | oui | Temps entre deux passages automatiques, module par module. 0 : à chaque scan automatique de l'actif. 24, 48, 168… : à l'heure de la surveillance. Les autres valeurs, comme 6, comptent depuis le dernier passage, jour et nuit. |
| DNS | 0 | 0 à 8760 | oui |  |
| Ports (nmap) | 0 | 0 à 8760 | oui |  |
| Certificats TLS | 0 | 0 à 8760 | oui |  |
| Technologies web | 0 | 0 à 8760 | oui |  |
| Certificats publics (crt.sh) | 0 | 0 à 8760 | oui |  |
| Sous-domaines | 0 | 0 à 8760 | oui |  |
| Domaines sosies (typosquatting) | 0 | 0 à 8760 | oui |  |
| Répertoires (ffuf) | 0 | 0 à 8760 | oui |  |
| Captures d'écran | 0 | 0 à 8760 | oui |  |
| Vulnérabilités (nuclei et nikto) | 0 | 0 à 8760 | oui |  |
| Failles connues | 0 | 0 à 8760 | oui |  |
| Réputation | 0 | 0 à 8760 | oui |  |
| Shodan | 0 | 0 à 8760 | oui |  |
| Censys | 0 | 0 à 8760 | oui |  |

## Score de risque

| Réglage | Au départ | Valeurs | Profil | Précision |
|---|---|---|---|---|
| Vulnérabilité critique | 40 | 0 à 100 |  |  |
| Vulnérabilité élevée | 22 | 0 à 100 |  |  |
| Vulnérabilité moyenne | 10 | 0 à 100 |  |  |
| Vulnérabilité faible | 4 | 0 à 100 |  |  |
| Simple information | 1 | 0 à 100 |  |  |
| Faille déjà exploitée (comptée deux fois au plus) | 20 | 0 à 100 |  |  |
| Exploits publics, au plus | 30 | 0 à 100 |  |  |
| Présence sur abuse.ch | 25 | 0 à 100 |  |  |
| Certificat expiré | 20 | 0 à 100 |  |  |
| Certificat bientôt expiré | 8 | 0 à 100 |  |  |
| Certificat à renouveler : moins de (jours) | 21 | 1 à 365 |  |  |
| Version TLS obsolète | 8 | 0 à 100 |  |  |
| En-têtes de sécurité absents | 5 | 0 à 100 |  |  |
| En-têtes absents à partir de | 4 | 1 à 6 |  |  |
| SPF ou DMARC absent | 4 | 0 à 100 |  |  |
| Domaine sosie récent | 5 | 0 à 100 |  |  |
| Trop de ports : plus de | 15 | 1 à 65535 |  |  |
| Trop de ports ouverts | 6 | 0 à 100 |  |  |
| Ports à risque | 21=12 FTP exposé, 23=12 Telnet exposé, 139=12 NetBIOS exposé, 445=12 SMB exposé, 1433=12 MSSQL exposé, 2375=12 Docker API exposée, 3306=12 MySQL exposé, 3389=12 RDP exposé, 5432=12 PostgreSQL exposé, 5900=12 VNC exposé, 6379=12 Redis exposé, 9200=12 Elasticsearch exposé, 27017=12 MongoDB exposé | liste |  | Un par ligne : port=points nom |
| Risque moyen à partir de | 20 | 1 à 100 |  |  |
| Risque élevé à partir de | 45 | 1 à 100 |  |  |
| Risque critique à partir de | 70 | 1 à 100 |  |  |

## Surveillance

| Réglage | Au départ | Valeurs | Profil | Précision |
|---|---|---|---|---|
| Scanner les actifs automatiquement | oui | oui, non |  |  |
| Heure | 08:00 | texte |  |  |
| Fuseau horaire | Europe/Paris | texte |  | Exemple : Europe/Paris, America/Montreal |
| Fréquence | Chaque jour | Chaque jour, Chaque semaine, Chaque mois, le 1er |  | Chaque actif peut avoir la sienne. |
| Jour des scans hebdomadaires | Lundi | Lundi, Mardi, Mercredi, Jeudi, Vendredi, Samedi, Dimanche |  |  |
| Ne pas démarrer avant | vide | texte |  | Plage permise pour les scans automatiques. 22:00 et 06:00 : la nuit seulement. Un scan en attente part à l'ouverture. Un scan déjà parti va au bout, sauf durée maximale. Vide : aucune limite. |
| Ne plus démarrer après | vide | texte |  |  |
| Jours permis | Lundi, Mardi, Mercredi, Jeudi, Vendredi, Samedi, Dimanche | Lundi, Mardi, Mercredi, Jeudi, Vendredi, Samedi, Dimanche |  | Jour où le scan démarre. |
| Profil des actifs sans profil | surveillance | texte |  |  |

## Alertes

| Réglage | Au départ | Valeurs | Profil | Précision |
|---|---|---|---|---|
| Prévenir à partir de | Moyenne | Critique, Élevée, Moyenne, Faible, Tout |  |  |
| Prévenir aussi quand un scan automatique échoue | oui | oui, non |  |  |
| Messagerie | Slack ou Mattermost | Slack ou Mattermost, Discord, Microsoft Teams, Autre (JSON) |  |  |
| Adresse du webhook | vide | clé, jamais réaffichée |  | Vide : aucun message envoyé. |
| Destinataires des e-mails | vide | liste |  | Vide : aucun e-mail envoyé. |
| Serveur SMTP | vide | texte |  |  |
| Port SMTP | 587 | 1 à 65535 |  |  |
| Compte SMTP | vide | texte |  |  |
| Mot de passe SMTP | vide | clé, jamais réaffichée |  |  |
| Expéditeur | vide | texte |  |  |

## Louloute

| Réglage | Au départ | Valeurs | Profil | Précision |
|---|---|---|---|---|
| Adresse de Louloute | vide | texte |  | Vide : rien n'est envoyé. |
| Clé de liaison | vide | clé, jamais réaffichée |  | La même des deux côtés, 20 caractères au moins. Elle permet aussi à Louloute de demander un scan d'un actif déjà suivi. |
| Envoyer après chaque scan | Constats, en alertes, Domaines sosies, en IOC, Logiciels vus, dans le parc | Constats, en alertes, Domaines sosies, en IOC, Logiciels vus, dans le parc |  |  |
| Constats envoyés à partir de | Élevée | Critique, Élevée, Moyenne, Faible |  |  |

## Clés API

| Réglage | Au départ | Valeurs | Profil | Précision |
|---|---|---|---|---|
| NVD | vide | clé, jamais réaffichée |  | Failles connues. Marche sans clé, plus lentement. |
| abuse.ch | vide | clé, jamais réaffichée |  | Listes de menaces URLhaus et ThreatFox. Clé gratuite. |
| Shodan | vide | clé, jamais réaffichée |  | Pour le module Shodan complet. |
| Censys, identifiant | vide | clé, jamais réaffichée |  |  |
| Censys, secret | vide | clé, jamais réaffichée |  |  |
