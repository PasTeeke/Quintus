# Déploiement

L'installation, le HTTPS, les sauvegardes et la mise à jour sont dans le [README](../README.md). Cette page couvre les autres montages et le diagnostic des outils.

## Fichiers Compose

| Fichier | Usage |
|---|---|
| `docker-compose.yml` | Accès local, celui d'`install.sh` |
| `docker-compose.https.yml` | S'ajoute au premier : Caddy et certificat Let's Encrypt |
| `docker-compose.together.yml` | Derrière un proxy en conteneur, sur le réseau `edge` (`install.sh --proxy`) |
| `docker-compose.shared.yml` | S'ajoute au premier, pour le même usage. Garde les données d'une installation locale |
| `docker-compose.behind-proxy.yml` | Derrière un proxy installé sur le serveur lui-même |
| `docker-compose.lan.yml` | Derrière un proxy placé sur une autre machine : publie le port sur `BIND_IP` |
| `docker-compose.solo.yml` | Application, base et Caddy dans un seul fichier |
| `docker-compose.link.yml` | S'ajoute à celui que vous utilisez, pour la liaison avec Louloute (`link.sh`) |

Gardez toujours le même fichier : certains ne rangent pas les données au même endroit.

## Passer une installation locale derrière un proxy en conteneur

```bash
docker network create edge
docker compose -f docker-compose.yml -f docker-compose.shared.yml up -d --build
```

Raccordez votre proxy au réseau `edge` et envoyez le domaine vers `quintus:8000`.

## Réseau pendant la construction

La construction télécharge les moteurs de Prisma, nuclei et les autres outils. Ensuite, seules les analyses et les sources en ligne ont besoin d'Internet.

## Taille de l'image et build

L'image embarque de nombreux outils (nmap, nuclei, nikto, ffuf, subfinder, gowitness +
Chromium, ExploitDB, wordlists) : comptez **~2 Go** et **10-20 min** au premier build.
Les téléchargements d'outils sont « best-effort » : un échec n'interrompt pas le build,
l'outil concerné est simplement absent (module « indisponible » à l'exécution).

Pour réduire la taille, vous pouvez retirer du `Dockerfile` les blocs dont vous n'avez pas
besoin (par ex. ExploitDB, le plus volumineux, ou gowitness + Chromium).

## Volume de données

Le service `backend` monte le volume `quintus_data` sur `/data` (captures d'écran,
templates nuclei). Il est conservé entre les redéploiements. Sauvegarde recommandée au
même titre que `quintus_db_data`.

## Fuseau horaire

L'heure et le fuseau des scans automatiques se règlent dans *Administration → Réglages → Surveillance*.

## Dépannage : « nuclei / nikto / ffuf / captures ne renvoient rien »

Ouvrez **Administration → Diagnostic** : il liste chaque outil (présent/version), les
wordlists, les templates nuclei et Chromium. Causes fréquentes :

- **Module vulnérabilités désactivé** : nuclei et nikto ne tournent que si vous cochez
  *Autoriser la recherche de vulnérabilités* dans *Réglages* **et** cochez le module dans
  *Analyser*. Les modules lourds (répertoires, captures, sous-domaines) sont aussi à
  cocher explicitement (ils ne sont pas dans la sélection par défaut).
- **Templates nuclei** : ils sont désormais **embarqués dans l'image** (`/opt/nuclei-templates`).
  Si le diagnostic les montre absents, reconstruisez sans cache.
- **Captures d'écran (gowitness)** : Chromium ne démarre pas en conteneur non-root sans
  `--no-sandbox`. L'image fournit un wrapper (`chromium-nosandbox`) : vérifiez sa présence
  dans le diagnostic.
- **Outil « absent »** : le téléchargement a échoué au build (rate-limit GitHub, réseau).
  Relancez `docker compose build --no-cache`. Les erreurs d'exécution des outils sont
  désormais **remontées dans le rapport** (statut « erreur » avec le message), au lieu
  d'un silencieux « 0 résultat ».
