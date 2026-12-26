#!/usr/bin/env bash
# Relie Quintus et Louloute installés sur cette machine : réseau commun et clé partagée.
#   ./link.sh   (depuis le dossier de l'un ou de l'autre, une seule fois)
# Sur deux machines, tout se règle à l'écran : voir README.md.
set -euo pipefail
cd "$(dirname "$0")"
source scripts/lib.sh

for app in quintus louloute; do
  cid="$(container "$app" backend)"
  [ -n "$cid" ] || die "$app n'est pas installé sur cette machine. Lancez d'abord son script install.sh"
  dir="$(label "$cid" working_dir)"
  [ -w "$dir/.env" ] || die "Impossible de modifier $dir/.env. Lancez ce script avec le compte qui a installé $app."
  if [ "$app" = quintus ]; then quintus="$dir"; else louloute="$dir"; fi
done

# Une clé déjà en place est gardée : relancer le script ne coupe rien.
key="$(sed -n 's/^LOULOUTE_KEY=//p' "$quintus/.env" | tail -n 1)"
[ -n "$key" ] || key="$(openssl rand -hex 24)"
put "$quintus/.env" LOULOUTE_URL http://louloute:9000
put "$quintus/.env" LOULOUTE_KEY "$key"
put "$louloute/.env" QUINTUS_URL http://quintus:8000
put "$louloute/.env" QUINTUS_KEY "$key"

docker network inspect suite-liaison >/dev/null 2>&1 || docker network create suite-liaison >/dev/null
for app in quintus louloute; do
  cid="$(container "$app" backend)"; dir="$(label "$cid" working_dir)"; f="$(label "$cid" config_files)"
  case "$f" in *docker-compose.link.yml*) ;; *) f="$f,$dir/docker-compose.link.yml" ;; esac
  ( cd "$dir" && docker compose -f ${f//,/ -f } up -d --no-build backend )
  wait_healthy "$app" || die "$app ne répond pas. Journal : docker logs $(container "$app" backend)"
done
docker exec "$(container quintus backend)" node -e '
  import("/app/src/link.js").then(({ linkFetch }) => linkFetch({ url: process.env.LOULOUTE_URL, key: process.env.LOULOUTE_KEY }, "/"))
    .then(() => console.log("Quintus et Louloute sont reliés."), (e) => { console.error(e.message + " Une adresse ou une clé saisie à l\u0027écran passe avant celle du .env : effacez-la."); process.exit(1); })'
echo "Pour envoyer tout de suite ce que Quintus sait déjà : Quintus, Réglages, Louloute, « Envoyer »."
