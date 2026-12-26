#!/bin/sh
set -e

echo "Synchronisation du schéma de base de données…"
n=0
until npx prisma db push --skip-generate; do
  n=$((n + 1))
  if [ "$n" -ge 10 ]; then
    echo "Base de données injoignable après $n tentatives, abandon."
    exit 1
  fi
  echo "Base non prête, nouvel essai dans 3 s ($n/10)…"
  sleep 3
done

echo "Initialisation des réglages et du compte admin…"
node prisma/seed.js

echo "Démarrage de l'API Quintus…"
exec node src/index.js
