# Changements

## Non publié

- L'assistant IA n'a plus de modèle choisi d'avance : donnez son nom dans les réglages avant de l'activer. Une installation existante garde le sien.
- `docs/REGLAGES.md` liste tous les réglages, avec leur valeur d'origine et leurs limites.
- README refait : visite guidée en images, schéma, cas d'usage, API, questions fréquentes et glossaire.

## 2.4.0

- Les CVE déjà exploitées par des pirates (liste CISA KEV) passent en tête des constats, avec une gravité relevée et des points en plus. Le score EPSS indique la probabilité d'exploitation sous 30 jours. Le score d'un actif peut donc monter après la mise à jour.
- Chaque constat a un suivi : responsable, échéance, et un état « à faire », « corrigé » ou « revenu » que les scans mettent à jour.
- Un constat qui revient après correction déclenche une alerte.
- L'export CSV contient la CVE, le score EPSS et le suivi.
- Quintus contacte deux nouveaux sites, `www.cisa.gov` et `api.first.org`. Le second reçoit les numéros des CVE trouvées. Pour l'éviter, décochez « Repérer les failles déjà exploitées » dans *Administration → Réglages → Vulnérabilités*.

## 2.3.0

- Quintus a son propre dépôt, avec ses scripts : ils ne demandent plus le nom de l'application.
- `./install.sh --https` met en place le HTTPS avec un domaine, et `ADMIN_EMAIL` choisit l'identifiant du premier compte.
- Le README décrit l'installation, l'usage et chaque variable du `.env`.

## 2.2.0

- Le certificat de l'annuaire est vérifié par défaut, et aucun autre site ne peut appeler l'API (`CORS_ORIGIN` vide).
- Un nom de domaine qui change d'adresse pendant la requête ne mène plus au réseau interne.
- `backup.sh` chiffre les archives quand `BACKUP_KEY_FILE` est renseigné.

## 2.1.0

- Quintus et Louloute peuvent être reliés : `./link.sh`, ou les réglages des deux côtés. Les constats deviennent des alertes, les domaines sosies des IOC, les logiciels vus entrent dans le parc. Louloute peut demander un nouveau scan.
- Un compte d'annuaire ne peut plus prendre les droits d'un compte local qui porte le même e-mail. Pour passer un compte local à l'annuaire, supprimez-le d'abord.

## 2.0.0

- Interface refaite, en clair, en sombre et sur mobile.
- Réglages à l'écran, profils, modules et délais par actif, domaines sosies, alertes, arrêt d'un scan, rythme réglable.
- Scripts `install.sh`, `backup.sh`, `restore.sh` et `update.sh`.
- Images en Node.js 24.
