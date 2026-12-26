# syntax=docker/dockerfile:1
FROM node:24-alpine

ENV NODE_ENV=production \
    CHROME_PATH=/usr/local/bin/chromium-nosandbox \
    NUCLEI_TEMPLATES=/opt/nuclei-templates \
    WORDLIST_DIR=/opt/wordlists/dir-fr-en.txt \
    WORDLIST_SUB=/opt/wordlists/sub-fr-en.txt \
    DATA_DIR=/data

# --- Paquets système + outils Alpine -----------------------------------------
# tini (PID 1) ; nmap/whois/bind-tools (sondes natives) ; perl + Net::SSLeay (nikto) ;
# chromium + polices (captures gowitness) ; git (ExploitDB / nikto).
RUN apk add --no-cache \
      tini wget curl unzip tar git ca-certificates openssl libssl3 \
      nmap nmap-scripts whois bind-tools \
      perl perl-net-ssleay perl-json \
      chromium nss freetype harfbuzz ttf-freefont

# Wrapper Chromium : --no-sandbox est OBLIGATOIRE en conteneur non-root, sinon
# Chromium (donc gowitness) refuse de démarrer. --disable-dev-shm-usage évite les
# plantages liés au /dev/shm réduit des conteneurs.
RUN printf '#!/bin/sh\nexec /usr/bin/chromium-browser --no-sandbox --disable-dev-shm-usage --disable-gpu "$@"\n' \
      > /usr/local/bin/chromium-nosandbox \
 && chmod +x /usr/local/bin/chromium-nosandbox

# --- Détection d'architecture (amd64 / arm64) --------------------------------
ARG TARGETARCH
RUN echo "${TARGETARCH:-amd64}" > /tmp/arch && cat /tmp/arch

# Versions fixées : demander « la dernière » à l'API GitHub échoue vite (60 appels par heure et par adresse).
# Un outil qui ne s'installe pas arrête la construction, pour ne pas livrer un scanner muet.
ARG NUCLEI_VERSION=3.11.1
ARG FFUF_VERSION=2.3.0
ARG SUBFINDER_VERSION=2.17.0
ARG GOWITNESS_VERSION=3.2.2
RUN set -e; NA="$(cat /tmp/arch)"; GH=https://github.com; cd /tmp; \
    get() { wget -q --tries=3 --timeout=60 -O "$1" "$2"; }; \
    get n.zip "$GH/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${NA}.zip"; \
    get s.zip "$GH/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION}_linux_${NA}.zip"; \
    get f.tgz "$GH/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_${NA}.tar.gz"; \
    get /usr/local/bin/gowitness "$GH/sensepost/gowitness/releases/download/${GOWITNESS_VERSION}/gowitness-${GOWITNESS_VERSION}-linux-${NA}"; \
    unzip -oq n.zip nuclei -d /usr/local/bin; unzip -oq s.zip subfinder -d /usr/local/bin; tar -xzf f.tgz -C /usr/local/bin ffuf; \
    chmod +x /usr/local/bin/*; rm -f n.zip s.zip f.tgz; \
    nuclei -version; subfinder -version; ffuf -V; gowitness version

# Templates nuclei EMBARQUÉS dans l'image (sinon nuclei tente un téléchargement au
# 1er lancement — souvent impossible sur un serveur cloisonné, d'où "0 résultat").
RUN ( set -e; git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates.git /opt/nuclei-templates; \
      echo "templates nuclei : $(find /opt/nuclei-templates -name '*.yaml' 2>/dev/null | wc -l) fichiers" ) \
    || echo '>> templates nuclei non clonés — nuclei tentera un téléchargement au 1er lancement.'

# --- nikto — scanner web (perl) ----------------------------------------------
RUN ( set -e; apk add --no-cache perl-xml-writer; git clone --depth 1 https://github.com/sullo/nikto.git /opt/nikto; \
      printf '#!/bin/sh\nexec perl /opt/nikto/program/nikto.pl "$@"\n' > /usr/local/bin/nikto; \
      chmod +x /usr/local/bin/nikto; nikto -Version >/dev/null 2>&1 || true ) \
    || echo '>> nikto non installé — module vulnérabilités (nikto) indisponible.'

# --- ExploitDB / searchsploit (hors-ligne) — clone superficiel ---------------
# NB : volumineux (~1 Go). Best-effort : si absent, les exploits proviennent de NVD seul.
RUN ( set -e; git clone --depth 1 https://gitlab.com/exploit-database/exploitdb.git /opt/exploitdb; \
      ln -sf /opt/exploitdb/searchsploit /usr/local/bin/searchsploit; \
      printf 'files_exploits.csv:%s\n' "/opt/exploitdb/files_exploits.csv" > /etc/searchsploit_rc 2>/dev/null || true; \
      searchsploit --version >/dev/null 2>&1 || true ) \
    || echo '>> ExploitDB non installé — enrichissement exploits limité à NVD.'

# --- Wordlists moyennes EN (SecLists) + FR (composées ici), fusionnées -------
RUN set -e; mkdir -p /opt/wordlists /tmp/wl; \
    ( wget -q --tries=3 --timeout=30 -O /tmp/wl/dir-en.txt  https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-medium-directories.txt \
   && wget -q --tries=3 --timeout=30 -O /tmp/wl/file-en.txt https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-medium-files.txt ) \
      || echo '>> wordlist répertoires EN non téléchargée.'; \
    ( wget -q --tries=3 --timeout=30 -O /tmp/wl/sub-en.txt  https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-20000.txt ) \
      || echo '>> wordlist sous-domaines EN non téléchargée.'; \
    printf '%s\n' accueil connexion deconnexion administration administrateur admin espace-client espace-membre \
      compte mon-compte parametres profil tableau-de-bord facturation facture factures paiement paiements panier \
      commande commandes livraison recherche telechargement telechargements televerser fichier fichiers documents \
      document sauvegarde sauvegardes archives ancien test recette preproduction developpement interne prive public \
      images medias assets ressources aide contact mentions-legales politique-confidentialite plan-du-site actualites \
      blog boutique produits services entreprise societe emploi carriere presse newsletter inscription abonnement \
      utilisateurs gestion moderation statistiques journaux configuration parametrage api authentification jeton \
      > /opt/wordlists/dir-fr.txt; \
    printf '%s\n' www mail smtp imap pop webmail ftp sftp ns1 ns2 dns vpn portail intranet extranet client clients \
      espace boutique blog api api-preprod preprod prod recette test dev staging demo admin administration gestion \
      auth sso ldap annuaire monitoring supervision sauvegarde backup fichiers documents facture facturation paiement \
      mobile app applications srv serveur passerelle proxy cache cdn static medias images \
      > /opt/wordlists/sub-fr.txt; \
    cat /tmp/wl/dir-en.txt /tmp/wl/file-en.txt /opt/wordlists/dir-fr.txt 2>/dev/null | sed '/^$/d' | sort -u > /opt/wordlists/dir-fr-en.txt; \
    cat /tmp/wl/sub-en.txt /opt/wordlists/sub-fr.txt 2>/dev/null | sed '/^$/d' | sort -u > /opt/wordlists/sub-fr-en.txt; \
    rm -rf /tmp/wl; \
    echo "wordlists : $(wc -l < /opt/wordlists/dir-fr-en.txt 2>/dev/null || echo 0) répertoires, $(wc -l < /opt/wordlists/sub-fr-en.txt 2>/dev/null || echo 0) sous-domaines."

# Liste IANA COMPLÈTE des TLD (pour le typosquatting « tous les TLD ») — best-effort.
RUN ( set -e; wget -q --tries=3 --timeout=30 -O /opt/tlds.txt https://data.iana.org/TLD/tlds-alpha-by-domain.txt; \
      echo "TLD IANA : $(grep -vc '^#' /opt/tlds.txt) entrées" ) \
    || echo '>> liste IANA des TLD non téléchargée — la liste embarquée (~500 TLD) est utilisée.'

WORKDIR /app

# Dépendances de production (prisma reste en dependencies pour le runtime/db push).
COPY package*.json ./
RUN npm ci --omit=dev || npm install --omit=dev

# Génération du client Prisma (accès réseau requis au build pour les moteurs).
COPY prisma ./prisma
RUN npx prisma generate

COPY src ./src
COPY public ./public
COPY docker-entrypoint.sh ./

# Volume de données (captures d'écran, templates nuclei) + droits utilisateur node.
RUN mkdir -p ${DATA_DIR}/screenshots \
 && chmod +x docker-entrypoint.sh \
 && chown -R node:node /app ${DATA_DIR} \
 && ( [ -d /opt/nuclei-templates ] && chown -R node:node /opt/nuclei-templates || true )

# Rootless : l'utilisateur "node" exécute l'API ET les outils sans privilège.
USER node
ENV HOME=/home/node

VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8000/api/health || exit 1

ENTRYPOINT ["/sbin/tini", "--"]
CMD ["./docker-entrypoint.sh"]
