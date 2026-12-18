# Changelog

## 1.2.0
- **Tableau de bord web** (`pyhunter serve`) : serveur local en lecture seule, interface sans dépendance
  (synthèse, incidents, alertes filtrables, IOC, MITRE ATT&CK, preuves, vérification SHA-256 dans le navigateur),
  CSP stricte, DOM sans HTML brut, contrôle de l'en-tête Host (anti DNS-rebinding), `--allow-host`.
- **Exports SIEM** : Elastic ECS (NDJSON, option `_bulk`), Splunk HEC, CEF ; `analyze --formats ecs,splunk,cef` ou
  `export --report rapport.json` ; identifiants stables (réimport sans doublon) ; anti-injection CEF.
- **Syslog** (RFC 5424, UDP/TCP) : `export --syslog HOTE:PORT`.
- **Sigma** : `pyhunter sigma` exporte les règles (base + corrélation) ; DNS-001 signalée non exportable.
- **Docker** : image non-root, lecture seule, sans capability ; `docker-compose.yml` (cli + dashboard) ; CI Docker.
- Règles : `reponse` doit être une liste de chaînes (piège YAML « texte : texte » détecté) ; correction de COR-001.
- Codes de sortie : 3 = échec d'envoi syslog.

## 1.1.0
- **Chaîne de conservation** : SHA-256, taille et date de chaque fichier analysé + du fichier de règles, dans le rapport.
- **Incidents** : corrélation des alertes par adresse IP commune, chronologie par incident, drapeau « compromission probable ».
- **Allowlist** (`--allowlist`) : exclusion d'IP/CIDR légitimes (scanner interne) pour réduire les faux positifs.
- **Exports** : `alertes.csv` (protégé contre l'injection de formules), couche `attack_layer.json` pour MITRE ATT&CK Navigator ; sélection via `--formats`.
- **Journalisation** standard (`logging`), options `-v` / `-q`.
- **Packaging** : `pyproject.toml`, commande `pyhunter`, CI GitHub Actions (Linux + Windows, Python 3.11-3.13).
- Enrichissement : HTTP 400 VirusTotal -> statut `invalide` (sans nouvelle tentative) ; mode sombre du rapport.

## 1.0.0
- Version initiale : ingestion PCAP/auth.log/EVTX, règles YAML, 4 détecteurs, enrichissement VirusTotal avec cache, rapport HTML/JSON.
