# PyHunter

Chasse aux menaces **sans SIEM** : PyHunter analyse des captures réseau (**PCAP**) et des journaux
d'authentification (**auth.log**, **EVTX**) d'une machine compromise en laboratoire, détecte l'attaque,
la qualifie (corrélation en incidents, MITRE ATT&CK, enrichissement VirusTotal) et produit un rapport
(HTML, JSON, CSV), un **tableau de bord web**, des **exports SIEM** (ECS, Splunk, CEF, syslog) et des **règles Sigma**.

Projet 2 : module CyberOps (ING-5-SSIR-S9-P3). Compétences : SSIR-CT-02, SSIR-CBS-09.

## Fonctionnalités

| Domaine | Contenu |
|---|---|
| **Ingestion** | PCAP/PCAPNG (scapy, avec repli sur un parseur intégré), `auth.log` (syslog et ISO, `.gz`), Windows Security `.evtx` ou export XML |
| **Détection** | brute force SSH/RDP, scan de ports, DNS à forte entropie (DGA / tunnel), connexion réussie après brute force ; règles **YAML** modifiables sans toucher au code |
| **Qualification** | incidents (alertes corrélées par IP commune), MITRE ATT&CK, VirusTotal avec cache, mode hors ligne et quota |
| **Preuves** | SHA-256, taille et date de chaque fichier analysé (chaîne de conservation), vérifiable dans le dashboard |
| **Faux positifs** | allowlist d'IP/CIDR (scanner interne autorisé), seuils par règle, listes blanches DNS |
| **Sorties** | HTML, JSON, CSV (anti-injection de formules), couche ATT&CK Navigator |
| **Dashboard** | interface web locale en lecture seule (synthèse, incidents, alertes, IOC, MITRE, preuves) |
| **SIEM** | Elastic ECS, Splunk HEC, CEF, envoi syslog RFC 5424 (UDP/TCP) |
| **Sigma** | export des règles (règles de base + corrélation) |
| **Déploiement** | Docker durci (non-root, lecture seule, sans capability), Compose, CI GitHub Actions |

## Installation

```bash
python -m venv .venv && source .venv/bin/activate        # Windows : .venv\Scripts\activate
pip install -r requirements.txt
# ou en mode développeur (ajoute la commande `pyhunter`) :
pip install -e ".[dev]"
```

Python 3.11+. `scapy` et `python-evtx` sont optionnels : sans scapy, un parseur PCAP intégré (PCAP classique)
prend le relais ; sans python-evtx, utilisez un export XML. Docker : voir [docs/DEPLOIEMENT.md](docs/DEPLOIEMENT.md).

## Démo en 2 commandes

```bash
python -m pyhunter demo                                  # données synthétiques -> rapport_demo/
python -m pyhunter serve --dir rapport_demo --open       # dashboard sur http://127.0.0.1:8765
```

`demo` génère `samples/` (PCAP + auth.log + EVTX XML, adresses RFC 5737 : aucun trafic réel), analyse, et
écrit `rapport_demo/` (`rapport.html`, `rapport.json`, `alertes.csv`, `attack_layer.json`).
Laissez la fenêtre du terminal ouverte tant que le dashboard est utilisé (`Ctrl+C` pour l'arrêter).

## Commandes

| Commande | Rôle |
|---|---|
| `analyze` | analyser des captures et journaux, écrire les rapports |
| `serve` | tableau de bord web sur des rapports existants (ou glisser-déposer un `rapport.json`) |
| `export` | exporter un `rapport.json` existant vers un SIEM (ECS, Splunk, CEF) ou l'envoyer en syslog |
| `sigma` | exporter les règles au format Sigma |
| `demo` | générer des données de laboratoire et les analyser |

```bash
python -m pyhunter analyze --pcap capture.pcap --authlog auth.log --year 2026 --evtx security.xml --out rapport
python -m pyhunter analyze ... --formats html,json,csv,navigator,ecs,splunk,cef
python -m pyhunter export --report rapport/rapport.json --formats cef --syslog 10.0.0.9:514 --syslog-proto tcp
python -m pyhunter sigma --out sigma/
python -m pyhunter serve --dir rapport --port 9000
```

Options principales de `analyze` :

| Option | Rôle |
|---|---|
| `--pcap / --authlog / --evtx` | entrées, répétables (`auth.log.gz` accepté) |
| `--rules` | règles YAML (défaut `rules/rules.yaml`) |
| `--allowlist` | IP/CIDR légitimes à ignorer (voir `rules/allowlist.example.yaml`) |
| `--formats` | `html,json,csv,navigator` par défaut ; `ecs,splunk,cef` en option |
| `--year` | année des horodatages syslog (qui n'en ont pas) ; UTC supposé |
| `--offline` / `--no-enrich` | aucun appel réseau (cache seul) / pas d'enrichissement |
| `--cache`, `--cache-ttl-days` | cache JSON des IOC (modifiable à la main) |
| `--vt-delay`, `--vt-max` | pause entre appels (quota gratuit : 4/min) et plafond d'IOC interrogés |
| `--pcap-backend` | `auto` \| `scapy` \| `builtin` |
| `--fail-on SEV` | code de sortie 1 si alerte ≥ sévérité (CI) |
| `-v` / `-q` | journalisation détaillée / erreurs seulement |

**VirusTotal** : `export VT_API_KEY=...` (PowerShell : `$env:VT_API_KEY="..."`). La clé n'est lue que dans
l'environnement, jamais dans le code, les rapports ni l'image Docker.

**EVTX sous Windows** : `wevtutil qe Security /q:"*[System[(EventID=4624 or EventID=4625)]]" /f:xml > security.xml`

| Code de sortie | Signification |
|---|---|
| 0 | succès |
| 1 | `--fail-on` : alerte ≥ sévérité demandée |
| 2 | entrée, règle ou configuration invalide |
| 3 | échec d'envoi syslog |

## Pipeline

```
PCAP / auth.log / EVTX -> ingestion -> schéma commun (Event) -> allowlist -> moteur de règles YAML
  -> alertes -> incidents -> enrichissement IOC (VirusTotal + cache) -> rapport
  -> HTML / JSON / CSV / ATT&CK Navigator  |  ECS / Splunk / CEF / syslog  |  dashboard web
```

| Module | Rôle |
|---|---|
| `ingest/pcap.py` | SYN et requêtes DNS (scapy ou parseur stdlib) |
| `ingest/authlog.py` | échecs/succès `sshd`, formats syslog et ISO, `.gz` |
| `ingest/evtx.py` | 4625 / 4624 (RDP = LogonType 10, réseau/NLA = 3) |
| `rules.py` | chargement et validation stricte des règles |
| `detectors.py` | fenêtre glissante, entropie de Shannon, corrélation |
| `incidents.py` | regroupement des alertes en incidents |
| `allowlist.py` | exclusion d'IP/CIDR légitimes |
| `enrich.py` | client VirusTotal v3, cache, quota, hors ligne |
| `custody.py` | empreintes SHA-256 des preuves |
| `report.py`, `exports.py`, `mitre.py` | rapport HTML/JSON, CSV, couche Navigator, table ATT&CK |
| `siem/formats.py` | ECS, Splunk HEC, CEF (échappement anti-injection) |
| `siem/syslog.py` | envoi RFC 5424 en UDP/TCP |
| `siem/sigma.py` | règles Sigma de base et de corrélation |
| `web/server.py`, `web/static/` | dashboard : serveur lecture seule + interface sans framework |

## Règles YAML

```yaml
- id: BF-001
  titre: Brute force SSH
  source: auth.log            # ou [auth.log, evtx]
  condition: echecs_auth >= 10
  fenetre: 60s                # s | m | h
  severite: haute             # faible | moyenne | haute | critique
  attack: T1110
  service: [ssh]
  reponse:
    - "Bloquer l'IP source"   # entre guillemets si le texte contient « : »
```

| Métrique | Détection | Paramètres optionnels |
|---|---|---|
| `echecs_auth` | brute force SSH/RDP (par IP et service) | `service` |
| `ports_distincts` | ports SYN distincts par (source, cible) | – |
| `entropie_dns` | DGA / tunnel DNS (entropie de Shannon du libellé le plus long hors TLD) | `longueur_min`, `requetes_min`, `liste_blanche` |
| `succes_apres_echecs` | corrélation : succès après rafale d'échecs (T1078) | `echecs_min`, `service` |

Une règle invalide (champ manquant, métrique inconnue, doublon, action non textuelle…) arrête l'outil avec un
message précis. Une rafale = **une** alerte (les fenêtres glissantes qui se chevauchent sont fusionnées).

## Sécurité

Les journaux, noms DNS et comptes sont **contrôlés par l'attaquant** ; tout ce qui les affiche ou les exporte est durci :

* **HTML / dashboard** : échappement systématique ; le front construit le DOM via `textContent` (aucun HTML brut, ni `eval`,
  ni style en ligne) ; CSP stricte ; liens externes validés. Un test charge un rapport piégé dans un navigateur.
* **Serveur du dashboard** : lecture seule, écoute sur `127.0.0.1`, contrôle de l'en-tête `Host` (anti DNS-rebinding),
  identifiants de rapport opaques (pas de path traversal). **Aucune authentification** : ne pas l'exposer sur un réseau non maîtrisé.
* **Exports** : CSV protégé contre l'injection de formules ; CEF échappé (`\`, `|`, `=`, retours à la ligne) ; JSON sérialisé.
* **XML** : `defusedxml` (entités et DTD refusées). **Secrets** : clé VirusTotal uniquement via l'environnement.
* **Docker** : utilisateur non privilégié, système de fichiers en lecture seule, `cap_drop: ALL`, `no-new-privileges`, port en loopback.

## Tests

```bash
python -m unittest discover -s tests -v      # ou : pytest
```

104 tests : fenêtre glissante, entropie, validation des règles, parsing (dont XML hostile), chaque détecteur,
bruit sous le seuil, VirusTotal simulé (200/400/401/404/429/réseau), cache/TTL/quota/hors ligne, intégrité SHA-256,
allowlist, incidents, exports CSV/ECS/Splunk/CEF (dont injections), syslog sur sockets locaux, cohérence des règles
Sigma, serveur du dashboard (API, Host, lecture seule, path traversal), garde-fous du front (aucun sink dangereux),
politique de sécurité du Dockerfile/Compose et simulation du conteneur en lecture seule (POSIX non-root).

## Limites connues

* **Entropie** : sur un libellé hexadécimal de 32 caractères, ~25 % des noms passent sous 3,5 bits (9 requêtes
  sur 12 détectées dans la démo). D'où `requetes_min` : on alerte sur la répétition, pas sur un nom isolé.
* **Domaine parent** approximé par les 2 derniers libellés (pas de liste des suffixes publics : `co.uk` mal géré).
* **Scan** : seul le scan vertical SYN est détecté (pas le scan horizontal ni UDP/FIN/Xmas).
* **Brute force distribué / password spraying lent** : un seuil par IP ne le voit pas.
* **Incidents** : regroupement par IP commune = indice de corrélation ; un hôte partagé peut relier à tort deux attaques.
* **PCAP builtin** : PCAP classique uniquement, DNS sur UDP/53, pas de défragmentation.
* **Horodatages syslog** : année fournie par `--year`, fuseau UTC supposé.
* **Sigma** : DNS-001 non exportable (pas d'entropie) ; export à valider avec `sigma check`.
* **Syslog** : sans TLS. **Dashboard** : sans authentification.
* Non vérifié par l'auteur : `docker build/compose up`, ingestion dans un vrai SIEM, validation pySigma
  (voir `docs/DEPLOIEMENT.md`, section 5).

## Documentation

* [docs/DEPLOIEMENT.md](docs/DEPLOIEMENT.md) : Docker, exports SIEM, Sigma, codes de sortie, périmètre vérifié.
* [docs/procedure_reponse.md](docs/procedure_reponse.md) : procédure de réponse à incident (phases NIST SP 800-61).
* [CHANGELOG.md](CHANGELOG.md).

## Contraintes du projet

Données synthétiques uniquement (plages RFC 5737, aucun trafic réel). Le cache VirusTotal de la démo contient des
valeurs **fictives**.
