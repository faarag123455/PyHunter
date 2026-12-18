# Déploiement et intégration SIEM de PyHunter

## 1. Docker

Prérequis : Docker Engine + Compose v2. L'image ne contient que le code d'exécution (pas de tests, pas de pytest),
tourne en **utilisateur non privilégié** (UID 10001), avec un système de fichiers **en lecture seule**, **sans aucune
capability** Linux, et ne publie le dashboard que sur la **boucle locale** de l'hôte.

```bash
mkdir -p data out cache                     # data/ = vos PCAP et journaux (montés en lecture seule)
export PYHUNTER_UID=$(id -u) PYHUNTER_GID=$(id -g)     # Linux : écrire dans ./out avec votre identité
export VT_API_KEY=...                       # optionnel ; transmise au conteneur, jamais écrite dans l'image

docker compose build

# Analyse
docker compose run --rm pyhunter analyze \
    --pcap /data/capture.pcap --authlog /data/auth.log --year 2026 \
    --out /out --cache /cache/ioc_cache.json --formats html,json,csv,navigator,ecs,splunk,cef

# Démonstration (données synthétiques générées dans /tmp, volatile)
docker compose run --rm pyhunter demo --dir /tmp/s --out /out/demo --cache /tmp/c.json

# Tableau de bord : http://127.0.0.1:8765 (lit ./out en lecture seule)
docker compose up -d dashboard
docker compose ps                           # l'état « healthy » vient de la sonde sur /api/reports
```

| Variable | Rôle |
|---|---|
| `PYHUNTER_UID` / `PYHUNTER_GID` | identité du conteneur (Linux : évite les erreurs de droits sur `./out` et `./cache`) |
| `PYHUNTER_PORT` | port publié sur l'hôte (défaut 8765) ; `--allow-host` suit automatiquement |
| `VT_API_KEY` | clé VirusTotal ; sans elle, enrichissement par le cache seulement |

Notes :
* Le conteneur écoute sur `0.0.0.0` (nécessaire dans Docker) mais le `ports:` du Compose ne l'expose que sur
  `127.0.0.1`. Le contrôle de l'en-tête `Host` (`--allow-host`) reste actif contre le DNS-rebinding. Il n'y a
  **aucune authentification** : pour un accès distant, placez un reverse proxy authentifié (TLS + SSO) devant.
* Si vous changez le nom d'hôte d'accès (ex. via un proxy), ajoutez le `--allow-host` correspondant.

## 2. Exports SIEM

| Format | Fichier | Usage |
|---|---|---|
| `ecs` | `alertes.ecs.ndjson` | Elastic Common Schema 8.11 (Elastic Security, OpenSearch) |
| `splunk` | `alertes.splunk.ndjson` | événements Splunk HEC (`sourcetype=pyhunter:alert`) |
| `cef` | `alertes.cef` | Common Event Format (ArcSight, QRadar, Sentinel, Graylog...) |

```bash
python -m pyhunter analyze ... --formats html,json,ecs,splunk,cef          # pendant l'analyse
python -m pyhunter export --report rapport/rapport.json --out siem          # depuis un rapport existant
python -m pyhunter export --report rapport/rapport.json --formats ecs --index pyhunter-alerts   # + lignes _bulk
python -m pyhunter export --report rapport/rapport.json --formats cef --syslog 10.0.0.9:514 --syslog-proto tcp
```

Les identifiants d'événement sont **stables** (empreinte de règle + période + adresses) : réimporter le même
rapport ne crée pas de doublons (avec `--index`, l'`_id` Elasticsearch est cet identifiant).

Exemples d'ingestion (à adapter à votre environnement) :

```bash
# Elasticsearch (fichier produit avec --index)
curl -s -H 'Content-Type: application/x-ndjson' -u USER -X POST 'https://ES:9200/_bulk' \
     --data-binary @siem/alertes.ecs.ndjson

# Splunk HEC
curl -s -H 'Authorization: Splunk TOKEN' 'https://SPLUNK:8088/services/collector/event' \
     --data-binary @siem/alertes.splunk.ndjson
```

Syslog : messages RFC 5424, facility `local0`, sévérité syslog dérivée de celle de l'alerte
(critique→2, haute→3, moyenne→4, faible→5), corps = ligne CEF. UDP : un datagramme par alerte (tronqué à
2048 octets, signalé dans le journal). TCP : une ligne par message. **Pas de TLS** : à utiliser sur un réseau
d'administration ou via un relais local (rsyslog/stunnel) si le réseau n'est pas de confiance.

Sécurité des exports : les valeurs viennent de journaux contrôlés par l'attaquant. En CEF, `\`, `|` (en-tête) et
`=` (extension) sont échappés et les retours à la ligne neutralisés : un nom de compte `x cs1=evil` ne peut ni
injecter un faux champ ni créer un faux événement. En JSON, l'échappement est assuré par la sérialisation.

## 3. Règles Sigma

```bash
python -m pyhunter sigma --rules rules/rules.yaml --out sigma/
```

Une règle PyHunter = un fichier YAML multi-documents (règles de base + règles de **corrélation** Sigma) :

| Règle PyHunter | Sigma |
|---|---|
| `echecs_auth` (BF-001, BF-002) | base « échec d'authentification » + corrélation `event_count` |
| `ports_distincts` (SCAN-001) | base Zeek `conn` sans réponse + corrélation `value_count` |
| `succes_apres_echecs` (COR-001) | `event_count` (rafale) puis `temporal_ordered` (rafale → succès) |
| `entropie_dns` (DNS-001) | **non exportable** (Sigma n'a pas de fonction d'entropie) : signalé à l'export |

Limites : journaux texte Linux → le champ `src_ip` suppose un pipeline d'extraction (regex `from (\S+) port`) ;
SYN sans ACK approché par `conn_state` Zeek (S0, REJ, RSTO) ; le support des corrélations imbriquées dépend du
backend. Validez et convertissez avec pySigma :

```bash
pip install sigma-cli
sigma check sigma/
sigma convert -t <backend> -p <pipeline> sigma/pyhunter_bf_002.yml
```

## 4. Codes de sortie

| Code | Signification |
|---|---|
| 0 | succès |
| 1 | `analyze --fail-on SEV` : alerte ≥ sévérité demandée |
| 2 | entrée, règle ou configuration invalide |
| 3 | échec d'envoi syslog (collecteur injoignable) |

## 5. Ce qui a été vérifié, et ce qui ne l'a pas été

Vérifié par tests automatiques : schéma et mapping ECS/Splunk/CEF, échappement et anti-injection CEF, envoi syslog
UDP/TCP sur sockets locaux, cohérence structurelle des règles Sigma (références résolues, UUID uniques, seuils),
politique de sécurité du Dockerfile et du Compose, et démonstration exécutée avec le code en **lecture seule**
sous un utilisateur non privilégié.

**Non vérifié (à tester dans votre environnement)** : `docker build` / `docker compose up` (Docker absent du
poste de développement), ingestion réelle dans Elasticsearch / Splunk / un collecteur CEF, et validation des
règles par `sigma check` (pySigma absent).
