# Rapport d'analyse : compromission d'un serveur en laboratoire

## 1. Périmètre, sources et méthode

**Contexte.** Exercice de laboratoire sur **données synthétiques** : les adresses utilisées sont des adresses de
documentation (plages RFC 5737 et réseau privé 10.0.0.0/24), aucun trafic réel n'a été capturé. Toutes les
heures sont en **UTC**. Les horodatages de `auth.log` ne comportent pas d'année : l'année 2026 a été fournie à l'outil.

**Sources analysées.** Trois sources ont été analysées, 132 événements au total (84 paquets d'intérêt dans la capture
réseau, 31 événements d'authentification SSH, 17 événements Windows). Leurs empreintes SHA-256, calculées au moment de
l'analyse, permettent de vérifier qu'elles n'ont pas été modifiées depuis :



| Rôle | Fichier | Taille (octets) | SHA-256 |
|---|---|---|---|
| pcap | capture_lab.pcap | 7052 | `35c6e3fc3eb69e28efcaf18177587e24d5cc195291c37f9780c147cded76024b` |
| auth.log | auth.log | 3111 | `83ee1a5cfa02bb37d820f50093dbc40933a201d7e745e85d52bf4f46fc7264a6` |
| evtx | security_rdp.xml | 7140 | `4fe32de67f7a68bbeea33180618f18338018f1be137f912e2b831fcca24e81a0` |
| regles | rules.yaml | 3057 | `549e84cc3cb4d8cd3c7de3b973f5e3641995e7b872a7b214b4206619f89346e7` |







**Outil.** PyHunter 1.2.0, avec les règles du fichier `rules.yaml` (empreinte ci-dessus).

**Méthode.**
1. *Ingestion* : lecture de la capture, du journal SSH et du journal Windows dans un format commun.
2. *Détection* : règles YAML appliquées par fenêtre glissante (scan de ports, brute force SSH et RDP, requêtes DNS à
   forte entropie, connexion réussie après brute force).
3. *Corrélation* : les alertes partageant une adresse IP sont regroupées en incidents.
4. *Qualification* : correspondance avec MITRE ATT&CK et enrichissement des indicateurs par VirusTotal.
5. *Restitution* : rapport HTML et JSON, tableau de bord.

**Limites de la méthode.** Les seuils sont des choix de laboratoire (voir `docs/regles_de_detection.md`) ; le
regroupement en incidents repose sur une adresse commune, c'est un indice et non une preuve.



## 2. Chronologie de l'attaque (UTC, 2026-11-20)

Chaque ligne renvoie à une preuve. « Prouvé » : lu directement dans une source. « Inféré » : déduit, à confirmer.

### 2.1 Activité normale (écartée de l'analyse)

| Heure | Événement | Preuve | Pourquoi ce n'est pas une alerte |
|---|---|---|---|
| 09:02:00 et 09:11:40 | Connexions SSH réussies du compte `devops` depuis `10.0.0.20` | `auth.log` (`Accepted publickey`) | Authentification par clé, réseau interne |
| 09:05:00 | Connexion Windows réussie du compte `jdupont` depuis `10.0.0.30` | Journal Windows (4624) | Isolée, réseau interne, aucun échec avant |
| 09:05:00, 09:05:40, 09:06:35 | 3 échecs SSH du compte `test` depuis `198.51.100.7` | `auth.log` (`Failed password`) | 3 échecs, très en dessous du seuil de 10 (règle BF-001) |

### 2.2 Séquence d'attaque

| Heure | Événement | Preuve | Certitude |
|---|---|---|---|
| 09:14:00 à 09:14:03 | `203.0.113.45` envoie des paquets SYN vers 40 ports distincts de `10.0.0.5` en 4 secondes | Capture réseau, alerte SCAN-001 | Prouvé |
| 09:15:00 à 09:15:48 | 25 échecs d'authentification SSH depuis `203.0.113.45`, 8 comptes ciblés (`admin`, `root`, `oracle`, `ubuntu`, `postgres`, `guest`, `git`, `deploy`) | `auth.log`, alerte BF-001 | Prouvé |
| 09:15:52 | Connexion SSH **réussie** du compte `admin` depuis `203.0.113.45`, 4 secondes après le dernier échec | `auth.log` (`Accepted password`), alerte COR-001 | Prouvé |
| 09:16:00 à 09:16:40 | 15 échecs de connexion Windows (type réseau) depuis `203.0.113.99`, 5 comptes ciblés | Journal Windows (4625), alerte BF-002 | Prouvé |
| 09:16:48 | Connexion RDP **réussie** du compte `administrator` depuis `203.0.113.99`, 8 secondes après le dernier échec | Journal Windows (4624, type 10), alerte COR-001 | Prouvé |
| 09:18:00 à 09:18:55 | `10.0.0.5` émet 12 requêtes DNS vers des sous-domaines aléatoires de `c2-lab.example`, dont 9 dépassent le seuil d'entropie | Capture réseau, alerte DNS-001 | Prouvé |

### 2.3 Ce que la chronologie ne prouve pas

- **Le lien entre la connexion SSH et l'hôte `10.0.0.5` est une inférence.** `auth.log` n'indique que le nom de machine
  `srv01`, pas son adresse. Le rapprochement repose sur le fait que `203.0.113.45` a scanné `10.0.0.5` puis que
  `10.0.0.5` a émis le trafic DNS suspect (*inféré*).
- **Le lien entre le tunnel DNS et l'accès SSH est également une hypothèse** : le DNS suspect commence environ
  2 minutes 08 après la connexion `admin`, ce qui est cohérent avec une prise de contrôle, sans le démontrer.
- **L'hôte Windows de l'incident INC-002 n'a pas d'adresse IP dans les données** : le journal indique seulement le nom
  de la machine (`SRV-WIN01`).
- **Aucune donnée ne montre ce que l'attaquant a fait après les connexions** (commandes, fichiers, mouvement latéral).