# Règles de détection PyHunter

## BF-001 : Brute force SSH

| Champ | Valeur |
|---|---|
| Objectif | Détecter une rafale d'échecs d'authentification SSH depuis une même adresse |
| Technique ATT&CK | T1110 (Brute Force), tactique Credential Access |
| Source de données | `auth.log` (lignes `Failed password / publickey ... for ... from <IP>`) |
| Condition | `echecs_auth >= 10` |
| Fenêtre | 60 secondes |
| Sévérité | haute |

**Logique.** Les échecs sont regroupés par couple (adresse source, service). Une fenêtre glissante de
60 s compte les échecs ; dès que 10 sont atteints, une alerte est créée. Les fenêtres qui se
chevauchent sont fusionnées : une rafale produit une seule alerte, avec le nombre de comptes ciblés.

**Justification du seuil.** Un utilisateur légitime dépasse rarement quelques essais par minute. Dix
échecs en 60 s indiquent un outil automatisé. Ce seuil est un choix de laboratoire, réglable dans
`rules/rules.yaml` sans toucher au code.

**Faux positifs possibles.** Un utilisateur qui se trompe de mot de passe ; un automate ou une
supervision mal configurée (à traiter avec l'allowlist).

**Limites (faux négatifs).** Un brute force lent (moins de 10 échecs par minute) ou distribué sur
plusieurs adresses n'est pas détecté.

**Tests associés.** `test_brute_force_ssh`, `test_bruit_sous_le_seuil_ignore` (3 échecs isolés
n'alertent pas).

**Réponse recommandée.** Voir `docs/procedure_reponse.md` (phase Confinement).

## BF-002 : Brute force RDP

| Champ | Valeur |
|---|---|
| Objectif | Détecter une rafale d'échecs de connexion Windows de type RDP ou réseau depuis une même adresse |
| Technique ATT&CK | T1110 (Brute Force), tactique Credential Access |
| Source de données | Journal Windows Security (`.evtx` ou export XML) : événement 4625, `LogonType` 10 (RDP) ou 3 (réseau, RDP avec NLA) |
| Condition | `echecs_auth >= 10` |
| Fenêtre | 60 secondes |
| Sévérité | haute |

**Logique.** Même moteur que BF-001, appliqué aux événements 4625. Les échecs sont regroupés par couple
(adresse source, type de connexion). Les deux types 10 et 3 sont retenus car RDP avec authentification au niveau
du réseau (NLA) enregistre ses échecs en type 3.

**Justification du seuil.** Identique à BF-001 : dix échecs en une minute indiquent un outil automatisé. Choix de
laboratoire, réglable dans `rules/rules.yaml`.

**Faux positifs possibles.** Un compte de service dont le mot de passe a expiré et qui réessaie en boucle ; un
utilisateur qui se trompe de mot de passe.

**Limites (faux négatifs).** Un attaquant qui alterne les types de connexion 3 et 10 est compté séparément pour
chacun et peut rester sous le seuil ; un brute force lent ou distribué n'est pas détecté. La lecture d'un fichier
`.evtx` binaire n'a pas été validée sur un journal réel (seul l'export XML l'a été).

**Tests associés.** `test_brute_force_rdp`.

**Réponse recommandée.** Voir `docs/procedure_reponse.md` (phase Confinement, restriction de l'exposition de RDP).

## COR-001 : Connexion réussie après brute force

| Champ | Valeur |
|---|---|
| Objectif | Détecter une authentification réussie juste après une rafale d'échecs depuis la même source (compromission probable) |
| Technique ATT&CK | T1078 (Valid Accounts), tactiques Initial Access et Persistence |
| Source de données | `auth.log` (SSH) et journal Windows Security (4624 réussi après 4625) |
| Condition | `succes_apres_echecs >= 1`, avec une rafale d'au moins 5 échecs (`echecs_min: 5`) |
| Fenêtre | 120 secondes |
| Sévérité | critique |

**Logique.** Une rafale est d'abord repérée (au moins 5 échecs dans la fenêtre), par couple (adresse source,
source de données). Une alerte est créée si une authentification réussie de la même adresse survient entre le début de
la rafale et 120 s après sa fin. Le regroupement se fait par source de données et non par type de connexion, car sous
Windows les échecs RDP avec NLA sont de type 3 alors que la session réussie est de type 10. L'alerte débute avec la
rafale et se termine avec le succès ; ses preuves sont plafonnées à 11 lignes (début, `[...]`, fin).

**Justification de la sévérité.** Un succès après une rafale signifie que l'attaquant a très probablement obtenu un
accès valide : c'est le passage de la tentative à la compromission, d'où la sévérité critique.

**Faux positifs possibles.** Un utilisateur légitime qui réussit après plusieurs erreurs de saisie.

**Limites (faux négatifs).** Une rafale de moins de 5 échecs, ou un succès au-delà de 120 s après la rafale, ne
déclenche pas la règle. La corrélation repose sur l'adresse source : une attaque depuis plusieurs adresses n'est pas reliée.

**Tests associés.** `test_correlation_succes_apres_echecs`, `test_cor001_preuves_plafonnees_et_debut_de_rafale`.

**Réponse recommandée.** Considérer le compte comme compromis ; voir `docs/procedure_reponse.md` (Confinement, Éradication).

## SCAN-001 : Scan de ports TCP

| Champ | Valeur |
|---|---|
| Objectif | Détecter une source qui sonde de nombreux ports d'une même cible |
| Technique ATT&CK | T1046 (Network Service Discovery), tactique Discovery |
| Source de données | Capture réseau (PCAP) : paquets TCP avec SYN sans ACK |
| Condition | `ports_distincts >= 20` |
| Fenêtre | 30 secondes |
| Sévérité | moyenne |

**Logique.** Les paquets SYN sans ACK, qui sont ce qu'envoie un scanner, sont regroupés par couple (source, cible).
Une fenêtre glissante de 30 s compte les ports de destination **distincts** ; à partir de 20, une alerte est créée.

**Justification du seuil.** Un client normal contacte très peu de ports distincts d'une même machine en 30 s.
Vingt ports distincts indiquent une énumération des services. La sévérité est moyenne car un scan seul n'est pas une
intrusion : c'est de la reconnaissance. Choix de laboratoire.

**Faux positifs possibles.** Un scanner de vulnérabilités autorisé ; un outil de découverte réseau
(à traiter avec l'allowlist).

**Limites (faux négatifs).** Seul le scan « vertical » (beaucoup de ports sur une cible) est détecté, pas le scan
horizontal (un port sur beaucoup de machines) ni les scans UDP ou furtifs (FIN, Xmas). Un scan lent (moins de 20 ports en 30 s) passe sous le seuil.

**Tests associés.** `test_scan_de_ports`.

**Réponse recommandée.** Identifier et bloquer la source ; voir `docs/procedure_reponse.md` (Confinement).

## DNS-001 : Requêtes DNS à forte entropie

| Champ | Valeur |
|---|---|
| Objectif | Détecter des noms de domaine d'allure aléatoire, typiques d'un algorithme de génération de domaines (DGA) ou d'un tunnel DNS |
| Technique ATT&CK | T1071.004 (Application Layer Protocol : DNS), tactique Command and Control |
| Source de données | Capture réseau (PCAP) : requêtes DNS sur UDP/53 |
| Condition | `entropie_dns >= 3.5` bits par caractère |
| Fenêtre | 120 secondes |
| Sévérité | haute |

**Logique.** Pour chaque requête, on retient le libellé le plus long du nom (hors extension comme `.com`) et on
calcule son entropie de Shannon. Un libellé est suspect s'il fait au moins 12 caractères (`longueur_min`), atteint le
seuil d'entropie et n'appartient pas à la liste blanche (CDN légitimes : `cloudfront.net`, `akamaiedge.net`,
`amazonaws.com`, `googleusercontent.com`). Une alerte est créée si une même machine émet au moins 5 requêtes
suspectes dans la fenêtre (`requetes_min`). L'indicateur retenu est le domaine parent (par exemple `c2-lab.example`),
pas chaque sous-domaine aléatoire.

**Justification des seuils.** Du texte lisible a une entropie d'environ 2 à 3 bits par caractère ; des chaînes
aléatoires hexadécimales s'en rapprochent de 4. Le seuil de 3,5 sépare ces deux familles. Choix de laboratoire.

**Faux positifs possibles.** Des CDN ou services légitimes utilisant des noms générés (réduits par la liste blanche).

**Limites (faux négatifs).** L'entropie est peu fiable sur un nom isolé : sur un libellé hexadécimal de 32 caractères,
environ un quart des noms passent sous 3,5 bits (dans la démonstration, 9 requêtes sur 12 sont détectées). C'est pourquoi la règle
exige au moins 5 requêtes suspectes plutôt que d'alerter sur un nom seul. Un tunnel DNS à faible débit ou à noms lisibles n'est pas détecté.
Le domaine parent est approximé par les deux derniers libellés (les suffixes comme `co.uk` sont mal gérés).

**Tests associés.** `test_dns_entropie`, `test_dns_liste_blanche`.

**Réponse recommandée.** Bloquer le domaine au résolveur DNS (sinkhole) et isoler la machine émettrice ; voir `docs/procedure_reponse.md`.