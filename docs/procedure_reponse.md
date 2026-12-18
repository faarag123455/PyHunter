# Procédure de réponse – alertes PyHunter (à destination du SOC)

Structurée selon les phases du NIST SP 800-61r2. Les actions détaillées par règle figurent aussi
dans chaque alerte du rapport (champ `reponse` des règles YAML).

## 1. Préparation (en amont)
- Règles PyHunter versionnées et relues ; clé VirusTotal en variable d'environnement.
- Journaux centralisés en lecture seule (auth.log, Security EVTX, captures PCAP).

## 2. Détection et analyse
1. Lire la **synthèse** du rapport : traiter d'abord les alertes `critique` (COR-001), puis `haute`, `moyenne`.
2. Pour chaque alerte : vérifier les **preuves** (échantillon d'événements) et la période.
3. Consulter le verdict **CTI** des IOC (`malveillant`, `suspect`, `sain`, `inconnu`, `non_enrichi`).
   Un IOC `non_enrichi` n'est **pas** « sain » : relancer en ligne.
4. Qualifier : vrai positif / faux positif (scanner interne autorisé, test d'intrusion planifié ?).
5. Reconstituer la chaîne (Kill Chain) : reconnaissance (SCAN-001) → accès (BF-001/002) →
   compte valide (COR-001) → C2 / exfiltration (DNS-001).

## 3. Confinement
| Situation | Action |
|---|---|
| IP source malveillante | Blocage au pare-feu / liste de blocage temporaire |
| COR-001 (succès après brute force) | Couper la session, **isoler l'hôte**, désactiver le compte |
| DNS-001 (tunnel/DGA) | Sinkhole des domaines au résolveur, isoler l'hôte émetteur |
| RDP exposé | Retirer l'exposition directe, imposer VPN + NLA |

## 4. Éradication
- Réinitialiser les identifiants des comptes ciblés/compromis ; révoquer clés SSH et sessions.
- Rechercher la persistance : `authorized_keys`, clés Run/RunOnce, services, tâches planifiées, cron.
- Supprimer binaires/scripts déposés ; vérifier l'intégrité des hôtes touchés.

## 5. Récupération
- Remise en service après vérification (absence de nouvelles alertes, journaux propres).
- Surveillance renforcée 7 jours : relancer PyHunter quotidiennement sur les nouveaux journaux.

## 6. Post-incident
- Consigner : chronologie, IOC, décisions, preuves (conserver PCAP et journaux d'origine + empreintes SHA-256).
- Leçons apprises : durcissement (clés SSH, verrouillage de comptes, 2FA), ajustement des seuils de règles.
- Mettre à jour `rules/rules.yaml` (seuils, listes blanches) et rejouer les tests.

## 7. Application au scénario de laboratoire (2026-11-20, UTC)

**INC-001** : source externe `203.0.113.45`, cible `10.0.0.5`. Scan de 40 ports (09:14:00, 3 s), brute force SSH de
25 échecs (09:15:00 à 09:15:48, 8 comptes ciblés), connexion réussie du compte `admin` à 09:15:52 (compromission
probable), puis tunnel DNS depuis `10.0.0.5` vers `c2-lab.example` (09:18:00 à 09:18:55).

**INC-002** : source externe `203.0.113.99`. Brute force RDP de 15 échecs (09:16:00 à 09:16:40, 5 comptes ciblés),
connexion réussie du compte `administrator` à 09:16:48 (hôte SRV-WIN01).

| Phase | INC-001 (SSH, hôte 10.0.0.5) | INC-002 (RDP, SRV-WIN01) |
|---|---|---|
| Confinement | Bloquer `203.0.113.45` au pare-feu. Isoler `10.0.0.5` du réseau. Mettre `c2-lab.example` en sinkhole au résolveur DNS. Désactiver la session et le compte `admin`. | Bloquer `203.0.113.99`. Couper la session RDP du compte `administrator`. Retirer l'exposition directe de RDP (VPN + NLA). |
| Éradication | Réinitialiser `admin` et les 7 autres comptes ciblés. Rechercher la persistance (`authorized_keys`, cron, services) et le processus à l'origine des requêtes DNS. | Réinitialiser `administrator` et les 4 autres comptes ciblés. Rechercher la persistance (clés Run, tâches planifiées, comptes ajoutés). |
| Récupération | Remise en service après vérification. Authentification SSH par clé uniquement (`PasswordAuthentication no`). | Remise en service après vérification. Verrouillage de compte après plusieurs échecs, double authentification. |
| Preuves à conserver | `auth.log`, PCAP, empreintes SHA-256 du rapport PyHunter. | Export EVTX (4624 et 4625), empreintes SHA-256. |

**Critères de clôture.** Aucune nouvelle alerte BF-001, BF-002, COR-001, SCAN-001 ou DNS-001 en relançant PyHunter
sur les journaux des 7 jours suivants ; aucune connexion réussie depuis les deux adresses sources ;
`c2-lab.example` bloqué et plus interrogé.

**Hypothèses à confirmer.** Le lien entre la connexion SSH réussie et l'hôte `10.0.0.5` est une inférence (adresse
commune dans le scan et dans le tunnel DNS) : `auth.log` ne contient que le nom de machine `srv01`, pas son adresse IP.
Les adresses sont des adresses de documentation, sans attribution possible à un acteur réel.