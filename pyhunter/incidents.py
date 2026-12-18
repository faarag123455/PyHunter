"""Corrélation des alertes en incidents.

Critère de regroupement : deux alertes qui partagent une adresse IP (source ou cible) font
partie du même incident (composantes connexes, union-find). Exemple : un scan 203.0.113.45 -> 10.0.0.5
et un tunnel DNS émis par 10.0.0.5 sont reliés par l'hôte 10.0.0.5.

Limite assumée : c'est un indice de corrélation, pas une preuve d'unicité de l'acteur ; un hôte
partagé (passerelle, résolveur) pourrait relier à tort deux incidents distincts : à valider.
"""
from __future__ import annotations

from collections import defaultdict

from . import mitre
from .models import SEV_RANK, SEVERITES


def build_incidents(alerts):
    n = len(alerts)
    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    owner = {}
    for i, a in enumerate(alerts):
        for ip in {a.src_ip, a.dst_ip} - {None, "inconnue"}:
            if ip in owner:
                parent[find(i)] = find(owner[ip])
            else:
                owner[ip] = i

    groups = defaultdict(list)
    for i in range(n):
        groups[find(i)].append(alerts[i])

    raw = []
    for members in groups.values():
        members.sort(key=lambda a: (a.debut, -SEV_RANK[a.severite]))
        sev = max(members, key=lambda a: SEV_RANK[a.severite]).severite
        ips = sorted({ip for a in members for ip in (a.src_ip, a.dst_ip)
                      if ip and ip != "inconnue"})
        tactics = list(dict.fromkeys(mitre.lookup(a.attack)["tactique"] for a in members))
        raw.append({
            "severite": sev,
            "compromission_probable": any(a.attack == "T1078" for a in members),
            "adresses": ips,
            "debut": members[0].debut,
            "fin": max(a.fin for a in members),
            "tactiques": tactics,
            "alertes": [a.id for a in members],
            "_membres": members,
            "chronologie": [{"debut": a.debut, "regle": a.id, "titre": a.titre, "severite": a.severite,
                             "tactique": mitre.lookup(a.attack)["tactique"],
                             "technique": a.attack} for a in members],
        })
    raw.sort(key=lambda g: (-SEVERITES.index(g["severite"]), g["debut"]))
    for k, g in enumerate(raw, 1):
        g["id"] = f"INC-{k:03d}"
    return raw


def alert_to_incident(incidents) -> dict:
    """id d'alerte (index objet) -> id d'incident, pour annoter chaque alerte."""
    return {id(a): inc["id"] for inc in incidents for a in inc["_membres"]}
