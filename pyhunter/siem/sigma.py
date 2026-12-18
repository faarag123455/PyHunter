"""Export des règles PyHunter vers Sigma (règles de base + règles de corrélation Sigma v2).

Sigma décrit des détections portant sur un événement ; les seuils dans le temps (« >= 10 échecs en 60 s »)
s'expriment avec les *règles de corrélation* (`event_count`, `value_count`, `temporal_ordered`).

Traduction :
  echecs_auth          -> règle de base (échec d'authentification) + corrélation `event_count`
  ports_distincts      -> règle de base (connexion Zeek sans réponse) + corrélation `value_count`
  succes_apres_echecs  -> corrélation `event_count` (rafale) puis `temporal_ordered` (rafale -> succès)
  entropie_dns         -> NON exportable : Sigma n'a pas de fonction d'entropie (liste `skipped`)

Limites assumées (écrites dans la `description` de chaque règle) :
  * journaux texte Linux : Sigma n'extrait pas de champs ; `src_ip` suppose un pipeline d'extraction
    (regex `from (\\S+) port`) côté backend ;
  * SYN sans ACK est approché par `conn_state` Zeek (S0, REJ, RSTO) ;
  * le support des corrélations imbriquées dépend du backend.
Le résultat doit être validé avec `sigma check` (pySigma) avant déploiement.
"""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

import yaml

from .. import mitre

LEVEL = {"faible": "low", "moyenne": "medium", "haute": "high", "critique": "critical"}
FALSE_POSITIVES = {
    "echecs_auth": ["Utilisateur légitime qui se trompe de mot de passe", "Automate ou supervision mal configuré"],
    "ports_distincts": ["Scanner de vulnérabilités autorisé", "Outil de découverte réseau"],
    "succes_apres_echecs": ["Utilisateur légitime réussissant après plusieurs erreurs de saisie"],
}
WIN_LOGON = {"rdp": 10, "network": 3, "console": 2, "unlock": 7}
SRC_TAG = {"auth.log": "auth_log", "evtx": "evtx", "pcap": "pcap"}
SRC_LABEL = {"auth.log": "Linux auth.log", "evtx": "Windows Security", "pcap": "Zeek conn"}


def _slug(rule_id: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", rule_id.lower()).strip("_")


def _uuid(rule_id: str, kind: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://pyhunter.local/sigma/{rule_id}/{kind}"))


def _timespan(seconds: int) -> str:
    if seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    return f"{seconds // 60}m" if seconds % 60 == 0 else f"{seconds}s"


def _tags(attack: str):
    tags = []
    for tactic in mitre.lookup(attack)["tactique"].split(" / "):
        if tactic.strip() and tactic.strip() != "Inconnue":
            tags.append("attack." + re.sub(r"[^a-z]+", "_", tactic.strip().lower()))
    return tags + [f"attack.{attack.lower()}"]


def _meta(rule, kind, name, title, today, extra_desc=""):
    return {
        "title": title, "name": name, "id": _uuid(rule.id, kind), "status": "experimental",
        "description": (rule.description or rule.titre) + (" " + extra_desc if extra_desc else ""),
        "references": [mitre.lookup(rule.attack)["url"]], "author": "PyHunter", "date": today,
        "tags": _tags(rule.attack), "level": LEVEL[rule.severite],
        "falsepositives": FALSE_POSITIVES.get(rule.metric, ["À évaluer selon le contexte"]),
    }


def _strip(doc):
    """Une règle de base (informational) ne porte ni tags ATT&CK, ni références, ni faux positifs : c'est la
    règle de corrélation qui qualifie la menace."""
    for key in ("tags", "references", "falsepositives"):
        doc.pop(key, None)
    return doc


def _base_failure(rule, src, name, today):
    doc = _meta(rule, f"base-fail-{src}", name, f"{rule.titre} : échec d'authentification ({SRC_LABEL[src]})", today,
                "Règle de base (comptée par la règle de corrélation associée).")
    if src == "auth.log":
        doc["logsource"] = {"product": "linux", "service": "auth"}
        doc["detection"] = {"keywords": ["Failed password for", "Failed publickey for",
                                         "Failed keyboard-interactive/pam for"], "condition": "keywords"}
        doc["fields"] = ["src_ip", "user"]
        group = ["src_ip"]
    else:
        sel = {"EventID": 4625}
        types = [WIN_LOGON[s] for s in map(str, rule.params.get("service", [])) if s in WIN_LOGON]
        if types:
            sel["LogonType"] = types if len(types) > 1 else types[0]
        doc["logsource"] = {"product": "windows", "service": "security"}
        doc["detection"] = {"selection": sel, "condition": "selection"}
        doc["fields"] = ["IpAddress", "TargetUserName"]
        group = ["IpAddress"]
    doc["level"] = "informational"                       # la base ne doit pas alerter seule
    return _strip(doc), group


def _base_success(rule, src, name, today):
    doc = _meta(rule, f"base-ok-{src}", name, f"{rule.titre} : authentification réussie ({SRC_LABEL[src]})", today,
                "Règle de base (maillon final de la séquence).")
    if src == "auth.log":
        doc["logsource"] = {"product": "linux", "service": "auth"}
        doc["detection"] = {"keywords": ["Accepted password for", "Accepted publickey for",
                                         "Accepted keyboard-interactive/pam for"], "condition": "keywords"}
        doc["fields"] = ["src_ip", "user"]
    else:
        doc["logsource"] = {"product": "windows", "service": "security"}
        doc["detection"] = {"selection": {"EventID": 4624, "LogonType": [3, 10]}, "condition": "selection"}
        doc["fields"] = ["IpAddress", "TargetUserName"]
    doc["level"] = "informational"
    return _strip(doc)


def _correlation(rule, kind, name, title, today, ctype, rules, group, timespan, condition, extra_desc=""):
    doc = _meta(rule, kind, name, title, today, extra_desc)
    doc["correlation"] = {"type": ctype, "rules": rules, "group-by": group,
                          "timespan": _timespan(timespan), "condition": condition}
    return doc


def _export_rule(rule, today):
    """Retourne (documents, raison_si_ignorée)."""
    slug, docs = _slug(rule.id), []
    if rule.metric == "entropie_dns":
        return None, ("Sigma n'a pas de fonction d'entropie de Shannon : implémentez cette détection côté SIEM "
                      "(ex. Elastic ML / SPL) ou gardez PyHunter pour celle-ci.")
    if rule.metric == "ports_distincts":
        if "pcap" not in rule.sources:
            return None, "source non prise en charge pour cette métrique"
        base = _meta(rule, "base-syn", f"pyhunter_{slug}_base", f"{rule.titre} : tentative de connexion TCP sans réponse", today,
                     "SYN sans ACK approché par conn_state Zeek (S0, REJ, RSTO).")
        base["logsource"] = {"product": "zeek", "service": "conn"}
        base["detection"] = {"selection": {"proto": "tcp", "conn_state": ["S0", "REJ", "RSTO"]}, "condition": "selection"}
        base["fields"] = ["id.orig_h", "id.resp_h", "id.resp_p"]
        base["level"] = "informational"
        docs.append(_strip(base))
        docs.append(_correlation(rule, "corr", f"pyhunter_{slug}", rule.titre, today, "value_count",
                                 [base["name"]], ["id.orig_h", "id.resp_h"], rule.fenetre,
                                 {"gte": rule.min_count, "field": "id.resp_p"}))
        return docs, None
    sources = [s for s in rule.sources if s in ("auth.log", "evtx")]
    if not sources:
        return None, "aucune source Linux/Windows exportable pour cette règle"
    multi = len(sources) > 1
    for src in sources:
        tag = SRC_TAG[src]
        suffix = f"_{tag}" if multi else ""
        label = f" ({SRC_LABEL[src]})" if multi else ""
        if rule.metric == "echecs_auth":
            base, group = _base_failure(rule, src, f"pyhunter_{slug}_base_{tag}", today)
            docs.append(base)
            docs.append(_correlation(rule, f"corr-{src}", f"pyhunter_{slug}{suffix}", rule.titre + label, today,
                                     "event_count", [base["name"]], group, rule.fenetre, {"gte": rule.min_count}))
        elif rule.metric == "succes_apres_echecs":
            fail, group = _base_failure(rule, src, f"pyhunter_{slug}_fail_{tag}", today)
            ok = _base_success(rule, src, f"pyhunter_{slug}_success_{tag}", today)
            burst = _correlation(rule, f"burst-{src}", f"pyhunter_{slug}_burst{suffix}",
                                 f"{rule.titre} : rafale d'échecs{label}", today, "event_count",
                                 [fail["name"]], group, rule.fenetre,
                                 {"gte": int(rule.params.get("echecs_min", 5))})
            burst["level"] = "informational"
            _strip(burst)
            seq = _correlation(rule, f"seq-{src}", f"pyhunter_{slug}{suffix}", rule.titre + label, today,
                               "temporal_ordered", [burst["name"], ok["name"]], group, rule.fenetre,
                               {"gte": 1}, "Séquence : rafale d'échecs puis authentification réussie (même source).")
            del seq["correlation"]["condition"]          # temporal_ordered : pas de condition de comptage
            docs.extend([fail, ok, burst, seq])
        else:
            return None, f"métrique {rule.metric} non prise en charge"
    return docs, None


def export_sigma(rules, today=None):
    """Retourne ({nom_de_fichier: texte_yaml}, [{id, titre, raison}]) ; une règle PyHunter = un fichier multi-documents."""
    today = today or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    files, skipped = {}, []
    for rule in rules:
        docs, reason = _export_rule(rule, today)
        if docs is None:
            skipped.append({"id": rule.id, "titre": rule.titre, "raison": reason})
            continue
        header = (f"# Généré par PyHunter à partir de la règle {rule.id} ({rule.condition_text}).\n"
                  "# À valider avec `sigma check` avant déploiement ; voir les limites dans la description.\n")
        files[f"pyhunter_{_slug(rule.id)}.yml"] = header + yaml.safe_dump_all(
            docs, sort_keys=False, allow_unicode=True, default_flow_style=False, width=100)
    return files, skipped


def write_sigma(rules, outdir, today=None):
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    files, skipped = export_sigma(rules, today)
    for name, text in files.items():
        (out / name).write_text(text, encoding="utf-8")
    return sorted(out / n for n in files), skipped
