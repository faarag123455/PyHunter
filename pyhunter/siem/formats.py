"""Exports SIEM : Elastic ECS (NDJSON), Splunk HEC (JSON) et CEF (ArcSight, QRadar, Sentinel...).

Les trois formats sont produits à partir du dictionnaire `report` (rapport.json), pas des objets internes :
on peut donc ré-exporter un ancien rapport sans refaire l'analyse.

Sécurité : les valeurs viennent de journaux contrôlés par l'attaquant (comptes, noms DNS...).
  * JSON : sérialisation par json.dumps (échappement garanti).
  * CEF  : échappement de `\\`, `|` (en-tête) et `\\`, `=` (extension), retours à la ligne neutralisés.
           Sans l'échappement de `=`, un nom de compte « x cs1=evil » injecterait un faux champ.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from .. import __version__, mitre

ECS_VERSION = "8.11.0"
RISK = {"faible": 21, "moyenne": 47, "haute": 73, "critique": 99}          # event.risk_score (0-100)
CEF_SEV = {"faible": 3, "moyenne": 5, "haute": 7, "critique": 10}          # échelle CEF 0-10
CATEGORY = {"echecs_auth": ["authentication"], "ports_distincts": ["network"], "entropie_dns": ["network"],
            "succes_apres_echecs": ["authentication", "intrusion_detection"]}
TACTIC_IDS = {"Reconnaissance": "TA0043", "Initial Access": "TA0001", "Persistence": "TA0003",
              "Credential Access": "TA0006", "Discovery": "TA0007", "Lateral Movement": "TA0008",
              "Command and Control": "TA0011", "Exfiltration": "TA0010"}
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


# ----------------------------------------------------------------------------- utilitaires
def valid_ip(value):
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return None


def epoch(iso):
    """'2026-11-20T09:14:00Z' -> secondes epoch (float), ou None si illisible."""
    try:
        return datetime.fromisoformat(str(iso).replace("Z", "+00:00")).astimezone(timezone.utc).timestamp()
    except ValueError:
        return None


def event_id(a) -> str:
    """Identifiant stable : ré-exporter le même rapport ne crée pas de doublon dans le SIEM."""
    key = "|".join(str(a.get(k, "")) for k in ("id", "debut", "fin", "src_ip", "dst_ip"))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]


def _technique(tid: str) -> dict:
    info = mitre.lookup(tid)
    base, _, sub = tid.partition(".")
    block = {"id": [base], "name": [info["nom"].split(":")[0].strip() if sub else info["nom"]],
             "reference": [f"https://attack.mitre.org/techniques/{base}/"]}
    if sub:
        block["subtechnique"] = {"id": [tid], "name": [info["nom"]],
                                 "reference": [f"https://attack.mitre.org/techniques/{base}/{sub}/"]}
    return block


def _tactics(tid: str):
    names = [t.strip() for t in mitre.lookup(tid)["tactique"].split(" / ") if t.strip() != "Inconnue"]
    ids = [TACTIC_IDS[n] for n in names if n in TACTIC_IDS]
    if not names:
        return None
    block = {"name": names}
    if len(ids) == len(names):
        block["id"] = ids
        block["reference"] = [f"https://attack.mitre.org/tactics/{i}/" for i in ids]
    return block


# ----------------------------------------------------------------------------- Elastic ECS
def to_ecs(report: dict) -> list:
    out = []
    for a in report["alertes"]:
        sev = a.get("severite", "faible")
        src, dst = valid_ip(a.get("src_ip")), valid_ip(a.get("dst_ip"))
        ioc_ips = [i["valeur"] for i in a.get("iocs", []) if i.get("type") == "ip" and valid_ip(i.get("valeur"))]
        domains = [i["valeur"] for i in a.get("iocs", []) if i.get("type") == "domain"]
        related_ip = list(dict.fromkeys([ip for ip in (src, dst, *ioc_ips) if ip]))
        threat = {"framework": "MITRE ATT&CK", "technique": _technique(a["attack"])}
        tactic = _tactics(a["attack"])
        if tactic:
            threat["tactic"] = tactic
        doc = {
            "@timestamp": a["debut"],
            "ecs": {"version": ECS_VERSION},
            "event": {"kind": "alert", "category": CATEGORY.get(a.get("metrique"), ["intrusion_detection"]),
                      "type": ["info"], "action": a.get("metrique", ""), "id": event_id(a),
                      "dataset": "pyhunter.alert", "module": "pyhunter", "provider": a.get("source", ""),
                      "severity": CEF_SEV.get(sev, 3), "risk_score": RISK.get(sev, 21),
                      "start": a["debut"], "end": a["fin"]},
            "message": a.get("resume", ""),
            "rule": {"id": a["id"], "name": a.get("titre", "")},
            "threat": threat,
            "tags": ["pyhunter", f"attack.{a['attack'].lower()}"] + ([a["incident"]] if a.get("incident") else []),
            "labels": {"severite": sev, "incident": a.get("incident", ""), "seuil": a.get("seuil", "")},
            "pyhunter": {"count": a.get("nombre", 0), "metric": a.get("metrique", ""),
                         "evidence": [str(p) for p in a.get("preuves", [])[:10]],
                         "cti": [{"value": c.get("valeur"), "verdict": c.get("statut"),
                                  "malicious": c.get("malicious")} for c in a.get("cti", [])],
                         "version": __version__},
        }
        if src:
            doc["source"] = {"ip": src}
        if dst:
            doc["destination"] = {"ip": dst}
        related = {}
        if related_ip:
            related["ip"] = related_ip
        if domains:
            related["hosts"] = list(dict.fromkeys(domains))
        if related:
            doc["related"] = related
        out.append(doc)
    return out


# ----------------------------------------------------------------------------- Splunk HEC
def to_splunk_hec(report: dict, index=None, host="pyhunter") -> list:
    out = []
    for a in report["alertes"]:
        item = {"host": host, "source": "pyhunter", "sourcetype": "pyhunter:alert",
                "event": {"id": event_id(a), "rule_id": a["id"], "title": a.get("titre", ""),
                          "severity": a.get("severite", ""), "mitre_technique": a["attack"],
                          "src_ip": a.get("src_ip"), "dst_ip": a.get("dst_ip") or None,
                          "start": a["debut"], "end": a["fin"], "count": a.get("nombre", 0),
                          "message": a.get("resume", ""), "incident": a.get("incident", ""),
                          "evidence": [str(p) for p in a.get("preuves", [])[:10]],
                          "cti": [{"value": c.get("valeur"), "verdict": c.get("statut")} for c in a.get("cti", [])]}}
        ts = epoch(a["debut"])
        if ts is not None:
            item["time"] = ts
        if index:
            item["index"] = index
        out.append(item)
    return out


# ----------------------------------------------------------------------------- CEF
def _clean(value) -> str:
    return _CTRL.sub(" ", "" if value is None else str(value))


def cef_header(value) -> str:
    return _clean(value).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def cef_value(value) -> str:
    s = _clean(value).replace("\\", "\\\\").replace("=", "\\=")
    return s.replace("\r\n", "\\n").replace("\n", "\\n").replace("\r", "\\n")


def cef_events(report: dict) -> list:
    """[{severite, regle, line}] : `line` est une ligne CEF complète, sans retour à la ligne brut."""
    out = []
    for a in report["alertes"]:
        sev = a.get("severite", "faible")
        ext = []

        def add(key, val):
            if val not in (None, ""):
                ext.append(f"{key}={cef_value(val)}")
        for key, iso in (("start", a["debut"]), ("end", a["fin"])):
            ts = epoch(iso)
            add(key, int(ts * 1000) if ts is not None else None)
        add("src", valid_ip(a.get("src_ip")))
        add("dst", valid_ip(a.get("dst_ip")))
        add("cnt", a.get("nombre"))
        add("msg", str(a.get("resume", ""))[:1023])                    # limite du champ msg (CEF)
        add("cs1Label", "MITRE ATT&CK technique"); add("cs1", a["attack"])
        if a.get("incident"):
            add("cs2Label", "Incident"); add("cs2", a["incident"])
        cti = ";".join(f"{c.get('valeur')}:{c.get('statut')}" for c in a.get("cti", []))
        if cti:
            add("cs3Label", "CTI verdicts"); add("cs3", cti)
        add("cs4Label", "Rule condition"); add("cs4", a.get("seuil"))
        line = "CEF:0|" + "|".join(cef_header(x) for x in (
            "PyHunter", "PyHunter", __version__, a["id"], a.get("titre", ""), CEF_SEV.get(sev, 3))) + "|" + " ".join(ext)
        out.append({"severite": sev, "regle": a["id"], "line": line})
    return out


# ----------------------------------------------------------------------------- écriture
SIEM_FORMATS = ("ecs", "splunk", "cef")
FILENAMES = {"ecs": "alertes.ecs.ndjson", "splunk": "alertes.splunk.ndjson", "cef": "alertes.cef"}


def write_siem(report: dict, fmt: str, outdir, bulk_index=None) -> Path:
    """Écrit un export SIEM. `bulk_index` ajoute les lignes d'action _bulk Elasticsearch (ECS uniquement)."""
    path = Path(outdir) / FILENAMES[fmt]
    path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "ecs":
        lines = []
        for doc in to_ecs(report):
            if bulk_index:
                lines.append(json.dumps({"index": {"_index": bulk_index, "_id": doc["event"]["id"]}}))
            lines.append(json.dumps(doc, ensure_ascii=False))
    elif fmt == "splunk":
        lines = [json.dumps(x, ensure_ascii=False) for x in to_splunk_hec(report)]
    elif fmt == "cef":
        lines = [e["line"] for e in cef_events(report)]
    else:
        raise ValueError(f"format SIEM inconnu : {fmt}")
    path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    return path
