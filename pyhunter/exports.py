"""Exports complémentaires : CSV (tableur / import SOC) et couche MITRE ATT&CK Navigator."""
from __future__ import annotations

import csv
import json
from pathlib import Path

CSV_COLUMNS = ["id", "titre", "severite", "attack", "src_ip", "dst_ip", "debut", "fin",
               "nombre", "incident", "verdicts_cti", "resume"]


def csv_safe(value) -> str:
    """Neutralise l'injection de formules (Excel/LibreOffice) : les journaux sont attaquant-contrôlés,
    une cellule commençant par = + - @ serait interprétée comme une formule."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def write_csv(report: dict, path) -> Path:
    path = Path(path)
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:     # BOM : Excel lit l'UTF-8
        w = csv.writer(fh)
        w.writerow(CSV_COLUMNS)
        for a in report["alertes"]:
            verdicts = "; ".join(f"{c['valeur']}={c.get('statut', '?')}" for c in a.get("cti", []))
            row = {**a, "verdicts_cti": verdicts, "incident": a.get("incident", "")}
            w.writerow([csv_safe(row.get(col)) for col in CSV_COLUMNS])
    return path


def navigator_layer(report: dict) -> dict:
    """Couche ATT&CK Navigator (import : « Open Existing Layer » > « Upload from local »)."""
    techniques = []
    for t in report["mitre_attack"]:
        techniques.append({"techniqueID": t["id"], "score": t["alertes"],
                           "comment": f"Règles : {', '.join(t['regles'])}", "enabled": True})
    top = max((t["score"] for t in techniques), default=1)
    return {
        "name": "PyHunter - techniques observées",
        "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Généré par PyHunter {report['meta']['version']} le {report['meta']['genere_le']}",
        "sorting": 3,
        "gradient": {"colors": ["#ffe766", "#ff6666"], "minValue": 0, "maxValue": top},
        "techniques": techniques,
    }


def write_navigator(report: dict, path) -> Path:
    path = Path(path)
    path.write_text(json.dumps(navigator_layer(report), indent=2, ensure_ascii=False), encoding="utf-8")
    return path
