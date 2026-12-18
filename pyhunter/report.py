"""Génération du rapport JSON et HTML avec correspondance MITRE ATT&CK.

Sécurité : les journaux et noms DNS sont contrôlés par l'attaquant. TOUTE valeur
affichée dans le HTML passe par html.escape() (sinon : XSS stocké dans le rapport),
et le HTML embarque une CSP interdisant scripts et ressources externes.
"""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from html import escape as esc
from pathlib import Path

from . import __version__, mitre
from .incidents import alert_to_incident, build_incidents
from .models import SEVERITES, SEV_RANK


def build_report(meta: dict, alerts, enrichment: dict) -> dict:
    incidents = build_incidents(alerts)
    inc_of = alert_to_incident(incidents)
    by_tech = defaultdict(list)
    for a in alerts:
        by_tech[a.attack].append(a.id)
    matrix = []
    for tid, ids in sorted(by_tech.items()):
        info = mitre.lookup(tid)
        info["regles"] = sorted(set(ids))
        info["alertes"] = len(ids)
        matrix.append(info)

    def alert_dict(a):
        d = a.to_dict()
        d["incident"] = inc_of.get(id(a), "")
        d["cti"] = [enrichment[k] for k in (f"{i['type']}:{i['valeur'].lower()}" for i in a.iocs)
                    if k in enrichment]
        return d

    counts = Counter(a.severite for a in alerts)
    actions = list(dict.fromkeys(r for a in sorted(alerts, key=lambda x: -SEV_RANK[x.severite])
                                 for r in a.reponse))
    return {
        "meta": {**meta, "outil": "PyHunter", "version": __version__,
                 "genere_le": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
        "synthese": {"alertes": len(alerts), "incidents": len(incidents),
                     "par_severite": {s: counts.get(s, 0) for s in reversed(SEVERITES)},
                     "ioc_malveillants": sum(1 for r in enrichment.values()
                                             if r.get("statut") == "malveillant")},
        "incidents": [{k: v for k, v in inc.items() if k != "_membres"} for inc in incidents],
        "alertes": [alert_dict(a) for a in alerts],
        "ioc": list(enrichment.values()),
        "mitre_attack": matrix,
        "actions_recommandees": actions,
    }


def write_json(report: dict, path) -> Path:
    path = Path(path)
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


# ----------------------------------------------------------------------------- HTML
_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--fg:#1c2330;--mut:#5b6678;--bd:#dde1e8;
--critique:#b3122a;--haute:#d9530f;--moyenne:#b98300;--faible:#2f7d4f}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif}
header{background:#14213d;color:#fff;padding:28px 40px}header h1{margin:0 0 4px;font-size:26px}
header p{margin:0;color:#c5cde0}main{max-width:1080px;margin:0 auto;padding:24px 20px 60px}
h2{margin:34px 0 12px;font-size:19px;border-bottom:2px solid var(--bd);padding-bottom:6px}
.cards{display:flex;gap:12px;flex-wrap:wrap}.card{background:var(--card);border:1px solid var(--bd);
border-radius:8px;padding:12px 18px;min-width:130px}.card b{display:block;font-size:26px}
.badge{display:inline-block;color:#fff;border-radius:4px;padding:1px 9px;font-size:12px;
font-weight:600;text-transform:uppercase}
.critique{background:var(--critique)}.haute{background:var(--haute)}
.moyenne{background:var(--moyenne)}.faible{background:var(--faible)}
.malveillant{background:var(--critique)}.suspect{background:var(--haute)}.sain{background:var(--faible)}
.inconnu,.interne,.non_enrichi,.erreur,.invalide{background:#6b7585}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--bd);
border-radius:8px;overflow:hidden;font-size:14px}
th,td{padding:8px 10px;border-bottom:1px solid var(--bd);text-align:left;vertical-align:top}
th{background:#eef0f4}.alert{background:var(--card);border:1px solid var(--bd);
border-left:6px solid var(--mut);border-radius:8px;padding:14px 18px;margin:14px 0}
.alert.critique{border-left-color:var(--critique)}.alert.haute{border-left-color:var(--haute)}
.alert.moyenne{border-left-color:var(--moyenne)}.alert.faible{border-left-color:var(--faible)}
.alert h3{margin:0 0 6px;font-size:16px}.mut{color:var(--mut);font-size:13px}
pre{background:#101827;color:#d7e0f2;padding:10px 12px;border-radius:6px;overflow-x:auto;
font-size:12.5px;margin:8px 0}code{background:#eef0f4;padding:1px 5px;border-radius:3px}
footer{color:var(--mut);font-size:12.5px;margin-top:40px}
@media (prefers-color-scheme:dark){:root{--bg:#10151f;--card:#18202e;--fg:#e6eaf2;--mut:#9aa6bb;--bd:#2a3447}th,code{background:#223048}}
@media print{header{background:#fff;color:#000}.alert{break-inside:avoid}}
"""


def _badge(text: str) -> str:
    return f'<span class="badge {esc(text, quote=True)}">{esc(text)}</span>'


def _cti_badges(cti) -> str:
    return " ".join(
        f'<span class="mut">{esc(c["valeur"])}</span> {_badge(c.get("statut", "inconnu"))}' for c in cti
    ) or '<span class="mut">aucun IOC</span>'


def render_html(report: dict) -> str:
    m, s = report["meta"], report["synthese"]
    out = [
        "<!doctype html><html lang='fr'><head><meta charset='utf-8'>",
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        f"<title>Rapport PyHunter</title><style>{_CSS}</style></head><body>",
        "<header><h1>Rapport d'analyse PyHunter</h1>",
        f"<p>Généré le {esc(m['genere_le'])} · PyHunter {esc(m['version'])} · "
        f"règles : {esc(str(m.get('regles', '?')))}</p></header><main>",
        "<h2>Synthèse</h2><div class='cards'>",
        f"<div class='card'><b>{s['incidents']}</b>incident(s)</div>",
        f"<div class='card'><b>{s['alertes']}</b>alerte(s)</div>",
    ]
    for sev, n in s["par_severite"].items():
        out.append(f"<div class='card'><b>{n}</b>{_badge(sev)}</div>")
    out.append(f"<div class='card'><b>{s['ioc_malveillants']}</b>IOC malveillant(s)</div></div>")

    out.append("<p class='mut'>Entrées analysées : " + (esc(", ".join(
        f"{k} ({v})" for k, v in m.get("entrees", {}).items())) or "—") + "</p>")

    out.append("<h2>Incidents (alertes corrélées)</h2><p class='mut'>Critère : adresse IP commune. "
               "Indice de corrélation à valider par l'analyste, pas une preuve d'unicité de l'attaquant.</p>")
    for inc in report["incidents"]:
        flag = " <span class='badge critique'>compromission probable</span>" if inc["compromission_probable"] else ""
        out.append(
            f"<div class='alert {esc(inc['severite'], quote=True)}'><h3>{esc(inc['id'])} · "
            f"{esc(' → '.join(inc['tactiques']))} {_badge(inc['severite'])}{flag}</h3>"
            f"<div class='mut'>Adresses : {esc(', '.join(inc['adresses']))} · "
            f"{esc(inc['debut'])} → {esc(inc['fin'])} · alertes : {esc(', '.join(inc['alertes']))}</div>"
            "<table><tr><th>Début (UTC)</th><th>Règle</th><th>Tactique ATT&amp;CK</th><th>Technique</th></tr>" +
            "".join(f"<tr><td>{esc(c['debut'])}</td><td>{esc(c['regle'])} · {esc(c['titre'])}</td>"
                    f"<td>{esc(c['tactique'])}</td><td>{esc(c['technique'])}</td></tr>"
                    for c in inc["chronologie"]) + "</table></div>")
    if not report["incidents"]:
        out.append("<p>Aucun incident.</p>")
    out.append("<h2>Chronologie</h2><table><tr><th>Début (UTC)</th><th>Règle</th><th>Sévérité</th>"
               "<th>Source</th><th>Résumé</th></tr>")
    for a in report["alertes"]:
        out.append(f"<tr><td>{esc(a['debut'])}</td><td>{esc(a['id'])}</td><td>{_badge(a['severite'])}</td>"
                   f"<td>{esc(a['src_ip'])}</td><td>{esc(a['resume'])}</td></tr>")
    if not report["alertes"]:
        out.append("<tr><td colspan='5'>Aucune alerte : aucun seuil de règle n'a été franchi.</td></tr>")
    out.append("</table><h2>Détail des alertes</h2>")

    for a in report["alertes"]:
        tech = mitre.lookup(a["attack"])
        out.append(
            f"<div class='alert {esc(a['severite'], quote=True)}'>"
            f"<h3>{esc(a['id'])} · {esc(a['titre'])} {_badge(a['severite'])}</h3>"
            f"<div>{esc(a['resume'])}</div>"
            f"<div class='mut'>Période : {esc(a['debut'])} → {esc(a['fin'])} · "
            f"Règle : <code>{esc(a['seuil'])}</code> · ATT&amp;CK : "
            f"<b>{esc(tech['id'])}</b> {esc(tech['nom'])} ({esc(tech['tactique'])})</div>"
            f"<div style='margin-top:6px'>CTI : {_cti_badges(a['cti'])}</div>"
            f"<pre>{esc(chr(10).join(a['preuves']))}</pre>")
        if a["reponse"]:
            out.append("<b>Réponse recommandée</b><ul>" +
                       "".join(f"<li>{esc(r)}</li>" for r in a["reponse"]) + "</ul>")
        out.append("</div>")

    out.append("<h2>Indicateurs de compromission (IOC)</h2><table><tr><th>Type</th><th>Valeur</th>"
               "<th>Verdict</th><th>Malveillant / suspect</th><th>Pays</th><th>Propriétaire</th>"
               "<th>Source</th></tr>")
    for r in report["ioc"]:
        out.append(
            f"<tr><td>{esc(r['type'])}</td><td>{esc(r['valeur'])}</td><td>{_badge(r.get('statut', '?'))}</td>"
            f"<td>{esc(str(r.get('malicious', '—')))} / {esc(str(r.get('suspicious', '—')))}</td>"
            f"<td>{esc(str(r.get('pays') or '—'))}</td><td>{esc(str(r.get('proprietaire') or '—'))}</td>"
            f"<td>{esc(str(r.get('source', '—')))}"
            f"{' (périmé)' if r.get('perime') else ''}</td></tr>")
    if not report["ioc"]:
        out.append("<tr><td colspan='7'>Aucun IOC.</td></tr>")

    out.append("</table><h2>Correspondance MITRE ATT&amp;CK</h2><table><tr><th>Technique</th><th>Nom</th>"
               "<th>Tactique</th><th>Règles</th></tr>")
    for t in report["mitre_attack"]:
        out.append(f"<tr><td><code>{esc(t['id'])}</code></td><td>{esc(t['nom'])}</td>"
                   f"<td>{esc(t['tactique'])}</td><td>{esc(', '.join(t['regles']))}</td></tr>")
    out.append("</table>")

    if report["actions_recommandees"]:
        out.append("<h2>Procédure de réponse (consolidée, par priorité)</h2><ol>" +
                   "".join(f"<li>{esc(x)}</li>" for x in report["actions_recommandees"]) + "</ol>")
    integ = m.get("integrite", [])
    if integ:
        out.append("<h2>Intégrité des preuves (chaîne de conservation)</h2><table><tr><th>Rôle</th><th>Fichier</th>"
                   "<th>Taille (o)</th><th>SHA-256</th></tr>" + "".join(
                       f"<tr><td>{esc(f['role'])}</td><td>{esc(f['fichier'])}</td>"
                       f"<td>{esc(str(f['taille_octets']))}</td><td><code>{esc(f['sha256'])}</code></td></tr>"
                       for f in integ) + "</table>")
    if m.get("ignores_allowlist"):
        out.append(f"<p class='mut'>{esc(str(m['ignores_allowlist']))} événement(s) écartés par l'allowlist.</p>")
    out.append("<footer>Données de laboratoire uniquement. Les détections reposent sur des seuils "
               "configurables : un faux positif ou négatif reste possible, à valider par l'analyste."
               "</footer></main></body></html>")
    return "".join(out)


def write_html(report: dict, path) -> Path:
    path = Path(path)
    path.write_text(render_html(report), encoding="utf-8")
    return path
