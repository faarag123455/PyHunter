"""Interface en ligne de commande de PyHunter.

    python -m pyhunter analyze --pcap capture.pcap --authlog auth.log --evtx security.xml
    python -m pyhunter demo            # génère des données de labo puis les analyse
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path

from . import __version__
from .allowlist import Allowlist, AllowlistError
from .custody import fingerprint
from .detectors import run_detection
from .enrich import Enricher, EnrichmentError, IocCache, VirusTotalClient, collect_iocs
from .exports import write_csv, write_navigator
from .siem import SIEM_FORMATS, cef_events, write_siem
from .siem.sigma import write_sigma
from .siem.syslog import SyslogError, parse_hostport, send_syslog
from .ingest import parse_authlog, parse_evtx, parse_pcap
from .models import SEVERITES, SEV_RANK
from .report import build_report, write_html, write_json
from .rules import RuleError, load_rules

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULES = ROOT / "rules" / "rules.yaml"
FORMATS = ("html", "json", "csv", "navigator")          # produits par défaut
ALL_FORMATS = FORMATS + SIEM_FORMATS                    # + exports SIEM, à demander explicitement
log = logging.getLogger("pyhunter")


def _formats(value: str):
    items = [v.strip().lower() for v in value.split(",") if v.strip()]
    bad = [v for v in items if v not in ALL_FORMATS]
    if bad or not items:
        raise argparse.ArgumentTypeError(f"formats valides : {', '.join(ALL_FORMATS)}")
    return items


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pyhunter", description="Chasse aux menaces sur PCAP et journaux, sans SIEM.")
    p.add_argument("--version", action="version", version=f"PyHunter {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="analyser des captures et des journaux")
    a.add_argument("--pcap", action="append", default=[], metavar="FICHIER", help="capture .pcap/.pcapng (répétable)")
    a.add_argument("--authlog", action="append", default=[], metavar="FICHIER", help="auth.log, éventuellement .gz (répétable)")
    a.add_argument("--evtx", action="append", default=[], metavar="FICHIER", help="journal Security .evtx ou export .xml (répétable)")
    a.add_argument("--rules", default=str(DEFAULT_RULES), help="fichier de règles YAML")
    a.add_argument("--allowlist", default=None, metavar="FICHIER",
                   help="IP/CIDR légitimes à ignorer (ex. scanner interne) : réduit les faux positifs")
    a.add_argument("--out", default="rapport", help="dossier de sortie")
    a.add_argument("--formats", type=_formats, default=list(FORMATS), metavar="LISTE",
                   help=f"formats de sortie, séparés par des virgules (défaut : {','.join(FORMATS)} ; "
                        f"exports SIEM en option : {','.join(SIEM_FORMATS)})")
    a.add_argument("--year", type=int, default=None, help="année des horodatages syslog (défaut : année courante)")
    a.add_argument("--pcap-backend", choices=["auto", "scapy", "builtin"], default="auto")
    a.add_argument("--cache", default=str(ROOT / "cache" / "ioc_cache.json"), help="cache local des IOC")
    a.add_argument("--cache-ttl-days", type=float, default=7.0)
    a.add_argument("--offline", action="store_true", help="aucun appel réseau : cache uniquement")
    a.add_argument("--no-enrich", action="store_true", help="désactive l'enrichissement")
    a.add_argument("--vt-delay", type=float, default=15.0, help="pause (s) entre deux appels VirusTotal")
    a.add_argument("--vt-max", type=int, default=20, help="nombre maximal d'IOC interrogés en ligne")
    a.add_argument("--fail-on", choices=SEVERITES, default=None,
                   help="code de sortie 1 si une alerte >= cette sévérité (utile en CI)")
    a.add_argument("-v", "--verbose", action="store_true", help="journalisation détaillée (DEBUG)")
    a.add_argument("-q", "--quiet", action="store_true", help="n'affiche que les erreurs")

    d = sub.add_parser("demo", help="générer des données de laboratoire synthétiques et les analyser")
    d.add_argument("--dir", default=str(ROOT / "samples"))
    d.add_argument("--out", default="rapport_demo")
    d.add_argument("--cache", default=str(ROOT / "samples" / "ioc_cache_demo.json"))

    x = sub.add_parser("export", help="exporter un rapport.json existant vers un SIEM (ECS, Splunk HEC, CEF) ou l'envoyer en syslog")
    x.add_argument("--report", required=True, metavar="FICHIER", help="rapport.json produit par `analyze`")
    x.add_argument("--formats", type=_siem_formats, default=list(SIEM_FORMATS), metavar="LISTE",
                   help=f"parmi : {','.join(SIEM_FORMATS)} (défaut : tous)")
    x.add_argument("--out", default="siem", help="dossier de sortie")
    x.add_argument("--index", default=None, help="ECS : ajoute les lignes d'action _bulk Elasticsearch pour cet index")
    x.add_argument("--syslog", default=None, metavar="HOTE:PORT", help="envoie aussi les alertes (CEF, RFC 5424) à ce collecteur")
    x.add_argument("--syslog-proto", choices=["udp", "tcp"], default="udp")
    x.add_argument("-v", "--verbose", action="store_true")
    x.add_argument("-q", "--quiet", action="store_true")

    g = sub.add_parser("sigma", help="exporter les règles PyHunter au format Sigma (règles de base + corrélation)")
    g.add_argument("--rules", default=str(DEFAULT_RULES), help="fichier de règles YAML")
    g.add_argument("--out", default="sigma", help="dossier de sortie")
    g.add_argument("-v", "--verbose", action="store_true")
    g.add_argument("-q", "--quiet", action="store_true")

    s = sub.add_parser("serve", help="ouvrir le tableau de bord web (lecture seule) sur des rapports existants")
    s.add_argument("--dir", default=".", help="dossier contenant des rapport*.json (recherche à 1 niveau)")
    s.add_argument("--report", action="append", default=[], metavar="FICHIER", help="rapport.json explicite (répétable)")
    s.add_argument("--host", default="127.0.0.1", help="adresse d'écoute (défaut : loopback ; AUCUNE authentification)")
    s.add_argument("--port", type=int, default=8765)
    s.add_argument("--allow-host", action="append", default=[], metavar="HOTE:PORT",
                   help="en-tête Host autorisé (répétable) ; indispensable derrière Docker avec --host 0.0.0.0")
    s.add_argument("--open", action="store_true", help="ouvrir le navigateur")
    s.add_argument("-v", "--verbose", action="store_true")
    s.add_argument("-q", "--quiet", action="store_true")
    return p


def _siem_formats(value: str):
    items = _formats(value)
    bad = [v for v in items if v not in SIEM_FORMATS]
    if bad:
        raise argparse.ArgumentTypeError(f"formats SIEM valides : {', '.join(SIEM_FORMATS)}")
    return items


def _setup_logging(args) -> None:
    level = logging.DEBUG if args.verbose else logging.ERROR if args.quiet else logging.INFO
    logging.basicConfig(level=level, format="[%(levelname)s] %(message)s", force=True)


def _analyze(args) -> int:
    _setup_logging(args)
    if not (args.pcap or args.authlog or args.evtx):
        log.error("fournissez au moins --pcap, --authlog ou --evtx.")
        return 2
    try:
        rules = load_rules(args.rules)
        allow = Allowlist.load(args.allowlist) if args.allowlist else Allowlist()
    except (RuleError, AllowlistError) as exc:
        log.error("configuration invalide : %s", exc)
        return 2
    log.info("%d règle(s) chargée(s) depuis %s", len(rules), args.rules)

    events, entrees, integrite = [], {}, []
    loaders = [("pcap", args.pcap, lambda f: parse_pcap(f, args.pcap_backend)),
               ("auth.log", args.authlog, lambda f: parse_authlog(f, args.year)),
               ("evtx", args.evtx, parse_evtx)]
    for label, files, fn in loaders:
        for f in files:
            try:
                evs, st = fn(f)
                integrite.append(fingerprint(f, label))
            except (OSError, ValueError, RuntimeError) as exc:
                log.error("lecture impossible (%s) : %s", f, exc)
                return 2
            events.extend(evs)
            entrees[f"{label}:{Path(f).name}"] = f"{len(evs)} évt."
            log.info("ingestion %s : %d événement(s) %s", f, len(evs), st)
            log.debug("sha256 %s = %s", Path(f).name, integrite[-1]["sha256"])

    events, ignored = allow.filter(events)
    if ignored:
        log.info("allowlist : %d événement(s) écarté(s)", ignored)

    alerts = run_detection(rules, events)

    enrichment = {}
    if not args.no_enrich:
        cache = IocCache(args.cache, ttl=int(args.cache_ttl_days * 86400))
        key = os.environ.get("VT_API_KEY", "").strip()
        client = VirusTotalClient(key) if (key and not args.offline) else None
        if not args.offline and client is None:
            log.info("VT_API_KEY absente : cache local uniquement.")
        try:
            enrichment = Enricher(cache, client, offline=args.offline, delay=args.vt_delay,
                                  max_lookups=args.vt_max).enrich(collect_iocs(alerts))
        except EnrichmentError as exc:                       # défensif : déjà géré dans Enricher
            log.error("enrichissement interrompu : %s", exc)

    meta = {"regles": str(args.rules), "entrees": entrees, "evenements_total": len(events),
            "integrite": integrite + [fingerprint(args.rules, "regles")],
            "ignores_allowlist": ignored,
            "mode_enrichissement": "desactive" if args.no_enrich else
            ("hors_ligne" if args.offline else "en_ligne")}
    report = build_report(meta, alerts, enrichment)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    writers = {"html": lambda: write_html(report, out / "rapport.html"),
               "json": lambda: write_json(report, out / "rapport.json"),
               "csv": lambda: write_csv(report, out / "alertes.csv"),
               "navigator": lambda: write_navigator(report, out / "attack_layer.json"),
               **{f: (lambda f=f: write_siem(report, f, out)) for f in SIEM_FORMATS}}
    for fmt in args.formats:
        written.append(str(writers[fmt]()))

    if not args.quiet:
        print(f"\n=== {len(alerts)} alerte(s) · {report['synthese']['incidents']} incident(s) ===")
        for a, d in zip(alerts, report["alertes"]):          # même ordre : pas de clé à reconstruire
            print(f"[{a.severite.upper():8}] {d['incident']:8} {a.id:9} {a.debut}  {a.resume}")
        print("\nSorties : " + "  |  ".join(written))

    if args.fail_on and any(SEV_RANK[a.severite] >= SEV_RANK[args.fail_on] for a in alerts):
        return 1
    return 0


def _demo(args) -> int:
    sys.path.insert(0, str(ROOT))
    from tools.generate_samples import generate
    paths = generate(Path(args.dir))
    print(f"Données de labo générées dans {args.dir}\n")
    ns = _parser().parse_args([
        "analyze", "--pcap", str(paths["pcap"]), "--authlog", str(paths["authlog"]),
        "--evtx", str(paths["evtx"]), "--year", "2026", "--out", args.out,
        "--cache", args.cache, "--offline"])
    return _analyze(ns)


def _export(args) -> int:
    _setup_logging(args)
    try:
        with open(args.report, encoding="utf-8") as fh:
            report = json.load(fh)
        if not isinstance(report, dict) or not isinstance(report.get("alertes"), list):
            raise ValueError("pas un rapport PyHunter (clé « alertes » absente)")
        target = parse_hostport(args.syslog) if args.syslog else None
    except (OSError, ValueError) as exc:
        log.error("export impossible : %s", exc)
        return 2
    written = []
    for fmt in args.formats:
        written.append(str(write_siem(report, fmt, args.out, bulk_index=args.index if fmt == "ecs" else None)))
    log.info("%d alerte(s) exportée(s) : %s", len(report["alertes"]), ", ".join(written))
    if target:
        try:
            res = send_syslog(cef_events(report), target[0], target[1], args.syslog_proto)
        except SyslogError as exc:
            log.error("%s", exc)
            return 3
        log.info("syslog : %d message(s) envoyé(s) à %s:%d/%s%s", res["envoyes"], target[0], target[1],
                 args.syslog_proto, f" ({res['tronques']} tronqué(s))" if res["tronques"] else "")
    return 0


def _sigma(args) -> int:
    _setup_logging(args)
    try:
        rules = load_rules(args.rules)
    except RuleError as exc:
        log.error("configuration invalide : %s", exc)
        return 2
    files, skipped = write_sigma(rules, args.out)
    for f in files:
        log.info("règle Sigma écrite : %s", f)
    for s in skipped:
        log.warning("non exportée : %s (%s) : %s", s["id"], s["titre"], s["raison"])
    log.info("À valider avec `sigma check` avant déploiement.")
    return 0


def _serve(args) -> int:
    _setup_logging(args)
    from .web.server import serve          # import tardif : le mode CLI n'en dépend pas
    return serve(args.dir, args.report, args.host, args.port, args.open, args.allow_host)


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    handlers = {"analyze": _analyze, "demo": _demo, "serve": _serve, "export": _export, "sigma": _sigma}
    return handlers[args.cmd](args)
