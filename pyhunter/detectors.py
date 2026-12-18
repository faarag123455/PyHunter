"""Moteur de détection : applique les règles YAML aux événements normalisés."""
from __future__ import annotations

import math
from collections import Counter, defaultdict

from .models import Alert, Event, SEV_RANK, iso_utc
from .rules import Rule

MAX_PREUVES = 10


# ----------------------------------------------------------------------------- utilitaires
def shannon_entropy(text: str) -> float:
    """Entropie de Shannon en bits/caractère (0 pour une chaîne vide)."""
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def sliding_episodes(timestamps, window, threshold, values=None):
    """Épisodes où, dans une fenêtre glissante de `window` secondes, on compte au moins
    `threshold` événements (ou `threshold` valeurs distinctes si `values` est fourni).

    `timestamps` doit être trié. Retourne une liste de (i, j) inclusifs ; les fenêtres
    qui se chevauchent sont fusionnées en un seul épisode (une alerte par rafale).
    """
    episodes, cur, i = [], None, 0
    counter = Counter() if values is not None else None
    for j, t in enumerate(timestamps):
        if counter is not None:
            counter[values[j]] += 1
        while t - timestamps[i] > window:
            if counter is not None:
                v = values[i]
                counter[v] -= 1
                if counter[v] == 0:
                    del counter[v]
            i += 1
        n = len(counter) if counter is not None else j - i + 1
        if n >= threshold:
            if cur and i <= cur[1]:
                cur = (cur[0], j)
            else:
                if cur:
                    episodes.append(cur)
                cur = (i, j)
    if cur:
        episodes.append(cur)
    return episodes


def _line(e: Event) -> str:
    if e.kind == "syn":
        return f"{iso_utc(e.ts)}  SYN {e.src_ip} -> {e.dst_ip}:{e.dst_port}"
    if e.kind == "dns_query":
        return f"{iso_utc(e.ts)}  DNS {e.src_ip} -> {e.detail}"
    return f"{iso_utc(e.ts)}  {e.detail or e.kind}"


def _sample(events, limit=MAX_PREUVES):
    """Échantillon de preuves : début et fin de la rafale."""
    if len(events) <= limit:
        return [_line(e) for e in events]
    head = limit - limit // 3
    tail = limit // 3
    return [_line(e) for e in events[:head]] + ["[...]"] + [_line(e) for e in events[-tail:]]


def _make_alert(rule: Rule, *, src_ip, dst_ip, events, nombre, resume, preuves, iocs, source):
    return Alert(
        id=rule.id, titre=rule.titre, severite=rule.severite, attack=rule.attack,
        source=source, src_ip=src_ip or "inconnue", dst_ip=dst_ip,
        debut=iso_utc(events[0].ts), fin=iso_utc(events[-1].ts), nombre=nombre,
        resume=resume, preuves=preuves, iocs=iocs, reponse=list(rule.reponse),
        metrique=rule.metric, seuil=rule.condition_text,
    )


def _select(rule: Rule, events, kinds):
    services = {str(s).lower() for s in rule.params.get("service", [])}
    out = [e for e in events if e.source in rule.sources and e.kind in kinds
           and (not services or (e.service or "").lower() in services)]
    out.sort(key=lambda e: e.ts)
    return out


# ----------------------------------------------------------------------------- détecteurs
def detect_auth_failures(rule: Rule, events):
    evs = _select(rule, events, {"auth_failure"})
    groups = defaultdict(list)
    for e in evs:
        groups[(e.src_ip, e.service)].append(e)
    alerts = []
    for (ip, service), lst in groups.items():
        ts = [e.ts for e in lst]
        for a, b in sliding_episodes(ts, rule.fenetre, rule.min_count):
            seg = lst[a:b + 1]
            users = sorted({e.user for e in seg if e.user})
            duree = int(seg[-1].ts - seg[0].ts)
            alerts.append(_make_alert(
                rule, src_ip=ip, dst_ip=None, events=seg, nombre=len(seg),
                resume=(f"{len(seg)} échecs d'authentification {service} depuis {ip} en {duree} s, "
                        f"{len(users)} compte(s) ciblé(s) : {', '.join(users[:8])}"
                        f"{'…' if len(users) > 8 else ''}."),
                preuves=_sample(seg), iocs=[{"type": "ip", "valeur": ip}] if ip else [],
                source=seg[0].source))
    return alerts


def detect_port_scan(rule: Rule, events):
    evs = _select(rule, events, {"syn"})
    groups = defaultdict(list)
    for e in evs:
        groups[(e.src_ip, e.dst_ip)].append(e)
    alerts = []
    for (src, dst), lst in groups.items():
        ts = [e.ts for e in lst]
        ports = [e.dst_port for e in lst]
        for a, b in sliding_episodes(ts, rule.fenetre, rule.min_count, values=ports):
            seg = lst[a:b + 1]
            distinct = sorted({e.dst_port for e in seg})
            duree = int(seg[-1].ts - seg[0].ts)
            shown = ", ".join(map(str, distinct[:25])) + ("…" if len(distinct) > 25 else "")
            alerts.append(_make_alert(
                rule, src_ip=src, dst_ip=dst, events=seg, nombre=len(distinct),
                resume=(f"{src} a sondé {len(distinct)} ports distincts de {dst} en {duree} s "
                        f"(ports : {shown})."),
                preuves=_sample(seg), iocs=[{"type": "ip", "valeur": src}], source="pcap"))
    return alerts


def _dns_label_entropy(name: str, whitelist, min_len: int):
    """(libellé le plus long hors TLD, entropie) ou None si non évaluable / en liste blanche."""
    name = name.strip(".").lower()
    if any(name == w or name.endswith("." + w) for w in whitelist):
        return None
    labels = name.split(".")
    if len(labels) < 2:
        return None
    label = max(labels[:-1], key=len)            # on ignore le TLD
    if len(label) < min_len:
        return None
    return label, shannon_entropy(label)


def _parent_domain(name: str) -> str:
    """Domaine parent (2 derniers libellés) : approximation sans liste des suffixes publics
    (ex. 'co.uk' serait mal géré). C'est l'IOC utile : on n'enrichit pas chaque sous-domaine aléatoire."""
    labels = name.strip(".").split(".")
    return ".".join(labels[-2:])


def detect_dns_entropy(rule: Rule, events):
    min_len = int(rule.params.get("longueur_min", 12))
    min_queries = int(rule.params.get("requetes_min", 5))
    whitelist = [str(w).lower() for w in rule.params.get("liste_blanche", [])]
    evs = _select(rule, events, {"dns_query"})
    groups = defaultdict(list)      # src_ip -> [(event, entropie)]
    for e in evs:
        res = _dns_label_entropy(e.detail or "", whitelist, min_len)
        if res and rule.passes(res[1]):
            groups[e.src_ip].append((e, res[1]))
    alerts = []
    for src, lst in groups.items():
        ts = [e.ts for e, _ in lst]
        for a, b in sliding_episodes(ts, rule.fenetre, min_queries):
            seg = lst[a:b + 1]
            evs_seg = [e for e, _ in seg]
            domains = list(dict.fromkeys(e.detail for e in evs_seg))
            avg = sum(h for _, h in seg) / len(seg)
            preuves = [f"{iso_utc(e.ts)}  {e.detail}  (H={h:.2f})" for e, h in seg[:MAX_PREUVES]]
            if len(seg) > MAX_PREUVES:
                preuves.append(f"[... {len(seg) - MAX_PREUVES} autres requêtes]")
            alerts.append(_make_alert(
                rule, src_ip=src, dst_ip=None, events=evs_seg, nombre=len(seg),
                resume=(f"{src} a émis {len(seg)} requêtes DNS à forte entropie "
                        f"(moyenne {avg:.2f} bits/caractère, seuil {rule.seuil:g}) "
                        f"vers {len(domains)} nom(s) : {domains[0]}"
                        f"{'…' if len(domains) > 1 else ''}"),
                preuves=preuves,
                iocs=[{"type": "ip", "valeur": src}] +
                     [{"type": "domain", "valeur": d}
                      for d in list(dict.fromkeys(_parent_domain(x) for x in domains))[:20]],
                source="pcap"))
    return alerts


def detect_success_after_failures(rule: Rule, events):
    """Corrélation : succès d'authentification peu après une rafale d'échecs (T1078)."""
    min_fail = int(rule.params.get("echecs_min", 5))
    services = {str(s).lower() for s in rule.params.get("service", [])}
    scoped = [e for e in events if e.source in rule.sources
              and (not services or (e.service or "").lower() in services)]
    fails, succ = defaultdict(list), defaultdict(list)
    for e in sorted(scoped, key=lambda e: e.ts):
        # Clé (IP, source) et non (IP, service) : sous Windows les échecs RDP+NLA sont de
        # LogonType 3 ("network") alors que la session réussie est de LogonType 10 ("rdp").
        if e.kind == "auth_failure":
            fails[(e.src_ip, e.source)].append(e)
        elif e.kind == "auth_success":
            succ[(e.src_ip, e.source)].append(e)
    alerts = []
    for key, flist in fails.items():
        ts = [e.ts for e in flist]
        for a, b in sliding_episodes(ts, rule.fenetre, min_fail):
            burst = flist[a:b + 1]
            start, end = burst[0].ts, burst[-1].ts
            wins = [s for s in succ.get(key, []) if end < s.ts <= end + rule.fenetre]
            if len(wins) < rule.min_count:
                continue
            users = sorted({s.user for s in wins if s.user})
            ip = key[0]
            service = wins[0].service
            ordered = sorted(burst + wins, key=lambda e: e.ts)
            alerts.append(_make_alert(
                rule, src_ip=ip, dst_ip=None, events=ordered, nombre=len(wins),
                resume=(f"Connexion {service} réussie depuis {ip} (compte : {', '.join(users)}) "
                        f"après une rafale de {len(burst)} échecs : compromission probable."),
                                preuves=_sample(ordered), iocs=[{"type": "ip", "valeur": ip}],
                source=wins[0].source))
    return alerts


DETECTORS = {
    "echecs_auth": detect_auth_failures,
    "ports_distincts": detect_port_scan,
    "entropie_dns": detect_dns_entropy,
    "succes_apres_echecs": detect_success_after_failures,
}


def run_detection(rules, events):
    """Applique toutes les règles ; alertes triées par date puis sévérité décroissante."""
    alerts = []
    for rule in rules:
        alerts.extend(DETECTORS[rule.metric](rule, events))
    alerts.sort(key=lambda a: (a.debut, -SEV_RANK[a.severite], a.id))
    return alerts
