"""Lecture de /var/log/auth.log (OpenSSH) -> événements normalisés.

Formats d'horodatage acceptés :
  * syslog classique : "Nov 20 09:14:01 host sshd[812]: ..." (sans année -> --year, UTC)
  * ISO 8601 (rsyslog) : "2026-11-20T09:14:01.123456+00:00 host sshd[812]: ..."
Les fichiers .gz (journaux archivés) sont lus directement.

On ne compte que les lignes « Failed ... » : OpenSSH écrit aussi « Invalid user ... »
et « pam_unix ... authentication failure » pour la même tentative, ce qui doublerait le comptage.
"""
from __future__ import annotations

import gzip
import ipaddress
import re
from datetime import datetime, timezone
from pathlib import Path

from ..models import Event, ts_plausible

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

_SYSLOG = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[\d+\])?:\s+(?P<msg>.*)$")
_ISO = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[\d+\])?:\s+(?P<msg>.*)$")

_FAILED = re.compile(
    r"^Failed (?P<method>[\w/-]+) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+)(?: port \d+)?")
_ACCEPTED = re.compile(
    r"^Accepted (?P<method>[\w/-]+) for (?P<user>\S+) from (?P<ip>\S+)(?: port \d+)?")


def _clean_ip(token: str):
    try:
        return str(ipaddress.ip_address(token))
    except ValueError:
        return token  # nom d'hôte : conservé tel quel


def _open(path: Path):
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8-sig", errors="replace")
    return open(path, "r", encoding="utf-8-sig", errors="replace")


def _iso_to_epoch(text: str) -> float:
    text = text.replace("Z", "+00:00")
    if re.search(r"[+-]\d{4}$", text):          # +0100 -> +01:00
        text = text[:-2] + ":" + text[-2:]
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def parse_authlog(path, year: int | None = None):
    """Retourne (événements, statistiques). Les lignes illisibles sont comptées, pas fatales."""
    path = Path(path)
    year = year or datetime.now(timezone.utc).year
    events, stats = [], {"lignes": 0, "ignorees": 0, "evenements": 0}
    prev_month = None

    with _open(path) as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line.strip():
                continue
            stats["lignes"] += 1
            try:
                m = _SYSLOG.match(line)
                if m:
                    mon = _MONTHS[m["mon"]]
                    if prev_month == 12 and mon == 1:   # passage de nouvel an dans le fichier
                        year += 1
                    prev_month = mon
                    h, mi, s = map(int, m["time"].split(":"))
                    ts = datetime(year, mon, int(m["day"]), h, mi, s,
                                  tzinfo=timezone.utc).timestamp()
                else:
                    m = _ISO.match(line)
                    if not m:
                        stats["ignorees"] += 1
                        continue
                    ts = _iso_to_epoch(m["ts"])
            except (KeyError, ValueError):
                stats["ignorees"] += 1
                continue
            if not ts_plausible(ts):
                stats["ignorees"] += 1 
                continue



            if not m["proc"].startswith("sshd"):
                continue                                # on ne traite que sshd
            msg = m["msg"]
            f = _FAILED.match(msg)
            if f:
                events.append(Event(ts=ts, source="auth.log", kind="auth_failure",
                                    src_ip=_clean_ip(f["ip"]), user=f["user"],
                                    service="ssh", detail=line[:300]))
                continue
            a = _ACCEPTED.match(msg)
            if a:
                events.append(Event(ts=ts, source="auth.log", kind="auth_success",
                                    src_ip=_clean_ip(a["ip"]), user=a["user"],
                                    service="ssh", detail=line[:300]))

    stats["evenements"] = len(events)
    return events, stats
