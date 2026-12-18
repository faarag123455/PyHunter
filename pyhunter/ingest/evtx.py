"""Journaux Windows Security -> événements normalisés (4625 échec, 4624 succès).

Entrées acceptées :
  * .evtx : fichier binaire, via la bibliothèque `python-evtx`
  * .xml  : export `wevtutil qe Security /q:"*[System[(EventID=4624 or EventID=4625)]]" /f:xml`
            (suite d'éléments <Event> sans racine : gérée)

LogonType : 10 = RDP interactif, 3 = réseau (RDP avec NLA, SMB...), 2 = console.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from pathlib import Path

from defusedxml import ElementTree as ET   # parsing sûr : entrées non fiables
from defusedxml.common import DefusedXmlException

from ..models import Event, ts_plausible

LOGON_SERVICE = {"10": "rdp", "3": "network", "2": "console", "7": "unlock"}
# Pour les succès (4624) on ne garde que les ouvertures de session distantes.
SUCCESS_TYPES = {"3", "10"}


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child(elem, name):
    for c in elem:
        if _local(c.tag) == name:
            return c
    return None


def _parse_time(value: str) -> float:
    # SystemTime comporte 7 décimales (100 ns) : on tronque à 6 pour fromisoformat.
    value = re.sub(r"(\.\d{6})\d+", r"\1", value.replace("Z", "+00:00"))
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _ip(value: str | None):
    if not value or value in ("-", "::1", "127.0.0.1"):
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def parse_event_xml(xml_text: str):
    """Un <Event> XML -> Event, ou None si non pertinent / invalide."""
    try:
        root = ET.fromstring(xml_text)
    except (ET.ParseError, DefusedXmlException):   # XML malformé ou entités/DTD interdites
        return None
    system = _child(root, "System")
    data_node = _child(root, "EventData")
    if system is None or data_node is None:
        return None
    eid_node, time_node = _child(system, "EventID"), _child(system, "TimeCreated")
    if eid_node is None or time_node is None or not (eid_node.text or "").strip().isdigit():
        return None
    eid = int(eid_node.text.strip())
    if eid not in (4624, 4625):
        return None
    data = {d.attrib.get("Name"): (d.text or "").strip() for d in data_node}
    logon_type = data.get("LogonType", "")
    ip = _ip(data.get("IpAddress"))
    if ip is None:
        return None
    if eid == 4624 and logon_type not in SUCCESS_TYPES:
        return None
    try:
        ts = _parse_time(time_node.attrib["SystemTime"])
    except (KeyError, ValueError, OverflowError, OSError):
        return None
    if not ts_plausible(ts):
        return None
    return Event(
        ts=ts, source="evtx",
        kind="auth_failure" if eid == 4625 else "auth_success",
        src_ip=ip, user=data.get("TargetUserName") or None,
        service=LOGON_SERVICE.get(logon_type, "windows"),
        detail=f"EventID={eid} LogonType={logon_type or '?'} user={data.get('TargetUserName', '?')} "
               f"ip={ip} workstation={data.get('WorkstationName', '-')}",
    )


def _iter_xml_file(path: Path):
    text = path.read_text(encoding="utf-8", errors="replace")
    text = re.sub(r"<\?xml[^>]*\?>", "", text)
    for m in re.finditer(r"<Event[\s>].*?</Event>", text, flags=re.S):
        yield m.group(0)


def _iter_evtx_file(path: Path):
    try:
        from Evtx.Evtx import Evtx   # type: ignore
    except ImportError:
        raise RuntimeError(
            "Lecture de .evtx : installez 'python-evtx' (pip install python-evtx) "
            "ou exportez le journal en XML avec wevtutil.") from None
    with Evtx(str(path)) as log:
        for record in log.records():
            yield record.xml()


def parse_evtx(path):
    path = Path(path)
    it = _iter_evtx_file(path) if path.suffix.lower() == ".evtx" else _iter_xml_file(path)
    events, stats = [], {"enregistrements": 0, "ignores": 0, "evenements": 0}
    for xml_text in it:
        stats["enregistrements"] += 1
        ev = parse_event_xml(xml_text)
        if ev is None:
            stats["ignores"] += 1
        else:
            events.append(ev)
    stats["evenements"] = len(events)
    return events, stats
