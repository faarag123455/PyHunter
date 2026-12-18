"""Schéma commun : tous les connecteurs d'ingestion produisent des `Event`,
tous les détecteurs produisent des `Alert`."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Optional

SEVERITES = ["faible", "moyenne", "haute", "critique"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITES)}

MIN_TS, MAX_TS = 0.0, 4102444800.0      # 1970-01-01 .. 2100-01-01 (UTC)


def ts_plausible(ts: float) -> bool:
    """Au-delà de cette plage, l'horodatage est forgé ou corrompu : l'événement est écarté et compté."""
    return MIN_TS <= ts <= MAX_TS


def iso_utc(ts: float) -> str:
    """Epoch -> ISO 8601 UTC (ex: 2026-11-20T09:14:01Z)."""
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class Event:
    ts: float                       # epoch UTC
    source: str                     # "pcap" | "auth.log" | "evtx"
    kind: str                       # "syn" | "dns_query" | "auth_failure" | "auth_success"
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    proto: Optional[str] = None     # "tcp" | "udp"
    user: Optional[str] = None
    service: Optional[str] = None   # "ssh" | "rdp" | "network" | ...
    detail: Optional[str] = None    # nom DNS interrogé, ou ligne de journal brute


@dataclass
class Alert:
    id: str                         # identifiant de règle (ex: BF-001)
    titre: str
    severite: str
    attack: str                     # technique MITRE ATT&CK (ex: T1110)
    source: str
    src_ip: str
    dst_ip: Optional[str]
    debut: str                      # ISO 8601
    fin: str
    nombre: int                     # nb d'événements (ou de ports distincts pour un scan)
    resume: str
    preuves: list = field(default_factory=list)   # lignes de preuve (échantillon)
    iocs: list = field(default_factory=list)      # [{"type": "ip", "valeur": "..."}]
    reponse: list = field(default_factory=list)   # actions recommandées (issues de la règle)
    metrique: str = ""
    seuil: str = ""

    def to_dict(self) -> dict:
        return asdict(self)
