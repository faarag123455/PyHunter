"""Lecture de captures réseau -> événements `syn` (début de connexion TCP) et `dns_query`.

Deux moteurs :
  * scapy   : PCAP et PCAPNG, IPv4/IPv6 (utilisé s'il est installé)
  * builtin : parseur stdlib minimal (PCAP classique, Ethernet / Linux cooked / raw IP,
              IPv4 et IPv6 sans extensions) -> aucune dépendance, utilisé en repli et pour les tests

Un « SYN » est un segment TCP avec SYN=1 et ACK=0 : c'est ce qu'envoie un scanner.
Limites : DNS sur TCP, fragments IP et tunnels ne sont pas décodés.
"""
from __future__ import annotations

import ipaddress
import os
import struct
from pathlib import Path

from ..models import Event, ts_plausible
MAX_CAPLEN = 262144          # taille maximale d'un paquet lu : au-delà, l'en-tête est corrompu (ou forgé)
_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}


def _first_corrupt_record(path):
    """Parcourt UNIQUEMENT les en-têtes d'un PCAP classique (sans lire les données) et retourne l'offset du
    premier enregistrement dont la taille dépasse MAX_CAPLEN, ou None. Permet de refuser un fichier forgé
    avant de le confier à scapy, qui tenterait de lire/allouer la taille annoncée."""
    with open(path, "rb") as fh:
        head = fh.read(24)
        if len(head) < 24 or head[:4] not in _PCAP_MAGICS:
            return None                       # PCAPNG ou format inconnu : laissé au moteur choisi
        endian = _PCAP_MAGICS[head[:4]][0]
        size = os.fstat(fh.fileno()).st_size
        pos = 24
        while pos + 16 <= size:
            fh.seek(pos)
            caplen = struct.unpack(endian + "I", fh.read(16)[8:12])[0]
            if caplen > MAX_CAPLEN:
                return pos
            pos += 16 + caplen
    return None
# ----------------------------------------------------------------------------- builtin
def _dns_qname(payload: bytes):
    """Premier nom de la section Question d'un message DNS (requête uniquement)."""
    if len(payload) < 13:
        return None
    flags, qdcount = struct.unpack("!2xHH", payload[:6])
    if flags & 0x8000 or qdcount < 1:            # QR=1 : réponse
        return None
    labels, pos, hops = [], 12, 0
    while pos < len(payload) and hops < 128:
        length = payload[pos]
        if length == 0:
            return ".".join(labels).lower() if labels else None
        if length & 0xC0:                         # pointeur de compression : inattendu en Question
            return None
        pos += 1
        labels.append(payload[pos:pos + length].decode("ascii", "replace"))
        pos += length
        hops += 1
    return None


def _decode_l3(data: bytes, linktype: int):
    """Retourne (ethertype_like, offset du paquet IP) ou None."""
    if linktype == 1:                              # Ethernet
        if len(data) < 14:
            return None
        et, off = struct.unpack("!H", data[12:14])[0], 14
        while et in (0x8100, 0x88A8) and len(data) >= off + 4:   # VLAN
            et, off = struct.unpack("!H", data[off + 2:off + 4])[0], off + 4
        return et, off
    if linktype == 113:                            # Linux cooked
        return (struct.unpack("!H", data[14:16])[0], 16) if len(data) >= 16 else None
    if linktype in (101, 12):                      # raw IP
        if not data:
            return None
        return (0x0800 if data[0] >> 4 == 4 else 0x86DD), 0
    return None


def _builtin_events(path: Path, stats: dict):
    with open(path, "rb") as fh:
        head = fh.read(24)
        if len(head) < 24 or head[:4] not in _PCAP_MAGICS:
            raise ValueError(
                f"{path.name} : format non reconnu par le parseur intégré "
                "(PCAP classique requis ; installez scapy pour le PCAPNG)")
        endian, res = _PCAP_MAGICS[head[:4]]
        linktype = struct.unpack(endian + "I", head[20:24])[0]
        while True:
            rec = fh.read(16)
            if len(rec) < 16:
                break
            sec, frac, caplen, _ = struct.unpack(endian + "IIII", rec)
            if caplen > MAX_CAPLEN: 
                stats["corrompu"] = True
                break
            data = fh.read(caplen)
            if len(data) < caplen:
                break
            stats["paquets"] += 1
            ts = sec + frac * res
            if not ts_plausible(ts):
                continue
            l3 = _decode_l3(data, linktype)
            if not l3:
                continue
            et, off = l3
            if et == 0x0800 and len(data) >= off + 20:
                ihl = (data[off] & 0x0F) * 4
                if struct.unpack("!H", data[off + 6:off + 8])[0] & 0x1FFF:
                    continue                       # fragment non initial
                proto, l4 = data[off + 9], off + ihl
                src = str(ipaddress.IPv4Address(data[off + 12:off + 16]))
                dst = str(ipaddress.IPv4Address(data[off + 16:off + 20]))
            elif et == 0x86DD and len(data) >= off + 40:
                proto, l4 = data[off + 6], off + 40
                src = str(ipaddress.IPv6Address(data[off + 8:off + 24]))
                dst = str(ipaddress.IPv6Address(data[off + 24:off + 40]))
            else:
                continue
            if proto == 6 and len(data) >= l4 + 14:
                dport, flags = struct.unpack("!H", data[l4 + 2:l4 + 4])[0], data[l4 + 13]
                if flags & 0x12 == 0x02:           # SYN sans ACK
                    yield Event(ts=ts, source="pcap", kind="syn", src_ip=src, dst_ip=dst,
                                dst_port=dport, proto="tcp")
            elif proto == 17 and len(data) >= l4 + 8:
                dport = struct.unpack("!H", data[l4 + 2:l4 + 4])[0]
                if dport == 53:
                    qname = _dns_qname(data[l4 + 8:])
                    if qname:
                        yield Event(ts=ts, source="pcap", kind="dns_query", src_ip=src,
                                    dst_ip=dst, dst_port=53, proto="udp", detail=qname)


# ----------------------------------------------------------------------------- scapy
def _scapy_events(path: Path, stats: dict):
    from scapy.layers.dns import DNS                        # type: ignore
    from scapy.layers.inet import IP, TCP, UDP              # type: ignore
    from scapy.layers.inet6 import IPv6                     # type: ignore
    from scapy.utils import PcapReader                      # type: ignore

    with PcapReader(str(path)) as reader:
        for pkt in reader:
            stats["paquets"] += 1
            ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
            if ip is None:
                continue
            ts = float(pkt.time)
            tcp = pkt.getlayer(TCP)
            if tcp is not None:
                if int(tcp.flags) & 0x12 == 0x02:            # SYN sans ACK
                    yield Event(ts=ts, source="pcap", kind="syn", src_ip=ip.src, dst_ip=ip.dst,
                                dst_port=int(tcp.dport), proto="tcp")
                continue
            udp = pkt.getlayer(UDP)
            dns = pkt.getlayer(DNS)
            if udp is not None and dns is not None and int(dns.qr) == 0 and dns.qd:
                qd = dns.qd[0] if isinstance(dns.qd, (list, tuple)) else dns.qd
                qname = qd.qname.decode("ascii", "replace") if isinstance(qd.qname, bytes) \
                    else str(qd.qname)
                yield Event(ts=ts, source="pcap", kind="dns_query", src_ip=ip.src, dst_ip=ip.dst,
                            dst_port=int(udp.dport), proto="udp",
                            detail=qname.rstrip(".").lower())


# ----------------------------------------------------------------------------- API
def parse_pcap(path, backend: str = "auto"):
    """backend : auto (scapy si dispo, sinon builtin) | scapy | builtin."""
    path = Path(path)
    if backend not in ("auto", "scapy", "builtin"):
        raise ValueError("backend PCAP invalide")
    use_scapy = backend == "scapy"
    if backend == "auto":
        try:
            import scapy  # noqa: F401
            use_scapy = True
        except ImportError:
            use_scapy = False
    if use_scapy:
        bad = _first_corrupt_record(path)
        if bad is not None:
            if backend == "scapy":
                raise ValueError(f"capture corrompue : paquet de taille aberrante à l'offset {bad}")
            use_scapy = False                 # auto : le lecteur intégré, qui s'arrête proprement, prend le relais
    stats = {"paquets": 0, "evenements": 0, "moteur": "scapy" if use_scapy else "builtin"}
    gen = _scapy_events if use_scapy else _builtin_events
    events = list(gen(path, stats))
    stats["evenements"] = len(events)
    return events, stats