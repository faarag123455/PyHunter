"""Génère des données de LABORATOIRE synthétiques (aucun trafic réel).

Adresses : plages de documentation RFC 5737 (203.0.113.0/24, 198.51.100.0/24) et réseau interne 10.0.0.0/24.
Scénario (2026-11-20, UTC) :
  09:00-09:20  trafic normal (DNS légitimes, quelques SYN, connexions SSH par clé)
  09:14        scan de ports 203.0.113.45 -> 10.0.0.5 (40 ports en ~4 s)
  09:15        brute force SSH 203.0.113.45 (25 échecs en 50 s) puis connexion réussie 'admin'
  09:16        brute force RDP 203.0.113.99 (15 échecs 4625 en 40 s), puis 4624 réussi
  09:18        tunnel DNS depuis 10.0.0.5 (12 requêtes à forte entropie vers c2-lab.example)
  bruit        3 échecs SSH isolés depuis 198.51.100.7 (sous le seuil : ne doit PAS alerter)

Écriture PCAP en pur stdlib : pas besoin de scapy pour générer les données.
"""
from __future__ import annotations

import json
import random
import socket
import struct
from datetime import datetime, timezone
from pathlib import Path

T0 = datetime(2026, 11, 20, 9, 0, 0, tzinfo=timezone.utc).timestamp()
ATTACKER_SSH, ATTACKER_RDP, NOISE, VICTIM = "203.0.113.45", "203.0.113.99", "198.51.100.7", "10.0.0.5"
RESOLVER = "10.0.0.2"


# ----------------------------------------------------------------------------- paquets
def _csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s & 0xFFFF) + (s >> 16)
    s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def _ip(src, dst, proto, payload):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), random.randint(1, 65535),
                      0x4000, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    hdr = hdr[:10] + struct.pack("!H", _csum(hdr)) + hdr[12:]
    return hdr + payload


def _eth(ip_packet):
    return b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02" + b"\x08\x00" + ip_packet


def tcp_packet(src, dst, sport, dport, flags):
    seg = struct.pack("!HHIIBBHHH", sport, dport, random.getrandbits(32), 0, 0x50, flags, 64240, 0, 0)
    return _eth(_ip(src, dst, 6, seg))


def dns_query_packet(src, dst, qname):
    q = b"".join(bytes([len(p)]) + p.encode() for p in qname.split(".")) + b"\x00"
    dns = struct.pack("!HHHHHH", random.randint(1, 65535), 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", 1, 1)
    udp = struct.pack("!HHHH", random.randint(1024, 65535), 53, 8 + len(dns), 0) + dns
    return _eth(_ip(src, dst, 17, udp))


def write_pcap(path: Path, packets):
    """packets : [(epoch, bytes)] -> PCAP classique (little-endian, Ethernet)."""
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, data in sorted(packets, key=lambda p: p[0]):
            sec = int(ts)
            fh.write(struct.pack("<IIII", sec, int((ts - sec) * 1e6), len(data), len(data)))
            fh.write(data)


# ----------------------------------------------------------------------------- scénario
def _pcap_packets(rng):
    pk = []
    # trafic normal
    for i, name in enumerate(["www.example.org", "update.microsoft.com", "cdn.jsdelivr.net",
                              "mail.entreprise.tn", "d1a2b3c4d5e6f7.cloudfront.net"] * 4):
        pk.append((T0 + 30 + i * 47, dns_query_packet(VICTIM, RESOLVER, name)))
    for i in range(12):
        pk.append((T0 + 60 + i * 90, tcp_packet(VICTIM, "93.184.216.34", 40000 + i, rng.choice([80, 443]), 0x02)))
    # scan de ports 09:14
    ports = rng.sample(range(1, 1025), 40)
    for i, port in enumerate(ports):
        pk.append((T0 + 14 * 60 + i * 0.1, tcp_packet(ATTACKER_SSH, VICTIM, 51000 + i, port, 0x02)))
    # tunnel DNS 09:18 (libellés hexadécimaux de 32 caractères)
    for i in range(12):
        label = "".join(rng.choice("0123456789abcdef") for _ in range(32))
        pk.append((T0 + 18 * 60 + i * 5, dns_query_packet(VICTIM, RESOLVER, f"{label}.c2-lab.example")))
    return pk


def _authlog_lines(rng):
    def line(ts, msg, pid=812):
        d = datetime.fromtimestamp(ts, tz=timezone.utc)
        return f"{d.strftime('%b')} {d.day:2d} {d.strftime('%H:%M:%S')} srv01 sshd[{pid}]: {msg}"
    rows = [(T0 + 120, "Accepted publickey for devops from 10.0.0.20 port 50122 ssh2: RSA SHA256:abc"),
            (T0 + 700, "Accepted publickey for devops from 10.0.0.20 port 50190 ssh2: RSA SHA256:abc")]
    for i, t in enumerate((300, 340, 395)):
        rows.append((T0 + t, f"Failed password for invalid user test from {NOISE} port {40000 + i} ssh2"))
    users = ["root", "admin", "oracle", "ubuntu", "postgres", "guest", "git", "deploy"]
    for i in range(25):
        u = users[i % len(users)]
        pre = "invalid user " if u in ("oracle", "guest", "git") else ""
        rows.append((T0 + 15 * 60 + i * 2, f"Failed password for {pre}{u} from {ATTACKER_SSH} port {52000 + i} ssh2"))
    rows.append((T0 + 15 * 60 + 52, f"Accepted password for admin from {ATTACKER_SSH} port 52100 ssh2"))
    rows.sort(key=lambda r: r[0])
    return [line(t, m, 800 + n) for n, (t, m) in enumerate(rows)]


def _evtx_xml(rng):
    def ev(eid, ts, user, ip, ltype):
        t = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "00Z"
        return (f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
                f"<EventID>{eid}</EventID><TimeCreated SystemTime='{t}'/><Channel>Security</Channel>"
                f"<Computer>SRV-WIN01</Computer></System><EventData>"
                f"<Data Name='TargetUserName'>{user}</Data><Data Name='LogonType'>{ltype}</Data>"
                f"<Data Name='IpAddress'>{ip}</Data><Data Name='WorkstationName'>WIN-ATTACK</Data>"
                f"</EventData></Event>")
    users = ["administrator", "admin", "svc_backup", "jdupont", "sqladmin"]
    evs = [ev(4625, T0 + 16 * 60 + i * (40 / 14), users[i % len(users)], ATTACKER_RDP, 3) for i in range(15)]
    evs.append(ev(4624, T0 + 16 * 60 + 48, "administrator", ATTACKER_RDP, 10))
    evs.append(ev(4624, T0 + 5 * 60, "jdupont", "10.0.0.30", 3))      # connexion légitime isolée
    return "<?xml version='1.0'?>\n" + "\n".join(evs) + "\n"


def generate(outdir) -> dict:
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(42)           # déterministe : mêmes données à chaque exécution
    random.seed(42)
    paths = {"pcap": outdir / "capture_lab.pcap", "authlog": outdir / "auth.log",
             "evtx": outdir / "security_rdp.xml"}
    write_pcap(paths["pcap"], _pcap_packets(rng))
    paths["authlog"].write_text("\n".join(_authlog_lines(rng)) + "\n", encoding="utf-8")
    paths["evtx"].write_text(_evtx_xml(rng), encoding="utf-8")
    # cache VirusTotal fictif pour la démo hors ligne (valeurs de labo, pas de vraies réputations)
    now = datetime.now(timezone.utc).timestamp()
    fake = lambda m, s, h: {"statut": "malveillant" if m >= 3 else "suspect", "malicious": m,
                            "suspicious": s, "harmless": h, "undetected": 20,
                            "pays": "ZZ", "proprietaire": "AS-LAB-DEMO"}
    cache = {f"ip:{ATTACKER_SSH}": {"ts": now, "data": fake(9, 2, 50)},
             f"ip:{ATTACKER_RDP}": {"ts": now, "data": fake(4, 1, 60)},
             "domain:c2-lab.example": {"ts": now, "data": fake(12, 3, 40)}}
    cache_path = outdir / "ioc_cache_demo.json"
    cache_path.write_text(json.dumps(cache, indent=2), encoding="utf-8")
    paths["cache"] = cache_path
    return paths


if __name__ == "__main__":
    import sys
    target = Path(sys.argv[1] if len(sys.argv) > 1 else "samples")
    for k, v in generate(target).items():
        print(f"{k:8} -> {v}")
