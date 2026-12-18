"""Envoi syslog (RFC 5424) des alertes CEF vers un collecteur (rsyslog, syslog-ng, Logstash, QRadar...).

UDP : un datagramme par alerte (tronqué à 2048 octets, signalé). TCP : trames séparées par LF
(« non-transparent framing », ce qu'attend rsyslog par défaut). Pas de TLS : à placer derrière un VPN
ou un relais local si le réseau n'est pas de confiance.
"""
from __future__ import annotations

import re
import socket
from datetime import datetime, timezone

FACILITY_LOCAL0 = 16
SYSLOG_SEV = {"critique": 2, "haute": 3, "moyenne": 4, "faible": 5}      # crit, err, warning, notice


class SyslogError(OSError):
    """Échec d'envoi (DNS, connexion, écriture)."""


def parse_hostport(value: str):
    host, sep, port = value.rpartition(":")
    if not sep or not host or not port.isdigit() or not (1 <= int(port) <= 65535):
        raise ValueError(f"adresse invalide : {value!r} (attendu HOTE:PORT, ex. 10.0.0.9:514)")
    return host.strip("[]"), int(port)


def rfc5424(severite: str, message: str, hostname: str, msgid: str = "ALERT", app: str = "pyhunter",
            facility: int = FACILITY_LOCAL0, now=None) -> str:
    pri = facility * 8 + SYSLOG_SEV.get(severite, 5)
    ts = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"
    host = re.sub(r"[^\x21-\x7e]", "-", hostname)[:255] or "-"
    mid = re.sub(r"[^A-Za-z0-9._-]", "-", msgid)[:32] or "-"
    return f"<{pri}>1 {ts} {host} {app} - {mid} - {message}"


def _truncate(data: bytes, limit: int):
    if len(data) <= limit:
        return data, False
    return data[:limit - 3].decode("utf-8", "ignore").encode("utf-8") + b"...", True


def send_syslog(events, host: str, port: int, proto: str = "udp", hostname=None, timeout: float = 5.0,
                max_udp: int = 2048) -> dict:
    """`events` : liste de {severite, regle, line} (voir formats.cef_events). Retourne {envoyes, tronques}."""
    if proto not in ("udp", "tcp"):
        raise ValueError("protocole syslog invalide (udp ou tcp)")
    hostname = hostname or socket.gethostname()
    msgs = [rfc5424(e["severite"], e["line"], hostname, e["regle"]).encode("utf-8") for e in events]
    sent = truncated = 0
    try:
        if proto == "tcp":
            with socket.create_connection((host, port), timeout=timeout) as s:
                for m in msgs:
                    s.sendall(m.replace(b"\n", b" ") + b"\n")
                    sent += 1
        else:
            family, _, _, _, addr = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.settimeout(timeout)
                for m in msgs:
                    data, cut = _truncate(m, max_udp)
                    truncated += cut
                    s.sendto(data, addr)
                    sent += 1
    except (OSError, socket.gaierror) as exc:
        raise SyslogError(f"envoi syslog vers {host}:{port}/{proto} impossible : {exc}") from exc
    return {"envoyes": sent, "tronques": truncated}
