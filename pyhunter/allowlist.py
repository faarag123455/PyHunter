"""Liste d'exclusion (allowlist) : adresses/réseaux légitimes à ne pas alerter.

Cas typique : scanner de vulnérabilités interne, bastion d'administration, supervision.
C'est la réponse standard aux faux positifs (ex. SCAN-001 sur un scanner autorisé).

Format YAML : une liste d'adresses IP ou de réseaux CIDR, commentaires autorisés.

    - 10.0.0.50          # scanner Nessus interne
    - 192.168.10.0/24    # réseau d'administration
"""
from __future__ import annotations

import ipaddress
from pathlib import Path

import yaml


class AllowlistError(ValueError):
    pass


class Allowlist:
    def __init__(self, networks=()):
        self.networks = list(networks)

    @classmethod
    def load(cls, path):
        path = Path(path)
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise AllowlistError(f"allowlist introuvable : {path}") from None
        except yaml.YAMLError as exc:
            raise AllowlistError(f"YAML invalide dans {path} : {exc}") from None
        if data is None:
            data = []
        if not isinstance(data, list):
            raise AllowlistError(f"{path} doit contenir une liste d'adresses ou de réseaux")
        nets = []
        for item in data:
            try:
                nets.append(ipaddress.ip_network(str(item).strip(), strict=False))
            except ValueError:
                raise AllowlistError(f"entrée invalide dans l'allowlist : {item!r}") from None
        return cls(nets)

    def __contains__(self, ip) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            return False
        return any(addr in n for n in self.networks)

    def filter(self, events):
        """Retourne (événements conservés, nombre d'événements écartés)."""
        if not self.networks:
            return list(events), 0
        kept = [e for e in events if e.src_ip not in self]
        return kept, len(events) - len(kept)
