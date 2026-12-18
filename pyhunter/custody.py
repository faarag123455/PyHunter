"""Intégrité des preuves : empreinte SHA-256, taille et date de chaque fichier analysé.

Permet de démontrer, dans le rapport, que l'analyse porte sur des fichiers précis et
inchangés (chaîne de conservation), et de rejouer la même analyse à l'identique.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path


def sha256_file(path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while block := fh.read(chunk):      # lecture par blocs : fonctionne sur de gros PCAP
            h.update(block)
    return h.hexdigest()


def fingerprint(path, role: str) -> dict:
    p = Path(path)
    st = p.stat()
    return {
        "role": role,
        "fichier": p.name,
        "chemin": str(p.resolve()),
        "taille_octets": st.st_size,
        "modifie_le": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sha256": sha256_file(p),
    }
