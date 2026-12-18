"""Enrichissement des IOC via l'API VirusTotal v3, avec cache local et mode hors ligne.

* Cache JSON lisible/éditable (`--cache`), TTL configurable ; écriture atomique.
* Mode hors ligne (`--offline`) : AUCUN appel réseau, seul le cache est utilisé
  (entrées périmées comprises) ; sans entrée en cache -> statut « non_enrichi ».
* Clé API : variable d'environnement VT_API_KEY uniquement (jamais en dur dans le code).
* Quota gratuit VirusTotal (~4 requêtes/min) : pause entre appels réseau (`--vt-delay`)
  et plafond d'IOC interrogés (`--vt-max`), les IOC des alertes les plus graves d'abord.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .models import SEV_RANK


_INTERNAL = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
    "::1/128"
)]

# Remarque : les plages de documentation (RFC 5737, ex. 203.0.113.0/24)
# sont volontairement traitées comme « publiques » pour pouvoir démontrer
# l'enrichissement avec des données de labo.

VT_BASE = "https://www.virustotal.com/api/v3"

_HASH = re.compile(
    r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$"
)


class EnrichmentError(RuntimeError):
    """Erreur fatale (ex. clé API refusée) : on arrête d'interroger VirusTotal."""


def is_internal_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False

    return any(ip in net for net in _INTERNAL)


def verdict(stats: dict) -> str:
    mal, sus = stats.get("malicious", 0), stats.get("suspicious", 0)

    if mal >= 3:
        return "malveillant"

    if mal >= 1 or sus >= 3:
        return "suspect"

    if sum(stats.values()) > 0:
        return "sain"

    return "inconnu"


# -----------------------------------------------------------------------------
# Cache
# -----------------------------------------------------------------------------

class IocCache:
    def __init__(self, path=None, ttl: int = 7 * 86400, now=time.time):
        self.path, self.ttl, self._now = (
            Path(path) if path else None,
            ttl,
            now
        )

        self.data = {}

        if self.path and self.path.exists():
            try:
                self.data = json.loads(
                    self.path.read_text(encoding="utf-8")
                )
            except (json.JSONDecodeError, OSError):
                self.data = {}  # cache corrompu : on repart de zéro

    @staticmethod
    def key(ioc_type: str, value: str) -> str:
        return f"{ioc_type}:{value.lower()}"

    def get(self, ioc_type, value, allow_stale=False):
        entry = self.data.get(
            self.key(ioc_type, value)
        )

        if not entry:
            return None

        fresh = self._now() - entry.get("ts", 0) <= self.ttl

        if fresh or allow_stale:
            return {
                **entry["data"],
                "perime": not fresh
            }

        return None

    def put(self, ioc_type, value, result: dict):
        self.data[self.key(ioc_type, value)] = {
            "ts": self._now(),
            "data": result
        }

    def save(self):
        if not self.path:
            return

        self.path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        tmp = self.path.with_suffix(
            self.path.suffix + ".tmp"
        )

        tmp.write_text(
            json.dumps(
                self.data,
                indent=2,
                ensure_ascii=False
            ),
            encoding="utf-8"
        )

        os.replace(tmp, self.path)  # écriture atomique


# -----------------------------------------------------------------------------
# Client VirusTotal
# -----------------------------------------------------------------------------

class VirusTotalClient:
    def __init__(
        self,
        api_key: str,
        timeout: int = 15,
        retries: int = 2,
        backoff_429: float = 60.0,
        opener=None,
        sleep=time.sleep
    ):
        self.api_key = api_key
        self.timeout = timeout
        self.retries = retries
        self.backoff_429 = backoff_429

        self._open = (
            opener or urllib.request.urlopen
        )

        self._sleep = sleep

    @staticmethod
    def _path(ioc_type: str, value: str) -> str:
        v = urllib.parse.quote(
            value,
            safe=""
        )

        return {
            "ip": f"/ip_addresses/{v}",
            "domain": f"/domains/{v}"
        }.get(
            ioc_type,
            f"/files/{v}"
        )

    def lookup(self, ioc_type: str, value: str) -> dict:

        req = urllib.request.Request(
            VT_BASE + self._path(ioc_type, value),
            headers={
                "x-apikey": self.api_key,
                "accept": "application/json"
            }
        )

        last_err = "erreur inconnue"

        for attempt in range(self.retries + 1):

            try:
                with self._open(
                    req,
                    timeout=self.timeout
                ) as resp:

                    payload = json.loads(
                        resp.read().decode("utf-8")
                    )

                return self._summarize(payload)

            except urllib.error.HTTPError as exc:

                # IOC inexistant dans VirusTotal
                if exc.code == 404:
                    return {
                        "statut": "inconnu",
                        "malicious": 0,
                        "suspicious": 0,
                        "harmless": 0,
                        "undetected": 0
                    }

                # IOC invalide : inutile de réessayer
                if exc.code == 400:
                    return {
                        "statut": "invalide",
                        "erreur": (
                            "IOC rejeté par VirusTotal (HTTP 400)"
                        )
                    }

                # Clé API refusée : erreur fatale
                if exc.code in (401, 403):
                    raise EnrichmentError(
                        f"clé API VirusTotal refusée "
                        f"(HTTP {exc.code})"
                    ) from None

                last_err = f"HTTP {exc.code}"

                # -----------------------------------------------------------------
                # HTTP 429 : Too Many Requests
                # -----------------------------------------------------------------
                if exc.code == 429 and attempt < self.retries:

                    # VirusTotal peut indiquer combien de temps
                    # il faut attendre avant de refaire une requête.
                    retry_after = (
                        exc.headers.get("Retry-After")
                        if exc.headers
                        else None
                    )

                    try:
                        wait = (
                            float(retry_after)
                            if retry_after
                            else self.backoff_429
                        )
                    except (TypeError, ValueError):
                        # Valeur Retry-After absente ou invalide :
                        # on utilise le délai configuré.
                        wait = self.backoff_429

                    self._sleep(wait)

                    continue

            except (
                urllib.error.URLError,
                TimeoutError,
                OSError,
                json.JSONDecodeError
            ) as exc:

                last_err = (
                    f"{type(exc).__name__}: {exc}"
                )

            # Retry général pour les erreurs temporaires
            # autres que 429.
            if attempt < self.retries:
                self._sleep(2 ** attempt)

        return {
            "statut": "erreur",
            "erreur": last_err
        }

    @staticmethod
    def _summarize(payload: dict) -> dict:

        attrs = (
            payload
            .get("data", {})
            .get("attributes", {})
        )

        stats = (
            attrs.get("last_analysis_stats", {})
            or {}
        )

        clean = {
            k: int(stats.get(k, 0))
            for k in (
                "malicious",
                "suspicious",
                "harmless",
                "undetected"
            )
        }

        return {
            "statut": verdict(clean),
            **clean,
            "reputation": attrs.get("reputation"),
            "pays": attrs.get("country"),
            "proprietaire": (
                attrs.get("as_owner")
                or attrs.get("registrar")
            )
        }


# -----------------------------------------------------------------------------
# Orchestration
# -----------------------------------------------------------------------------

def _ioc_type(raw_type: str, value: str) -> str:
    if raw_type in ("ip", "domain"):
        return raw_type

    return (
        "hash"
        if _HASH.match(value)
        else raw_type
    )


def collect_iocs(alerts):
    """IOC uniques ; ordre = sévérité décroissante des alertes
    (priorité au quota).
    """

    seen, out = set(), []

    for alert in sorted(
        alerts,
        key=lambda a: -SEV_RANK[a.severite]
    ):

        for ioc in alert.iocs:

            t = _ioc_type(
                ioc["type"],
                ioc["valeur"]
            )

            v = ioc["valeur"].lower()

            if (t, v) not in seen:
                seen.add((t, v))
                out.append((t, v))

    return out


class Enricher:
    def __init__(
        self,
        cache: IocCache,
        client: VirusTotalClient | None = None,
        offline: bool = False,
        delay: float = 15.0,
        max_lookups: int = 20,
        sleep=time.sleep
    ):
        self.cache = cache
        self.client = client
        self.offline = offline
        self.delay = delay
        self.max_lookups = max_lookups
        self._sleep = sleep

    def enrich(self, iocs):
        """Retourne {"type:valeur": résultat}.
        Ne lève pas d'exception sauf clé refusée -> arrêt propre.
        """

        results = {}
        lookups = 0
        stop_network = False

        for ioc_type, value in iocs:

            base = {
                "type": ioc_type,
                "valeur": value
            }

            key = f"{ioc_type}:{value}"

            # -----------------------------------------------------------------
            # IP interne
            # -----------------------------------------------------------------
            if (
                ioc_type == "ip"
                and is_internal_ip(value)
            ):
                results[key] = {
                    **base,
                    "statut": "interne",
                    "source": "local"
                }

                continue

            # -----------------------------------------------------------------
            # Cache
            # -----------------------------------------------------------------
            cached = self.cache.get(
                ioc_type,
                value,
                allow_stale=self.offline
            )

            if cached:
                results[key] = {
                    **base,
                    **cached,
                    "source": "cache"
                }

                continue

            # -----------------------------------------------------------------
            # Mode offline / aucune clé
            # -----------------------------------------------------------------
            if self.offline or self.client is None:
                results[key] = {
                    **base,
                    "statut": "non_enrichi",
                    "source": (
                        "hors_ligne"
                        if self.offline
                        else "aucune_cle"
                    )
                }

                continue

            # -----------------------------------------------------------------
            # Quota / arrêt réseau
            # -----------------------------------------------------------------
            if (
                stop_network
                or lookups >= self.max_lookups
            ):
                results[key] = {
                    **base,
                    "statut": "non_enrichi",
                    "source": "quota"
                }

                continue

            # Pause entre deux appels réseau
            if lookups:
                self._sleep(self.delay)

            lookups += 1

            try:
                res = self.client.lookup(
                    ioc_type,
                    value
                )

            except EnrichmentError as exc:

                # Une clé 401/403 arrête les appels réseau
                # suivants, mais permet de terminer proprement
                # le traitement des IOC restants.
                stop_network = True

                results[key] = {
                    **base,
                    "statut": "erreur",
                    "erreur": str(exc),
                    "source": "virustotal"
                }

                continue

            # -----------------------------------------------------------------
            # Cache uniquement les résultats exploitables.
            # Les erreurs ne sont jamais mises en cache.
            # -----------------------------------------------------------------
            if res.get("statut") != "erreur":
                self.cache.put(
                    ioc_type,
                    value,
                    res
                )

            results[key] = {
                **base,
                **res,
                "source": "virustotal"
            }

        self.cache.save()

        return results