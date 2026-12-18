"""Chargement et validation des règles YAML (séparées du code).

Format d'une règle (cohérent avec la fiche projet) :

    - id: BF-001
      titre: Brute force SSH
      source: auth.log            # ou liste : [auth.log, evtx]
      condition: echecs_auth >= 10
      fenetre: 60s                # 30s, 5m, 1h
      severite: haute             # faible | moyenne | haute | critique
      attack: T1110
      service: [ssh]              # paramètres optionnels propres à la métrique
      reponse: ["Bloquer l'IP source", ...]
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .models import SEVERITES

METRICS = {
    "echecs_auth": "Échecs d'authentification par source",
    "ports_distincts": "Ports TCP distincts sondés (SYN) par source/cible",
    "entropie_dns": "Entropie de Shannon des noms DNS interrogés",
    "succes_apres_echecs": "Connexion réussie après une rafale d'échecs",
}
VALID_SOURCES = {"pcap", "auth.log", "evtx"}
_COND = re.compile(r"^\s*([a-z_]+)\s*(>=|>)\s*(\d+(?:\.\d+)?)\s*$")
_WINDOW = re.compile(r"^\s*(\d+)\s*(s|m|h)?\s*$")
_REQUIRED = ("id", "titre", "source", "condition", "fenetre", "severite", "attack")
_KNOWN = set(_REQUIRED) | {"description", "reponse"}


class RuleError(ValueError):
    """Règle invalide : le message indique l'identifiant et le champ fautif."""


def parse_window(value) -> int:
    """'60s' -> 60, '5m' -> 300, '1h' -> 3600, 90 -> 90."""
    m = _WINDOW.match(str(value))
    if not m:
        raise RuleError(f"fenêtre invalide : {value!r} (attendu : 60s, 5m, 1h)")
    n, unit = int(m.group(1)), m.group(2) or "s"
    seconds = n * {"s": 1, "m": 60, "h": 3600}[unit]
    if seconds <= 0:
        raise RuleError("la fenêtre doit être > 0")
    return seconds


@dataclass
class Rule:
    id: str
    titre: str
    sources: list
    metric: str
    op: str
    seuil: float
    fenetre: int
    severite: str
    attack: str
    description: str = ""
    reponse: list = field(default_factory=list)
    params: dict = field(default_factory=dict)

    @property
    def min_count(self) -> int:
        """Seuil entier pour les métriques de comptage ('> n' équivaut à '>= n+1')."""
        n = math.ceil(self.seuil)
        return n + 1 if self.op == ">" and n == self.seuil else n

    def passes(self, value: float) -> bool:
        return value >= self.seuil if self.op == ">=" else value > self.seuil

    @property
    def condition_text(self) -> str:
        s = int(self.seuil) if float(self.seuil).is_integer() else self.seuil
        return f"{self.metric} {self.op} {s} / {self.fenetre}s"


def _build(raw: dict, idx: int) -> Rule:
    rid = str(raw.get("id", f"#{idx}"))
    try:
        missing = [k for k in _REQUIRED if k not in raw]
        if missing:
            raise RuleError(f"champs manquants : {', '.join(missing)}")
        m = _COND.match(str(raw["condition"]))
        if not m:
            raise RuleError(f"condition invalide : {raw['condition']!r} "
                            "(attendu : '<métrique> >= <nombre>')")
        metric, op, seuil = m.group(1), m.group(2), float(m.group(3))
        if metric not in METRICS:
            raise RuleError(f"métrique inconnue : {metric!r} (connues : {', '.join(METRICS)})")
        sources = raw["source"] if isinstance(raw["source"], list) else [raw["source"]]
        bad = [s for s in sources if s not in VALID_SOURCES]
        if bad:
            raise RuleError(f"source inconnue : {bad} (valides : {sorted(VALID_SOURCES)})")
        sev = str(raw["severite"]).lower()
        if sev not in SEVERITES:
            raise RuleError(f"sévérité invalide : {sev!r} (valides : {SEVERITES})")
        reponse = raw.get("reponse") or []
        if not isinstance(reponse, list):
            raise RuleError("'reponse' doit être une liste")
        bad_items = [r for r in reponse if not isinstance(r, str)]
        if bad_items:      # piège YAML : « texte : texte » non entouré de guillemets devient un dictionnaire
            raise RuleError(f"'reponse' : chaque action doit être une chaîne (entourez de guillemets un texte "
                            f"contenant « : ») ; reçu {bad_items[0]!r}")
        return Rule(
            id=rid, titre=str(raw["titre"]), sources=sources, metric=metric, op=op,
            seuil=seuil, fenetre=parse_window(raw["fenetre"]), severite=sev,
            attack=str(raw["attack"]), description=str(raw.get("description", "")),
            reponse=[str(r) for r in reponse],
            params={k: v for k, v in raw.items() if k not in _KNOWN},
        )
    except RuleError as exc:
        raise RuleError(f"règle {rid} : {exc}") from None


def load_rules(path) -> list:
    path = Path(path)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise RuleError(f"fichier de règles introuvable : {path}") from None
    except yaml.YAMLError as exc:
        raise RuleError(f"YAML invalide dans {path} : {exc}") from None
    if not isinstance(data, list) or not data:
        raise RuleError(f"{path} doit contenir une liste non vide de règles")
    rules, seen = [], set()
    for i, raw in enumerate(data, 1):
        if not isinstance(raw, dict):
            raise RuleError(f"règle #{i} : un objet est attendu")
        rule = _build(raw, i)
        if rule.id in seen:
            raise RuleError(f"identifiant de règle dupliqué : {rule.id}")
        seen.add(rule.id)
        rules.append(rule)
    return rules
