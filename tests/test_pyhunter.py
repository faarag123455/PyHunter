"""Tests PyHunter.

Style unittest :
    python -m unittest -v
ou :
    pytest
"""

import json
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pyhunter.cli import main  # noqa: E402
from pyhunter.detectors import (  # noqa: E402
    run_detection,
    shannon_entropy,
    sliding_episodes,
)
from pyhunter.enrich import (  # noqa: E402
    Enricher,
    EnrichmentError,
    IocCache,
    VirusTotalClient,
    collect_iocs,
    is_internal_ip,
    verdict,
)
from pyhunter.ingest import parse_authlog, parse_evtx, parse_pcap  # noqa: E402
from pyhunter.models import Alert, Event  # noqa: E402
from pyhunter.report import build_report, render_html  # noqa: E402
from pyhunter.rules import RuleError, load_rules, parse_window  # noqa: E402
from tools.generate_samples import generate  # noqa: E402


RULES = ROOT / "rules" / "rules.yaml"


def _tmp():
    d = tempfile.TemporaryDirectory()
    return d, Path(d.name)


class TestUtilitaires(unittest.TestCase):

    def test_entropie(self):
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertEqual(shannon_entropy("aaaa"), 0.0)
        self.assertAlmostEqual(shannon_entropy("abcd"), 2.0)
        self.assertGreater(
            shannon_entropy("b682575ec87a171ac826a6fce48478dc"),
            3.4,
        )
        self.assertLess(shannon_entropy("microsoft"), 3.0)

    def test_fenetre_glissante_comptage(self):
        ts = [0, 1, 2, 3, 100, 101]

        self.assertEqual(
            sliding_episodes(ts, 10, 3),
            [(0, 3)],
        )

        self.assertEqual(
            sliding_episodes(ts, 10, 5),
            [],
        )

        self.assertEqual(
            sliding_episodes([0, 50, 100], 10, 2),
            [],
        )

    def test_fenetre_glissante_valeurs_distinctes(self):
        ts = [0, 1, 2, 3]
        ports = [80, 80, 80, 80]

        self.assertEqual(
            sliding_episodes(ts, 10, 2, values=ports),
            [],
        )

        self.assertEqual(
            sliding_episodes(
                ts,
                10,
                4,
                values=[1, 2, 3, 4],
            ),
            [(0, 3)],
        )

    def test_deux_rafales_distinctes(self):
        ts = list(range(10)) + list(range(1000, 1010))

        self.assertEqual(
            len(sliding_episodes(ts, 20, 5)),
            2,
        )

    def test_parse_window(self):
        self.assertEqual(parse_window("60s"), 60)
        self.assertEqual(parse_window("5m"), 300)
        self.assertEqual(parse_window("1h"), 3600)

        with self.assertRaises(RuleError):
            parse_window("abc")


class TestRegles(unittest.TestCase):

    def _load(self, text):
        d, p = _tmp()

        with d:
            f = p / "r.yaml"
            f.write_text(text, encoding="utf-8")
            return load_rules(f)

    def test_regles_par_defaut_valides(self):
        rules = load_rules(RULES)

        self.assertEqual(
            {r.id for r in rules},
            {
                "BF-001",
                "BF-002",
                "COR-001",
                "SCAN-001",
                "DNS-001",
            },
        )

    def test_champ_manquant(self):
        with self.assertRaisesRegex(RuleError, "champs manquants"):
            self._load(
                "- id: X\n"
                "  titre: t\n"
            )

    def test_metrique_inconnue(self):
        with self.assertRaisesRegex(RuleError, "métrique inconnue"):
            self._load(
                "- {id: X, titre: t, source: pcap, "
                "condition: 'foo >= 3', fenetre: 5s, "
                "severite: haute, attack: T1110}"
            )

    def test_severite_invalide_et_doublon(self):
        base = (
            "- {id: X, titre: t, source: pcap, "
            "condition: 'ports_distincts >= 3', "
            "fenetre: 5s, severite: %s, attack: T1046}"
        )

        with self.assertRaisesRegex(RuleError, "sévérité"):
            self._load(base % "extreme")

        with self.assertRaisesRegex(RuleError, "dupliqué"):
            self._load(
                base % "haute" + "\n" + base % "haute"
            )

    def test_fichier_absent(self):
        with self.assertRaises(RuleError):
            load_rules("/nonexistent/rules.yaml")

    def test_operateur_strict(self):
        rules = self._load(
            "- {id: X, titre: t, source: auth.log, "
            "condition: 'echecs_auth > 5', "
            "fenetre: 1m, severite: haute, attack: T1110}"
        )

        self.assertEqual(rules[0].min_count, 6)


class TestIngestion(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._d, cls.dir = _tmp()
        cls.paths = generate(cls.dir)

    @classmethod
    def tearDownClass(cls):
        cls._d.cleanup()

    def test_authlog(self):
        evs, st = parse_authlog(
            self.paths["authlog"],
            year=2026,
        )

        self.assertEqual(st["ignorees"], 0)

        fails = [
            e for e in evs
            if e.kind == "auth_failure"
        ]

        self.assertEqual(len(fails), 28)
        self.assertEqual(
            sum(e.kind == "auth_success" for e in evs),
            3,
        )

        self.assertTrue(
            all(e.service == "ssh" for e in evs)
        )

    def test_authlog_iso_et_lignes_invalides(self):
        d, p = _tmp()

        with d:
            f = p / "a.log"

            f.write_text(
                "2026-11-20T09:14:01.123456+00:00 "
                "h sshd[1]: Failed password for root "
                "from 198.51.100.1 port 22 ssh2\n"
                "ligne illisible\n"
                "Nov 20 09:14:02 h cron[2]: ignoré\n",
                encoding="utf-8",
            )

            evs, st = parse_authlog(
                f,
                year=2026,
            )

            self.assertEqual(len(evs), 1)
            self.assertEqual(st["ignorees"], 1)

    def test_authlog_nouvel_an(self):
        d, p = _tmp()

        with d:
            f = p / "a.log"

            f.write_text(
                "Dec 31 23:59:59 h sshd[1]: "
                "Failed password for a from 198.51.100.1 "
                "port 1 ssh2\n"
                "Jan  1 00:00:01 h sshd[1]: "
                "Failed password for a from 198.51.100.1 "
                "port 2 ssh2\n",
                encoding="utf-8",
            )

            evs, _ = parse_authlog(
                f,
                year=2026,
            )

            self.assertAlmostEqual(
                evs[1].ts - evs[0].ts,
                2.0,
            )

    def test_evtx_xml(self):
        evs, st = parse_evtx(
            self.paths["evtx"]
        )

        self.assertEqual(
            sum(e.kind == "auth_failure" for e in evs),
            15,
        )

        self.assertTrue(
            any(
                e.kind == "auth_success"
                and e.service == "rdp"
                for e in evs
            )
        )

    def test_evtx_xml_malforme_et_xxe(self):
        d, p = _tmp()

        with d:
            f = p / "x.xml"

            f.write_text(
                "<Event><System><EventID>4625</EventID></System>\n"
                "<!DOCTYPE x [<!ENTITY e 'boom'>]>"
                "<Event>&e;</Event>",
                encoding="utf-8",
            )

            evs, st = parse_evtx(f)

            self.assertEqual(evs, [])

        from pyhunter.ingest.evtx import parse_event_xml

        bomb = (
            "<?xml version='1.0'?>"
            "<!DOCTYPE e [<!ENTITY a 'boom'>]>"
            "<Event>"
            "<System><EventID>4625</EventID></System>"
            "<EventData>&a;</EventData>"
            "</Event>"
        )

        self.assertIsNone(
            parse_event_xml(bomb)
        )

    def test_pcap_builtin(self):
        evs, st = parse_pcap(
            self.paths["pcap"],
            backend="builtin",
        )

        self.assertEqual(
            st["moteur"],
            "builtin",
        )

        self.assertGreaterEqual(
            sum(e.kind == "syn" for e in evs),
            52,
        )

        self.assertEqual(
            sum(e.kind == "dns_query" for e in evs),
            32,
        )

    def test_pcap_format_invalide(self):
        d, p = _tmp()

        with d:
            f = p / "bad.pcap"
            f.write_bytes(b"pas un pcap" * 5)

            with self.assertRaises(ValueError):
                parse_pcap(
                    f,
                    backend="builtin",
                )


class TestDetection(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._d, cls.dir = _tmp()

        paths = generate(cls.dir)

        events = []
        events += parse_pcap(
            paths["pcap"],
            "builtin",
        )[0]
        events += parse_authlog(
            paths["authlog"],
            2026,
        )[0]
        events += parse_evtx(
            paths["evtx"]
        )[0]

        cls.alerts = run_detection(
            load_rules(RULES),
            events,
        )

        cls.by_id = {}

        for alert in cls.alerts:
            cls.by_id.setdefault(
                alert.id,
                [],
            ).append(alert)

    @classmethod
    def tearDownClass(cls):
        cls._d.cleanup()

    def test_toutes_les_detections_attendues(self):
        self.assertEqual(
            set(self.by_id),
            {
                "BF-001",
                "BF-002",
                "COR-001",
                "SCAN-001",
                "DNS-001",
            },
        )

    def test_brute_force_ssh(self):
        a = self.by_id["BF-001"][0]

        self.assertEqual(
            (
                a.src_ip,
                a.nombre,
                a.attack,
            ),
            (
                "203.0.113.45",
                25,
                "T1110",
            ),
        )

    def test_bruit_sous_le_seuil_ignore(self):
        self.assertFalse(
            any(
                a.src_ip == "198.51.100.7"
                for a in self.alerts
            )
        )

    def test_brute_force_rdp(self):
        a = self.by_id["BF-002"][0]

        self.assertEqual(
            (
                a.src_ip,
                a.nombre,
            ),
            (
                "203.0.113.99",
                15,
            ),
        )

    def test_correlation_succes_apres_echecs(self):
        ips = {
            a.src_ip
            for a in self.by_id["COR-001"]
        }

        self.assertEqual(
            ips,
            {
                "203.0.113.45",
                "203.0.113.99",
            },
        )

        self.assertTrue(
            all(
                a.severite == "critique"
                for a in self.by_id["COR-001"]
            )
        )

    def test_correlation_succes_non_reutilise(self):
        rules = [
            r
            for r in load_rules(RULES)
            if r.id == "COR-001"
        ]

        ip = "203.0.113.77"
        events = []

        # Première rafale : 5 échecs
        for i in range(5):
            events.append(
                Event(
                    ts=1000 + i,
                    source="auth.log",
                    kind="auth_failure",
                    src_ip=ip,
                    user="admin",
                    service="ssh",
                    detail="Failed password",
                )
            )

        # Deuxième rafale : 5 échecs
        for i in range(5):
            events.append(
                Event(
                    ts=1060 + i,
                    source="auth.log",
                    kind="auth_failure",
                    src_ip=ip,
                    user="admin",
                    service="ssh",
                    detail="Failed password",
                )
            )

        # Un seul succès après la deuxième rafale
        events.append(
            Event(
                ts=1070,
                source="auth.log",
                kind="auth_success",
                src_ip=ip,
                user="admin",
                service="ssh",
                detail="Accepted password",
            )
        )

        alerts = run_detection(
            rules,
            events,
        )

        self.assertEqual(
            len(alerts),
            1,
        )

        self.assertEqual(
            alerts[0].src_ip,
            ip,
        )

    def test_correlation_succes_avant_fin_rafale_ignore(self):
        rules = [
            r
            for r in load_rules(RULES)
            if r.id == "COR-001"
        ]

        ip = "203.0.113.78"

        events = []

        # Rafale de 5 échecs.
        # Le succès arrive avant que la rafale soit terminée.
        for i in range(5):
            events.append(
                Event(
                    ts=1000 + i,
                    source="auth.log",
                    kind="auth_failure",
                    src_ip=ip,
                    user="admin",
                    service="ssh",
                    detail="Failed password",
                )
            )

        events.append(
            Event(
                ts=1002,
                source="auth.log",
                kind="auth_success",
                src_ip=ip,
                user="admin",
                service="ssh",
                detail="Accepted password",
            )
        )

        alerts = run_detection(
            rules,
            events,
        )

        self.assertEqual(
            alerts,
            [],
        )

    def test_scan_de_ports(self):
        a = self.by_id["SCAN-001"][0]

        self.assertEqual(
            (
                a.src_ip,
                a.dst_ip,
                a.nombre,
            ),
            (
                "203.0.113.45",
                "10.0.0.5",
                40,
            ),
        )

    def test_dns_entropie(self):
        a = self.by_id["DNS-001"][0]

        self.assertEqual(
            a.src_ip,
            "10.0.0.5",
        )

        self.assertGreaterEqual(
            a.nombre,
            5,
        )

        self.assertIn(
            {
                "type": "domain",
                "valeur": "c2-lab.example",
            },
            a.iocs,
        )

        self.assertFalse(
            any(
                "cloudfront" in p
                or "microsoft" in p
                for p in a.preuves
            )
        )

    def test_dns_liste_blanche(self):
        rules = [
            r
            for r in load_rules(RULES)
            if r.id == "DNS-001"
        ]

        evs = [
            Event(
                ts=i,
                source="pcap",
                kind="dns_query",
                src_ip="10.0.0.9",
                detail=(
                    f"a1b2c3d4e5f6{i:04d}"
                    "x9y8z7.cloudfront.net"
                ),
            )
            for i in range(10)
        ]

        self.assertEqual(
            run_detection(rules, evs),
            [],
        )

    def test_aucun_evenement(self):
        self.assertEqual(
            run_detection(
                load_rules(RULES),
                [],
            ),
            [],
        )


class _Resp:

    def __init__(self, payload):
        self._b = json.dumps(
            payload
        ).encode()

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _vt_payload(
    mal=5,
    sus=0,
    harmless=60,
):
    return {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": mal,
                    "suspicious": sus,
                    "harmless": harmless,
                    "undetected": 10,
                },
                "country": "ZZ",
                "as_owner": "LAB",
            }
        }
    }


class TestEnrichissement(unittest.TestCase):

    def test_verdict(self):
        self.assertEqual(
            verdict({"malicious": 5}),
            "malveillant",
        )

        self.assertEqual(
            verdict({"malicious": 1}),
            "suspect",
        )

        self.assertEqual(
            verdict({"harmless": 40}),
            "sain",
        )

        self.assertEqual(
            verdict({}),
            "inconnu",
        )

    def test_ip_interne(self):
        self.assertTrue(
            is_internal_ip("192.168.1.4")
        )

        self.assertFalse(
            is_internal_ip("203.0.113.9")
        )

    def test_client_succes_et_en_tete(self):
        seen = {}

        def opener(req, timeout):
            seen["url"] = req.full_url
            seen["key"] = req.get_header("X-apikey")
            return _Resp(_vt_payload())

        res = VirusTotalClient(
            "K",
            opener=opener,
        ).lookup(
            "ip",
            "203.0.113.9",
        )

        self.assertEqual(
            res["statut"],
            "malveillant",
        )

        self.assertTrue(
            seen["url"].endswith(
                "/ip_addresses/203.0.113.9"
            )
        )

        self.assertEqual(
            seen["key"],
            "K",
        )

    def test_client_404_inconnu_401_fatal_429_retry(self):
        def http(code):
            import io

            return urllib.error.HTTPError(
                "u",
                code,
                "x",
                {},
                io.BytesIO(b""),
            )

        def raiser(code):
            def f(req, timeout):
                raise http(code)

            return f

        self.assertEqual(
            VirusTotalClient(
                "K",
                opener=raiser(404),
            ).lookup(
                "ip",
                "1.1.1.1",
            )["statut"],
            "inconnu",
        )

        with self.assertRaises(EnrichmentError):
            VirusTotalClient(
                "K",
                opener=raiser(401),
            ).lookup(
                "ip",
                "1.1.1.1",
            )

        n400 = []

        def bad(req, timeout):
            n400.append(1)
            raise http(400)

        res = VirusTotalClient(
            "K",
            opener=bad,
            sleep=lambda s: None,
        ).lookup(
            "domain",
            "x.example",
        )

        self.assertEqual(
            (
                res["statut"],
                len(n400),
            ),
            (
                "invalide",
                1,
            ),
        )

        calls = []

        def flaky(req, timeout):
            calls.append(1)

            if len(calls) == 1:
                raise http(429)

            return _Resp(
                _vt_payload(
                    0,
                    0,
                    50,
                )
            )

        sleeps = []

        res = VirusTotalClient(
            "K",
            opener=flaky,
            sleep=sleeps.append,
        ).lookup(
            "domain",
            "a.example",
        )

        self.assertEqual(
            (
                res["statut"],
                len(calls),
                sleeps,
            ),
            (
                "sain",
                2,
                [60.0],
            ),
        )

    def test_client_429_retry_after_respecte(self):
        import io

        def http_429():
            return urllib.error.HTTPError(
                "u",
                429,
                "Too Many Requests",
                {"Retry-After": "10"},
                io.BytesIO(b""),
            )

        calls = []
        sleeps = []

        def flaky(req, timeout):
            calls.append(1)

            if len(calls) == 1:
                raise http_429()

            return _Resp(
                _vt_payload(
                    0,
                    0,
                    50,
                )
            )

        res = VirusTotalClient(
            "K",
            opener=flaky,
            sleep=sleeps.append,
        ).lookup(
            "domain",
            "retry-after.example",
        )

        self.assertEqual(
            res["statut"],
            "sain",
        )

        self.assertEqual(
            len(calls),
            2,
        )

        self.assertEqual(
            sleeps,
            [10.0],
        )

    def test_client_erreur_reseau_non_cachee(self):
        def boom(req, timeout):
            raise urllib.error.URLError(
                "pas de réseau"
            )

        d, p = _tmp()

        with d:
            cache = IocCache(
                p / "c.json"
            )

            client = VirusTotalClient(
                "K",
                opener=boom,
                sleep=lambda s: None,
            )

            out = Enricher(
                cache,
                client,
                sleep=lambda s: None,
            ).enrich(
                [
                    (
                        "ip",
                        "203.0.113.9",
                    )
                ]
            )

            self.assertEqual(
                out[
                    "ip:203.0.113.9"
                ]["statut"],
                "erreur",
            )

            self.assertIsNone(
                cache.get(
                    "ip",
                    "203.0.113.9",
                )
            )

    def test_cache_hors_ligne_et_ttl(self):
        d, p = _tmp()

        with d:
            t = [1000.0]

            cache = IocCache(
                p / "c.json",
                ttl=100,
                now=lambda: t[0],
            )

            cache.put(
                "ip",
                "203.0.113.9",
                {
                    "statut": "malveillant",
                    "malicious": 7,
                },
            )

            cache.save()

            t[0] = 5000.0

            c2 = IocCache(
                p / "c.json",
                ttl=100,
                now=lambda: t[0],
            )

            self.assertIsNone(
                c2.get(
                    "ip",
                    "203.0.113.9",
                )
            )

            out = Enricher(
                c2,
                None,
                offline=True,
            ).enrich(
                [
                    (
                        "ip",
                        "203.0.113.9",
                    ),
                    (
                        "ip",
                        "203.0.113.10",
                    ),
                ]
            )

            self.assertEqual(
                out[
                    "ip:203.0.113.9"
                ]["statut"],
                "malveillant",
            )

            self.assertTrue(
                out[
                    "ip:203.0.113.9"
                ]["perime"]
            )

            self.assertEqual(
                out[
                    "ip:203.0.113.10"
                ]["statut"],
                "non_enrichi",
            )

    def test_hors_ligne_zero_appel_reseau(self):
        def interdit(req, timeout):
            raise AssertionError(
                "appel réseau en mode hors ligne"
            )

        d, p = _tmp()

        with d:
            Enricher(
                IocCache(p / "c.json"),
                VirusTotalClient(
                    "K",
                    opener=interdit,
                ),
                offline=True,
            ).enrich(
                [
                    (
                        "ip",
                        "203.0.113.9",
                    )
                ]
            )

    def test_cache_evite_second_appel_et_quota(self):
        calls = []

        def opener(req, timeout):
            calls.append(req.full_url)
            return _Resp(_vt_payload())

        d, p = _tmp()

        with d:
            def enr():
                return Enricher(
                    IocCache(
                        p / "c.json"
                    ),
                    VirusTotalClient(
                        "K",
                        opener=opener,
                    ),
                    delay=0,
                    max_lookups=2,
                    sleep=lambda s: None,
                )

            iocs = [
                (
                    "ip",
                    f"203.0.113.{i}",
                )
                for i in range(1, 5)
            ]

            out = enr().enrich(iocs)

            self.assertEqual(
                len(calls),
                2,
            )

            self.assertEqual(
                out[
                    "ip:203.0.113.3"
                ]["source"],
                "quota",
            )

            enr().enrich(iocs[:2])

            self.assertEqual(
                len(calls),
                2,
            )

    def test_collect_iocs_priorite_severite(self):
        mk = lambda sev, ip: Alert(
            id="X",
            titre="t",
            severite=sev,
            attack="T1110",
            source="pcap",
            src_ip=ip,
            dst_ip=None,
            debut="",
            fin="",
            nombre=1,
            resume="",
            iocs=[
                {
                    "type": "ip",
                    "valeur": ip,
                }
            ],
        )

        got = collect_iocs(
            [
                mk(
                    "faible",
                    "203.0.113.1",
                ),
                mk(
                    "critique",
                    "203.0.113.2",
                ),
                mk(
                    "critique",
                    "203.0.113.2",
                ),
            ]
        )

        self.assertEqual(
            got,
            [
                (
                    "ip",
                    "203.0.113.2",
                ),
                (
                    "ip",
                    "203.0.113.1",
                ),
            ],
        )


class TestRapportEtCLI(unittest.TestCase):

    def test_html_echappe_les_donnees_attaquant(self):
        evil = "<script>alert(1)</script>"

        a = Alert(
            id="X",
            titre=evil,
            severite="haute",
            attack="T1110",
            source="auth.log",
            src_ip=evil,
            dst_ip=None,
            debut="d",
            fin="f",
            nombre=1,
            resume=evil,
            preuves=[evil],
            iocs=[
                {
                    "type": "ip",
                    "valeur": evil,
                }
            ],
            reponse=[evil],
        )

        html = render_html(
            build_report(
                {
                    "entrees": {
                        evil: "1"
                    },
                    "regles": evil,
                },
                [a],
                {},
            )
        )

        self.assertNotIn(
            "<script>alert(1)</script>",
            html,
        )

        self.assertIn(
            "&lt;script&gt;",
            html,
        )

        self.assertIn(
            "Content-Security-Policy",
            html,
        )

    def test_cli_demo_bout_en_bout(self):
        d, p = _tmp()

        with d:
            samples = generate(
                p / "s"
            )

            code = main(
                [
                    "analyze",
                    "--pcap",
                    str(samples["pcap"]),
                    "--authlog",
                    str(
                        p / "s" / "auth.log"
                    ),
                    "--evtx",
                    str(
                        p
                        / "s"
                        / "security_rdp.xml"
                    ),
                    "--year",
                    "2026",
                    "--out",
                    str(p / "out"),
                    "--offline",
                    "--cache",
                    str(p / "c.json"),
                    "--fail-on",
                    "critique",
                    "-q",
                ]
            )

            self.assertEqual(
                code,
                1,
            )

            rep = json.loads(
                (
                    p
                    / "out"
                    / "rapport.json"
                ).read_text(
                    encoding="utf-8"
                )
            )

            self.assertEqual(
                rep["synthese"]["alertes"],
                6,
            )

            self.assertEqual(
                {
                    t["id"]
                    for t in rep["mitre_attack"]
                },
                {
                    "T1046",
                    "T1071.004",
                    "T1078",
                    "T1110",
                },
            )

            self.assertTrue(
                (
                    p
                    / "out"
                    / "rapport.html"
                ).exists()
            )

    def test_cli_erreurs(self):
        self.assertEqual(
            main(
                [
                    "analyze",
                    "-q",
                ]
            ),
            2,
        )

        d, p = _tmp()

        with d:
            self.assertEqual(
                main(
                    [
                        "analyze",
                        "--authlog",
                        str(
                            p
                            / "absent.log"
                        ),
                        "-q",
                    ]
                ),
                2,
            )

            self.assertEqual(
                main(
                    [
                        "analyze",
                        "--authlog",
                        str(
                            p
                            / "x.log"
                        ),
                        "--rules",
                        str(
                            p
                            / "absent.yaml"
                        ),
                        "-q",
                    ]
                ),
                2,
            )


if __name__ == "__main__":
    unittest.main()