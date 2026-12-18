"""Tests des exports SIEM (ECS, Splunk HEC, CEF), syslog, Sigma, et du déploiement Docker."""
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pyhunter import __version__                                            # noqa: E402
from pyhunter.cli import main                                               # noqa: E402
from pyhunter.models import Alert                                           # noqa: E402
from pyhunter.report import build_report                                    # noqa: E402
from pyhunter.rules import load_rules                                       # noqa: E402
from pyhunter.siem import cef_events, to_ecs, to_splunk_hec, write_siem     # noqa: E402
from pyhunter.siem.sigma import export_sigma, write_sigma                   # noqa: E402
from pyhunter.siem.syslog import (SyslogError, parse_hostport, rfc5424,     # noqa: E402
                                  send_syslog)
from pyhunter.web.server import ReportStore, make_server                    # noqa: E402
from tools.generate_samples import generate                                 # noqa: E402

RULES = ROOT / "rules" / "rules.yaml"


def alert(**kw):
    base = dict(id="BF-001", titre="Brute force SSH", severite="haute", attack="T1110", source="auth.log",
                src_ip="203.0.113.45", dst_ip=None, debut="2026-11-20T09:15:00Z", fin="2026-11-20T09:15:48Z",
                nombre=25, resume="25 échecs depuis 203.0.113.45", preuves=["l1", "l2"],
                iocs=[{"type": "ip", "valeur": "203.0.113.45"}], metrique="echecs_auth", seuil="echecs_auth >= 10 / 60s")
    base.update(kw)
    return Alert(**base)


def report(*alerts):
    return build_report({"entrees": {}}, list(alerts) or [alert()], {})


# ============================================================================= ECS / Splunk
class TestEcs(unittest.TestCase):
    def test_champs_et_mapping(self):
        d = to_ecs(report(alert(), alert(id="COR-001", severite="critique", attack="T1078", metrique="succes_apres_echecs")))
        a, c = d
        self.assertEqual(a["@timestamp"], "2026-11-20T09:15:00Z")
        self.assertEqual((a["event"]["kind"], a["event"]["severity"], a["event"]["risk_score"]), ("alert", 7, 73))
        self.assertEqual(a["event"]["category"], ["authentication"])
        self.assertEqual((a["rule"]["id"], a["source"]["ip"]), ("BF-001", "203.0.113.45"))
        self.assertEqual(a["threat"]["technique"]["id"], ["T1110"])
        self.assertEqual(a["threat"]["tactic"]["id"], ["TA0006"])
        self.assertEqual((c["event"]["severity"], c["event"]["risk_score"]), (10, 99))
        self.assertEqual(c["threat"]["tactic"]["name"], ["Initial Access", "Persistence"])   # tactique double
        self.assertEqual(c["threat"]["tactic"]["id"], ["TA0001", "TA0003"])
        self.assertIn("attack.t1078", c["tags"])

    def test_sous_technique(self):
        t = to_ecs(report(alert(attack="T1071.004")))[0]["threat"]["technique"]
        self.assertEqual(t["id"], ["T1071"])
        self.assertEqual(t["subtechnique"]["id"], ["T1071.004"])
        self.assertTrue(t["subtechnique"]["reference"][0].endswith("/T1071/004/"))

    def test_ip_invalide_omise_et_related(self):
        d = to_ecs(report(alert(src_ip="inconnue", iocs=[{"type": "domain", "valeur": "c2.example"}])))[0]
        self.assertNotIn("source", d)
        self.assertNotIn("destination", d)
        self.assertEqual(d["related"]["hosts"], ["c2.example"])
        d = to_ecs(report(alert(dst_ip="10.0.0.5")))[0]
        self.assertEqual(d["related"]["ip"], ["203.0.113.45", "10.0.0.5"])

    def test_identifiant_stable(self):
        a = to_ecs(report(alert()))[0]["event"]["id"]
        self.assertEqual(a, to_ecs(report(alert()))[0]["event"]["id"])
        self.assertNotEqual(a, to_ecs(report(alert(fin="2026-11-20T09:16:00Z")))[0]["event"]["id"])

    def test_ecriture_ndjson_et_bulk(self):
        with tempfile.TemporaryDirectory() as d:
            rep = report(alert(resume="é accentué"), alert(id="X"))
            p = write_siem(rep, "ecs", d)
            lines = p.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            self.assertTrue(all(json.loads(x) for x in lines))
            self.assertIn("é accentué", lines[0])                       # pas d'échappement ASCII inutile
            b = write_siem(rep, "ecs", Path(d) / "b", bulk_index="pyhunter-alerts").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(b), 4)
            action, doc = json.loads(b[0]), json.loads(b[1])
            self.assertEqual(action["index"]["_index"], "pyhunter-alerts")
            self.assertEqual(action["index"]["_id"], doc["event"]["id"])   # ré-import idempotent


class TestSplunk(unittest.TestCase):
    def test_hec(self):
        ev = to_splunk_hec(report(), index="soc")[0]
        want = datetime(2026, 11, 20, 9, 15, 0, tzinfo=timezone.utc).timestamp()
        self.assertEqual((ev["time"], ev["sourcetype"], ev["index"]), (want, "pyhunter:alert", "soc"))
        self.assertEqual((ev["event"]["rule_id"], ev["event"]["mitre_technique"]), ("BF-001", "T1110"))
        self.assertNotIn("index", to_splunk_hec(report())[0])


# ============================================================================= CEF
class TestCef(unittest.TestCase):
    def line(self, **kw):
        return cef_events(report(alert(**kw)))[0]["line"]

    def test_utf8_export(self):
        with tempfile.TemporaryDirectory() as d:
            rep = report(
                alert(
                    resume="25 échecs d'authentification depuis une IP malveillante"
                )
            )

            path = write_siem(rep, "cef", d)

            # Lire les bytes réels du fichier et les décoder explicitement en UTF-8.
            raw = path.read_bytes()
            text = raw.decode("utf-8")

            # Les caractères accentués doivent être conservés.
            self.assertIn("échecs", text)
            self.assertIn("authentification", text)

            # Vérification contre la corruption classique UTF-8/Windows.
            self.assertNotIn("Ã©", text)

            # Le fichier CEF doit contenir une seule alerte / une seule ligne.
            self.assertEqual(len(text.splitlines()), 1)



    

    def test_en_tete(self):
        parts = self.line().split("|", 7)
        self.assertEqual(parts[:7], ["CEF:0", "PyHunter", "PyHunter", __version__, "BF-001", "Brute force SSH", "7"])
        self.assertIn("src=203.0.113.45", parts[7])
        self.assertIn("cnt=25", parts[7])

    def test_severites(self):
        for sev, n in (("faible", 3), ("moyenne", 5), ("haute", 7), ("critique", 10)):
            self.assertEqual(self.line(severite=sev).split("|")[6], str(n))

    def test_echappement_en_tete(self):
        line = self.line(titre="a|b\\c")
        self.assertIn("|a\\|b\\\\c|", line)

    def test_injection_dans_l_extension(self):
        line = self.line(resume="x\ny cs1=evil\r\nCEF:0|Evil|X|1|9|fake|10|")
        self.assertNotIn("\n", line)
        self.assertNotIn("\r", line)
        self.assertNotIn("cs1=evil", line)                              # « = » échappé : pas de faux champ
        self.assertIn("cs1\\=evil", line)
        self.assertTrue(line.startswith("CEF:0|PyHunter|"))
        self.assertGreater(line.index("CEF:0|Evil"), line.index("msg="))   # le faux en-tête reste du texte dans msg

    def test_injection_sur_la_regle_et_caracteres_de_controle(self):
        line = self.line(id="BF|X\n", titre="t\x00\x07itre")
        self.assertNotIn("\x00", line)
        self.assertNotIn("\x07", line)
        self.assertNotIn("\n", line)
        self.assertEqual(len(line.split("|", 7)), 8)                    # toujours exactement 8 champs d'en-tête

    def test_msg_tronque_a_1023(self):
        line = self.line(resume="a" * 5000)
        self.assertEqual(re.search(r"msg=(a+) cs1Label", line).group(1), "a" * 1023)

    def test_une_ligne_par_alerte(self):
        ev = cef_events(report(alert(), alert(id="B"), alert(id="C")))
        self.assertEqual([e["regle"] for e in ev], ["BF-001", "B", "C"])


# ============================================================================= syslog
def udp_receiver():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(3)
    return s


class TestSyslog(unittest.TestCase):
    def test_rfc5424(self):
        now = datetime(2026, 11, 20, 9, 0, 0, tzinfo=timezone.utc)
        self.assertEqual(rfc5424("critique", "msg", "host1", "COR-001", now=now),
                         "<130>1 2026-11-20T09:00:00.000000Z host1 pyhunter - COR-001 - msg")
        self.assertTrue(rfc5424("faible", "m", "h", now=now).startswith("<133>1 "))
        self.assertIn(" - BF-X-Y - ", rfc5424("haute", "m", "h", "BF X/Y", now=now))     # msgid assaini
        self.assertIn(" host-name ", rfc5424("haute", "m", "host name", now=now))

    def test_parse_hostport(self):
        self.assertEqual(parse_hostport("10.0.0.9:514"), ("10.0.0.9", 514))
        self.assertEqual(parse_hostport("[::1]:6514"), ("::1", 6514))
        for bad in ("10.0.0.9", ":514", "h:abc", "h:0", "h:70000", ""):
            with self.assertRaises(ValueError, msg=bad):
                parse_hostport(bad)

    def test_udp(self):
        rx = udp_receiver()
        try:
            ev = cef_events(report(alert(), alert(id="B", severite="critique")))
            res = send_syslog(ev, "127.0.0.1", rx.getsockname()[1], "udp", hostname="soc-1")
            got = [rx.recvfrom(65535)[0].decode() for _ in range(2)]
        finally:
            rx.close()
        self.assertEqual(res, {"envoyes": 2, "tronques": 0})
        self.assertTrue(got[0].startswith("<131>1 ") and " soc-1 pyhunter - BF-001 - CEF:0|" in got[0])
        self.assertTrue(got[1].startswith("<130>1 "))

    def test_udp_troncature_signalee(self):
        rx = udp_receiver()
        try:
            res = send_syslog([{"severite": "haute", "regle": "X", "line": "é" * 5000}], "127.0.0.1",
                              rx.getsockname()[1], "udp")
            data = rx.recvfrom(65535)[0]
        finally:
            rx.close()
        self.assertEqual(res["tronques"], 1)
        self.assertLessEqual(len(data), 2048)
        self.assertTrue(data.endswith(b"..."))
        data.decode("utf-8")                                            # pas de caractère coupé en deux

    def test_tcp(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        srv.settimeout(3)
        chunks = []

        def accept():
            conn, _ = srv.accept()
            with conn:
                conn.settimeout(3)
                while (d := conn.recv(4096)):
                    chunks.append(d)
        t = threading.Thread(target=accept)
        t.start()
        res = send_syslog(cef_events(report(alert(), alert(id="B"))), "127.0.0.1", srv.getsockname()[1], "tcp")
        t.join(5)
        srv.close()
        lines = b"".join(chunks).decode().split("\n")
        self.assertEqual(res["envoyes"], 2)
        self.assertEqual(len(lines), 3)                                  # 2 messages + fin vide
        self.assertTrue(lines[0].startswith("<131>1 ") and lines[2] == "")

    def test_erreurs(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()                                                        # port fermé
        with self.assertRaises(SyslogError):
            send_syslog(cef_events(report()), "127.0.0.1", port, "tcp", timeout=1)
        with self.assertRaises(ValueError):
            send_syslog([], "127.0.0.1", 514, "icmp")


# ============================================================================= Sigma
class TestSigma(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = load_rules(RULES)
        cls.files, cls.skipped = export_sigma(cls.rules, today="2026-11-28")
        cls.docs = {n: list(yaml.safe_load_all(t)) for n, t in cls.files.items()}
        cls.all = [d for ds in cls.docs.values() for d in ds]

    def by_name(self, name):
        return next(d for d in self.all if d["name"] == name)

    def test_fichiers_et_regle_non_exportable(self):
        self.assertEqual(sorted(self.files), ["pyhunter_bf_001.yml", "pyhunter_bf_002.yml",
                                              "pyhunter_cor_001.yml", "pyhunter_scan_001.yml"])
        self.assertEqual([s["id"] for s in self.skipped], ["DNS-001"])
        self.assertIn("entropie", self.skipped[0]["raison"])

    def test_coherence_structurelle(self):
        names = [d["name"] for d in self.all]
        ids = [d["id"] for d in self.all]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(len(ids), len(set(ids)))
        for i in ids:
            uuid.UUID(i)                                                 # UUID valides
        for d in self.all:
            for key in ("title", "name", "id", "status", "description", "author", "date", "level"):
                self.assertIn(key, d, d["name"])
            self.assertIn(d["level"], ("informational", "low", "medium", "high", "critical"))
            self.assertRegex(d["date"], r"^\d{4}-\d{2}-\d{2}$")
            if "correlation" in d:
                c = d["correlation"]
                self.assertIn(c["type"], ("event_count", "value_count", "temporal_ordered"))
                self.assertRegex(c["timespan"], r"^\d+[smh]$")
                for ref in c["rules"]:
                    self.assertIn(ref, names, f"{d['name']} référence une règle inconnue : {ref}")
                self.assertTrue(c["group-by"])
                self.assertNotIn("logsource", d)
            else:
                self.assertIn("logsource", d)
                self.assertIn("condition", d["detection"])
            for tag in d.get("tags", []):
                self.assertRegex(tag, r"^attack\.([a-z_]+|t\d{4}(\.\d{3})?)$")

    def test_seuils_et_niveaux(self):
        bf = self.by_name("pyhunter_bf_001")["correlation"]
        self.assertEqual((bf["type"], bf["condition"], bf["timespan"], bf["group-by"]),
                         ("event_count", {"gte": 10}, "1m", ["src_ip"]))
        self.assertEqual(self.by_name("pyhunter_bf_001")["level"], "high")
        scan = self.by_name("pyhunter_scan_001")["correlation"]
        self.assertEqual((scan["type"], scan["condition"], scan["timespan"]),
                         ("value_count", {"gte": 20, "field": "id.resp_p"}, "30s"))
        self.assertEqual(self.by_name("pyhunter_cor_001_evtx")["level"], "critical")

    def test_base_windows_filtre_logon_type(self):
        sel = self.by_name("pyhunter_bf_002_base_evtx")["detection"]["selection"]
        self.assertEqual(sel, {"EventID": 4625, "LogonType": [10, 3]})   # rdp -> 10, network -> 3

    def test_sequence_rafale_puis_succes(self):
        for src in ("auth_log", "evtx"):
            burst = self.by_name(f"pyhunter_cor_001_burst_{src}")["correlation"]
            seq = self.by_name(f"pyhunter_cor_001_{src}")["correlation"]
            self.assertEqual(burst["condition"], {"gte": 5})
            self.assertEqual(seq["type"], "temporal_ordered")
            self.assertEqual(seq["rules"], [f"pyhunter_cor_001_burst_{src}", f"pyhunter_cor_001_success_{src}"])
            self.assertNotIn("condition", seq)

    def test_bases_sans_tags_et_deterministe(self):
        self.assertNotIn("tags", self.by_name("pyhunter_bf_001_base_auth_log"))      # la base ne qualifie pas la menace
        self.assertIn("tags", self.by_name("pyhunter_bf_001"))
        self.assertEqual(export_sigma(self.rules, today="2026-11-28")[0], self.files)

    def test_ecriture(self):
        with tempfile.TemporaryDirectory() as d:
            written, skipped = write_sigma(self.rules, d, today="2026-11-28")
            self.assertEqual(len(written), 4)
            self.assertTrue(all(p.read_text(encoding="utf-8").startswith("# Généré par PyHunter") for p in written))

    def test_aucune_regle_exportable(self):
        only_dns = [r for r in self.rules if r.id == "DNS-001"]
        self.assertEqual(export_sigma(only_dns)[0], {})


# ============================================================================= CLI
class TestCliSiem(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._t = tempfile.TemporaryDirectory()
        cls.dir = Path(cls._t.name)
        p = generate(cls.dir / "s")
        cls.args = ["analyze", "--pcap", str(p["pcap"]), "--authlog", str(p["authlog"]), "--evtx", str(p["evtx"]),
                    "--year", "2026", "--no-enrich", "-q"]
        assert main(cls.args + ["--out", str(cls.dir / "o"), "--formats", "json"]) == 0
        cls.report = cls.dir / "o" / "rapport.json"

    @classmethod
    def tearDownClass(cls):
        cls._t.cleanup()

    def test_analyze_formats_siem(self):
        out = self.dir / "o2"
        self.assertEqual(main(self.args + ["--out", str(out), "--formats", "ecs,splunk,cef"]), 0)
        self.assertEqual(sorted(p.name for p in out.iterdir()), ["alertes.cef", "alertes.ecs.ndjson", "alertes.splunk.ndjson"])
        for p in out.iterdir():
            self.assertEqual(len(p.read_text(encoding="utf-8").splitlines()), 6, p.name)

    def test_export_depuis_rapport_existant(self):
        out = self.dir / "e1"
        self.assertEqual(main(["export", "--report", str(self.report), "--out", str(out), "-q"]), 0)
        self.assertEqual(len(list(out.iterdir())), 3)
        out2 = self.dir / "e2"
        self.assertEqual(main(["export", "--report", str(self.report), "--out", str(out2), "--formats", "ecs",
                               "--index", "pyhunter-alerts", "-q"]), 0)
        self.assertEqual(len((out2 / "alertes.ecs.ndjson").read_text(encoding="utf-8").splitlines()), 12)

    def test_export_syslog_udp(self):
        rx = udp_receiver()
        try:
            code = main(["export", "--report", str(self.report), "--out", str(self.dir / "e3"), "--formats", "cef",
                         "--syslog", f"127.0.0.1:{rx.getsockname()[1]}", "-q"])
            got = [rx.recvfrom(65535)[0] for _ in range(6)]
        finally:
            rx.close()
        self.assertEqual((code, len(got)), (0, 6))

    def test_codes_de_sortie(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        base = ["export", "--report", str(self.report), "--out", str(self.dir / "e4"), "-q"]
        self.assertEqual(main(base + ["--syslog", f"127.0.0.1:{port}", "--syslog-proto", "tcp"]), 3)   # envoi impossible
        self.assertEqual(main(base + ["--syslog", "pas-une-adresse"]), 2)
        self.assertEqual(main(["export", "--report", str(self.dir / "absent.json"), "-q"]), 2)
        (self.dir / "x.json").write_text('{"a": 1}', encoding="utf-8")
        self.assertEqual(main(["export", "--report", str(self.dir / "x.json"), "-q"]), 2)
        with self.assertRaises(SystemExit):
            main(base + ["--formats", "html"])                           # html n'est pas un format SIEM
        with self.assertRaises(SystemExit):
            main(["analyze", "--authlog", "x", "--formats", "pdf"])

    def test_sigma_commande(self):
        out = self.dir / "sg"
        self.assertEqual(main(["sigma", "--out", str(out), "-q"]), 0)
        self.assertEqual(len(list(out.glob("*.yml"))), 4)
        self.assertEqual(main(["sigma", "--rules", str(self.dir / "absent.yaml"), "-q"]), 2)


# ============================================================================= serveur : --allow-host
class TestAllowHost(unittest.TestCase):
    def status(self, httpd, host):
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
        c.putrequest("GET", "/api/reports", skip_host=True)
        c.putheader("Host", host)
        c.endheaders()
        r = c.getresponse()
        r.read()
        c.close()
        return r.status

    def run_server(self, host, extra=()):
        httpd = make_server(ReportStore(None), host, 0, extra)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (httpd.shutdown(), httpd.server_close()))
        return httpd

    def test_loopback_avec_hote_supplementaire(self):
        h = self.run_server("127.0.0.1", ["reports.internal:8765"])
        self.assertEqual(self.status(h, "reports.internal:8765"), 200)
        self.assertEqual(self.status(h, f"localhost:{h.server_address[1]}"), 200)
        self.assertEqual(self.status(h, "evil.example"), 403)

    def test_docker_ecoute_0_0_0_0_reste_protege(self):
        h = self.run_server("0.0.0.0", ["localhost:8765", "127.0.0.1:8765"])
        self.assertEqual(self.status(h, "localhost:8765"), 200)
        self.assertEqual(self.status(h, "evil.example"), 403)           # DNS-rebinding bloqué même en 0.0.0.0

    def test_sans_liste_hors_loopback_pas_de_controle(self):
        h = self.run_server("0.0.0.0")
        self.assertEqual(self.status(h, "evil.example"), 200)           # limite documentée (+ avertissement au démarrage)


# ============================================================================= déploiement Docker (politique)
class TestDeploiementDocker(unittest.TestCase):
    def setUp(self):
        self.dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
        self.ignore = (ROOT / ".dockerignore").read_text(encoding="utf-8").split()

    def test_image_non_root_et_sans_secret(self):
        users = re.findall(r"^USER\s+(\S+)", self.dockerfile, re.M)
        self.assertTrue(users)
        self.assertRegex(users[-1], r"^[1-9]\d*(:[1-9]\d*)?$")          # UID numérique non nul, pas root
        self.assertNotRegex(self.dockerfile, r"(?im)^(ENV|ARG)\s+\S*(KEY|TOKEN|SECRET|PASSWORD)")
        self.assertNotRegex(self.dockerfile, r"(?im)^FROM\s+\S+:latest")
        self.assertRegex(self.dockerfile, r'(?m)^ENTRYPOINT \["python", "-m", "pyhunter"\]')   # forme exec

    def test_contenu_de_l_image(self):
        for needed in ("COPY pyhunter", "COPY rules", "COPY tools"):     # tools : requis par `demo`
            self.assertIn(needed, self.dockerfile)
        for forbidden in ("COPY tests", "COPY samples", "COPY .env", "COPY cache"):
            self.assertNotIn(forbidden, self.dockerfile)
        self.assertRegex(self.dockerfile, r"grep -vi '\^pytest'")        # pas d'outils de test en production
        for entry in (".git", ".venv", "cache/", "out/"):
            self.assertIn(entry, self.ignore)

    def test_compose_durci(self):
        for name, svc in self.compose["services"].items():
            self.assertTrue(svc["read_only"], name)
            self.assertIn("ALL", svc["cap_drop"], name)
            self.assertIn("no-new-privileges:true", svc["security_opt"], name)
            self.assertIn("user", svc)
            self.assertIn("mem_limit", svc)
            self.assertIn("pids_limit", svc)
            self.assertNotIn("privileged", svc)
            self.assertNotEqual(svc.get("network_mode"), "host")
            for vol in svc.get("volumes", []):
                self.assertNotIn("docker.sock", vol)

    def test_compose_reseau_et_secrets(self):
        dash = self.compose["services"]["dashboard"]
        for port in dash["ports"]:
            self.assertTrue(port.startswith("127.0.0.1:"), port)         # jamais exposé sur toutes les interfaces
        self.assertIn("--allow-host", dash["command"])                   # protection DNS-rebinding conservée
        cli = self.compose["services"]["pyhunter"]
        self.assertEqual(cli["environment"], ["VT_API_KEY"])            # transmise par l'hôte, sans valeur écrite
        for svc in self.compose["services"].values():
            self.assertNotRegex(json.dumps(svc), r"[A-Fa-f0-9]{64}")    # aucune clé API en clair
        self.assertTrue(any(v.endswith(":ro") for v in dash["volumes"]))
        self.assertTrue(any(v.endswith(":/data:ro") for v in cli["volumes"]))

    def test_workflows_yaml_valides(self):
        for wf in (ROOT / ".github" / "workflows").glob("*.yml"):
            data = yaml.safe_load(wf.read_text(encoding="utf-8"))
            self.assertIn("jobs", data, wf.name)

    @unittest.skipIf(sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
                     "simulation POSIX non-root uniquement")
    def test_simulation_conteneur_code_en_lecture_seule(self):
        """Reproduit le conteneur : seuls pyhunter/, rules/, tools/ sont présents, en lecture seule ;
        la démo ne doit écrire que dans les dossiers qu'on lui désigne (volumes /tmp, /out)."""
        with tempfile.TemporaryDirectory() as t:
            app, work = Path(t) / "app", Path(t) / "work"
            for d in ("pyhunter", "rules", "tools"):
                shutil.copytree(ROOT / d, app / d, ignore=shutil.ignore_patterns("__pycache__"))
            work.mkdir()
            for p in [app, *app.rglob("*")]:
                p.chmod(0o555 if p.is_dir() else 0o444)
            try:
                before = sorted(str(p) for p in app.rglob("*"))
                env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": ""}
                r = subprocess.run([sys.executable, "-m", "pyhunter", "demo", "--dir", str(work / "s"),
                                    "--out", str(work / "o"), "--cache", str(work / "c.json")],
                                   cwd=app, env=env, capture_output=True, text=True, timeout=60)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(sorted(str(p) for p in app.rglob("*")), before)     # rien écrit dans l'image
                self.assertTrue((work / "o" / "rapport.json").exists())
                out2 = work / "o2"
                r = subprocess.run([sys.executable, "-m", "pyhunter", "sigma", "--out", str(out2)],
                                   cwd=app, env=env, capture_output=True, text=True, timeout=60)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(len(list(out2.glob("*.yml"))), 4)
            finally:
                for p in [app, *app.rglob("*")]:
                    p.chmod(0o755 if p.is_dir() else 0o644)


if __name__ == "__main__":
    unittest.main()
