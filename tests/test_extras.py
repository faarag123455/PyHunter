"""Tests des fonctions v1.1 : intégrité, allowlist, incidents, exports, logging/CLI."""
import csv
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pyhunter.allowlist import Allowlist, AllowlistError                   # noqa: E402
from pyhunter.cli import main                                              # noqa: E402
from pyhunter.custody import fingerprint, sha256_file                      # noqa: E402
from pyhunter.exports import csv_safe, navigator_layer, write_csv          # noqa: E402
from pyhunter.incidents import build_incidents                             # noqa: E402
from pyhunter.models import Alert, Event                                   # noqa: E402
from pyhunter.report import build_report, render_html                      # noqa: E402
from tools.generate_samples import generate                                # noqa: E402


def _tmp():
    d = tempfile.TemporaryDirectory()
    return d, Path(d.name)


def _alert(rid="BF-001", sev="haute", src="203.0.113.1", dst=None, attack="T1110", debut="2026-11-20T09:00:00Z"):
    return Alert(id=rid, titre="t", severite=sev, attack=attack, source="auth.log", src_ip=src,
                 dst_ip=dst, debut=debut, fin=debut, nombre=1, resume="r",
                 iocs=[{"type": "ip", "valeur": src}])


class TestIntegrite(unittest.TestCase):
    def test_sha256_et_empreinte(self):
        d, p = _tmp()
        with d:
            f = p / "a.bin"
            f.write_bytes(b"preuve")
            self.assertEqual(sha256_file(f), hashlib.sha256(b"preuve").hexdigest())
            fp = fingerprint(f, "pcap")
            self.assertEqual((fp["fichier"], fp["taille_octets"], fp["role"]), ("a.bin", 6, "pcap"))
            f.write_bytes(b"preuve modifiee")
            self.assertNotEqual(fingerprint(f, "pcap")["sha256"], fp["sha256"])   # toute modification se voit


class TestAllowlist(unittest.TestCase):
    def _load(self, text):
        d, p = _tmp()
        with d:
            f = p / "al.yaml"
            f.write_text(text, encoding="utf-8")
            return Allowlist.load(f)

    def test_ip_et_cidr(self):
        al = self._load("- 10.0.0.50\n- 192.168.10.0/24\n")
        self.assertIn("10.0.0.50", al)
        self.assertIn("192.168.10.77", al)
        self.assertNotIn("10.0.0.51", al)
        self.assertNotIn("pas-une-ip", al)
        self.assertNotIn(None, al)

    def test_vide_et_invalide(self):
        self.assertEqual(self._load("# que des commentaires\n").networks, [])
        with self.assertRaises(AllowlistError):
            self._load("- 999.1.1.1\n")
        with self.assertRaises(AllowlistError):
            self._load("cle: valeur\n")
        with self.assertRaises(AllowlistError):
            Allowlist.load("/absent.yaml")

    def test_filtre(self):
        al = self._load("- 10.0.0.50\n")
        evs = [Event(ts=1, source="pcap", kind="syn", src_ip="10.0.0.50"),
               Event(ts=2, source="pcap", kind="syn", src_ip="203.0.113.1")]
        kept, n = al.filter(evs)
        self.assertEqual((len(kept), n), (1, 1))

    def test_scanner_autorise_ne_declenche_pas_scan001(self):
        d, p = _tmp()
        with d:
            paths = generate(p / "s")
            (p / "al.yaml").write_text("- 203.0.113.45\n", encoding="utf-8")
            code = main(["analyze", "--pcap", str(paths["pcap"]), "--authlog", str(paths["authlog"]),
                         "--year", "2026", "--allowlist", str(p / "al.yaml"), "--out", str(p / "o"),
                         "--no-enrich", "--formats", "json", "-q"])
            ids = {a["id"] for a in json.loads((p / "o" / "rapport.json").read_text(encoding="utf-8"))["alertes"]}
            self.assertEqual(code, 0)
            self.assertNotIn("SCAN-001", ids)
            self.assertNotIn("BF-001", ids)
            self.assertIn("DNS-001", ids)                         # 10.0.0.5 n'est pas allowlisté


class TestIncidents(unittest.TestCase):
    def test_regroupement_par_ip_commune(self):
        a = _alert("SCAN-001", "moyenne", src="203.0.113.1", dst="10.0.0.5", attack="T1046")
        b = _alert("BF-001", src="203.0.113.1")
        c = _alert("DNS-001", src="10.0.0.5", attack="T1071.004")
        z = _alert("BF-002", src="198.51.100.9")
        incs = build_incidents([a, b, c, z])
        self.assertEqual(len(incs), 2)
        big = next(i for i in incs if len(i["alertes"]) == 3)
        self.assertEqual(set(big["alertes"]), {"SCAN-001", "BF-001", "DNS-001"})
        self.assertEqual([i["id"] for i in incs], ["INC-001", "INC-002"])

    def test_severite_max_et_compromission(self):
        incs = build_incidents([_alert("BF-001", "haute"),
                                _alert("COR-001", "critique", attack="T1078", debut="2026-11-20T09:01:00Z")])
        self.assertEqual(incs[0]["severite"], "critique")
        self.assertTrue(incs[0]["compromission_probable"])
        self.assertEqual(build_incidents([_alert()])[0]["compromission_probable"], False)

    def test_vide(self):
        self.assertEqual(build_incidents([]), [])


class TestExports(unittest.TestCase):
    def test_csv_injection_neutralisee(self):
        for dangerous in ("=cmd|' /C calc'!A0", "+1+1", "-2", "@SUM(A1)"):
            self.assertTrue(csv_safe(dangerous).startswith("'"))
        self.assertEqual(csv_safe("normal"), "normal")
        self.assertEqual(csv_safe(None), "")

    def test_csv_et_navigator(self):
        d, p = _tmp()
        with d:
            evil = _alert("BF-001", src="=HYPERLINK(\"http://x\")")
            rep = build_report({"entrees": {}}, [evil, _alert("BF-001", src="203.0.113.2")], {})
            f = write_csv(rep, p / "a.csv")
            with open(f, encoding="utf-8-sig", newline="") as fh:
                rows = list(csv.reader(fh))
            self.assertEqual(rows[0][0], "id")
            self.assertEqual(len(rows), 3)
            self.assertTrue(all(not c.startswith("=") for r in rows[1:] for c in r))
            layer = navigator_layer(rep)
            self.assertEqual(layer["techniques"][0]["techniqueID"], "T1110")
            self.assertEqual(layer["techniques"][0]["score"], 2)
            self.assertEqual(layer["domain"], "enterprise-attack")

    def test_html_incidents_et_integrite_echappes(self):
        evil = "<img src=x onerror=alert(1)>"
        rep = build_report({"entrees": {}, "integrite": [
            {"role": evil, "fichier": evil, "taille_octets": 1, "sha256": "ab"}]}, [_alert()], {})
        html = render_html(rep)
        self.assertNotIn("<img src=x", html)
        self.assertIn("INC-001", html)
        self.assertIn("Intégrité des preuves", html)


class TestCLIv11(unittest.TestCase):
    def test_formats_et_integrite_bout_en_bout(self):
        d, p = _tmp()
        with d:
            paths = generate(p / "s")
            args = ["analyze", "--pcap", str(paths["pcap"]), "--authlog", str(paths["authlog"]),
                    "--evtx", str(paths["evtx"]), "--year", "2026", "--out", str(p / "o"),
                    "--offline", "--cache", str(p / "c.json"), "-q"]
            self.assertEqual(main(args), 0)
            out = p / "o"
            self.assertEqual(sorted(x.name for x in out.iterdir()),
                             ["alertes.csv", "attack_layer.json", "rapport.html", "rapport.json"])
            rep = json.loads((out / "rapport.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["synthese"]["incidents"], 2)
            roles = [f["role"] for f in rep["meta"]["integrite"]]
            self.assertEqual(roles, ["pcap", "auth.log", "evtx", "regles"])
            self.assertEqual(rep["meta"]["integrite"][1]["sha256"], sha256_file(paths["authlog"]))
            # --formats restreint les sorties
            self.assertEqual(main(args[:-1] + ["--formats", "json,csv", "--out", str(p / "o2"), "-q"]), 0)
            self.assertEqual(sorted(x.name for x in (p / "o2").iterdir()), ["alertes.csv", "rapport.json"])

    def test_erreurs_de_configuration(self):
        d, p = _tmp()
        with d:
            (p / "a.log").write_text("", encoding="utf-8")
            base = ["analyze", "--authlog", str(p / "a.log"), "-q"]
            self.assertEqual(main(base + ["--allowlist", str(p / "absent.yaml")]), 2)
            with self.assertRaises(SystemExit):                    # argparse : format inconnu
                main(base + ["--formats", "pdf"])


if __name__ == "__main__":
    unittest.main()
