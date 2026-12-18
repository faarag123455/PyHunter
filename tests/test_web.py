"""Tests du tableau de bord web : serveur (API, sécurité) et garde-fous sur le code front."""
import http.client
import json
import re
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pyhunter.cli import main                                  # noqa: E402
from pyhunter.rules import RuleError, load_rules               # noqa: E402
from pyhunter.web.server import ReportStore, make_server       # noqa: E402
from tools.generate_samples import generate                    # noqa: E402

STATIC = ROOT / "pyhunter" / "web" / "static"


class TestServeur(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls._tmp.name)
        paths = generate(cls.dir / "s")
        main(["analyze", "--pcap", str(paths["pcap"]), "--authlog", str(paths["authlog"]), "--year", "2026",
              "--out", str(cls.dir / "rapports" / "run1"), "--no-enrich", "--formats", "json", "-q"])
        (cls.dir / "rapports" / "ioc_cache.json").write_text("{}", encoding="utf-8")            # non-rapport
        (cls.dir / "rapports" / "rapport_casse.json").write_text("{pas du json", encoding="utf-8")
        (cls.dir / "rapports" / "rapport_autre.json").write_text('{"x": 1}', encoding="utf-8")  # JSON sans alertes
        cls.httpd = make_server(ReportStore(cls.dir / "rapports"), "127.0.0.1", 0)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls._tmp.cleanup()

    def req(self, method="GET", path="/", host=None, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.putrequest(method, path, skip_host=True)
        c.putheader("Host", f"127.0.0.1:{self.port}" if host is None else host)   # "" doit rester vide
        c.putheader("Content-Length", str(len(body or b"")))
        c.endheaders(body)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r, data

    def test_page_et_en_tetes_de_securite(self):
        r, body = self.req()
        self.assertEqual(r.status, 200)
        self.assertIn(b"PyHunter", body)
        csp = r.getheader("Content-Security-Policy")
        self.assertIn("default-src 'none'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertNotIn("unsafe-eval", csp)
        self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff")
        self.assertEqual(r.getheader("X-Frame-Options"), "DENY")
        for path, ctype in (("/app.js", "text/javascript"), ("/app.css", "text/css")):
            r, _ = self.req(path=path)
            self.assertEqual(r.status, 200)
            self.assertTrue(r.getheader("Content-Type").startswith(ctype))

    def test_liste_ne_contient_que_de_vrais_rapports(self):
        r, body = self.req(path="/api/reports")
        reports = json.loads(body)["rapports"]
        self.assertEqual(len(reports), 1)                              # cache, JSON cassé et JSON étranger exclus
        self.assertEqual(reports[0]["nom"].replace("\\", "/"), "run1/rapport.json")
        self.assertGreaterEqual(reports[0]["alertes"], 4)

    def test_lecture_d_un_rapport(self):
        rid = json.loads(self.req(path="/api/reports")[1])["rapports"][0]["id"]
        r, body = self.req(path=f"/api/report?id={rid}")
        self.assertEqual(r.status, 200)
        self.assertEqual(r.getheader("Content-Type"), "application/json; charset=utf-8")
        self.assertIn("alertes", json.loads(body))

    def test_identifiants_invalides_et_path_traversal(self):
        for bad in ("zzzzzzzzzzzz", "../../etc/passwd", "..%2F..%2Fetc%2Fpasswd", "", "a" * 200, "%00"):
            r, _ = self.req(path=f"/api/report?id={bad}")
            self.assertEqual(r.status, 404, bad)
        for path in ("/../../etc/passwd", "/%2e%2e/%2e%2e/etc/passwd", "/static/../app.py", "/rapports/run1/rapport.json"):
            r, _ = self.req(path=path)
            self.assertEqual(r.status, 404, path)

    def test_lecture_seule(self):
        for m in ("POST", "PUT", "DELETE", "PATCH"):
            r, _ = self.req(m, "/api/report", body=b"x=1")
            self.assertEqual(r.status, 405, m)
            self.assertEqual(r.getheader("Allow"), "GET, HEAD")
        r, body = self.req("HEAD", "/")
        self.assertEqual((r.status, body), (200, b""))

    def test_en_tete_host_anti_dns_rebinding(self):
        for host in ("evil.example", f"evil.example:{self.port}", "127.0.0.1:1", ""):
            r, _ = self.req(path="/api/reports", host=host)
            self.assertEqual(r.status, 403, host)
        r, _ = self.req(path="/api/reports", host=f"localhost:{self.port}")
        self.assertEqual(r.status, 200)


class TestGardeFousFront(unittest.TestCase):
    """Le front affiche des données contrôlées par l'attaquant : ces règles ne doivent jamais régresser."""

    def setUp(self):
        self.js = (STATIC / "app.js").read_text(encoding="utf-8")
        self.html = (STATIC / "index.html").read_text(encoding="utf-8")
        self.css = (STATIC / "app.css").read_text(encoding="utf-8")

    def test_pas_de_sinks_dangereux(self):
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function",
                     "setAttribute(\"style\"", "javascript:"):
            self.assertNotIn(sink, self.js, sink)
        self.assertNotRegex(self.js, r"setTimeout\(\s*[\"']")          # setTimeout avec chaîne = eval

    def test_html_compatible_csp_stricte(self):
        self.assertNotRegex(self.html, r"<script(?![^>]*\bsrc=)")      # aucun script inline
        self.assertNotRegex(self.html, r"\bstyle\s*=")                 # aucun style inline
        self.assertNotRegex(self.html, r"\bon[a-z]+\s*=")              # aucun gestionnaire inline
        self.assertNotRegex(self.html, r"https?://(?!www\.w3\.org)")   # aucune ressource externe
        self.assertNotIn("@import", self.css)
        self.assertNotRegex(self.css, r"url\(\s*[\"']?https?:")

    def test_liens_externes_securises(self):
        self.assertIn('rel: "noopener noreferrer"', self.js)
        for host in re.findall(r"https://([a-z.]+)/", self.js):
            self.assertIn(host, ("attack.mitre.org", "www.virustotal.com"))


class TestRegleReponseChaine(unittest.TestCase):
    def test_reponse_non_chaine_refusee(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "r.yaml"
            f.write_text("- id: X\n  titre: t\n  source: auth.log\n  condition: 'echecs_auth >= 3'\n  fenetre: 1m\n"
                         "  severite: haute\n  attack: T1110\n  reponse:\n"
                         "    - Compte compromis : désactiver la session\n", encoding="utf-8")
            with self.assertRaisesRegex(RuleError, "chaîne"):
                load_rules(f)

    def test_regles_livrees_toutes_en_chaines(self):
        for rule in load_rules(ROOT / "rules" / "rules.yaml"):
            self.assertTrue(all(isinstance(x, str) for x in rule.reponse), rule.id)


if __name__ == "__main__":
    unittest.main()
