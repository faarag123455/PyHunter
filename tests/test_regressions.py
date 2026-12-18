"""Tests de non-régression : chaque test verrouille un défaut réel trouvé par fuzzing ou à l'usage."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pyhunter.cli import main                                  # noqa: E402
from pyhunter.detectors import run_detection                   # noqa: E402
from pyhunter.ingest import parse_authlog, parse_pcap          # noqa: E402
from pyhunter.ingest.evtx import parse_event_xml               # noqa: E402
from pyhunter.models import Event                              # noqa: E402
from pyhunter.rules import load_rules                          # noqa: E402

FORGED_PCAP = (struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
               + struct.pack("<IIII", 1763629200, 0, 0xFFFFFFF0, 0xFFFFFFF0) + b"x" * 64)
FORGED_LOG = "9999-12-31T23:59:59.999999+00:00 h sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2\n" * 12


def _xml(system_time):
    return ("<Event><System><EventID>4625</EventID><TimeCreated SystemTime='%s'/></System><EventData>"
            "<Data Name='TargetUserName'>admin</Data><Data Name='LogonType'>3</Data>"
            "<Data Name='IpAddress'>203.0.113.9</Data></EventData></Event>" % system_time)


class TestRegressions(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def test_authlog_horodatage_forge_ecarte(self):
        f = self.dir / "forge.log"
        f.write_text(FORGED_LOG, encoding="utf-8")
        events, stats = parse_authlog(f, year=2026)
        self.assertEqual((len(events), stats["ignorees"]), (0, 12))

    def test_evtx_horodatage_forge_ecarte(self):
        self.assertIsNone(parse_event_xml(_xml("9999-12-31T23:59:59.9999999Z")))
        self.assertIsNone(parse_event_xml(_xml("0001-01-01T00:00:00Z")))
        self.assertIsNotNone(parse_event_xml(_xml("2026-11-20T09:14:01.1234567Z")))   # une date normale reste acceptée

    def test_pcap_en_tete_forge_pas_de_lecture_geante(self):
        from pyhunter.ingest.pcap import _first_corrupt_record
        f = self.dir / "corrompu.pcap"
        f.write_bytes(FORGED_PCAP)
        self.assertEqual(_first_corrupt_record(f), 24)
        events, stats = parse_pcap(f, "builtin")
        self.assertEqual((len(events), stats["corrompu"]), (0, True))
        with self.assertRaisesRegex(ValueError, "corrompue"):    # ce message ne vient que du contrôle préalable
            parse_pcap(f, "scapy")           # refusé avant que scapy ne lise le fichier (même sans scapy installé)

    def test_cor001_preuves_plafonnees_et_debut_de_rafale(self):
        t0 = 1763629200
        evs = [Event(ts=t0 + i * 0.01, source="auth.log", kind="auth_failure", src_ip="203.0.113.9",
                     user="u", service="ssh", detail=f"echec {i}") for i in range(5000)]
        evs.append(Event(ts=t0 + 60, source="auth.log", kind="auth_success", src_ip="203.0.113.9",
                         user="admin", service="ssh", detail="Accepted password"))
        cor = [a for a in run_detection(load_rules(ROOT / "rules" / "rules.yaml"), evs) if a.id == "COR-001"][0]
        self.assertLessEqual(len(cor.preuves), 11)                       # pas une ligne par échec
        self.assertEqual(cor.debut, "2025-11-20T09:00:00Z")              # début réel de la rafale
        self.assertIn("Accepted password", cor.preuves[-1])              # le succès reste visible

    def test_analyse_complete_survit_aux_fichiers_forges(self):
        (self.dir / "forge.log").write_text(FORGED_LOG, encoding="utf-8")
        (self.dir / "corrompu.pcap").write_bytes(FORGED_PCAP)
        (self.dir / "forge.xml").write_text("\n".join([_xml("9999-12-31T23:59:59.9999999Z")] * 12), encoding="utf-8")
        code = main(["analyze", "--authlog", str(self.dir / "forge.log"), "--pcap", str(self.dir / "corrompu.pcap"),
                     "--evtx", str(self.dir / "forge.xml"), "--year", "2026", "--no-enrich",
                     "--out", str(self.dir / "o"), "-q"])
        self.assertEqual(code, 0)
        self.assertTrue((self.dir / "o" / "rapport.json").exists())


if __name__ == "__main__":
    unittest.main()