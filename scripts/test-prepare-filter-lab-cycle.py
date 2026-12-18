#!/usr/bin/env python3
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("cycle", Path(__file__).with_name("prepare-filter-lab-cycle.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class CycleTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.psl = self.root / "psl"
        self.psl.write_text("// ===BEGIN ICANN DOMAINS===\ncom\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.net\n// ===END PRIVATE DOMAINS===\n")
        self.pin = hashlib.sha256(self.psl.read_bytes()).hexdigest()
        self.raw = b"# AdAway\n# https://creativecommons.org/licenses/by/3.0/\n127.0.0.1 localhost\n127.0.0.1 ads.example.com\n"
        self.report = self.root / "report.json"

    def run_cycle(self, raw=None):
        return m.cycle(self.psl, self.report, pin=self.pin,
                       fetch=lambda url: self.raw if raw is None else raw)

    def test_changed(self):
        r = self.run_cycle()
        self.assertTrue(r["review_required"])
        self.assertTrue(r["offline_reconstruction_verified"])
        self.assertEqual(r["candidate_domains"], 1)
        self.assertFalse(r["signing_performed"])
        self.assertFalse(r["publication_authorized"])
        self.assertEqual(json.loads(self.report.read_text()), r)
        self.assertNotIn("ads.example.com", self.report.read_text())
        self.assertEqual(set(x.name for x in self.root.iterdir()), {"psl", "report.json"})
        with self.assertRaises(ValueError):
            self.run_cycle()

    def test_unchanged(self):
        initial = self.run_cycle()
        self.report.unlink()
        with patch.object(m, "BASELINE", initial["candidate_sha256"]), patch.object(m, "ATTRIBUTION", initial["attribution_sha256"]):
            result = self.run_cycle()
        self.assertFalse(result["review_required"])
        self.assertFalse(result["publication_authorized"])

    def test_changed_attribution(self):
        initial = self.run_cycle()
        self.report.unlink()
        with patch.object(m, "BASELINE", initial["candidate_sha256"]), patch.object(m, "ATTRIBUTION", initial["attribution_sha256"]):
            result = self.run_cycle(b"# New attribution\n" + self.raw)
        self.assertFalse(result["body_changed"])
        self.assertTrue(result["attribution_changed"])
        self.assertTrue(result["review_required"])

    def test_license_change_fails_closed(self):
        with self.assertRaises(ValueError):
            self.run_cycle(self.raw.replace(b"by/3.0", b"by/4.0"))
        self.assertFalse(self.report.exists())

    def test_invalid_psl_before_network(self):
        def forbidden(url):
            self.fail("unexpected network access")
        with self.assertRaises(ValueError):
            m.cycle(self.psl, self.report, pin="0"*64, fetch=forbidden)
        self.assertFalse(self.report.exists())

    def test_selective_adguard_cycle_report_only(self):
        def fetch(url):
            if url == "https://adaway.org/hosts.txt":
                return self.raw
            if url in ("https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
                       "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_11_Mobile/filter.txt"):
                return b"||shared.example.com^\n"
            self.fail("unexpected network target")
        r = m.cycle(self.psl, self.report, pin=self.pin, fetch=fetch, adguard=True)
        s = r["adguard"]["selective_exact"]
        self.assertEqual(s["proposed_additions"], 1)
        self.assertFalse(r["adguard"]["reference_matches_reviewed_g3"])
        self.assertTrue(r["adguard"]["reference_change_requires_review"])
        self.assertEqual(s["projected_rules"], 2)
        self.assertTrue(s["within_signed_limits"])
        self.assertFalse(s["candidate_ready_for_signature"])
        self.assertNotIn("shared.example.com", self.report.read_text())
        self.assertTrue(r["review_required"])
        self.assertFalse(r["publication_authorized"])
        self.assertEqual(set(x.name for x in self.root.iterdir()), {"psl", "report.json"})

    def test_selective_unchanged_g3_reference(self):
        initial = self.run_cycle()
        self.report.unlink()
        def fetch(url):
            return self.raw if url == "https://adaway.org/hosts.txt" else b"||shared.example.com^\n"
        with patch.object(m, "BASELINE", initial["candidate_sha256"]), patch.object(m, "ATTRIBUTION", initial["attribution_sha256"]):
            r = m.cycle(self.psl, self.report, pin=self.pin, fetch=fetch, adguard=True)
        self.assertTrue(r["adguard"]["reference_matches_reviewed_g3"])
        self.assertFalse(r["adguard"]["reference_change_requires_review"])
        self.assertTrue(r["review_required"])
        self.assertFalse(r["adguard"]["selective_exact"]["candidate_ready_for_signature"])

if __name__ == "__main__":
    unittest.main(verbosity=2)
