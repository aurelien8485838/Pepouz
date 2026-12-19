import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("monitor",Path(__file__).resolve().parents[2]/"scripts/monitor-security-sources.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
BODIES={"cert-polska":b"fixture.example.com\nfixture.example.com\n",
        "urlhaus-online":b"! Title: Online Malicious URL Blocklist (AdGuard Home)\n||other.example.com^\n"}

class MonitorTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.report=Path(tmp.name)/"report.json"
    def test_both_observed_no_names(self):
        r=m.monitor(self.report,fetch=BODIES.__getitem__)
        self.assertEqual(r["status"],"OBSERVED")
        self.assertEqual(r["sources"]["cert-polska"]["domains"],1)
        self.assertEqual(r["sources"]["urlhaus-online"]["domains"],1)
        self.assertEqual(json.loads(self.report.read_text()),r)
        self.assertNotIn("example.com",self.report.read_text())
        for flag in ("signing_performed","publication_authorized","operational_approval","source_freshness_attested"):
            self.assertIs(r[flag],False)
    def test_failure_isolated_and_recovery(self):
        for bad in (b"",b"\x00",b"x"*4194305,OSError("private.example"),TimeoutError()):
            with self.subTest(bad=type(bad)):
                def fetch(source):
                    if source=="cert-polska":
                        if isinstance(bad,Exception):raise bad
                        return bad
                    return BODIES[source]
                r=m.monitor(self.report,fetch=fetch)
                self.assertEqual(r["status"],"INCOMPLETE")
                self.assertEqual(r["sources"]["cert-polska"],{"status":"REFUSED"})
                self.assertEqual(r["sources"]["urlhaus-online"]["status"],"OBSERVED")
                self.assertNotIn("private.example",self.report.read_text())
                self.report.unlink()
        self.assertEqual(m.monitor(self.report,fetch=BODIES.__getitem__)["status"],"OBSERVED")
    def test_invalid_urlhaus_and_exclusive_output(self):
        r=m.monitor(self.report,fetch=lambda s: BODIES[s] if s=="cert-polska" else b"html")
        self.assertEqual(r["sources"]["urlhaus-online"],{"status":"REFUSED"})
        before=self.report.read_bytes()
        with self.assertRaises(ValueError):m.monitor(self.report,fetch=lambda s:self.fail("unexpected fetch"))
        self.assertEqual(self.report.read_bytes(),before)
