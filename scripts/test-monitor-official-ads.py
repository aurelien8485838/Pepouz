#!/usr/bin/env python3
"""Offline boundary and failure tests for the G3 monitor."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("host", Path(__file__).with_name("qualify-official-ads-host.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class MonitorTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "monitor.json"

    def run_monitor(self, remaining, reject=False):
        now = m.G3_EXPIRY - remaining
        qualified = {"checked_ms": now, "expires_ms": m.G3_EXPIRY,
                     "sequence": 3, "signature_verified": True}
        opts = {"side_effect": ValueError("refused")} if reject else {"return_value": qualified}
        with patch.object(m, "qualify", **opts) as q:
            report = m.monitor(self.path, clock=lambda: now)
            q.assert_called_once()
        self.assertEqual(report, json.loads(self.path.read_text()))
        self.assertFalse(report["operational_approval"])
        self.assertFalse(report["publication_authorized"])
        self.assertFalse(report["signing_performed"])
        return report

    def test_before_window(self):
        r = self.run_monitor(m.RENEWAL_WINDOW_MS + 1)
        self.assertEqual((r["hosting_status"], r["renewal_status"]), ("VERIFIED", "NOT_DUE"))

    def test_window_boundary(self):
        self.assertEqual(self.run_monitor(m.RENEWAL_WINDOW_MS)["renewal_status"], "RENEWAL_DUE")

    def test_failed_host_retains_report(self):
        r = self.run_monitor(1, reject=True)
        self.assertEqual((r["hosting_status"], r["renewal_status"]), ("UNVERIFIED", "RENEWAL_DUE"))
        self.assertIsNone(r["qualification"])

    def test_expired_reference(self):
        r = self.run_monitor(0, reject=True)
        self.assertEqual((r["hosting_status"], r["renewal_status"]), ("UNVERIFIED", "EXPIRED_REFERENCE"))

    def test_never_overwrite(self):
        self.path.write_text("existing")
        with patch.object(m, "qualify") as q, self.assertRaises(ValueError):
            m.monitor(self.path)
        q.assert_not_called()
        self.assertEqual(self.path.read_text(), "existing")

    def test_unknown_reference_does_not_pass(self):
        with patch.object(m, "qualify", return_value={"checked_ms": 1, "expires_ms": 2}):
            r = m.monitor(self.path, clock=lambda: 1)
        self.assertEqual(r["hosting_status"], "UNVERIFIED")
        self.assertEqual(r["failure_category"], "REFERENCE_MISMATCH")
        self.assertTrue(self.path.exists())

if __name__ == "__main__":
    unittest.main(verbosity=2)
