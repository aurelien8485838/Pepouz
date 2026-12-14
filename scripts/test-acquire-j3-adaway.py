#!/usr/bin/env python3
import importlib.util
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("acquire", Path(__file__).with_name("acquire-j3-adaway.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class AcquireTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.psl = self.root / "psl"
        self.psl.write_text("// ===BEGIN ICANN DOMAINS===\ncom\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.net\n// ===END PRIVATE DOMAINS===\n")
        self.pin = hashlib.sha256(self.psl.read_bytes()).hexdigest()
        self.raw = b"# AdAway\n# https://creativecommons.org/licenses/by/3.0/\n127.0.0.1 localhost\n127.0.0.1 ads.example.com\n"
        self.out = self.root / "candidate"

    def test_exact(self):
        r = m.acquire(self.psl, self.pin, self.out, lambda url: self.raw)
        self.assertEqual((self.out / "candidate.txt").read_bytes(), b"pepouz:ads:scope:v1\ne:ads.example.com\n")
        self.assertEqual((self.out / "source.hosts").read_bytes(), self.raw)
        self.assertFalse(r["operational_approval"])
        self.assertFalse(json.loads((self.out / "review.json").read_text())["redistribution_authorized"])
        with self.assertRaises(ValueError):
            m.acquire(self.psl, self.pin, self.out, lambda url: self.raw)

    def test_offline_reconstruction(self):
        r = m.acquire(self.psl, self.pin, self.out, lambda url: self.raw)
        verified = m.verify_acquired(self.out, self.psl, self.pin)
        self.assertTrue(verified["offline_reconstruction_verified"])
        self.assertFalse(verified["redistribution_authorized"])
        self.assertEqual(verified["candidate_domains"], 1)
        for field in ("source_sha256", "candidate_sha256", "attribution_sha256"):
            self.assertEqual(verified[field], r[field])
        for name in ("source.hosts", "candidate.txt", "ATTRIBUTION.txt"):
            p = self.out / name
            original = p.read_bytes()
            p.write_bytes(original + b"tampered")
            with self.assertRaises(ValueError):
                m.verify_acquired(self.out, self.psl, self.pin)
            p.write_bytes(original)
        # Recomputed hashes alone cannot legitimize an altered candidate.
        candidate = self.out / "candidate.txt"
        candidate.write_bytes(candidate.read_bytes() + b"e:other.example.com\n")
        report = self.out / "review.json"
        r["candidate_sha256"] = m.sha(candidate.read_bytes())
        report.write_text(json.dumps(r), encoding="utf-8")
        with self.assertRaises(ValueError):
            m.verify_acquired(self.out, self.psl, self.pin)

    def test_recent_collection(self):
        import datetime
        now = datetime.datetime(2026, 12, 14, 12, tzinfo=datetime.timezone.utc)
        for hours in (0, 1, 24):
            value = (now - datetime.timedelta(hours=hours)).isoformat()
            self.assertEqual(m.require_recent_collection({"collected_utc": value}, now), value)
        for value in (None, 42, "", "invalid", "2026-12-14T12:00:00",
                      "2026-12-14T13:00:00+01:00",
                      (now + datetime.timedelta(seconds=1)).isoformat(),
                      (now - datetime.timedelta(hours=24, seconds=1)).isoformat()):
            with self.assertRaises(ValueError):
                m.require_recent_collection({"collected_utc": value}, now)
        r = m.acquire(self.psl, self.pin, self.out, lambda url: self.raw)
        m.verify_acquired(self.out, self.psl, self.pin, require_recent=True)
        r["collected_utc"] = "2020-01-01T00:00:00+00:00"
        (self.out / "review.json").write_text(json.dumps(r), encoding="utf-8")
        self.assertTrue(m.verify_acquired(self.out, self.psl, self.pin)["offline_reconstruction_verified"])
        with self.assertRaises(ValueError):
            m.verify_acquired(self.out, self.psl, self.pin, require_recent=True)

    def test_license_change(self):
        with self.assertRaises(ValueError):
            m.acquire(self.psl, self.pin, self.out, lambda url: self.raw.replace(b"by/3.0", b"by/4.0"))
        self.assertFalse(self.out.exists())

    def test_wrong_psl_before_network(self):
        def forbidden(url):
            self.fail("network accessed before PSL check")
        with self.assertRaises(ValueError):
            m.acquire(self.psl, "0"*64, self.out, forbidden)

    def test_unsupported(self):
        with self.assertRaises(ValueError):
            m.acquire(self.psl, self.pin, self.out, lambda url: self.raw + b"bad row\n")
        self.assertFalse(self.out.exists())

if __name__ == "__main__":
    unittest.main(verbosity=2)
