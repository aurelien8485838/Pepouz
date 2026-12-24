#!/usr/bin/env python3
"""Exercise the admission gate with real signatures and synthetic HTTPS responses."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).parent
spec = importlib.util.spec_from_file_location("candidate", ROOT / "check-j3-operational-candidate.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

class CandidateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = Path(cls.tmp.name)
        cls.psl = cls.root / "psl"
        cls.psl.write_text("// ===BEGIN ICANN DOMAINS===\ncom\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.net\n// ===END PRIVATE DOMAINS===\n")
        cls.body = cls.root / "body"
        cls.body.write_bytes(b"pepouz:ads:scope:v1\ne:ads.example.com\n")
        cls.key = cls.root / "public.pem"
        private = cls.root / "private.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(private)], check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", str(private), "-pubout", "-out", str(cls.key)], check=True, capture_output=True)
        expires = time.time_ns() // 1000000 + 3600000
        canonical = f"pepouze.advertising-feed.v1\nsynthetic\n2\n{expires}\n{cls.body.stat().st_size}\n{sha(cls.body)}\n".encode()
        sig = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", str(private)], input=canonical)
        cls.manifest = cls.root / "manifest"
        cls.manifest.write_bytes(canonical + sig.hex().encode() + b"\n")
        cls.bundle = m.load("verify-filter-bundle")
        cls.host = m.load("probe-security-host")
        cls.mu = "https://feeds.example.org/manifest"
        cls.bu = "https://feeds.example.org/body"

    def run_candidate(self, name, *, remote_manifest=None, remote_body=None, **changes):
        output = self.root / (name + ".json")
        args = {"manifest":self.manifest,"body":self.body,"key":self.key,"psl":self.psl,"output":output,
                "source":"synthetic","key-sha256":sha(self.key),"body-sha256":sha(self.body),"psl-sha256":sha(self.psl),
                "manifest-url":self.mu,"body-url":self.bu,"floor":1}
        args.update(changes)
        def fetch(url, limit):
            if url == self.mu:
                return self.manifest.read_bytes() if remote_manifest is None else remote_manifest
            if url == self.bu:
                return self.body.read_bytes() if remote_body is None else remote_body
            raise AssertionError("unexpected route")
        modules = {"verify-filter-bundle": self.bundle, "probe-security-host": self.host,
                   "prepare-ads-distribution": m.load("prepare-ads-distribution")}
        with patch.object(m, "load", side_effect=modules.__getitem__), patch.object(self.host,"fetch",side_effect=fetch):
            m.main([v for k,x in args.items() for v in ("--"+k,str(x))]+["--allow-network"])
        return output

    def test_labeled_network_evidence(self):
        report = json.loads(self.run_candidate("network-one", **{"network-label":"network-1"}).read_text())
        self.assertEqual(report["network_label"],"network-1")
        self.assertFalse(report["network_independence_verified"])
        self.assertEqual(report["reviewed_body_sha256"],sha(self.body))
        self.assertEqual(report["reviewed_key_sha256"],sha(self.key))
        self.assertEqual(report["reviewed_psl_sha256"],sha(self.psl))
        self.assertGreater(report["checked_at_utc_ms"],0)
        self.assertFalse(report["operational_approval"])

    def test_compare_network_reports(self):
        first = self.run_candidate("pair-one", **{"network-label":"network-1"})
        second = self.run_candidate("pair-two", **{"network-label":"network-2"})
        out = self.root / "pair.json"
        m.main(["compare","--first",str(first),"--second",str(second),"--output",str(out)])
        result = json.loads(out.read_text())
        self.assertEqual(result["status"],"MATCHING_REPORTS_ONLY")
        self.assertFalse(result["operational_approval"])
        self.assertFalse(result["network_independence_verified"])
        a, b = json.loads(first.read_text()), json.loads(second.read_text())
        now = time.time_ns() // 1000000
        for changes in ({"network_label":"network-1"}, {"reviewed_key_sha256":"0"*64},
                        {"manifest_sha256":"0"*64}, {"operational_approval":True},
                        {"checked_at_utc_ms":now+1000}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                m.compare_reports(a,dict(b,**changes),now)
        with self.assertRaises(ValueError):
            m.compare_reports(a,b,a["advertising"]["expires_ms"])

    def test_matching_malformed_reports_refused(self):
        first = json.loads(self.run_candidate("malformed-one", **{"network-label":"network-1"}).read_text())
        second = json.loads(self.run_candidate("malformed-two", **{"network-label":"network-2"}).read_text())
        now = time.time_ns() // 1000000
        # Both reports may agree on an invalid identity; matching alone is insufficient.
        cases = (
            ({"previous_floor": 2}, {}),
            ({"previous_floor": True}, {}),
            ({}, {"sequence": True}),
            ({}, {"der_sha256": "invalid"}),
            ({}, {"bytes": 4194305}),
            ({}, {"domains": 100001}),
            ({}, {"domains": 0}),
            ({"source": "Invalid source"}, {}),
            ({"hosting_policy": "unknown"}, {}),
            ({"checked_at_utc_ms": now - 86400001}, {}),
            ({}, {"expires_ms": now + 31 * 86400000}),
            ({"body_url": self.mu}, {}),
            ({"body_url": "http://feeds.example.org/body"}, {}),
        )
        for top, advertising in cases:
            with self.subTest(top=top, advertising=advertising), self.assertRaises(ValueError):
                a = dict(first, **top)
                b = dict(second, **top)
                a["advertising"] = dict(first["advertising"], **advertising)
                b["advertising"] = dict(second["advertising"], **advertising)
                m.compare_reports(a,b,now)

    def test_exact_candidate(self):
        report = json.loads(self.run_candidate("valid").read_text())
        self.assertEqual(report["advertising"]["sequence"],2)
        self.assertEqual(report["manifest_sha256"],sha(self.manifest))
        self.assertFalse(report["operational_approval"])

    def test_remote_mismatch(self):
        for name, changes in (("bad-manifest",{"remote_manifest":b"wrong"}),("bad-body",{"remote_body":b"wrong"})):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.run_candidate(name,**changes)
            self.assertFalse((self.root/(name+".json")).exists())

    def test_wrong_independent_pin(self):
        with self.assertRaises(ValueError):
            self.run_candidate("wrong-pin",**{"key-sha256":"0"*64})
        self.assertFalse((self.root/"wrong-pin.json").exists())

    def test_rollback(self):
        with self.assertRaises(ValueError):
            self.run_candidate("rollback",floor=2)
        self.assertFalse((self.root/"rollback.json").exists())

    def test_duplicate_route(self):
        with self.assertRaises(SystemExit):
            self.run_candidate("same-route",**{"body-url":self.mu})
        self.assertFalse((self.root/"same-route.json").exists())

    def test_noncanonical_routes_rejected_before_fetch(self):
        for i, url in enumerate(("https://FEEDS.example.org/body", "https://feeds.example.org:443/body",
                                 " https://feeds.example.org/body", "https://feeds.example.org/a/../body",
                                 "https://feeds.example.org/body?", "https://feeds.example.org/body#",
                                 "https://feeds.example.org/a//body", "https://feeds.example.org/body/")):
            name = "noncanonical-" + str(i)
            with self.subTest(url=url), self.assertRaises(SystemExit):
                self.run_candidate(name, **{"body-url":url})
            self.assertFalse((self.root/(name+".json")).exists())

if __name__ == "__main__":
    unittest.main(verbosity=2)
