#!/usr/bin/env python3
import importlib.util
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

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

    def test_supplement(self):
        extra = self.root / "extra.txt"
        extra.write_text("# note\ns:example.com\ne:pixel.other.com\n")
        with patch.object(m, "EXCEPTIONS", self.exempt("unrelated.com")):
            self.supplement_checks(extra)

    def exempt(self, *names):
        path = self.root / "exempt.txt"
        path.write_text("# note\n" + "".join(n + "\n" for n in names))
        return path

    def test_exempt_names_win_over_every_source(self):
        """AdAway once blocked a consent window and Google Ads although our own list promised never to."""
        extra = self.root / "extra.txt"
        extra.write_text("e:pixel.other.com\ns:tracker.com\n")
        raw = self.raw + b"127.0.0.1 login.shop.com\n127.0.0.1 x.login.shop.com\n"
        exempt = self.exempt("login.shop.com", "never.listed.com")
        r = m.acquire(self.psl, self.pin, self.out, lambda url: raw, extra, exempt)
        self.assertEqual((self.out / "candidate.txt").read_bytes(),
                         b"pepouz:ads:scope:v1\ne:ads.example.com\ne:pixel.other.com\ne:x.login.shop.com\ns:tracker.com\n")
        self.assertEqual((r["exceptions_applied"], r["exceptions_sha256"]), (1, m.sha(exempt.read_bytes())))
        self.assertIn("\n1 names listed by AdAway were left out", (self.out / "ATTRIBUTION.txt").read_text(encoding="utf-8"))
        m.verify_acquired(self.out, self.psl, self.pin, supplement=extra, exceptions=exempt)
        with self.assertRaises(ValueError):
            m.verify_acquired(self.out, self.psl, self.pin, supplement=extra, exceptions=self.exempt("unrelated.com"))
        # Our own rules may not contradict the promise, neither by the same name nor by a parent.
        for i, name in enumerate(("pixel.other.com", "tracker.com", "deep.sign.tracker.com")):
            with self.assertRaises(ValueError):
                m.acquire(self.psl, self.pin, self.root / f"no{i}", lambda url: raw, extra, self.exempt(name))
            self.assertFalse((self.root / f"no{i}").exists())
        for wrong in ((), ("A.com",), ("a.com", "a.com"), ("e:a.com",), ("a com",)):
            with self.assertRaises(ValueError):
                m.exception_names(self.exempt(*wrong).read_bytes())

    def supplement_checks(self, extra):
        r = m.acquire(self.psl, self.pin, self.out, lambda url: self.raw, extra)
        self.assertEqual((self.out / "candidate.txt").read_bytes(),
                         b"pepouz:ads:scope:v1\ne:pixel.other.com\ns:example.com\n")
        self.assertIn("2 rules written by", (self.out / "ATTRIBUTION.txt").read_text(encoding="utf-8"))
        self.assertEqual(r["supplement_sha256"], m.sha(extra.read_bytes()))
        self.assertEqual(m.verify_acquired(self.out, self.psl, self.pin, supplement=extra)["candidate_domains"], 2)
        with self.assertRaises(ValueError):
            m.verify_acquired(self.out, self.psl, self.pin)
        extra.write_text("s:example.com\n")
        with self.assertRaises(ValueError):
            m.verify_acquired(self.out, self.psl, self.pin, supplement=extra)
        for wrong in ("", "s:com\n", "s:a.com\ne:a.com\n", "x:a.com\n", "s:A.com\n", "s:a.com\ns:a.com\n", "@@a.com\n"):
            extra.write_text(wrong)
            with self.assertRaises(ValueError):
                m.supplement_rules(extra.read_bytes(), self.psl, self.pin)

    def test_committed_supplement(self):
        psl = m.ROOT / "filter-lab/production-ads/review/public_suffix_list.dat"
        rules = m.supplement_rules(m.SUPPLEMENT.read_bytes(), psl, m.sha(psl.read_bytes()))
        def covered(name):
            return (b"e", name) in rules or any((b"s", b".".join(name.split(b".")[i:])) in rules
                                                 for i in range(name.count(b".")))
        for name in (b"googleads.g.doubleclick.net", b"static.criteo.net", b"ib.adnxs.com"):
            self.assertTrue(covered(name), name)
        # Blocking any of these breaks sites, sign-in, consent windows, players or a trader's own tools. The full list is
        # the exceptions file; these few must never leave it by accident. Twenty news sites never open without the first-id one.
        exempt = m.exception_names(m.EXCEPTIONS.read_bytes())
        self.assertGreaterEqual(len(exempt), 150)
        for name in (b"cmp.quantcast.com", b"ads.google.com", b"gate.first-id.fr", b"tls.non.li", b"js.stripe.com", b"accounts.google.com",
                     b"www.googletagmanager.com", b"h.online-metrix.net", b"api-sdk.datadome.co", b"buy.tinypass.com",
                     b"s.click.aliexpress.com", b"sdk.privacy-center.org", b"fcm.googleapis.com", b"imasdk.googleapis.com"):
            self.assertIn(name, exempt)
        self.assertEqual([n for n in exempt if covered(n)], [])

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
