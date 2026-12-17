#!/usr/bin/env python3
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("adguard",Path(__file__).with_name("review-adguard-ads.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class Review(unittest.TestCase):
    def test_comparison(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"psl"
            p.write_bytes(b"// ===BEGIN ICANN DOMAINS===\ncom\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.net\n// ===END PRIVATE DOMAINS===\n")
            base=m.HEADER+b"e:old.example.com\ne:ads.example.com\n"
            dns=b"||ads.example.com^\n||unsafe.example.com^\n@@||login.unsafe.example.com^\n||com^\n"
            mobile=b"||child.ads.example.com^\n||mobile.example.com^\n||path.example.com/banner\n@@/complex/\n"
            r=m.compare(base,dns,mobile,p,hashlib.sha256(p.read_bytes()).hexdigest())
            self.assertEqual(r["dns_retained"],1)
            self.assertEqual(r["mobile_incremental"],1)
            self.assertEqual(r["mobile_already_covered_by_dns"],1)
            self.assertEqual(r["baseline_exact_subsumed"],1)
            self.assertEqual(r["unresolved_exceptions"],1)
            self.assertFalse(r["operational_approval"])
            self.assertFalse(r["redistribution_authorized"])
    def test_disabled_rule(self):
        d,a,u,x=m.parse(b"||ads.example.com^\n||ads.example.com^$badfilter\n")
        self.assertFalse(d)
    def test_directives(self):
        d,a,u,x=m.parse(b"!#if ext_android\n||ads.example.com^\n@@||login.example.com^\n!#else\n||other.example.com^\n!#endif\n!#include rules.txt\n||outside.example.com^\n")
        self.assertEqual(d,{b"outside.example.com"})
        self.assertEqual(a,{b"login.example.com"})
        self.assertEqual(u,2)
        self.assertEqual(x,1)
        self.assertEqual(m.parse(b"!#if ext_android\n||ads.example.com^\n")[3],1)
    def test_cross_source_disabled_and_controls(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"psl"
            p.write_bytes(b"// ===BEGIN ICANN DOMAINS===\ncom\nnet\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.net\n// ===END PRIVATE DOMAINS===\n")
            base=m.HEADER+b"e:old.example.com\n"
            dns=b"||ads.example.com^\n||example.com^\n||adnxs.com^\n"
            mobile=b"||ads.example.com^$badfilter\n||taboola.com^\n"
            r=m.compare(base,dns,mobile,p,hashlib.sha256(p.read_bytes()).hexdigest())
            self.assertEqual(r["disabled_protected_roots"],1)
            self.assertEqual(r["dns_retained"],1)
            self.assertTrue(r["historical_controls"]["adnxs.com"]["dns_projected"])
            self.assertTrue(r["historical_controls"]["taboola.com"]["mobile_projected"])
            self.assertFalse(r["operational_approval"])
    def test_raw_limit(self):
        raw=b"!"+b"x"*(4194304)+b"\n||ads.example.com^\n"
        self.assertEqual(m.parse(raw)[0],{b"ads.example.com"})
        with self.assertRaises(ValueError):
            m.parse(b"x"*(m.RAW_LIMIT+1))
    def test_conditional_exception(self):
        d,a,u,x=m.parse(b"||ads.example.com^\n@@||ads.example.com^$domain=example.org\n")
        self.assertEqual(d,a)
        self.assertEqual(x,0)
    def test_no_path_broadening(self):
        d,a,u,x=m.parse(b"||example.com/banner\n||example.com^$third-party\nexample.com##.ad\n")
        self.assertFalse(d)
        self.assertEqual(u,3)

if __name__=="__main__":
    unittest.main(verbosity=2)
