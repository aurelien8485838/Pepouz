#!/usr/bin/env python3
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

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

    def selective(self, base, dns, mobile):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"psl"
            p.write_bytes(b"// ===BEGIN ICANN DOMAINS===\ncom\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.net\n// ===END PRIVATE DOMAINS===\n")
            return m.compare(base,dns,mobile,p,hashlib.sha256(p.read_bytes()).hexdigest())["selective_exact"]

    def test_selective_exact_overlay(self):
        base=m.HEADER+b"e:old.example.com\ne:ads.example.com\n"
        dns=b"||ads.example.com^\n||shared.example.com^\n||parent.example.com^\n||outbrain.com^\n||unsafe.example.com^\n"
        mobile=b"||shared.example.com^\n||child.parent.example.com^\n||mobile.example.com^\n||unsafe.example.com^\n@@||login.unsafe.example.com^\n"
        r=self.selective(base,dns,mobile)
        self.assertEqual(r["shared_direct_exact"],1)
        self.assertEqual(r["historical_incremental_exact"],1)
        self.assertEqual(r["proposed_additions"],2)
        self.assertEqual(r["mobile_without_direct_dns_confirmation"],2)
        expected=m.HEADER+b"e:ads.example.com\ne:old.example.com\ne:outbrain.com\ne:shared.example.com\n"
        self.assertEqual(r["projected_sha256"],hashlib.sha256(expected).hexdigest())
        self.assertEqual(r["projected_rules"],4)
        self.assertEqual(r["projected_bytes"],len(expected))
        self.assertFalse(r["sources_independent"])
        self.assertFalse(r["candidate_ready_for_signature"])
        self.assertFalse(r["redistribution_authorized"])
        self.assertEqual(r["suffix_rules_added"],0)
        self.assertTrue(r["historical_controls"]["outbrain.com"])
        self.assertEqual(r,self.selective(base,b"\n".join(reversed(dns.splitlines()))+b"\n",mobile))

    def test_selective_refuses_exception_conflict_and_unresolved_admission(self):
        base=m.HEADER+b"e:existing.example.com\n"
        dns=b"||shared.example.com^\n||outbrain.com^\n@@||existing.example.com^\n@@||outbrain.com^\n"
        mobile=b"||shared.example.com^\n@@/complex/\n"
        r=self.selective(base,dns,mobile)
        self.assertEqual(r["proposed_additions"],1)
        self.assertTrue(r["semantic_review_blocked"])
        self.assertEqual(r["baseline_exception_conflicts"],1)
        self.assertEqual(r["unresolved_exceptions"],1)
        self.assertFalse(r["historical_controls"]["outbrain.com"])
        self.assertFalse(r["candidate_ready_for_signature"])

    def test_selective_disables_cross_source_and_refuses_protected_suffix(self):
        base=m.HEADER+b"e:existing.example.com\n"
        dns=b"||shared.example.com^\n||disabled.example.com^\n||example.net^\n"
        mobile=b"||shared.example.com^\n||disabled.example.com^$badfilter\n||example.net^\n"
        r=self.selective(base,dns,mobile)
        self.assertEqual(r["proposed_additions"],1)

    def test_selective_budget_no_truncation(self):
        base=m.HEADER+b"e:existing.example.com\n"
        rules=b"||one.example.com^\n||two.example.com^\n"
        with patch.object(m,"EXACT_REVIEW_LIMIT",1):
            r=self.selective(base,rules,rules)
        self.assertEqual(r["status"],"REVIEW_BUDGET_EXCEEDED")
        self.assertEqual(r["proposed_additions"],2)
        self.assertIsNone(r["projected_sha256"])
        self.assertFalse(r["body_materialized"])

    def test_selective_format_limit_no_truncation(self):
        base=m.HEADER+b"e:existing.example.com\n"
        rules=b"||one.example.com^\n||two.example.com^\n"
        with patch.object(m.converter.qualify,"MAX_DOMAINS",2):
            r=self.selective(base,rules,rules)
        self.assertEqual(r["status"],"FORMAT_LIMIT_EXCEEDED")
        self.assertIsNone(r["projected_sha256"])

    def test_empty_interpreted_source_not_complete_comparison(self):
        base=m.HEADER+b"e:old.example.com\n"
        valid=b"||ads.example.com^\n"
        for raw in (b"! header only\n",b"||path.example.com/banner\n"):
            for dns,mobile in ((raw,valid),(valid,raw)):
                with self.assertRaisesRegex(ValueError,"empty interpreted Ads source"):
                    self.selective(base,dns,mobile)

    def test_selective_strict_baseline(self):
        with self.assertRaises(ValueError):
            self.selective(m.HEADER+b"e:old.example.com\ne:old.example.com\n",b"!comment",b"!comment")

    def test_exception_recovery_anchored_paths_and_urls(self):
        audit={}
        raw=(b"@@||path.example.com/banner$domain=example.org\n"
             b"@@|https://url.example.com/assets/\n"
             b"@@||port.example.com:8443/path\n"
             b"@@|http://urlport.example.com:8080/a\n")
        d,a,off,u,x=m.parse_rules(raw,audit=audit)
        self.assertEqual(a,{b"path.example.com",b"url.example.com",b"port.example.com",b"urlport.example.com"})
        self.assertFalse(d)
        self.assertEqual((u,x),(4,0))
        self.assertEqual(audit,{"path_root":1,"port_root":1,"url_root":2})

    def test_exception_recovery_rejects_ambiguous_authorities(self):
        audit={}
        raw=(b"@@||example.com*\n@@||example.com\n@@|https://user.example.com@actual.example.com/path\n"
             b"@@||example.com:12@other.example.com/path\n@@/complex/\n@@*$domain=example.com\n")
        _,a,_,_,x=m.parse_rules(raw,audit=audit)
        self.assertFalse(a)
        self.assertEqual(x,6)
        self.assertEqual(audit,{"unresolved_anchored":4,"unresolved_regex":1,"unresolved_unanchored":1})

    def test_exception_unsupported_disabled_retains_gate(self):
        audit={}
        raw=b"||ads.example.com^\n||ads.example.com^$important,badfilter\n||bad.^$badfilter\n"
        d,a,off,u,x=m.parse_rules(raw,audit=audit)
        self.assertEqual(d,{b"ads.example.com"})
        self.assertEqual(x,2)
        self.assertEqual(audit["unresolved_disabled"],2)

    def test_exception_directives_accounting(self):
        audit={}
        _,a,_,_,x=m.parse_rules(b"!#ifdef unknown\n!#if ext_android\n@@||a.example.com/a\n",audit=audit)
        self.assertEqual(a,{b"a.example.com"})
        self.assertEqual(x,2)
        self.assertEqual(audit["unresolved_directive"],1)
        self.assertEqual(audit["unresolved_unclosed_directive"],1)

    def test_exception_impact_reconciles_exact_baseline_and_additions(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"psl"
            p.write_bytes(b"// ===BEGIN ICANN DOMAINS===\ncom\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.net\n// ===END PRIVATE DOMAINS===\n")
            base=m.HEADER+b"e:example.com\ne:root.example.com\ne:child.root.example.com\ne:onlymobile.example.com\ne:disabled.example.com\n"
            dns=(b"@@||root.example.com/path\n||disabled.example.com^$badfilter\n"
                 b"||new.example.com^\n||blocked.example.com^\n||parent.example.com^\n||example.net^\n@@||blocked.example.com/path\n")
            mobile=(b"@@|https://onlymobile.example.com/path\n@@||root.example.com^\n"
                    b"||new.example.com^\n||blocked.example.com^\n||parent.example.com^\n||example.net^\n@@||child.parent.example.com/path\n")
            r=m.compare(base,dns,mobile,p,hashlib.sha256(p.read_bytes()).hexdigest())
            self.assertEqual(r["baseline_exception_conflicts"],4)
            self.assertEqual(r["selective_exact"]["proposed_additions"],1)
            self.assertEqual(r["selective_exact"]["projected_rules"],6)
            a=r["exception_impact"]
            self.assertEqual(a["baseline"],{"at_protected_root":3,"descendant_of_protected_root":1,
                "ancestor_only_not_exact_conflict":1,"both_sources":2,"dns_only":1,"mobile_only":1,
                "allow_and_disabled":0,"allow_only":3,"disabled_only":1})
            self.assertEqual(a["new_direct_pool"],{"total":4,"protected_root_or_descendant":1,
                "protected_ancestor":1,"psl_or_protected_policy":1,"passes_known_exclusions":1})
            self.assertFalse(a["operational_approval"])
            self.assertFalse(r["selective_exact"]["candidate_ready_for_signature"])
            self.assertNotIn("child.root.example.com",str(a))
            self.assertTrue(a["baseline_preserved"])

if __name__=="__main__":
    unittest.main(verbosity=2)
