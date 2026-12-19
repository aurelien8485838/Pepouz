#!/usr/bin/env python3
import importlib.util
import json
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("public_services",Path(__file__).with_name("review-public-services.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

US=b"Domain name,Domain type,Organization name,Security contact email\r\nalpha.gov,City,A,private@example.test\r\nbeta.gov,County,B,x@y.test\r\n"
UK=b"Domain: Domain Name,Owner,Representing\nalpha.gov.uk,A,A\nbeta.gov.uk,B,B\n_dmarc.gov.uk,C,C\nalpha.gov.uk,A,A\n"
def fetch(url, limit):
    assert limit==m.MAX_RAW
    return US if url==m.SOURCES["us_gov"]["url"] else UK

class PublicControls(unittest.TestCase):
    def test_scoped_counts_and_no_raw(self):
        r=m.screen({b"alpha.gov"},{b"beta.gov.uk"},{b"gov.uk"},{b"alpha.gov"},fetch,minimum=1)
        self.assertEqual(r["registered_controls"],4)
        self.assertEqual(r["baseline_matches"],1)
        self.assertEqual(r["sources"]["uk_gov"]["hypothetical_new_matches"],2)
        self.assertEqual(r["sources"]["uk_gov"]["selective_exact_addition_matches"],1)
        self.assertEqual(r["sources"]["uk_gov"]["duplicates"],1)
        self.assertEqual(r["sources"]["uk_gov"]["non_host_records_excluded"],1)
        for flag in ("baseline_screen_passed","selective_exact_screen_passed","representativeness_attested",
                     "global_false_positive_rate_estimated","operational_approval","publication_authorized"):
            self.assertIs(r[flag],False)
        for private in ("alpha.gov","beta.gov","private@example.test","x@y.test"):
            self.assertNotIn(private,json.dumps(r))
    def test_zero_conflict_and_no_projection(self):
        r=m.screen({b"ads.example.com"},None,None,None,fetch,minimum=1)
        self.assertTrue(r["baseline_screen_passed"])
        self.assertFalse(r["selective_exact_screen_passed"])
        self.assertIsNone(r["sources"]["us_gov"]["hypothetical_suffix_matches"])
        r=m.screen(set(),set(),set(),set(),fetch,minimum=1)
        self.assertTrue(r["selective_exact_screen_passed"])
    def test_failed_registry_never_passes(self):
        def bad(url, limit):
            if url==m.SOURCES["uk_gov"]["url"]:
                raise OSError("sensitive.example.test")
            return US
        r=m.screen(set(),set(),set(),set(),bad,minimum=1)
        self.assertEqual(r["status"],"INCOMPLETE")
        self.assertFalse(r["baseline_screen_passed"])
        self.assertNotIn("sensitive.example.test",json.dumps(r))
    def test_refuse_wrong_domain_and_schema(self):
        for raw in (US.replace(b"alpha.gov",b"alpha.com"),US.replace(b"Domain name",b"name"),
                    US.replace(b"alpha.gov",b"alpha.sub.gov"),US.replace(b"alpha.gov",b"_alpha.gov"),
                    US+b"incomplete.gov\n",US.replace(b"alpha.gov",b"-alpha.gov")):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                m.parse(raw,"us_gov",minimum=1)
        with self.assertRaises(ValueError):
            m.parse(US,"us_gov")
    def test_documented_ad_endpoints_are_fixed_and_exact(self):
        r=m.documented_ad_screen({b"bat.bing.com",b"doubleclick.net"},{b"analytics.tiktok.com"},
            {b"doubleclick.net"},{b"bat.bing.com"})
        self.assertEqual(r["controls"],9)
        self.assertEqual(r["baseline_matches"],1)
        self.assertEqual(r["selective_exact_matches"],2)
        self.assertEqual(r["hypothetical_suffix_matches"],3)
        self.assertEqual(r["network_requests_to_endpoints"],0)
        self.assertFalse(r["global_recall_estimated"])
        self.assertFalse(r["exclusive_ad_use_attested"])
        self.assertFalse(r["operational_approval"])
        self.assertFalse(r["publication_authorized"])
        self.assertEqual(sum(r["controls"] for r in r["groups"].values()),9)
        r=m.documented_ad_screen(set(),None,None,None)
        self.assertIsNone(r["selective_exact_matches"])
        self.assertIsNone(r["hypothetical_suffix_matches"])

    def test_order_independent_domain_pin(self):
        lines=US.splitlines()
        a,stats=m.parse(US,"us_gov",minimum=1)
        b,changed=m.parse(b"\n".join([lines[0],lines[2],lines[1]])+b"\n","us_gov",minimum=1)
        self.assertEqual(a,b)
        self.assertEqual(stats["domain_set_sha256"],changed["domain_set_sha256"])
        self.assertNotEqual(stats["source_sha256"],changed["source_sha256"])

if __name__=="__main__":unittest.main(verbosity=2)
