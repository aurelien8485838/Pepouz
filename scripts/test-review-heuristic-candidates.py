#!/usr/bin/env python3
import hashlib
from email.message import Message
import io
import tarfile
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("discovery", Path(__file__).with_name("review-heuristic-candidates.py"))
h = importlib.util.module_from_spec(spec); spec.loader.exec_module(h)

class Discovery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.psl = self.root / "psl"
        self.psl.write_text("// ===BEGIN ICANN DOMAINS===\ncom\norg\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.net\n// ===END PRIVATE DOMAINS===\n")
        self.pin=hashlib.sha256(self.psl.read_bytes()).hexdigest()
        self.base=h.ad.HEADER+b"e:oldads.example.com\n"
        self.dns=b"||ads.newsite.org^\n||shared.ads-test.org^\n||tracker.popular.org^\n||ads.exception.org^\n@@||exception.org^\n||ads.urlonly.org/banner\n||google.com^\n"
        self.mobile=b"||shared.ads-test.org^\n||metrics.other.org^\n||roads.unrelated.org^\n"
        self.cert=b"login.phishing-example.org\nads.exception.org\nlogin.popular.org\n"
        self.ranking=("ABCDE",b"1,popular.org\n2,legitimate.org\n")
    def run_discovery(self, **kw):
        opts=dict(base=self.base,dns=self.dns,mobile=self.mobile,cert=self.cert,psl=self.psl,pin=self.pin,ranking=self.ranking,rank_count=2)
        opts.update(kw)
        report, body=h.discover(**opts)
        rows=[json.loads(line) for line in body.splitlines()]
        self.assertEqual(report["worklist_sha256"],hashlib.sha256(body).hexdigest())
        return report, rows
    def test_full_population_fingerprint_independent_of_review_window(self):
        a,_=self.run_discovery(limit=1,slot=1)
        b,_=self.run_discovery(limit=2,slot=2)
        for family in ("advertising","security"):
            self.assertEqual(a["families"][family]["population"],b["families"][family]["population"])
        self.assertEqual(a["url_only_discovery"]["population"],b["url_only_discovery"]["population"])
        self.assertNotEqual(a["worklist_sha256"],b["worklist_sha256"])
    def test_private_history_full_population_not_rotation(self):
        path=self.root/"history.sqlite"
        raw=b"! Title: Online Malicious URL Blocklist (AdGuard Home)\n||payload.malware-example.org^\n"
        with patch.dict(os.environ,{},clear=True):
            a,_=self.run_discovery(limit=1,slot=1,urlhaus=raw,local_history=path)
            b,_=self.run_discovery(limit=1,slot=2,urlhaus=raw,local_history=path)
        self.assertEqual(a["private_history"]["status"],"PRIVATE_HISTORY_UPDATED")
        self.assertEqual(b["private_history"]["transitions"]["withdrawn_from_observed_population"],0)
        expected=sum(v["priority_candidates"] for v in b["families"].values())+b["url_only_discovery"]["selected"]
        self.assertEqual(b["private_history"]["population"],expected)
        self.assertGreater(b["private_history"]["population"],3)
        self.assertEqual(b["individual_review"]["candidate_ready"],0)
        self.assertEqual(sum(v["population"] for v in b["individual_review"]["families"].values()),expected)
        self.assertFalse(b["private_history"]["operational_approval"])
    def test_exact_candidates_and_novel_url_observation(self):
        r, rows=self.run_discovery()
        ads={x["domain"] for x in rows if x["family"]=="advertising" and x["scope"]=="exact-review-only"}
        self.assertEqual(ads,{"ads.newsite.org","metrics.other.org"})
        self.assertIn("ads.urlonly.org",{x["domain"] for x in rows if x["scope"]=="url-observation-only"})
        self.assertEqual(r["url_only_discovery"]["dns_rule_candidates"],0)
        self.assertEqual(r["families"]["advertising"]["selected"],2)
        self.assertNotIn("shared.ads-test.org",json.dumps(rows))
        self.assertNotIn("roads.unrelated.org",json.dumps(rows))
        self.assertFalse(r["operational_approval"])
    def test_security_distinct_from_ads_exceptions(self):
        r, rows=self.run_discovery()
        selected={x["domain"] for x in rows if x["family"]=="security"}
        self.assertEqual(selected,{"login.phishing-example.org","ads.exception.org"})
        self.assertTrue(all(x["category_hint"]=="phishing-warning" for x in rows if x["family"]=="security"))
        self.assertFalse(r["local_security_admission"])
    def test_popularity_related_and_protected_hold(self):
        r, rows=self.run_discovery(dns=self.dns+b"||ads.google.com^\n||ads.popular.org^\n||popular.org^\n")
        self.assertFalse(any(x["domain"].endswith(("popular.org","google.com")) for x in rows))
        self.assertGreaterEqual(r["families"]["advertising"]["disposition"]["popular_related"],1)
    def test_unknown_suffix_and_rank_missing_rejected(self):
        r, rows=self.run_discovery(dns=b"||com.ck^\n||ads.newsite.org^\n")
        self.assertNotIn("com.ck",json.dumps(rows))
        for ranking in (None,("ABCDE",b"1,popular.org\n"),("../evil",self.ranking[1])):
            with self.assertRaises((ValueError,TypeError)):
                self.run_discovery(ranking=ranking)
    def test_source_lineage_no_false_independence(self):
        r, rows=self.run_discovery()
        self.assertFalse(r["sources"]["source_lineage_independence_attested"])
        self.assertTrue(all(len(x["lineage_groups"])==1 for x in rows))
    def test_deterministic_ranking_and_budget(self):
        r, rows=self.run_discovery(limit=1)
        self.assertEqual(r["families"]["advertising"]["selected"],1)
        self.assertEqual(r["families"]["advertising"]["disposition"]["deferred_by_review_budget"],1)
        self.assertEqual(r["families"]["security"]["selected"],1)
        r2, rows2=self.run_discovery(limit=1,dns=b"\n".join(reversed(self.dns.splitlines()))+b"\n")
        self.assertEqual(rows,rows2)
        self.assertEqual(r["worklist_sha256"],r2["worklist_sha256"])
    def test_rotating_review_window_preserves_priority_and_visits_tail(self):
        queue=list(range(13))
        visited=set()
        for slot in range(10):
            selected,meta=h.review_window(queue,4,slot)
            self.assertEqual(selected[:2],[0,1])
            self.assertEqual(len(set(selected)),4)
            self.assertEqual(meta["rotating"],2)
            visited.update(selected)
        self.assertEqual(visited,set(queue))
        self.assertEqual(h.review_window(queue,4,3),h.review_window(queue,4,3))
    def test_no_inventory_in_public_report(self):
        r, rows=self.run_discovery()
        for row in rows:
            self.assertNotIn(row["domain"],json.dumps(r))
        self.assertNotIn("banner",json.dumps(r))
        self.assertFalse(r["redistribution_authorized"])
    def test_paths_modifiers_conditional_exceptions_not_evidence(self):
        raw=b"@@||ads.allow.org/path\n||ads.modified.org/path$script\n!#if x\n||ads.condition.org/path\n!#endif\n||ads.valid.org/path\n|https://ads.absolute.org/path\n"
        self.assertEqual(h.path_observations(raw),{b"ads.valid.org",b"ads.absolute.org"})
    def test_features_not_probability_and_not_substring(self):
        self.assertNotIn("category_vocabulary",h.features(b"roads.example.org","advertising"))
        self.assertIn("category_vocabulary",h.features(b"adserver.example.org","advertising"))
        self.assertIn("idn_encoding",h.features(b"xn--abcd.example.org","security"))
        self.assertIn("digit_heavy",h.features(b"123456789012.example.org","security"))
    def test_family_overlap_security_review_first(self):
        r, rows=self.run_discovery(cert=self.cert+b"ads.newsite.org\n")
        self.assertNotIn("ads.newsite.org",{x["domain"] for x in rows if x["family"]=="advertising"})
        self.assertIn("ads.newsite.org",{x["domain"] for x in rows if x["family"]=="security"})
        self.assertEqual(r["families"]["advertising"]["disposition"]["security_overlap_review_first"],1)
    def archive(self, rows, member="malware/domains", symlink=False):
        stream=io.BytesIO()
        with tarfile.open(fileobj=stream,mode="w:gz") as z:
            info=tarfile.TarInfo(member);info.size=len(rows)
            if symlink: info.type=tarfile.SYMTYPE;info.linkname="/etc/passwd";info.size=0
            z.addfile(info,io.BytesIO(rows))
        return stream.getvalue()
    def test_malware_corpus_and_overlap_labels(self):
        archive=self.archive(b"payload.malware-example.org\nlogin.phishing-example.org\n")
        r, rows=self.run_discovery(malware=archive)
        by_name={x["domain"]:x for x in rows}
        self.assertEqual(by_name["payload.malware-example.org"]["category_hint"],"malware-list")
        self.assertEqual(by_name["login.phishing-example.org"]["category_hint"],"phishing-warning-and-malware-list")
        self.assertEqual(r["sources"]["security_exact_source_overlap"],1)
        self.assertFalse(r["sources"]["source_lineage_independence_attested"])
        self.assertTrue(r["malware_source_review_complete"])
    def test_urlhaus_alternative_distinct_source(self):
        raw=b"! Title: Online Malicious URL Blocklist (AdGuard Home)\n||payload.malware-example.org^\n||login.phishing-example.org^\n||192.0.2.1^\n"
        r, rows=self.run_discovery(urlhaus=raw)
        self.assertEqual(r["sources"]["active_malware_source"],"urlhaus-online")
        self.assertEqual(r["sources"]["ut1_malware"]["status"],"UNAVAILABLE")
        self.assertEqual(r["sources"]["security_exact_source_overlap"],1)
        self.assertTrue(r["malware_source_review_complete"])
        self.assertTrue(any("urlhaus-online" in x["source_ids"] for x in rows))
        self.assertFalse(any("ut1-malware" in x["source_ids"] for x in rows))
        for bad in (b"<html>",raw+b"@@||example.org^\n"):
            with self.assertRaises(ValueError):h.urlhaus_online(bad)
    def test_fixed_malware_transport(self):
        class Reply(io.BytesIO):
            def __init__(self, data, headers, status=200):
                super().__init__(data); self.status=status; self.headers=Message()
                for key,value in headers: self.headers.add_header(key,value)
                self.chunked=self.headers.get("Transfer-Encoding")=="chunked"
        class Conn:
            def __init__(self, reply): self.reply=reply;self.transport=self
            def request(self,method,path,**kw):
                assert method=="GET" and path=="/blacklists/download/malware.tar.gz"
            def remaining(self):return 1
            def settimeout(self,n):pass
            def getresponse(self):return self.reply
            def close(self):pass
        def get(headers,status=200):
            def connect(host,deadline):
                self.assertEqual(host,"dsi.ut-capitole.fr")
                return Conn(Reply(b"abc",headers,status))
            return h.malware_download(connect)
        self.assertEqual(get([("Content-Length","3")]),b"abc")
        self.assertEqual(get([("Transfer-Encoding","chunked")]),b"abc")
        for headers,status in (([("Content-Length","4")],200),
            ([("Content-Length","3"),("Transfer-Encoding","chunked")],200),([],302)):
            with self.assertRaises(ValueError):get(headers,status)
    def test_invalid_archive_rows_counted_not_candidates(self):
        names,r=h.malware_archive(self.archive(b"one.example.org\nhttps://invalid.org/path\none.example.org\n"))
        self.assertEqual(names,{b"one.example.org"})
        self.assertEqual(r["invalid_rows"],1)
        self.assertEqual(r["duplicate_rows"],1)
    def test_archive_refuses_unsafe_or_wrong_member(self):
        for bad in (self.archive(b"one.example.org\n","../malware/domains"),
                    self.archive(b"",symlink=True),self.archive(b"x","malware/urls"),b"bad"):
            with self.assertRaises(ValueError): h.malware_archive(bad)
    def test_header_only_or_unsupported_ads_source_refused(self):
        for raw in (b"! Header only\n",b"||example.org/path\n"):
            for field in ("dns","mobile"):
                with self.subTest(field=field,raw=raw):
                    with self.assertRaisesRegex(ValueError,"empty interpreted Ads source"):
                        self.run_discovery(**{field:raw})
    def test_remote_population_collapse_public_reason_only(self):
        def refuse(*args):
            raise h.lifecycle.PopulationCollapse("private.example.org")
        raw=b"! Title: Online Malicious URL Blocklist (AdGuard Home)\n||payload.malware-example.org^\n"
        report,_=self.run_discovery(urlhaus=raw,remote_history=refuse)
        self.assertEqual(report["remote_history"]["failure_category"],"POPULATION_COLLAPSE")
        self.assertNotIn("private.example.org",json.dumps(report))
    def test_malformed_cert_refused(self):
        with self.assertRaises(ValueError): self.run_discovery(cert=b"https://malformed.example.org/path\n")
    def test_local_export_exclusive_and_not_ci(self):
        dest=self.root/"data.jsonl"
        with patch.dict(os.environ,{},clear=True):
            h.local_export(dest,b"test\n")
            self.assertEqual(dest.read_bytes(),b"test\n")
            if os.name!="nt": self.assertEqual(dest.stat().st_mode & 0o777,0o600)
            with self.assertRaises(FileExistsError): h.local_export(dest,b"other")
        with patch.dict(os.environ,{"CI":"true"}):
            with self.assertRaises(ValueError): h.local_export(self.root/"another",b"data")
        with patch.dict(os.environ,{},clear=True):
            git=self.root/"work";git.mkdir();(git/".git").mkdir()
            with self.assertRaises(ValueError): h.local_export(git/"data",b"data")

if __name__=="__main__": unittest.main(verbosity=2)
