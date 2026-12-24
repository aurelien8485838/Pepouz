import importlib.util
import hashlib
import zipfile
import json
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("monitor",Path(__file__).resolve().parents[2]/"scripts/monitor-security-sources.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
BODIES={"cert-polska":b"fixture.example.com\nfixture.example.com\n",
        "urlhaus-online":b"! Title: Online Malicious URL Blocklist (AdGuard Home)\n! Updated: 2026-12-19T23:00:00Z\n||other.example.com^\n",
        "phishing-filter":b"! Title: Phishing URL Blocklist (AdGuard Home)\n! Updated: 2026-12-19T23:00:00Z\n||fixture.example.com^\n||1.2.3.4^\n"}

class MonitorTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.report=Path(tmp.name)/"report.json"
        self.psl=Path(tmp.name)/"psl.zip"
        with zipfile.ZipFile(self.psl,'w') as z:z.writestr('com',b'\x00com\n\x01example.com\n\x00*.ck\n')
        self.pin=hashlib.sha256(self.psl.read_bytes()).hexdigest()
    def monitor(self,fetch):
        return m.monitor(self.report,fetch=fetch,psl=self.psl,psl_hash=self.pin,at='2026-12-20T00:00:00Z')
    def test_both_observed_no_names(self):
        r=self.monitor(BODIES.__getitem__)
        self.assertEqual(r["status"],"OBSERVED")
        self.assertEqual(r["sources"]["cert-polska"]["domains"],1)
        self.assertEqual(r["sources"]["urlhaus-online"]["domains"],1)
        self.assertEqual(r["sources"]["phishing-filter"]["domains"],1)
        self.assertEqual(r["sources"]["phishing-filter"]["unsupported_rows"],1)
        self.assertEqual(r["sources"]["phishing-filter"]["publication_clock"]["state"],"RECENT_DECLARATION")
        self.assertEqual(r["sources"]["cert-polska"]["publication_clock"]["state"],"UNKNOWN")
        pair=next(p for p in r["qualification_screen"]["pairs"] if p["same_category"])
        self.assertEqual(pair["same_category_review_queue"],1)
        self.assertEqual(pair["qualified_pairs"],0)
        self.assertEqual(r["qualification_screen"]["c3_qualified"],0)
        self.assertIs(r["qualification_screen"]["sources"]["cert-polska"]["cadence_compatible"],False)
        self.assertEqual(r["qualification_screen"]["independent_validation_rows_attested"],0)
        self.assertEqual(json.loads(self.report.read_text()),r)
        self.assertNotIn("example.com",self.report.read_text())
        for flag in ("signing_performed","publication_authorized","operational_approval","source_freshness_attested"):
            self.assertIs(r[flag],False)
    def test_cert_history_cross_checks_without_exposing_names(self):
        body=(b'1\tfixture.example.com\t2026-12-19T23:00:00Z\t\n'
              b'2\tremoved.example.com\t2026-12-19T21:00:00Z\t2026-12-19T22:00:00Z\n')
        result=m.monitor(self.report,fetch=BODIES.__getitem__,psl=self.psl,psl_hash=self.pin,
                         at='2026-12-20T00:00:00Z',history_fetch=lambda:body)
        self.assertEqual(result['cert_history']['status'],'RECONCILED')
        self.assertEqual(result['cert_history']['withdrawn_only_domains'],1)
        self.assertNotIn('removed.example.com',self.report.read_text())
        self.assertEqual(result['qualification_screen']['c3_qualified'],0)
        self.report.unlink()
        result=m.monitor(self.report,fetch=BODIES.__getitem__,psl=self.psl,psl_hash=self.pin,
                         at='2026-12-20T00:00:00Z',history_fetch=lambda:b'html')
        self.assertEqual(result['cert_history']['status'],'REFUSED')
        self.assertTrue(result['core_sources_observed'])
        self.assertFalse(result['cert_history']['publication_authorized'])

    def test_curated_secondary_feed_is_research_only(self):
        d=m.phishdestroy_research
        files={d.CONTENT:b'fixture.example.com\n',d.ALLOW:b'["allowed.test"]'}
        files['meta.json']=json.dumps({'schema':1,'source_commit':'a'*40,
            'built_at':'2026-12-19T23:00:00Z','files':{n:{'size':len(b),'sha256':hashlib.sha256(b).hexdigest()}
                                                   for n,b in files.items()}}).encode()
        result=m.monitor(self.report,fetch=BODIES.__getitem__,psl=self.psl,psl_hash=self.pin,
                         at='2026-12-20T00:00:00Z',destroy_fetch=files.__getitem__)
        self.assertEqual(result['phishdestroy_research']['status'],'OBSERVED')
        self.assertEqual(result['phishdestroy_research']['cert_exact_overlap'],1)
        self.assertFalse(result['phishdestroy_research']['category_attested'])
        self.assertEqual(result['qualification_screen']['c3_qualified'],0)
        self.assertNotIn('fixture.example.com',self.report.read_text())

    def test_failure_isolated_and_recovery(self):
        for bad in (b"",b"\x00",b"x"*4194305,OSError("private.example"),TimeoutError()):
            with self.subTest(bad=type(bad)):
                def fetch(source):
                    if source=="cert-polska":
                        if isinstance(bad,Exception):raise bad
                        return bad
                    return BODIES[source]
                r=self.monitor(fetch)
                self.assertEqual(r["status"],"INCOMPLETE")
                self.assertEqual(r["sources"]["cert-polska"],{"status":"REFUSED"})
                self.assertEqual(r["sources"]["urlhaus-online"]["status"],"OBSERVED")
                self.assertNotIn("private.example",self.report.read_text())
                self.report.unlink()
        self.assertEqual(self.monitor(BODIES.__getitem__)["status"],"OBSERVED")
    def test_invalid_urlhaus_and_exclusive_output(self):
        r=self.monitor(lambda s: BODIES[s] if s=="cert-polska" else b"html")
        self.assertEqual(r["sources"]["urlhaus-online"],{"status":"REFUSED"})
        before=self.report.read_bytes()
        with self.assertRaises(ValueError):self.monitor(lambda s:self.fail("unexpected fetch"))
        self.assertEqual(self.report.read_bytes(),before)


    def test_cross_category_shared_provider_and_protected_names_never_corroborate(self):
        raw={"cert-polska":b"fixture.example.com\ngoogle.com\nsub.github.io\n",
             "phishing-filter":BODIES["phishing-filter"]+b"||google.com^\n||sub.github.io^\n",
             "urlhaus-online":BODIES["urlhaus-online"]+b"||fixture.example.com^\n"}
        result=self.monitor(raw.__getitem__)
        screen=result["qualification_screen"]
        same=next(x for x in screen["pairs"] if x["same_category"])
        self.assertEqual(same["exact_overlap"],3)
        self.assertEqual(same["same_category_review_queue"],1)
        for pair in screen["pairs"]:
            if not pair["same_category"]:
                self.assertEqual(pair["same_category_review_queue"],0)
        self.assertEqual(screen["sources"]["cert-polska"]["screen"]["not_vetoed"],1)
        self.assertNotIn("fixture.example.com",self.report.read_text())
        self.assertNotIn("sub.github.io",self.report.read_text())

    def test_same_category_queue_does_not_count_subdomains_as_independent(self):
        raw={"cert-polska":b"a.fixture.test\nb.fixture.test\n",
             "phishing-filter":b"! Title: Phishing URL Blocklist (AdGuard Home)\n||a.fixture.test^\n||b.fixture.test^\n",
             "urlhaus-online":BODIES["urlhaus-online"]}
        with zipfile.ZipFile(self.psl,'a') as z:z.writestr('test',b'\x00test\n')
        self.pin=hashlib.sha256(self.psl.read_bytes()).hexdigest()
        result=self.monitor(raw.__getitem__)["qualification_screen"]
        same=next(x for x in result["pairs"] if x["same_category"])
        self.assertEqual(same["same_category_review_queue"],2)
        self.assertEqual(same["review_queue_registrable_groups"],1)
        self.assertEqual(same["optimistic_precision_group_shortfall"],result["quality_zero_error_minimum"]["precision"]-1)
        self.assertEqual(result["independent_validation_rows_attested"],0)
        self.assertIs(same["independence_attested"],False)
        self.assertIsNone(next(x for x in result["pairs"] if not x["same_category"])["optimistic_precision_group_shortfall"])

    def test_research_source_not_core_and_stale_clock(self):
        def fetch(source):
            if source=="phishing-filter":raise OSError("private.example")
            return BODIES[source]
        result=self.monitor(fetch)
        self.assertEqual(result["status"],"INCOMPLETE")
        self.assertTrue(result["core_sources_observed"])
        self.assertEqual(result["qualification_screen"]["c3_qualified"],0)
        self.assertNotIn("private.example",self.report.read_text())
        for declared,state in (("2026-12-21T00:00:00Z","FUTURE"),("2026-12-19T00:00:00Z","STALE_DECLARATION")):
            clock=m.screening.header_freshness({"state":"DECLARED","published_utc":declared},"2026-12-20T00:00:00Z")
            self.assertEqual(clock["state"],state)
            self.assertFalse(clock["label_freshness_attested"])

    def test_psl_pin_is_required_for_screen(self):
        result=m.monitor(self.report,fetch=BODIES.__getitem__,psl=self.psl,psl_hash="0"*64,at="2026-12-20T00:00:00Z")
        self.assertEqual(result["qualification_screen"],{"status":"REFUSED"})
        self.assertFalse(result["operational_approval"])

    def test_research_derivative_rejects_exception_and_url_not_a_domain(self):
        raw=BODIES["phishing-filter"]+b"||path.example.com/login\n"
        report=self.monitor(lambda n:raw if n=="phishing-filter" else BODIES[n])
        self.assertEqual(report["sources"]["phishing-filter"]["domains"],1)
        self.assertEqual(report["sources"]["phishing-filter"]["unsupported_rows"],2)
        self.report.unlink()
        report=self.monitor(lambda n:raw+b"@@||fixture.example.com^\n" if n=="phishing-filter" else BODIES[n])
        self.assertEqual(report["sources"]["phishing-filter"],{"status":"REFUSED"})
