#!/usr/bin/env python3
import hashlib
import io
import tarfile
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("cycle", Path(__file__).with_name("prepare-filter-lab-cycle.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class CycleTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.psl = self.root / "psl"
        self.psl.write_text("// ===BEGIN ICANN DOMAINS===\ncom\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.net\n// ===END PRIVATE DOMAINS===\n")
        self.pin = hashlib.sha256(self.psl.read_bytes()).hexdigest()
        self.raw = b"# AdAway\n# https://creativecommons.org/licenses/by/3.0/\n127.0.0.1 localhost\n127.0.0.1 ads.example.com\n"
        self.report = self.root / "report.json"

    def run_cycle(self, raw=None):
        return m.cycle(self.psl, self.report, pin=self.pin,
                       fetch=lambda url: self.raw if raw is None else raw)

    def test_public_failure_is_sanitized_and_non_overwriting(self):
        def fetch(url):
            raise OSError("sensitive.example.com")
        r = m.public_cycle(self.psl, self.report, pin=self.pin, fetch=fetch)
        self.assertEqual(r["status"], "REFUSED")
        self.assertFalse(r["publication_authorized"])
        self.assertNotIn("sensitive.example.com", self.report.read_text())
        previous = self.report.read_bytes()
        with self.assertRaises(ValueError):
            m.public_cycle(self.psl, self.report, pin=self.pin, fetch=fetch)
        self.assertEqual(self.report.read_bytes(), previous)

    def test_one_silent_source_gets_a_second_attempt_only(self):
        for failure in (OSError("sensitive.example.com"), ValueError("HTTP status refused; no redirection")):
            calls, pauses = [], []
            def download(url, **bounds):
                calls.append(bounds)
                if len(calls) == 1: raise failure
                return b"ok"
            self.assertEqual(m.patient(download, "https://adaway.org/hosts.txt", pause=pauses.append, max_bytes=5), b"ok")
            self.assertEqual(calls, [{"max_bytes": 5}]*2)
            self.assertEqual(pauses, [m.RETRY_SECONDS])
        attempts = []
        def dead(url, **bounds):
            attempts.append(url); raise OSError("sensitive.example.com")
        with patch.object(m.time, "sleep"), self.assertRaises(m.SourceUnavailable) as seen:
            m.patient(dead, "https://adaway.org/hosts.txt", pause=lambda seconds: None)
        self.assertEqual((len(attempts), str(seen.exception), seen.exception.__cause__), (2, "ADAWAY", None))

    def test_the_refused_step_is_named_without_its_address(self):
        real = m.load
        def broken():
            module = real(); module.download = lambda url, **bounds: (_ for _ in ()).throw(OSError("sensitive.example.com")); return module
        with patch.object(m, "load", broken), patch.object(m, "RETRY_SECONDS", 0):
            r = m.public_cycle(self.psl, self.report, pin=self.pin)
        self.assertEqual((r["status"], r["failed_step"]), ("REFUSED", "ADAWAY"))
        self.assertNotIn("example.com", self.report.read_text())

    def test_changed(self):
        r = self.run_cycle()
        self.assertTrue(r["review_required"])
        self.assertTrue(r["offline_reconstruction_verified"])
        self.assertEqual(r["candidate_domains"], 1)
        self.assertFalse(r["signing_performed"])
        self.assertFalse(r["publication_authorized"])
        self.assertEqual(json.loads(self.report.read_text()), r)
        self.assertNotIn("ads.example.com", self.report.read_text())
        self.assertEqual(set(x.name for x in self.root.iterdir()), {"psl", "report.json"})
        with self.assertRaises(ValueError):
            self.run_cycle()

    def test_unchanged(self):
        initial = self.run_cycle()
        self.report.unlink()
        with patch.object(m, "SOURCE_BASELINE", initial["source_sha256"]), patch.object(m, "BASELINE", initial["candidate_sha256"]), patch.object(m, "ATTRIBUTION", initial["attribution_sha256"]):
            result = self.run_cycle()
        self.assertFalse(result["review_required"])
        self.assertFalse(result["publication_authorized"])

    def test_the_compared_corpus_is_the_served_one(self):
        """Without our own rules the comparison with the mandate could never match: a permanent alert hides a real one."""
        own = self.root / "own.txt"
        own.write_text("# ours\ns:tracker.com\n")
        spared = self.root / "spared.txt"
        spared.write_text("window.example.com\n")
        us=b"Domain name\n"+b"".join(f"org{i}.gov\n".encode() for i in range(10000))
        uk=b"Domain Name\n"+b"".join(f"org{i}.gov.uk\n".encode() for i in range(1000))
        def fetch(url):
            if url=="https://adaway.org/hosts.txt":return self.raw+extra
            if "cisagov" in url:return us
            if "publishing.service.gov.uk" in url:return uk
            return b"||shared.example.com^\n"
        def run():
            if self.report.exists():self.report.unlink()
            return m.cycle(self.psl,self.report,pin=self.pin,fetch=fetch,adguard=True,public_services=True,supplement=own,exceptions=spared)
        extra=b""
        first=run()
        served=b"pepouz:ads:scope:v1\ne:ads.example.com\ns:tracker.com\n"
        self.assertEqual(first["candidate_sha256"],hashlib.sha256(served).hexdigest())
        self.assertNotEqual(first["candidate_sha256"],first["adaway_candidate_sha256"])
        self.assertEqual((first["candidate_domains"],first["supplement_rules"]),(2,1))
        self.assertEqual(first["adguard"]["public_services_screen"]["baseline_sha256"],first["candidate_sha256"])
        with patch.object(m,"BASELINE",first["candidate_sha256"]),patch.object(m,"ATTRIBUTION",first["attribution_sha256"]):
            self.assertFalse(run()["body_changed"])
            extra=b"127.0.0.1 window.example.com\n"
            self.assertFalse(run()["body_changed"])  # an exempt name listed upstream never reaches the phones
            extra=b"127.0.0.1 new.example.com\n"
            self.assertTrue(run()["body_changed"])
        # A whole-domain rule of ours that would catch a public service is seen.
        extra=b"";own.write_text("s:com\n")
        with self.assertRaises(ValueError):run()
        us=us.replace(b"org0.gov",b"www.gov");own.write_text("s:tracker.com\n")
        controls=importlib.util.spec_from_file_location("controls",Path(__file__).with_name("review-public-services.py"))
        c=importlib.util.module_from_spec(controls);controls.loader.exec_module(c)
        seen=c.screen(set(),None,None,None,lambda url,limit:us if "cisagov" in url else uk,base_roots={b"www.gov"})
        self.assertEqual((seen["baseline_matches"],seen["baseline_screen_passed"]),(1,False))
        self.assertEqual(c.documented_ad_screen(set(),None,None,None,base_roots={b"googlesyndication.com"})["baseline_matches"],1)

    def test_the_production_command_uses_the_committed_supplement(self):
        import sys
        with patch.object(sys,"argv",["prepare","--psl",str(self.psl),"--report",str(self.report),"--allow-network"]), patch.object(m,"public_cycle",return_value={"status":"REFUSED","failed_step":"ADAWAY"}) as run:
            self.assertEqual(m.main(),1)
        self.assertEqual(run.call_args.kwargs["supplement"],m.load().SUPPLEMENT)
        self.assertTrue(run.call_args.kwargs["supplement"].is_file())

    def test_changed_raw_source_with_same_body_and_notice(self):
        initial = self.run_cycle()
        self.report.unlink()
        with patch.object(m, "SOURCE_BASELINE", initial["source_sha256"]), patch.object(m, "BASELINE", initial["candidate_sha256"]), patch.object(m, "ATTRIBUTION", initial["attribution_sha256"]):
            result = self.run_cycle(self.raw + b"127.0.0.1 ads.example.com\n")
        self.assertTrue(result["source_changed"])
        self.assertFalse(result["body_changed"])
        self.assertFalse(result["attribution_changed"])
        self.assertTrue(result["review_required"])
        self.assertEqual(result["psl_sha256"], self.pin)

    def test_changed_attribution(self):
        initial = self.run_cycle()
        self.report.unlink()
        with patch.object(m, "SOURCE_BASELINE", initial["source_sha256"]), patch.object(m, "BASELINE", initial["candidate_sha256"]), patch.object(m, "ATTRIBUTION", initial["attribution_sha256"]):
            result = self.run_cycle(b"# New attribution\n" + self.raw)
        self.assertFalse(result["body_changed"])
        self.assertTrue(result["attribution_changed"])
        self.assertTrue(result["review_required"])

    def test_license_change_fails_closed(self):
        with self.assertRaises(ValueError):
            self.run_cycle(self.raw.replace(b"by/3.0", b"by/4.0"))
        self.assertFalse(self.report.exists())

    def test_invalid_psl_before_network(self):
        def forbidden(url):
            self.fail("unexpected network access")
        with self.assertRaises(ValueError):
            m.cycle(self.psl, self.report, pin="0"*64, fetch=forbidden)
        self.assertFalse(self.report.exists())

    def test_remote_manual_requires_exact_anchor_before_network(self):
        import sys
        base=["prepare", "--psl", str(self.psl), "--report", str(self.report),
              "--allow-network", "--heuristic-review", "--remote-state"]
        for extra in (
            ["--state-minimum-slot", "123"],
            ["--state-minimum-slot", "123", "--state-checkpoint-sha256", "z"*64],
            ["--state-minimum-slot", "-1", "--state-checkpoint-sha256", "a"*64],
            ["--state-minimum-slot", "0", "--state-bootstrap", "--state-checkpoint-sha256", "a"*64],
            ["--state-auto-anchor", "--state-checkpoint-sha256", "a"*64],
        ):
            with self.subTest(extra=extra), patch.object(sys, "argv", base+extra), patch.object(m,"load") as load:
                with self.assertRaises(SystemExit) as exc: m.main()
                self.assertEqual(exc.exception.code,2)
                load.assert_not_called()

    def test_corpus_continuity_refuses_missing_or_mismatched_evidence(self):
        import datetime
        report={"collected_utc":"2026-12-19T12:00:00+00:00",
                "source_sha256":m.SOURCE_BASELINE,"candidate_sha256":m.BASELINE,
                "attribution_sha256":m.ATTRIBUTION,"candidate_domains":6538,"psl_sha256":m.PSL,
                "offline_reconstruction_verified":True}
        self.assertEqual(m.corpus_continuity(report)["status"],"REVIEW_REQUIRED")
        report["adguard"]={"public_services_screen":{"schema":"pepouz-independent-public-services-v1","status":"SCREENED","baseline_screen_passed":True,
            "registered_controls":25190,"baseline_matches":0,"baseline_sha256":m.BASELINE,
            "sources":{"us_gov":{"status":"SCREENED","unique_domains":22000,"baseline_matches":0},
                       "uk_gov":{"status":"SCREENED","unique_domains":3190,"baseline_matches":0}}},
            "documented_ad_screen":{"schema":"pepouz-independent-documented-ad-endpoints-v1",
                "controls":9,"baseline_matches":8,"network_requests_to_endpoints":0,
                "groups":{k:{"controls":v,"baseline_matches":v-(k=="snapchat_ad_measurement")} for k,v in
                    {"google_ad_serving":3,"google_ad_requests":1,"microsoft_ad_measurement":1,
                     "tiktok_ad_measurement":1,"linkedin_ad_measurement":2,"snapchat_ad_measurement":1}.items()}}}
        result=m.corpus_continuity(report)
        self.assertEqual(result["status"],"CORPUS_UNCHANGED")
        self.assertFalse(result["signature_authorized"])
        self.assertFalse(result["publication_authorized"])
        report["adguard"]["public_services_screen"]["baseline_sha256"]="0"*64
        self.assertEqual(m.corpus_continuity(report)["status"],"REVIEW_REQUIRED")
        report["adguard"]["public_services_screen"]["baseline_sha256"]=m.BASELINE
        report["candidate_sha256"]="0"*64
        self.assertIn("BASELINE_CHANGED_OR_UNPINNED",m.corpus_continuity(report)["reasons"])

    def test_public_services_independent_screen(self):
        us=b"Domain name,Domain type,Organization name,Security contact email\n"+b"".join(
            f"org{i}.gov,City,Fixture,private@example.test\n".encode() for i in range(10000))
        uk=b"Domain: Domain Name,Owner,Representing\n"+b"".join(
            f"org{i}.gov.uk,A,A\n".encode() for i in range(1000))
        def fetch(url):
            if url=="https://adaway.org/hosts.txt":return self.raw
            if url.startswith("https://raw.githubusercontent.com/cisagov/"):return us
            if url.startswith("https://assets.publishing.service.gov.uk/"):return uk
            if url in ("https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
                       "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_11_Mobile/filter.txt"):
                return b"||org0.gov^\n"
            self.fail("unexpected network target")
        r=m.cycle(self.psl,self.report,pin=self.pin,fetch=fetch,adguard=True,public_services=True)
        a=r["adguard"]["public_services_screen"]
        self.assertEqual(a["registered_controls"],11000)
        self.assertTrue(a["baseline_screen_passed"])
        self.assertFalse(a["selective_exact_screen_passed"])
        self.assertEqual(a["sources"]["us_gov"]["selective_exact_addition_matches"],1)
        self.assertEqual(a["baseline_sha256"],r["candidate_sha256"])
        self.assertEqual(r["adguard"]["documented_ad_screen"]["controls"],9)
        self.assertEqual(r["adguard"]["documented_ad_screen"]["baseline_matches"],0)
        self.assertNotIn("org0.gov",self.report.read_text())
        self.assertNotIn("private@example.test",self.report.read_text())
        self.assertFalse(r["publication_authorized"])

    def test_selective_adguard_cycle_report_only(self):
        def fetch(url):
            if url == "https://adaway.org/hosts.txt":
                return self.raw
            if url in ("https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
                       "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_11_Mobile/filter.txt"):
                return b"||shared.example.com^\n"
            self.fail("unexpected network target")
        r = m.cycle(self.psl, self.report, pin=self.pin, fetch=fetch, adguard=True)
        s = r["adguard"]["selective_exact"]
        self.assertEqual(s["proposed_additions"], 1)
        self.assertFalse(r["adguard"]["reference_matches_reviewed_g3"])
        self.assertTrue(r["adguard"]["reference_change_requires_review"])
        self.assertEqual(s["projected_rules"], 2)
        self.assertTrue(s["within_signed_limits"])
        self.assertFalse(s["candidate_ready_for_signature"])
        self.assertNotIn("shared.example.com", self.report.read_text())
        self.assertTrue(r["review_required"])
        self.assertFalse(r["publication_authorized"])
        self.assertEqual(set(x.name for x in self.root.iterdir()), {"psl", "report.json"})

    def test_selective_unchanged_g3_reference(self):
        initial = self.run_cycle()
        self.report.unlink()
        def fetch(url):
            return self.raw if url == "https://adaway.org/hosts.txt" else b"||shared.example.com^\n"
        with patch.object(m, "SOURCE_BASELINE", initial["source_sha256"]), patch.object(m, "BASELINE", initial["candidate_sha256"]), patch.object(m, "ATTRIBUTION", initial["attribution_sha256"]):
            r = m.cycle(self.psl, self.report, pin=self.pin, fetch=fetch, adguard=True)
        self.assertTrue(r["adguard"]["reference_matches_reviewed_g3"])
        self.assertFalse(r["adguard"]["reference_change_requires_review"])
        self.assertTrue(r["review_required"])
        self.assertFalse(r["adguard"]["selective_exact"]["candidate_ready_for_signature"])

    def test_real_cycle_popularity_screen_aggregate(self):
        # Full required row count, synthetic ranked fixture, no network.
        ranking = b"1,ads.example.com\n2,shared.example.com\n" + b"".join(
            f"{n},site{n}.example.org\n".encode() for n in range(3,100001))
        def fetch(url):
            if url == "https://adaway.org/hosts.txt": return self.raw
            if url == "https://tranco-list.eu/top-1m-id": return b"ABCDE"
            if url == "https://tranco-list.eu/download/ABCDE/100000": return ranking
            if url in ("https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
                       "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_11_Mobile/filter.txt"):
                return b"||shared.example.com^\n"
            self.fail("unexpected URL")
        r=m.cycle(self.psl,self.report,pin=self.pin,fetch=fetch,adguard=True,popular=True)
        a=r["adguard"]
        self.assertEqual(a["popular_screen"]["status"],"SCREENED")
        self.assertEqual(a["popular_screen"]["baseline"]["ranked_exact_matches"],1)
        self.assertEqual(a["popular_screen"]["additions"]["ranked_exact_matches"],1)
        self.assertEqual(a["selective_exact"]["proposed_additions"],1)
        self.assertFalse(a["selective_exact"]["candidate_ready_for_signature"])
        self.assertNotIn("shared.example.com",self.report.read_text())

    def test_e2e_discovery_public_report_no_names(self):
        ranking=b"".join(f"{n},site{n}.example.org\n".encode() for n in range(1,100001))
        def fetch(url):
            if url=="https://adaway.org/hosts.txt": return self.raw
            if url=="https://tranco-list.eu/top-1m-id": return b"ABCDE"
            if url=="https://tranco-list.eu/download/ABCDE/100000": return ranking
            if url=="https://hole.cert.pl/domains/v2/domains.txt": return b"login.phishing-example.com\n"
            if url=="https://curbengh.github.io/malware-filter/urlhaus-filter-agh-online.txt": return b"! Title: Online Malicious URL Blocklist (AdGuard Home)\n||payload.malware-example.com^\n"
            if "AdGuardSDNSFilter" in url: return b"||ads.newsite.com^\n||ads.observed.com/banner\n"
            if "Mobile" in url: return b"||metrics.newsite.com^\n"
            self.fail("unexpected request")
        captured=[]
        def remote_history(rows,sources,at):
            captured.extend(rows)
            return {"status":"REMOTE_RESEARCH_HISTORY_UPDATED","count":len(rows),"publication_authorized":False}
        r=m.cycle(self.psl,self.report,pin=self.pin,fetch=fetch,adguard=True,popular=True,heuristic=True,remote_history=remote_history)
        h=r["heuristic_discovery"]
        self.assertEqual(len(captured),5)
        self.assertEqual(h["remote_history"]["count"],5)
        self.assertEqual(h["status"],"REVIEW_ONLY")
        self.assertTrue(h["malware_source_review_complete"])
        self.assertEqual(h["sources"]["active_malware_source"],"urlhaus-online")
        self.assertEqual(h["families"]["security"]["selected"],2)
        self.assertEqual(h["families"]["advertising"]["selected"],2)
        self.assertEqual(h["url_only_discovery"]["selected"],1)
        for name in ("payload.malware-example.com","login.phishing-example.com","ads.observed.com","ads.newsite.com"):
            self.assertNotIn(name,self.report.read_text())
        self.assertFalse(h["publication_authorized"])

    def test_popularity_unavailable_keeps_candidate_report(self):
        def fetch(url):
            if url == "https://adaway.org/hosts.txt": return self.raw
            if url.startswith("https://tranco-list.eu/"): raise OSError("unavailable")
            return b"||shared.example.com^\n"
        r=m.cycle(self.psl,self.report,pin=self.pin,fetch=fetch,adguard=True,popular=True)
        self.assertEqual(r["adguard"]["popular_screen"]["status"],"UNAVAILABLE")
        self.assertTrue(self.report.exists())
        self.assertFalse(r["publication_authorized"])
        self.assertFalse(r["adguard"]["selective_exact"]["candidate_ready_for_signature"])


class StateRoutingTest(unittest.TestCase):
    def setUp(self):
        spec=importlib.util.spec_from_file_location("route",Path(__file__).with_name("route-filter-lab-state.py"))
        self.route=importlib.util.module_from_spec(spec);spec.loader.exec_module(self.route)
        self.env={"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"aurelien8485838/Pepouz",
                  "GITHUB_REF":"refs/heads/main","GITHUB_WORKFLOW_REF":"aurelien8485838/Pepouz/.github/workflows/filter-lab-scheduled.yml@refs/heads/main"}
    def run_route(self,**kwargs):return self.route.route(dict(self.env,**kwargs))
    def test_schedule_preserves_public_without_activation(self):
        for enabled,expected in (("","public"),("false","public"),("true","auto")):
            self.assertEqual(self.run_route(GITHUB_EVENT_NAME="schedule",REMOTE_ENABLED=enabled),expected)
    def test_manual_qualification_before_activation(self):
        for mode,expected in (("normal","public"),("bootstrap","bootstrap"),("qualify","auto"),("recover","recover")):
            kw={"STATE_SLOT":"123","STATE_SHA256":"a"*64} if mode=="recover" else {}
            self.assertEqual(self.run_route(GITHUB_EVENT_NAME="workflow_dispatch",STATE_MODE=mode,**kw),expected)
    def test_no_bootstrap_after_activation_and_no_implicit_recovery(self):
        for opts in ({"STATE_MODE":"bootstrap","REMOTE_ENABLED":"true"},
                     {"STATE_MODE":"recover"},{"STATE_MODE":"recover","STATE_SLOT":"0","STATE_SHA256":"a"*64},
                     {"STATE_MODE":"normal","STATE_SLOT":"1"},{"STATE_MODE":"qualify","STATE_SHA256":"a"*64},
                     {"STATE_MODE":"normal","REMOTE_ENABLED":"yes"}):
            with self.assertRaises(ValueError):self.run_route(GITHUB_EVENT_NAME="workflow_dispatch",**opts)
    def test_refuse_untrusted_schedule_or_workflow(self):
        for opts in ({"GITHUB_EVENT_NAME":"push"},{"GITHUB_EVENT_NAME":"schedule","STATE_MODE":"bootstrap"},
                     {"GITHUB_EVENT_NAME":"schedule","GITHUB_REF":"refs/heads/test"},
                     {"GITHUB_EVENT_NAME":"schedule","GITHUB_WORKFLOW_REF":"untrusted"},
                     {"GITHUB_EVENT_NAME":"schedule","GITHUB_REPOSITORY":"other/repo"}):
            with self.assertRaises(ValueError):self.run_route(**opts)
    def test_template_separate_public_and_private_and_checkpoint(self):
        template=(Path(__file__).resolve().parents[1]/"docs/codex/filter-lab-scheduled-private-state.yml").read_text()
        public=template.split("      - name: Acquire and reconstruct candidate (public review)",1)[1].split("      - name: Acquire and independently reconstruct candidate",1)[0]
        self.assertIn("steps.mode.outputs.mode == 'public'",public)
        self.assertNotIn("secrets.",public);self.assertNotIn("--remote-state",public)
        self.assertIn("steps.acquire.outcome == 'success'",template)
        self.assertIn("Filter-Lab-state-checkpoint-${{ github.run_attempt }}",template)
        self.assertIn("cancel-in-progress: false",template)

if __name__ == "__main__":
    unittest.main(verbosity=2)
