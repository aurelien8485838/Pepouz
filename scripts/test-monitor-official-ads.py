#!/usr/bin/env python3
"""Offline tests: historic direct snapshots, corpus evidence and monitor wiring."""
import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("host", Path(__file__).with_name("qualify-official-ads-host.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class MonitorTest(unittest.TestCase):
    def test_complete_static_snapshot_and_race(self):
        files={"signed-advertising-manifest.txt":b"manifest",
               "signed-advertising-domains.txt":b"body",
               "ATTRIBUTION.txt":b"notice","PEPOUZE-CHANGES.txt":b"changes"}
        pins={n:hashlib.sha256(d).hexdigest() for n,d in files.items()}
        manifest="signed-advertising-manifest.txt"
        with patch.object(m,"MANIFESTS",{3:pins[manifest]}),patch.object(m,"BODY",pins["signed-advertising-domains.txt"]),patch.object(m,"G3_NOTICES",{n:pins[n] for n in ("ATTRIBUTION.txt","PEPOUZE-CHANGES.txt")}):
            calls=[]
            def fetch(url,limit):
                self.assertTrue(url.startswith(m.BASE))
                n=url.removeprefix(m.BASE);calls.append(n)
                self.assertLessEqual(len(files[n]),limit)
                return files[n]
            self.assertEqual(m.read_snapshot(3,fetch),(files,pins))
            self.assertEqual(calls.count(manifest),2)
            for name in files:
                with self.subTest(tampered=name),self.assertRaises(ValueError):
                    m.read_snapshot(3,lambda url,limit:b"tampered" if url==m.BASE+name else fetch(url,limit))
            calls.clear()
            def race(url,limit):
                if url==m.BASE+manifest and manifest in calls:return b"new generation"
                return fetch(url,limit)
            with self.assertRaisesRegex(ValueError,"changed during"):
                m.read_snapshot(3,race)
            with self.assertRaises(OSError):
                m.read_snapshot(3,lambda url,limit: (_ for _ in ()).throw(OSError("offline")))

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "monitor.json"

    def candidate(self, now, **changes):
        refspec=importlib.util.spec_from_file_location("ref",Path(__file__).with_name("qualify-g4-local.py"))
        ref=importlib.util.module_from_spec(refspec);refspec.loader.exec_module(ref)
        c=dict(schema="pepouz-filter-lab-cycle-v1",source="https://adaway.org/hosts.txt",
               declared_license="CC-BY-3.0",psl_sha256=ref.PSL,
               source_sha256=ref.SOURCE,candidate_sha256=ref.BODY,attribution_sha256=ref.ATTR,
               candidate_domains=6538,offline_reconstruction_verified=True,
               signing_performed=False,publication_authorized=False,
               collected_utc=datetime.datetime.fromtimestamp((now-1000)/1000,datetime.timezone.utc).isoformat())
        c["adguard"]={"public_services_screen":{"schema":"pepouz-independent-public-services-v1","status":"SCREENED",
            "baseline_sha256":ref.BODY,"registered_controls":11000,"baseline_matches":0,"baseline_screen_passed":True,
            "sources":{"us_gov":{"status":"SCREENED","unique_domains":10000,"baseline_matches":0},
                       "uk_gov":{"status":"SCREENED","unique_domains":1000,"baseline_matches":0}}}}
        c["adguard"]["documented_ad_screen"]={"schema":"pepouz-independent-documented-ad-endpoints-v1",
            "controls":9,"baseline_matches":8,"network_requests_to_endpoints":0,
            "groups":{k:{"controls":v,"baseline_matches":v-(k=="snapchat_ad_measurement")} for k,v in m.AD_GROUPS.items()}}
        p=self.path.with_name("cycle.json");p.write_text(json.dumps(dict(c,**changes)),encoding="utf-8")
        return p

    NOW = 1798000000000

    def status(self, **changes):
        return m.corpus_status(self.candidate(self.NOW, **changes), self.NOW)

    def test_unchanged_and_changed_corpus(self):
        self.assertEqual(self.status(), "CORPUS_UNCHANGED")
        for field in ("candidate_sha256","attribution_sha256"):
            self.assertEqual(self.status(**{field:"0"*64}), "SOURCE_CHANGED_REVIEW_REQUIRED")

    def test_invalid_or_stale_candidate(self):
        for changes in ({"psl_sha256":"0"*64},{"candidate_domains":True},{"publication_authorized":True},
                        {"collected_utc":"2020-01-01T00:00:00+00:00"},{"collected_utc":"2090-01-01T00:00:00+00:00"},
                        {"schema":"other"},{"source_sha256":"not-a-pin"},{"offline_reconstruction_verified":False}):
            with self.subTest(changes=changes):
                self.assertEqual(self.status(**changes), "CANDIDATE_UNAVAILABLE")
        self.assertEqual(m.corpus_status(self.path, self.NOW), "CANDIDATE_UNAVAILABLE")

    def edited(self, change):
        p=self.candidate(self.NOW);c=json.loads(p.read_text());change(c["adguard"]);p.write_text(json.dumps(c))
        return m.corpus_status(p, self.NOW)

    def test_public_service_gate(self):
        self.assertEqual(self.status(adguard={}), "PUBLIC_SERVICE_SCREEN_UNAVAILABLE")
        def conflict(a):
            r=a["public_services_screen"];r.update(baseline_matches=1,baseline_screen_passed=False)
            r["sources"]["us_gov"]["baseline_matches"]=1
        self.assertEqual(self.edited(conflict), "PUBLIC_SERVICE_CONFLICT")
        self.assertEqual(self.edited(lambda a:a["public_services_screen"].update(baseline_sha256="0"*64)),
                         "PUBLIC_SERVICE_SCREEN_UNAVAILABLE")

    def test_advertising_witness_gate(self):
        for field,value in (("schema","wrong"),("baseline_matches",9),("controls",True),("groups",{}),("network_requests_to_endpoints",1)):
            with self.subTest(field=field):
                self.assertEqual(self.edited(lambda a:a["documented_ad_screen"].update({field:value})),
                                 "DOCUMENTED_AD_SCREEN_UNAVAILABLE")
        def regression(a):
            r=a["documented_ad_screen"];r["groups"]["google_ad_serving"]["baseline_matches"]=2;r["baseline_matches"]=7
        self.assertEqual(self.edited(regression), "DOCUMENTED_AD_COVERAGE_REGRESSION")

    def test_monitor_real_public_seed_and_refusal(self):
        live = ROOT/"filter-lab/production-ads/seed-hosting"
        def fetcher(name, limit):
            p = live/name
            return p.read_bytes() if p.is_file() else None
        result, healthy = m.monitor(self.path, fetcher=fetcher, clock=lambda:self.NOW,
                                    candidate_report=self.candidate(self.NOW))
        self.assertTrue(healthy)
        self.assertEqual((result["hosting_status"],result["sequence"],result["corpus_status"]),
                         ("VERIFIED",4,"CORPUS_UNCHANGED"))
        self.assertEqual(result, json.loads(self.path.read_text()))
        with self.assertRaises(ValueError):
            m.monitor(self.path, fetcher=fetcher, clock=lambda:self.NOW)
        self.path.unlink()
        def offline(name, limit): raise OSError("offline")
        result, healthy = m.monitor(self.path, fetcher=offline, clock=lambda:self.NOW)
        self.assertFalse(healthy)
        self.assertEqual(result["failure_category"], "HOST_UNREACHABLE")
        self.assertTrue(self.path.is_file())

class DeadlineTest(unittest.TestCase):
    def test_only_the_weekly_check_fails_for_a_mandate_to_sign_again(self):
        """A warning nobody reads once stood alone: the first real message would have come five days before the filter stopped."""
        import contextlib, io, sys
        from unittest.mock import patch
        for status, healthy, flag, code in (("VALID", True, True, 0), ("RENEWAL_REQUIRED", True, True, 1), ("UNKNOWN", False, True, 1),
                                            ("VALID", False, True, 1), ("RENEWAL_REQUIRED", True, False, 0)):
            result = {"hosting_status": "VERIFIED", "renewal_status": "NOT_DUE", "mandate_status": status, "failure_category": None}
            argv = ["qualify", "--monitor", "--report", "unused", "--allow-network"] + ["--mandate-deadline"]*flag
            with patch.object(sys, "argv", argv), patch.object(m, "monitor", return_value=(result, healthy)), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(m.main(), code, (status, healthy, flag))
        with patch.object(sys, "argv", ["qualify", "--report", "unused", "--allow-network", "--mandate-deadline"]), \
             contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            m.main()


if __name__ == "__main__":
    unittest.main(verbosity=2)
