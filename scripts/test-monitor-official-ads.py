#!/usr/bin/env python3
"""Offline boundary and failure tests for the G3 monitor."""
import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("host", Path(__file__).with_name("qualify-official-ads-host.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def snapshot_proof():
    return dict(manifest_stable_during_read=True,observed_files_sha256={
        "signed-advertising-manifest.txt":m.MANIFESTS[3],
        "signed-advertising-domains.txt":m.BODY,**m.G3_NOTICES})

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

    def test_snapshot_proof_required_for_renewal(self):
        q=dict(sequence=3,expires_ms=m.G3_EXPIRY,signature_verified=True,
               manifest_sha256=m.MANIFESTS[3],body_sha256=m.BODY,public_key_sha256=m.KEY,**snapshot_proof())
        self.assertTrue(m.predecessor_verified(q))
        self.assertFalse(m.predecessor_verified(dict(q,manifest_stable_during_read=False)))
        self.assertFalse(m.predecessor_verified(dict(q,observed_files_sha256={})))
        bad=dict(q["observed_files_sha256"],**{"ATTRIBUTION.txt":"0"*64})
        self.assertFalse(m.predecessor_verified(dict(q,observed_files_sha256=bad)))

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "monitor.json"

    def run_monitor(self, remaining, reject=False):
        now = m.G3_EXPIRY - remaining
        qualified = {"checked_ms": now, "expires_ms": m.G3_EXPIRY,
                     "sequence": 3, "signature_verified": True, "manifest_sha256":m.MANIFESTS[3], "body_sha256":m.BODY,"public_key_sha256":m.KEY,**snapshot_proof()}
        opts = {"side_effect": ValueError("refused")} if reject else {"return_value": qualified}
        with patch.object(m, "qualify", **opts) as q:
            report = m.monitor(self.path, clock=lambda: now)
            q.assert_called_once()
        self.assertEqual(report, json.loads(self.path.read_text()))
        self.assertFalse(report["operational_approval"])
        self.assertFalse(report["publication_authorized"])
        self.assertFalse(report["signing_performed"])
        return report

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

    def test_readiness_wait_and_local_review(self):
        for remaining,expected in ((m.RENEWAL_WINDOW_MS+1,"WAIT_SIGNING_WINDOW"),
                                   (m.RENEWAL_WINDOW_MS,"LOCAL_REVIEW_REQUIRED")):
            now=m.G3_EXPIRY-remaining
            q=dict(sequence=3,expires_ms=m.G3_EXPIRY,signature_verified=True,manifest_sha256=m.MANIFESTS[3],body_sha256=m.BODY,public_key_sha256=m.KEY,checked_ms=now,**snapshot_proof())
            with self.subTest(remaining=remaining):
                if self.path.exists():self.path.unlink()
                with patch.object(m,"qualify",return_value=q):
                    result=m.monitor(self.path,clock=lambda:now,candidate_report=self.candidate(now))
                r=result["renewal_readiness"]
                self.assertEqual(r["status"],expected)
                for flag in ("signing_performed","operational_approval","publication_authorized"):
                    self.assertIs(r[flag],False)

    def test_changed_source_even_if_body_is_identical(self):
        now=m.G3_EXPIRY-1000
        q=dict(sequence=3,expires_ms=m.G3_EXPIRY,signature_verified=True,manifest_sha256=m.MANIFESTS[3],body_sha256=m.BODY,public_key_sha256=m.KEY,**snapshot_proof())
        for field in ("source_sha256","candidate_sha256","attribution_sha256"):
            self.assertEqual(m.renewal_readiness(self.candidate(now,**{field:"0"*64}),q,now)["status"],"SOURCE_CHANGED_REVIEW_REQUIRED")

    def test_preflight_invalid_or_stale_is_not_ready(self):
        now=m.G3_EXPIRY-1000
        q=dict(sequence=3,expires_ms=m.G3_EXPIRY,signature_verified=True,manifest_sha256=m.MANIFESTS[3],body_sha256=m.BODY,public_key_sha256=m.KEY,**snapshot_proof())
        for changes in ({"psl_sha256":"0"*64},{"candidate_domains":True},{"publication_authorized":True},
                        {"collected_utc":"2020-01-01T00:00:00+00:00"},{"collected_utc":"2090-01-01T00:00:00+00:00"},
                        {"schema":"other"},{"source_sha256":"not-a-pin"},{"offline_reconstruction_verified":False}):
            self.assertEqual(m.renewal_readiness(self.candidate(now,**changes),q,now)["status"],"CANDIDATE_UNAVAILABLE")
        self.assertEqual(m.renewal_readiness(self.candidate(now),None,now)["status"],"PREDECESSOR_UNVERIFIED")
        self.assertEqual(m.renewal_readiness(self.path,None,now)["status"],"CANDIDATE_UNAVAILABLE")
        self.assertEqual(m.renewal_readiness(self.candidate(m.G3_EXPIRY),None,m.G3_EXPIRY)["status"],"REFERENCE_EXPIRED")

    def test_readiness_public_service_gate(self):
        now=m.G3_EXPIRY-1000
        q=dict(sequence=3,expires_ms=m.G3_EXPIRY,signature_verified=True,manifest_sha256=m.MANIFESTS[3],body_sha256=m.BODY,public_key_sha256=m.KEY,**snapshot_proof())
        p=self.candidate(now,adguard={})
        self.assertEqual(m.renewal_readiness(p,q,now)["status"],"PUBLIC_SERVICE_SCREEN_UNAVAILABLE")
        p=self.candidate(now);c=json.loads(p.read_text())
        r=c["adguard"]["public_services_screen"]
        r.update(baseline_matches=1,baseline_screen_passed=False)
        r["sources"]["us_gov"]["baseline_matches"]=1
        p.write_text(json.dumps(c))
        self.assertEqual(m.renewal_readiness(p,q,now)["status"],"PUBLIC_SERVICE_CONFLICT")
        r["baseline_sha256"]="0"*64;p.write_text(json.dumps(c))
        self.assertEqual(m.renewal_readiness(p,q,now)["status"],"PUBLIC_SERVICE_SCREEN_UNAVAILABLE")

    def test_witness_and_predecessor_fail_closed(self):
        now=m.G3_EXPIRY-1000
        q=dict(sequence=3,expires_ms=m.G3_EXPIRY,signature_verified=True,manifest_sha256=m.MANIFESTS[3],body_sha256=m.BODY,public_key_sha256=m.KEY,**snapshot_proof())
        for pin in ("manifest_sha256","body_sha256","public_key_sha256"):
            self.assertEqual(m.renewal_readiness(self.candidate(now),dict(q,**{pin:"0"*64}),now)["status"],"PREDECESSOR_UNVERIFIED")
        for field,value in (("schema","wrong"),("baseline_matches",9),("controls",True),("groups",{}),("network_requests_to_endpoints",1)):
            p=self.candidate(now);c=json.loads(p.read_text());c["adguard"]["documented_ad_screen"][field]=value;p.write_text(json.dumps(c))
            self.assertEqual(m.renewal_readiness(p,q,now)["status"],"DOCUMENTED_AD_SCREEN_UNAVAILABLE")
        p=self.candidate(now);c=json.loads(p.read_text());r=c["adguard"]["documented_ad_screen"]
        r["groups"]["google_ad_serving"]["baseline_matches"]=2;r["baseline_matches"]=7;p.write_text(json.dumps(c))
        self.assertEqual(m.renewal_readiness(p,q,now)["status"],"DOCUMENTED_AD_COVERAGE_REGRESSION")

    def test_before_window(self):
        r = self.run_monitor(m.RENEWAL_WINDOW_MS + 1)
        self.assertEqual((r["hosting_status"], r["renewal_status"]), ("VERIFIED", "NOT_DUE"))

    def test_window_boundary(self):
        self.assertEqual(self.run_monitor(m.RENEWAL_WINDOW_MS)["renewal_status"], "RENEWAL_DUE")

    def test_failed_host_retains_report(self):
        r = self.run_monitor(1, reject=True)
        self.assertEqual((r["hosting_status"], r["renewal_status"]), ("UNVERIFIED", "RENEWAL_DUE"))
        self.assertIsNone(r["qualification"])

    def test_expired_reference(self):
        r = self.run_monitor(0, reject=True)
        self.assertEqual((r["hosting_status"], r["renewal_status"]), ("UNVERIFIED", "EXPIRED_REFERENCE"))

    def test_never_overwrite(self):
        self.path.write_text("existing")
        with patch.object(m, "qualify") as q, self.assertRaises(ValueError):
            m.monitor(self.path)
        q.assert_not_called()
        self.assertEqual(self.path.read_text(), "existing")

    def test_unknown_reference_does_not_pass(self):
        with patch.object(m, "qualify", return_value={"checked_ms": 1, "expires_ms": 2}):
            r = m.monitor(self.path, clock=lambda: 1)
        self.assertEqual(r["hosting_status"], "UNVERIFIED")
        self.assertEqual(r["failure_category"], "REFERENCE_MISMATCH")
        self.assertTrue(self.path.exists())

if __name__ == "__main__":
    unittest.main(verbosity=2)
