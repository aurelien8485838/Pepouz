import hashlib
import importlib.util
import io
import json
from pathlib import Path
import unittest
import zipfile

spec=importlib.util.spec_from_file_location("security_evolution",Path(__file__).resolve().parents[2]/"scripts/review-security-evolution.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def report(hour=12):
    ts=f"2026-12-20T{hour:02}:00:00Z"
    return {"schema":m.SCHEMA,"checked_utc":ts,**dict.fromkeys(m.PROHIBITED,False),
            "sources":{n:{"status":"OBSERVED","admissible":False,"lineage_attested":False,
                          "domains":1000,"sha256":"a"*64,"publication_clock":{
                              "state":"RECENT_DECLARATION","published_utc":ts,"age_seconds":0,
                              "label_freshness_attested":False}} for n in m.SOURCES}}


class SecurityEvolutionTest(unittest.TestCase):
    def alerts(self,result):
        return {x["alert"] for x in result["alerts"]}

    def test_baseline_and_compare(self):
        self.assertEqual(m.compare(report())["status"],"BASELINE_ONLY")
        r=m.compare(report(12),report(6))
        self.assertEqual(r["status"],"REVIEW_REQUIRED")
        self.assertIn("CLOCK_ADVANCED_WITHOUT_BODY_CHANGE",self.alerts(r))
        self.assertFalse(r["automatic_admission"])

    def test_outage_and_recovery(self):
        old=report(6); now=report()
        now["sources"]["cert-polska"]={"status":"REFUSED"}
        old["sources"]["urlhaus-online"]={"status":"REFUSED"}
        alerts=self.alerts(m.compare(now,old))
        self.assertTrue({"SOURCE_UNAVAILABLE","SOURCE_RECOVERED"}<=alerts)

    def test_population_and_clock_rollback(self):
        old=report(6); now=report()
        row=now["sources"]["cert-polska"]
        row["domains"]=500
        row["publication_clock"].update(published_utc="2026-12-20T05:00:00Z",age_seconds=25200)
        alerts=self.alerts(m.compare(now,old))
        self.assertTrue({"POPULATION_DRIFT","INCONSISTENT_BODY_COUNT","CLOCK_ROLLBACK"}<=alerts)

    def test_accounting_refusal(self):
        now=report()
        now["sources"]["cert-polska"]["publication_clock"]["age_seconds"]=1
        self.assertEqual(m.compare(now)["status"],"CURRENT_REFUSED")
        now=report();now["publication_authorized"]=True
        self.assertEqual(m.compare(now)["status"],"CURRENT_REFUSED")
        self.assertEqual(m.compare(report(6),report(12))["status"],"HISTORY_UNAVAILABLE")
        self.assertEqual(m.compare(report(),None,"HISTORY_FETCH_REFUSED")["status"],"HISTORY_UNAVAILABLE")

    def test_stale_history_resets_with_visible_alert(self):
        old=report(6)
        old["checked_utc"]="2026-12-17T06:00:00Z"
        for x in old["sources"].values():
            x["publication_clock"]["published_utc"]=old["checked_utc"]
        r=m.compare(report(),old)
        self.assertEqual(r["status"],"REVIEW_REQUIRED")
        self.assertEqual(r["history_status"],"STALE_BASELINE_RESET")
        self.assertIn("STALE_BASELINE_RESET",self.alerts(r))
        self.assertEqual(m.compare(report(),None,"PREVIOUS_SCHEMA_INCOMPATIBLE")["status"],"BASELINE_ONLY")

    def test_clock_states(self):
        now=report()
        now["sources"]["cert-polska"]["publication_clock"].update(state="UNKNOWN",published_utc=None,age_seconds=None)
        now["sources"]["urlhaus-online"]["publication_clock"].update(state="STALE_DECLARATION",published_utc="2026-12-19T12:00:00Z",age_seconds=86400)
        now["sources"]["phishing-filter"]["publication_clock"].update(state="FUTURE",published_utc="2026-12-20T13:00:00Z",age_seconds=-3600)
        self.assertEqual(self.alerts(m.compare(now)),{"CLOCK_UNKNOWN","CLOCK_STALE_DECLARATION","CLOCK_FUTURE"})

    def test_archive_and_provenance(self):
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w") as z:
            z.writestr("security-sources.json",json.dumps(report(6)))
            z.writestr("security-evolution.json","{}")
        raw=buf.getvalue()
        self.assertEqual(m.archive(raw),report(6))
        branch=m.e.WORKFLOWS["filter-lab-review.yml"]
        run={"id":5,"head_branch":branch,"status":"completed","conclusion":"success","head_repository":{"full_name":m.e.REPO},"event":"push","head_sha":"abc"}
        art={"name":"Filter-Lab-review","expired":False,"id":2,"size_in_bytes":len(raw),"workflow_run":{"id":5,"head_branch":branch,"head_sha":"abc"},"digest":"sha256:"+hashlib.sha256(raw).hexdigest()}
        def fetch(path):
            if "/workflows/" in path:return json.dumps({"workflow_runs":[run]}).encode()
            if "/runs/" in path:return json.dumps({"artifacts":[art]}).encode()
            return raw
        self.assertEqual(m.previous("filter-lab-review.yml",6,fetch),(report(6),"AVAILABLE",5))
        run["conclusion"]="failure"
        self.assertEqual(m.previous("filter-lab-review.yml",6,fetch),(report(6),"AVAILABLE",5))
        art["expired"]=True
        self.assertEqual(m.previous("filter-lab-review.yml",6,fetch),(None,"PREVIOUS_ARTIFACT_MISSING",5))
        art["expired"]=False
        art["digest"]="sha256:"+"0"*64
        with self.assertRaises(ValueError):m.previous("filter-lab-review.yml",6,fetch)

    def test_failed_run_with_missing_artifact_is_visible_and_recoverable(self):
        branch=m.e.WORKFLOWS["filter-lab-review.yml"]
        run={"id":5,"head_branch":branch,"status":"completed","conclusion":"failure","head_repository":{"full_name":m.e.REPO},"event":"push","head_sha":"abc"}
        def fetch(path):
            if "/workflows/" in path:
                self.assertIn("status=completed",path)
                return json.dumps({"workflow_runs":[run]}).encode()
            return b'{"artifacts":[]}'
        result=m.previous("filter-lab-review.yml",6,fetch)
        self.assertEqual(result,(None,"PREVIOUS_ARTIFACT_MISSING",5))
        current=m.compare(report(),*result)
        self.assertEqual(current["status"],"REVIEW_REQUIRED")
        self.assertIn("PREVIOUS_ARTIFACT_MISSING",self.alerts(current))
        self.assertFalse(current["automatic_admission"])

    def test_failed_run_without_observation_is_not_silently_skipped(self):
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w") as z:z.writestr("cycle.json","{}")
        raw=buf.getvalue()
        branch=m.e.WORKFLOWS["filter-lab-review.yml"]
        run={"id":5,"head_branch":branch,"status":"completed","conclusion":"failure","head_repository":{"full_name":m.e.REPO},"event":"push","head_sha":"abc"}
        art={"name":"Filter-Lab-review","expired":False,"id":2,"size_in_bytes":len(raw),"workflow_run":{"id":5,"head_branch":branch,"head_sha":"abc"},"digest":"sha256:"+hashlib.sha256(raw).hexdigest()}
        def fetch(path):
            if "/workflows/" in path:return json.dumps({"workflow_runs":[run]}).encode()
            if "/runs/" in path:return json.dumps({"artifacts":[art]}).encode()
            return raw
        result=m.previous("filter-lab-review.yml",6,fetch)
        self.assertEqual(result,(None,"PREVIOUS_OBSERVATION_MISSING",5))
        self.assertIn("PREVIOUS_OBSERVATION_MISSING",self.alerts(m.compare(report(),*result)))

    def test_research_reconciliation_and_refusals(self):
        old=report(6); now=report()
        cert={"schema":"pepouz-cert-history-screen-v1","status":"RECONCILED",
              "rows":1050,"active_domains":1000,"active_only_in_history":0,
              "active_only_in_text":0,"withdrawn_only_domains":50,
              "withdrawn_only_still_in_text":0,"relisted_domains":0,
              "latest_event_utc":"2026-12-20T05:30:00+00:00",
              "oldest_insertion_utc":"2026-06-20T05:30:00+00:00",
              "insertions_last_24h":8,"withdrawals_last_24h":2,"active_inserted_last_24h":7,
              "history_sha256":"b"*64,"label_freshness_attested":False,
              "independence_attested":False,"admissible":False,"publication_authorized":False}
        old["cert_history"]=dict(cert)
        now["cert_history"]=dict(cert,status="DIFFERENT_SNAPSHOT",active_only_in_history=1,
                                active_only_in_text=1)
        result=m.compare(now,old)
        self.assertIn("RESEARCH_DIFFERENT_SNAPSHOT",self.alerts(result))
        self.assertEqual(result["research"]["cert_history"]["count_delta"],0)
        self.assertFalse(result["label_freshness_attested"])
        now["cert_history"]["active_only_in_text"]=0
        self.assertEqual(m.compare(now,old)["status"],"CURRENT_REFUSED")
        now["cert_history"]={"status":"REFUSED","admissible":False,"publication_authorized":False}
        self.assertIn("RESEARCH_REFUSED",self.alerts(m.compare(now,old)))
        now.pop("cert_history")
        self.assertIn("RESEARCH_MISSING",self.alerts(m.compare(now,old)))
        now["cert_history"]=dict(cert,publication_authorized=True)
        self.assertEqual(m.compare(now)["status"],"CURRENT_REFUSED")

    def test_cert_event_clock_separate_from_publication_clock(self):
        old=report(6); now=report()
        row={"schema":"pepouz-cert-history-screen-v1","status":"RECONCILED",
             "rows":1050,"active_domains":1000,"active_only_in_history":0,
             "active_only_in_text":0,"withdrawn_only_domains":50,
             "withdrawn_only_still_in_text":0,"relisted_domains":0,
             "latest_event_utc":"2026-12-20T05:30:00+00:00",
             "oldest_insertion_utc":"2026-06-20T05:30:00+00:00",
             "insertions_last_24h":8,"withdrawals_last_24h":2,"active_inserted_last_24h":7,
             "history_sha256":"b"*64,"label_freshness_attested":False,
             "independence_attested":False,"admissible":False,"publication_authorized":False}
        old["cert_history"]=dict(row,observed_utc="2026-12-20T06:00:00Z")
        row["observed_utc"]="2026-12-20T12:00:00Z"
        now["cert_history"]=dict(row,latest_event_utc="2026-12-20T11:59:59.500000Z")
        now["sources"]["cert-polska"]["publication_clock"].update(
            state="UNKNOWN",published_utc=None,age_seconds=None)
        result=m.compare(now,old)
        # Still reported as unknown, but no permanent alert: the dated register answers for this source only.
        self.assertEqual(result["sources"]["cert-polska"]["clock_state"],"UNKNOWN")
        self.assertNotIn("CLOCK_UNKNOWN",self.alerts(result))
        silent=dict(now);silent["cert_history"]={"status":"REFUSED","admissible":False,"publication_authorized":False}
        self.assertIn("CLOCK_UNKNOWN",self.alerts(m.compare(silent,old)))
        undated=dict(now,cert_history=dict(now["cert_history"]));del undated["cert_history"]["observed_utc"]
        self.assertIn("CLOCK_UNKNOWN",self.alerts(m.compare(undated,old)))
        observed=result["research"]["cert_history"]
        self.assertEqual(observed["latest_event_age_seconds"],0)
        self.assertEqual(observed["event_clock_state"],"RECENT_EVENT")
        self.assertTrue(observed["event_clock_advanced"])
        self.assertFalse(observed["label_freshness_attested"])
        now["cert_history"]=dict(row,latest_event_utc="2026-12-20T04:30:00Z")
        self.assertIn("EVENT_CLOCK_ROLLBACK", self.alerts(m.compare(now,old)))
        now["cert_history"]=dict(row,latest_event_utc="2026-12-19T12:00:00Z",
            insertions_last_24h=0,withdrawals_last_24h=0,active_inserted_last_24h=0)
        result=m.compare(now,old)
        self.assertIn("NO_RECENT_EVENT", self.alerts(result))
        self.assertEqual(result["research"]["cert_history"]["latest_event_age_seconds"],86400)
        # A newer event arriving during collection is valid with the later
        # producer clock; the outer report timestamp must not reject it.
        now["cert_history"]=dict(row,observed_utc="2026-12-20T12:01:00Z",latest_event_utc="2026-12-20T12:00:30Z")
        self.assertEqual(m.compare(now,old)["research"]["cert_history"]["latest_event_age_seconds"],30)
        del now["cert_history"]["observed_utc"]
        legacy=m.compare(now,old)
        self.assertIsNone(legacy["research"]["cert_history"]["latest_event_age_seconds"])
        self.assertIn("EVENT_OBSERVATION_CLOCK_UNKNOWN",self.alerts(legacy))
        for changes in ({"observed_utc":"2026-12-20T11:59:59Z"},
                        {"observed_utc":"2026-12-20T12:15:01Z"},
                        {"latest_event_utc":"2026-12-20T12:00:01Z"},
                        {"latest_event_utc":"2026-12-20T11:00:00"},
                        {"latest_event_utc":"2026-12-20T12:00:00+01:00"},
                        {"oldest_insertion_utc":"2026-12-20T06:00:00Z"},
                        {"active_inserted_last_24h":9},
                        {"withdrawals_last_24h":51},
                        {"insertions_last_24h":60},
                        {"insertions_last_24h":0,"withdrawals_last_24h":0,"active_inserted_last_24h":0}):
            with self.subTest(changes=changes):
                now["cert_history"]=dict(row,**changes)
                self.assertEqual(m.compare(now,old)["status"],"CURRENT_REFUSED")

    def test_curated_research_accounting_and_drift(self):
        old=report(6);now=report()
        row={"schema":"pepouz-phishdestroy-research-v1","status":"OBSERVED",
             "admissible":False,"publication_authorized":False,"category_attested":False,
             "label_freshness_attested":False,"independence_attested":False,"rights_attested":False,
             "c3_qualified":0,"observed":1000,"not_vetoed":950,"cert_exact_overlap":700,
             "cert_overlap_not_vetoed":650,"cert_overlap_registrable_groups":600,
             "veto":{"allowlist":50,"protected_or_suffix":0,"shared_descendant":0,"unknown_registrable":0}}
        old["phishdestroy_research"]=dict(row)
        now["phishdestroy_research"]=dict(row,cert_overlap_registrable_groups=400)
        result=m.compare(now,old)
        self.assertEqual(result["research"]["phishdestroy_research"]["count_delta"],-200)
        self.assertIn("RESEARCH_POPULATION_DRIFT",self.alerts(result))
        self.assertNotIn("b"*64,json.dumps(result))
        now["phishdestroy_research"]["not_vetoed"]=951
        self.assertEqual(m.compare(now)["status"],"CURRENT_REFUSED")
        now["phishdestroy_research"]=dict(row,c3_qualified=1)
        self.assertEqual(m.compare(now)["status"],"CURRENT_REFUSED")
        old["phishdestroy_research"]={"status":"REFUSED","admissible":False,"publication_authorized":False}
        now["phishdestroy_research"]=dict(row)
        self.assertIn("RESEARCH_RECOVERED",self.alerts(m.compare(now,old)))

    def test_artifact_privacy(self):
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w") as z:z.writestr("private.sqlite","no")
        with self.assertRaises(ValueError):m.archive(buf.getvalue())
        out=m.compare(report())
        self.assertNotIn("a"*64,json.dumps(out))
        self.assertFalse(out["publication_authorized"])


if __name__=="__main__":unittest.main()

