#!/usr/bin/env python3
import copy
import datetime as dt
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import unittest
import zipfile

spec=importlib.util.spec_from_file_location("evolution",Path(__file__).with_name("review-heuristic-evolution.py"))
e=importlib.util.module_from_spec(spec);spec.loader.exec_module(e)
H="a"*64
J="b"*64

def fixture(slot=83223,n=100):
    def group(category):
        return {"observed_pool":n,"priority_candidates":n,"selected":min(n,20),"disposition":{"selected":min(n,20),"deferred_by_review_budget":max(0,n-20)},
                "population":{"members_sha256":H,"evidence_sha256":H,"categories":{category:n},"priorities":{"3":n}}}
    url=group("ads-or-tracker");url["dns_rule_candidates"]=0
    return {"schema":"pepouz-filter-lab-cycle-v1","collected_utc":dt.datetime.fromtimestamp(slot*21600,dt.timezone.utc).isoformat(),
            "publication_authorized":False,"signing_performed":False,"heuristic_discovery":{
            "schema":e.SCHEMA,"status":"REVIEW_ONLY","operational_approval":False,"publication_authorized":False,
            "signing_performed":False,"local_security_admission":False,"redistribution_authorized":False,
            "review_slot_utc_six_hours":slot,"malware_source_review_complete":True,
            "sources":{**{k:H for k in e.SOURCE_KEYS},"active_malware_source":"urlhaus-online",
                       "urlhaus_online":{"status":"REVIEWED","sha256":H,"domains":100,"unsupported_rows":5},
                       "cert_polska_observed_domains":200,"ranking_count":100000},
            "psl_sha256":H,"base_sha256":H,"unresolved_ads_exceptions":2,
            "families":{"advertising":group("ads-or-tracker"),"security":group("phishing-warning")},"url_only_discovery":url}}

def data(x):return json.dumps(x).encode()
def archive(report,extra=None):
    f=io.BytesIO()
    with zipfile.ZipFile(f,"w",zipfile.ZIP_DEFLATED) as z:
        z.writestr("cycle.json",data(report))
        if extra:z.writestr(extra,b"bad")
    return f.getvalue()

class Evolution(unittest.TestCase):
    def test_baseline(self):
        r=e.compare(fixture())
        self.assertEqual(r["status"],"BASELINE_ONLY");self.assertFalse(r["automatic_admission"])
    def test_comparison_ignores_rotation(self):
        a,b=fixture(),fixture(83224)
        b["heuristic_discovery"]["worklist_sha256"]=J
        r=e.compare(b,a)
        self.assertEqual(r["status"],"COMPARED")
        self.assertTrue(all(x["members_unchanged"] for x in r["family_changes"].values()))
    def test_population_drift_and_source_count(self):
        a,b=fixture(),fixture(83224,160)
        h=b["heuristic_discovery"]
        for f in (*h["families"].values(),h["url_only_discovery"]): f["population"]["members_sha256"]=J
        h["sources"]["urlhaus_online"]["domains"]=10
        h["unresolved_ads_exceptions"]=3
        r=e.compare(b,a)
        self.assertEqual(r["status"],"DRIFT_REVIEW_REQUIRED")
        self.assertIn("SOURCE_COUNT_DRIFT_MALWARE",r["alerts"])
        self.assertIn("ADS_EXCEPTION_INCREASE",r["alerts"])
        self.assertIn("POPULATION_DRIFT_SECURITY",r["alerts"])
    def test_evidence_without_members(self):
        b=fixture(83224);b["heuristic_discovery"]["families"]["security"]["population"]["evidence_sha256"]=J
        r=e.compare(b,fixture())
        self.assertTrue(r["family_changes"]["security"]["members_unchanged"])
        self.assertFalse(r["family_changes"]["security"]["evidence_unchanged"])
    def test_stale_same_slot_rejected(self):
        for slot in (83223,83232):
            self.assertEqual(e.compare(fixture(slot),fixture())["status"],"HISTORY_UNAVAILABLE")
    def test_missing_and_incomplete_current(self):
        self.assertEqual(e.compare({})["status"],"CURRENT_REFUSED")
        b=fixture();b["heuristic_discovery"]["malware_source_review_complete"]=False
        self.assertEqual(e.compare(b)["status"],"CURRENT_REFUSED")
    def test_bad_counts_and_approval(self):
        for field,value in (("operational_approval",True),("review_slot_utc_six_hours",0),("unresolved_ads_exceptions",-1)):
            b=fixture();b["heuristic_discovery"][field]=value
            self.assertEqual(e.compare(b)["status"],"CURRENT_REFUSED")
    def test_untrusted_histogram_does_not_leak(self):
        b=fixture();b["heuristic_discovery"]["families"]["security"]["population"]["categories"]={"secret-injected":100}
        r=e.compare(b);self.assertEqual(r["status"],"CURRENT_REFUSED");self.assertNotIn("secret-injected",str(r))
    def test_zip_and_duplicate_json_refused(self):
        self.assertEqual(e.archive_cycle(archive(fixture())),fixture())
        self.assertEqual(e.archive_cycle(archive(fixture(),"security-sources.json")),fixture())
        with self.assertRaises(ValueError):e.archive_cycle(archive(fixture(),"security-sources.json"),checkpoint_only=True)
        with self.assertRaises(ValueError):e.archive_cycle(archive(fixture(),"unexpected.json"))
        with self.assertRaises(ValueError):e.archive_cycle(archive(fixture(),"../bad"))
        with self.assertRaises(ValueError):e.read_json(b'{"x":1,"x":2}')
    def test_previous_bound_artifact(self):
        raw=archive(fixture())
        run={"id":123,"head_branch":"codex/filter-lab-final","head_sha":J,"conclusion":"success","head_repository":{"full_name":e.REPO},"event":"push"}
        art={"id":456,"name":"Filter-Lab-review","expired":False,"size_in_bytes":len(raw),"digest":"sha256:"+hashlib.sha256(raw).hexdigest(),"workflow_run":{"id":123,"head_branch":"codex/filter-lab-final","head_sha":J}}
        def fetch(path):
            if "/workflows/" in path:return data({"workflow_runs":[run]})
            if "/runs/123/artifacts" in path:return data({"artifacts":[art]})
            if path.endswith("/456/zip"):return raw
            self.fail(path)
        self.assertEqual(e.previous("filter-lab-review.yml",999,83224,fetch),(fixture(),"AVAILABLE",123))
        art["workflow_run"]["head_sha"]=H
        with self.assertRaises(ValueError):e.previous("filter-lab-review.yml",999,83224,fetch)
        art["workflow_run"]["head_sha"]=J;art["size_in_bytes"]+=1
        with self.assertRaises(ValueError):e.previous("filter-lab-review.yml",999,83224,fetch)
        art["size_in_bytes"]-=1;art["digest"]="sha256:"+J
        with self.assertRaises(ValueError):e.previous("filter-lab-review.yml",999,83224,fetch)
    def test_rerun_keeps_only_latest_attempt(self):
        """Real case of 22 December 2026: a green second attempt after a first report."""
        raw=archive(fixture())
        run={"id":123,"head_branch":"main","head_sha":J,"conclusion":"success","head_repository":{"full_name":e.REPO},
             "event":"workflow_dispatch","run_attempt":2,"run_started_at":"2026-12-22T17:04:43Z"}
        def art(aid,created):
            return {"id":aid,"name":"Filter-Lab-review","expired":False,"size_in_bytes":len(raw),"created_at":created,
                "digest":"sha256:"+hashlib.sha256(raw).hexdigest(),"workflow_run":{"id":123,"head_branch":"main","head_sha":J}}
        # Artifact numbers do not follow time, so they can never decide.
        arts=[art(900,"2026-12-22T17:04:17Z"),art(800,"2026-12-22T17:10:04Z")]
        def fetch(path):
            if "/workflows/" in path:return data({"workflow_runs":[run]})
            if "/runs/123/artifacts" in path:return data({"artifacts":arts})
            if path.endswith("/800/zip"):return raw
            self.fail(path)
        look=lambda:e.previous("filter-lab-scheduled.yml",999,83224,fetch)
        self.assertEqual(look(),(fixture(),"AVAILABLE",123))
        for change in (dict(run_attempt=1),dict(run_started_at="2026-12-22T17:00:00Z"),dict(run_started_at="2026-12-22T18:00:00Z"),
                       dict(run_started_at="yesterday"),dict(run_started_at=None)):
            kept=dict(run);run.update(change)
            with self.subTest(change=change),self.assertRaises(ValueError):look()
            run.clear();run.update(kept)
        arts[1]["created_at"]=None
        with self.assertRaises(ValueError):look()
    def test_history_unavailable_holds(self):
        r=e.compare(fixture(),None,"HISTORY_FETCH_REFUSED")
        self.assertEqual(r["status"],"HISTORY_UNAVAILABLE")
        self.assertFalse(r["publication_authorized"])

    def test_automatic_checkpoint(self):
        report=fixture()
        h={"schema":"pepouz-private-remote-history-v1","status":"REMOTE_RESEARCH_HISTORY_UPDATED",
           "slot":83223,"encrypted_sha256":H,"operational_approval":False,"publication_authorized":False,"signing_performed":False}
        report["heuristic_discovery"]["remote_history"]=h
        run={"id":123,"head_branch":"main","head_sha":J,"status":"completed","run_attempt":2,"conclusion":"success","head_repository":{"full_name":e.REPO},"event":"schedule"}
        art={"id":456,"name":"Filter-Lab-state-checkpoint-2","expired":False,"workflow_run":{"id":123,"head_branch":"main","head_sha":J}}
        steps=[{"name":"Acquire and independently reconstruct candidate","conclusion":"success"},{"name":"Upload private state checkpoint","conclusion":"success"}]
        artifacts=[art]
        def fetch(path):
            raw=archive(report);art.update(size_in_bytes=len(raw),digest="sha256:"+hashlib.sha256(raw).hexdigest())
            if "/workflows/" in path:return data({"workflow_runs":[run]})
            if "/attempts/2/jobs" in path:return data({"jobs":[{"name":"review","steps":steps}]})
            if "/runs/123/artifacts" in path:return data({"artifacts":artifacts})
            if path.endswith("/456/zip"):return raw
            self.fail(path)
        self.assertEqual(e.checkpoint(999,83224,fetch),{"slot":83223,"sha256":H,"run":123})
        run["conclusion"]="failure" # later monitor failure must not invalidate checkpoint
        self.assertEqual(e.checkpoint(999,83224,fetch)["slot"],83223)
        artifacts.clear()
        with self.assertRaises(ValueError):e.checkpoint(999,83224,fetch)
        artifacts.append(art)
        steps[1]["conclusion"]="failure"
        with self.assertRaises(ValueError):e.checkpoint(999,83224,fetch)
        steps[1]["conclusion"]="success"
        steps[0]["conclusion"]="failure"
        with self.assertRaises(ValueError):e.checkpoint(999,83224,fetch)
        steps[0]["conclusion"]="success"
        art["expired"]=True
        with self.assertRaises(ValueError):e.checkpoint(999,83224,fetch)
        art["expired"]=False
        with self.assertRaises(ValueError):e.checkpoint(999,83248,fetch)
        h.update(status="REMOTE_RESEARCH_HISTORY_RECOVERED",slot=83222)
        self.assertEqual(e.checkpoint(999,83224,fetch)["slot"],83222)
        h["publication_authorized"]=True
        with self.assertRaises(ValueError):e.checkpoint(999,83224,fetch)
        h["publication_authorized"]=False;art["workflow_run"]["head_sha"]=H
        with self.assertRaises(ValueError):e.checkpoint(999,83224,fetch)
        art["workflow_run"]["head_sha"]=J;run["event"]="push"
        with self.assertRaises(ValueError):e.checkpoint(999,83224,fetch)

    def test_checkpoint_survives_more_than_five_failed_runs(self):
        report=fixture()
        report["heuristic_discovery"]["remote_history"]={"schema":"pepouz-private-remote-history-v1",
            "status":"REMOTE_RESEARCH_HISTORY_UPDATED","slot":83223,"encrypted_sha256":H,
            "operational_approval":False,"publication_authorized":False,"signing_performed":False}
        raw=archive(report)
        def run(rid):
            return {"id":rid,"head_branch":"main","head_sha":J,"status":"completed","run_attempt":1,
                    "head_repository":{"full_name":e.REPO},"event":"schedule"}
        art={"id":456,"name":"Filter-Lab-state-checkpoint-1","expired":False,"size_in_bytes":len(raw),
             "digest":"sha256:"+hashlib.sha256(raw).hexdigest(),"workflow_run":{"id":123,"head_branch":"main","head_sha":J}}
        pages=[]
        def fetch(path):
            if "/workflows/" in path:
                page=int(path.rsplit("=",1)[1]);pages.append(page)
                return data({"workflow_runs":[run(i) for i in range(130,125,-1)] if page==1 else [run(125),run(124),run(123)]})
            if "/jobs?" in path:
                success="/runs/123/" in path
                return data({"jobs":[{"name":"review","steps":[{"name":"Acquire and independently reconstruct candidate","conclusion":"success" if success else "failure"},
                    {"name":"Upload private state checkpoint","conclusion":"success" if success else "skipped"}]}]})
            if "/artifacts?" in path:return data({"artifacts":[art] if "/runs/123/" in path else []})
            if path.endswith("/456/zip"):return raw
            self.fail(path)
        self.assertEqual(e.checkpoint(999,83224,fetch),{"slot":83223,"sha256":H,"run":123})
        self.assertEqual(pages,[1,2])
        art["expired"]=True
        with self.assertRaises(ValueError):e.checkpoint(999,83224,fetch)
    def test_scan_is_bounded_and_rejects_duplicate_pages(self):
        def fetch(path):
            page=int(path.rsplit("=",1)[1])
            return data({"workflow_runs":[{"id":page*5+i} for i in range(5)]})
        self.assertEqual(len(list(e.scan_runs("endpoint","workflow","main","completed",fetch))),40)
        with self.assertRaises(ValueError):
            list(e.scan_runs("endpoint","workflow","main","completed",lambda _:data({"workflow_runs":[{"id":i+1} for i in range(5)]})))

if __name__=="__main__":unittest.main(verbosity=2)
