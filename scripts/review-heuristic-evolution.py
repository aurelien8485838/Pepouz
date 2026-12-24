#!/usr/bin/env python3
"""Compare aggregate research snapshots; never promote, sign or publish candidates."""
import argparse
import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import zipfile

# The owner's repository, also while GitHub is renaming it.
_NAME = os.environ.get("GITHUB_REPOSITORY", "")
REPO = _NAME if re.fullmatch(r"aurelien8485838/Pepouz[a-z]?", _NAME) else "aurelien8485838/Pepouz"
WORKFLOWS = {"filter-lab-review.yml":"codex/filter-lab-final",
             "filter-lab-scheduled.yml":"main"}
MAX_JSON = 128*1024
MAX_ZIP = 256*1024
SCHEMA = "pepouz-discovery-heuristics-v3"
FAMILIES = ("advertising","security","url-observation")
HEX = re.compile(r"[0-9a-f]{64}")
SOURCE_KEYS = ("adguard_dns_sha256","adguard_mobile_sha256","cert_polska_sha256","ranking_sha256")
MAX_COUNT = 800_000


def count(x):
    if type(x) is not int or not 0 <= x <= MAX_COUNT:
        raise ValueError("count")
    return x


def digest(x):
    if not isinstance(x,str) or not HEX.fullmatch(x):
        raise ValueError("digest")
    return x


def histogram(x, n, allowed):
    if not isinstance(x,dict) or not set(x)<=allowed:
        raise ValueError("histogram")
    if sum(count(v) for v in x.values()) != n:
        raise ValueError("histogram total")
    return dict(x)


def snapshot(r):
    h=r["heuristic_discovery"]
    if r.get("schema")!="pepouz-filter-lab-cycle-v1" or h["schema"]!=SCHEMA or h["status"]!="REVIEW_ONLY":
        raise ValueError("schema")
    if r["publication_authorized"] is not False or r["signing_performed"] is not False or any(
        h[k] is not False for k in ("operational_approval","publication_authorized","signing_performed","local_security_admission","redistribution_authorized")):
        raise ValueError("approval")
    collected=dt.datetime.fromisoformat(r["collected_utc"])
    if collected.tzinfo is None or collected.utcoffset()!=dt.timedelta(0):
        raise ValueError("timestamp")
    slot=int(collected.timestamp())//21600
    if type(h["review_slot_utc_six_hours"]) is not int or slot!=h["review_slot_utc_six_hours"]:
        raise ValueError("slot")
    sources=h["sources"]
    hashes={k:digest(sources[k]) for k in SOURCE_KEYS}
    if sources["active_malware_source"]!="urlhaus-online" or h["malware_source_review_complete"] is not True:
        raise ValueError("incomplete malware")
    malware=sources["urlhaus_online"]
    if malware["status"]!="REVIEWED": raise ValueError("malware status")
    hashes["urlhaus_sha256"]=digest(malware["sha256"])
    source_counts={"cert":count(sources["cert_polska_observed_domains"]),"malware":count(malware["domains"]),
                   "malware_unsupported":count(malware["unsupported_rows"]),"ranking":count(sources["ranking_count"])}
    if not all(source_counts[k]>0 for k in ("cert","malware","ranking")):
        raise ValueError("empty source")
    groups={}
    for family in FAMILIES:
        f=h["url_only_discovery"] if family=="url-observation" else h["families"][family]
        observed=count(f["observed_pool"])
        selected=count(f["selected"])
        n=(selected+count(f["disposition"]["deferred_by_review_budget"])) if family=="url-observation" else count(f["priority_candidates"])
        if not 0<=selected<=n<=observed or sum(count(v) for v in f["disposition"].values())!=observed:
            raise ValueError("population accounting")
        if family=="url-observation" and f["dns_rule_candidates"]!=0: raise ValueError("scope")
        pop=f["population"]
        groups[family]={"observed":observed,"priority_candidates":n,"selected":selected,
             "members_sha256":digest(pop["members_sha256"]),"evidence_sha256":digest(pop["evidence_sha256"]),
             "categories":histogram(pop["categories"],n,{"ads-or-tracker","phishing-warning","malware-list","phishing-warning-and-malware-list"}),
             "priorities":histogram(pop["priorities"],n,{str(x) for x in range(1,10)})}
    return {"slot":slot,"psl_sha256":digest(h["psl_sha256"]),"base_sha256":digest(h["base_sha256"]),
            "sources":hashes,"source_counts":source_counts,"families":groups,
            "unresolved_ads_exceptions":count(h["unresolved_ads_exceptions"])}


def drift(old,new):
    # A review alarm, not an empirically calibrated detection threshold.
    return abs(new-old)>=50 and abs(new-old)*5>=max(old,1)


def compare(current, previous=None, previous_status="NO_PREVIOUS_SUCCESS", previous_run=None):
    out={"schema":"pepouz-heuristic-evolution-v1","status":"BASELINE_ONLY",
         "previous_status":previous_status,"previous_run":previous_run,"alerts":[],
         "source_changes":{},"family_changes":{},"operational_approval":False,
         "publication_authorized":False,"signing_performed":False,
         "candidate_level_history":False,"false_positive_rate_established":False,
         "automatic_admission":False,"qualification":"HOLD_FOR_INDEPENDENT_QUALITY_AND_RIGHTS"}
    try:
        now=snapshot(current)
    except (ValueError,TypeError,KeyError,OverflowError):
        out["status"]="CURRENT_REFUSED";return out
    out["current_slot"]=now["slot"]
    out["current_counts"]={k:v["priority_candidates"] for k,v in now["families"].items()}
    out["unresolved_ads_exceptions"]=now["unresolved_ads_exceptions"]
    if previous is None:
        if previous_status not in ("NO_PREVIOUS_SUCCESS","PREVIOUS_SCHEMA_INCOMPATIBLE"):
            out["status"]="HISTORY_UNAVAILABLE"
        return out
    try:
        before=snapshot(previous)
    except (ValueError,TypeError,KeyError,OverflowError):
        out["status"]="HISTORY_UNAVAILABLE";out["previous_status"]="PREVIOUS_REFUSED";return out
    if before["slot"]>=now["slot"] or now["slot"]-before["slot"]>8:
        out["status"]="HISTORY_UNAVAILABLE";out["previous_status"]="SAME_SLOT_OR_STALE";return out
    out["previous_slot"]=before["slot"]
    out["status"]="COMPARED"
    if before["psl_sha256"]!=now["psl_sha256"]:
        out["alerts"].append("PSL_CHANGED")
    if before["base_sha256"]!=now["base_sha256"]:
        out["alerts"].append("BASE_CHANGED")
    out["source_changes"]={k: now["sources"][k]!=before["sources"][k] for k in SOURCE_KEYS+("urlhaus_sha256",)}
    out["source_count_delta"]={k:now["source_counts"][k]-before["source_counts"][k] for k in now["source_counts"]}
    for k in now["source_counts"]:
        if drift(before["source_counts"][k],now["source_counts"][k]):
            out["alerts"].append("SOURCE_COUNT_DRIFT_"+k.upper())
    if now["unresolved_ads_exceptions"]>before["unresolved_ads_exceptions"]:
        out["alerts"].append("ADS_EXCEPTION_INCREASE")
    for f in FAMILIES:
        a,b=before["families"][f],now["families"][f]
        same=a["members_sha256"]==b["members_sha256"]
        if same and a["priority_candidates"]!=b["priority_candidates"]:
            out["status"]="HISTORY_UNAVAILABLE";out["previous_status"]="POPULATION_INCONSISTENT";return out
        out["family_changes"][f]={"members_unchanged":same,"evidence_unchanged":a["evidence_sha256"]==b["evidence_sha256"],
            "observed_delta":b["observed"]-a["observed"],"priority_candidate_delta":b["priority_candidates"]-a["priority_candidates"],
            "category_delta":{k:b["categories"].get(k,0)-a["categories"].get(k,0) for k in sorted(a["categories"].keys()|b["categories"].keys())}}
        if drift(a["observed"],b["observed"]) or drift(a["priority_candidates"],b["priority_candidates"]):
            out["alerts"].append("POPULATION_DRIFT_"+f.upper().replace("-","_"))
    if out["alerts"]:out["status"]="DRIFT_REVIEW_REQUIRED"
    return out


def read_json(raw):
    if not 0<len(raw)<=MAX_JSON:raise ValueError("json bounds")
    def unique(pairs):
        result={}
        for k,v in pairs:
            if k in result:raise ValueError("duplicate key")
            result[k]=v
        return result
    return json.loads(raw,object_pairs_hook=unique)


def archive_cycle(raw, *, checkpoint_only=False):
    if not 0<len(raw)<=MAX_ZIP:raise ValueError("archive size")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names=z.namelist()
        if len(set(names))!=len(names) or not set(names)<={"cycle.json","official-monitor.json","evolution.json","security-sources.json","security-evolution.json"} or "cycle.json" not in names:
            raise ValueError("archive members")
        if checkpoint_only and names!=["cycle.json"]:raise ValueError("checkpoint members")
        if any(x.file_size>MAX_JSON for x in z.infolist()):raise ValueError("archive expansion")
        return read_json(z.read("cycle.json"))


def api(path):
    # Fixed read-only REST endpoints, only GitHub's short-lived read token.
    p=subprocess.run(["gh","api","--method","GET",path],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=25,check=True)
    if len(p.stdout)>MAX_ZIP:raise ValueError("api bounds")
    return p.stdout


def scan_runs(endpoint,workflow,branch,status,fetch):
    """Bounded newest-first search, without silently skipping a lost checkpoint.
    Small pages stay inside API JSON limits. Up to 40 recent runs cover normal
    six-hour scheduling across the six-day valid checkpoint window.
    """
    seen=set()
    for page in range(1,9):
        query=f"{endpoint}/workflows/{workflow}/runs?branch={branch}&status={status}&per_page=5&page={page}"
        runs=read_json(fetch(query))["workflow_runs"]
        if not isinstance(runs,list) or len(runs)>5:raise ValueError("run page bounds")
        for run in runs:
            rid=run["id"]
            if type(rid) is not int or rid<=0 or rid in seen:raise ValueError("invalid or duplicate run")
            seen.add(rid)
            yield run
        if len(runs)<5:return

def instant(value):
    if not isinstance(value,str) or len(value)!=20:raise ValueError("instant")
    return dt.datetime.strptime(value,"%Y-%m-%dT%H:%M:%SZ")


def latest_attempt(run,matching):
    """A manual re-run keeps the reports of the earlier attempts under the same name.
    Only a report created since the latest attempt began belongs to the run's
    final conclusion. Anything still ambiguous stays refused by the caller."""
    if len(matching)<2:return matching
    if type(run.get("run_attempt")) is not int or run["run_attempt"]<2:return matching
    start=instant(run.get("run_started_at"))
    return [a for a in matching if instant(a.get("created_at"))>=start]


def previous(workflow,current_run,slot,fetch=api):
    if workflow not in WORKFLOWS or type(current_run) is not int or current_run<=0:raise ValueError("workflow")
    branch=WORKFLOWS[workflow]
    endpoint=f"repos/{REPO}/actions"
    incompatible=False
    for run in scan_runs(endpoint,workflow,branch,"success",fetch):
        rid=run["id"]
        if type(rid) is not int or rid<=0 or rid==current_run:continue
        if run["head_branch"]!=branch or run["conclusion"]!="success" or run["head_repository"]["full_name"]!=REPO:continue
        if run["event"] not in ("push","schedule","workflow_dispatch"):continue
        arts=read_json(fetch(f"{endpoint}/runs/{rid}/artifacts?name=Filter-Lab-review&per_page=5"))["artifacts"]
        if not isinstance(arts,list) or len(arts)>5:raise ValueError("artifacts")
        matching=[a for a in arts if a["name"]=="Filter-Lab-review" and a["expired"] is False]
        if not matching:continue
        matching=latest_attempt(run,matching)
        if len(matching)!=1:raise ValueError("artifact ambiguous")
        a=matching[0]; aid=a["id"]
        if type(aid) is not int or aid<=0 or type(a["size_in_bytes"]) is not int or not 0<a["size_in_bytes"]<=MAX_ZIP:
            raise ValueError("artifact metadata")
        link=a["workflow_run"]
        if link["id"]!=rid or link["head_branch"]!=branch or link["head_sha"]!=run["head_sha"]:raise ValueError("artifact provenance")
        expected=a.get("digest","")
        if not isinstance(expected,str) or not expected.startswith("sha256:"):raise ValueError("artifact digest")
        digest(expected[7:])
        raw=fetch(f"{endpoint}/artifacts/{aid}/zip")
        if len(raw)!=a["size_in_bytes"] or hashlib.sha256(raw).hexdigest()!=expected[7:]:raise ValueError("artifact hash")
        report=archive_cycle(raw)
        if report.get("heuristic_discovery",{}).get("schema")!=SCHEMA:
            incompatible=True;continue
        old=snapshot(report)
        if old["slot"]>=slot:continue
        return report,"AVAILABLE",rid
    return None,"PREVIOUS_SCHEMA_INCOMPATIBLE" if incompatible else "NO_PREVIOUS_SUCCESS",None


def checkpoint(current_run, current_slot, fetch=api):
    """Independent completed acquisition checkpoint anchors exact encrypted state.
    An unrelated later monitor failure cannot invalidate a successful checkpoint.
    No fallback to a guessed slot or an older artifact if the latest is unavailable.
    A recovered interrupted write may have a slot older than its report.
    """
    if type(current_run) is not int or current_run<=0 or type(current_slot) is not int or current_slot<=0:
        raise ValueError("checkpoint inputs")
    endpoint=f"repos/{REPO}/actions"
    for run in scan_runs(endpoint,"filter-lab-scheduled.yml","main","completed",fetch):
        rid=run["id"]
        if type(rid) is not int or rid<=0 or rid==current_run:continue
        if run["head_branch"]!="main" or run["status"]!="completed" or run["head_repository"]["full_name"]!=REPO or run["event"] not in ("schedule","workflow_dispatch"):continue
        attempt=run["run_attempt"]
        if type(attempt) is not int or attempt<=0:raise ValueError("checkpoint attempt")
        jobs=read_json(fetch(f"{endpoint}/runs/{rid}/attempts/{attempt}/jobs?per_page=5"))["jobs"]
        if not isinstance(jobs,list) or len(jobs)>5:raise ValueError("checkpoint jobs")
        review=[j for j in jobs if j["name"]=="review"]
        if len(review)!=1:raise ValueError("checkpoint review job")
        steps=review[0]["steps"]
        if not isinstance(steps,list) or len(steps)>50:raise ValueError("checkpoint steps")
        def succeeded(name):
            chosen=[s for s in steps if s["name"]==name]
            if len(chosen)>1:raise ValueError("checkpoint step ambiguous")
            return bool(chosen and chosen[0]["conclusion"]=="success")
        acquired=succeeded("Acquire and independently reconstruct candidate")
        uploaded=succeeded("Upload private state checkpoint")
        name=f"Filter-Lab-state-checkpoint-{attempt}"
        arts=read_json(fetch(f"{endpoint}/runs/{rid}/artifacts?name={name}&per_page=5"))["artifacts"]
        if not isinstance(arts,list) or len(arts)>5:raise ValueError("checkpoint artifacts")
        matching=[a for a in arts if a["name"]==name]
        if not uploaded:
            if matching:raise ValueError("unconfirmed checkpoint artifact")
            continue
        if not acquired or len(matching)!=1 or matching[0]["expired"] is not False:
            raise ValueError("latest checkpoint artifact missing or ambiguous")
        a=matching[0]; aid=a["id"]
        if type(aid) is not int or aid<=0 or type(a["size_in_bytes"]) is not int or not 0<a["size_in_bytes"]<=MAX_ZIP:raise ValueError("checkpoint metadata")
        link=a["workflow_run"]
        if link["id"]!=rid or link["head_branch"]!="main" or link["head_sha"]!=run["head_sha"]:raise ValueError("checkpoint provenance")
        expected=a.get("digest","")
        if not isinstance(expected,str) or not expected.startswith("sha256:"):raise ValueError("checkpoint digest")
        digest(expected[7:])
        raw=fetch(f"{endpoint}/artifacts/{aid}/zip")
        if len(raw)!=a["size_in_bytes"] or hashlib.sha256(raw).hexdigest()!=expected[7:]:raise ValueError("checkpoint hash")
        report=archive_cycle(raw,checkpoint_only=True); observed=snapshot(report)["slot"]
        h=report["heuristic_discovery"]["remote_history"]
        if h["schema"]!="pepouz-private-remote-history-v1" or h["status"] not in ("REMOTE_RESEARCH_HISTORY_UPDATED","REMOTE_RESEARCH_HISTORY_ALREADY_UPDATED","REMOTE_RESEARCH_HISTORY_RECOVERED"):
            raise ValueError("checkpoint status")
        if any(h[k] is not False for k in ("operational_approval","publication_authorized","signing_performed")):raise ValueError("checkpoint approval")
        slot=h["slot"]
        if type(slot) is not int or not 0<slot<=observed<=current_slot or current_slot-slot>24:raise ValueError("checkpoint stale or future")
        if h["status"]!="REMOTE_RESEARCH_HISTORY_RECOVERED" and slot!=observed:raise ValueError("checkpoint slot")
        return {"slot":slot,"sha256":digest(h["encrypted_sha256"]),"run":rid}
    raise ValueError("no prior checkpoint")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--current",type=Path,required=True)
    p.add_argument("--report",type=Path,required=True)
    p.add_argument("--workflow",choices=tuple(WORKFLOWS))
    p.add_argument("--previous",type=Path)
    p.add_argument("--run-id",type=int)
    a=p.parse_args()
    prior=None;status="NO_PREVIOUS_SUCCESS";rid=None
    try:
        with a.current.open("rb") as f: current=read_json(f.read(MAX_JSON+1))
        if a.previous and a.workflow:raise ValueError("exclusive history")
        if a.previous:
            with a.previous.open("rb") as f:prior=read_json(f.read(MAX_JSON+1))
            status="LOCAL_COMPARISON"
        elif a.workflow:
            try:prior,status,rid=previous(a.workflow,a.run_id,snapshot(current)["slot"])
            except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError,zipfile.BadZipFile):
                status="HISTORY_FETCH_REFUSED"
        result=compare(current,prior,status,rid)
    except (ValueError,KeyError,TypeError,OSError):
        result=compare({},"", "CURRENT_REFUSED")
    with a.report.open("x",encoding="utf-8") as f:json.dump(result,f,indent=2,sort_keys=True);f.write("\n")
    print("Evolution:",result["status"],"alerts:",len(result["alerts"]))
    return 0 if result["status"] in ("BASELINE_ONLY","COMPARED","DRIFT_REVIEW_REQUIRED") else 1

if __name__=="__main__":raise SystemExit(main())
