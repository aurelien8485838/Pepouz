#!/usr/bin/env python3
"""Compare bounded aggregate Security observations without admitting any rule."""
import argparse
import datetime as dt
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import zipfile

spec = importlib.util.spec_from_file_location("evolution", Path(__file__).with_name("review-heuristic-evolution.py"))
e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e)
SOURCES = ("cert-polska", "urlhaus-online", "phishing-filter")
SCHEMA = "pepouz-security-source-monitor-v2"
PROHIBITED = ("operational_approval", "signing_performed", "publication_authorized", "source_freshness_attested")


def stamp(value):
    return dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)


def snapshot(report):
    if report["schema"] != SCHEMA or any(report[k] is not False for k in PROHIBITED):
        raise ValueError("schema or approval")
    checked = stamp(report["checked_utc"])
    sources = report["sources"]
    if set(sources) != set(SOURCES):
        raise ValueError("source roster")
    result = {}
    for name in SOURCES:
        x = sources[name]
        if x["status"] == "REFUSED":
            result[name] = None
            continue
        if x["status"] != "OBSERVED" or x["admissible"] is not False or x["lineage_attested"] is not False:
            raise ValueError("source admission")
        n = e.count(x["domains"])
        if not 0 < n <= 200000:
            raise ValueError("source population")
        clock = x["publication_clock"]
        if clock["label_freshness_attested"] is not False:
            raise ValueError("label freshness")
        state = clock["state"]
        published = None
        if state in ("RECENT_DECLARATION", "STALE_DECLARATION", "FUTURE"):
            published = stamp(clock["published_utc"])
            age = int((checked - published).total_seconds())
            expected = "FUTURE" if age < 0 else "STALE_DECLARATION" if age >= 86400 else "RECENT_DECLARATION"
            if state != expected or type(clock["age_seconds"]) is not int or clock["age_seconds"] != age:
                raise ValueError("clock inconsistent")
        elif state not in ("UNKNOWN", "INVALID") or clock["published_utc"] is not None or clock["age_seconds"] is not None:
            raise ValueError("invalid clock")
        result[name] = (e.digest(x["sha256"]), n, state, published)
    return checked, result


def compare(current, previous=None, history_status="NO_PREVIOUS_SUCCESS", run=None):
    out = {"schema":"pepouz-security-evolution-v1", "status":"BASELINE_ONLY",
           "history_status":history_status, "previous_run":run, "alerts":[], "sources":{},
           "automatic_admission":False, "publication_authorized":False, "signing_performed":False,
           "operational_approval":False, "label_freshness_attested":False}
    try:
        now, sources = snapshot(current)
    except (ValueError, KeyError, TypeError, OverflowError):
        out["status"] = "CURRENT_REFUSED"
        return out
    before = {}
    if previous is not None:
        try:
            then, before = snapshot(previous)
            if now <= then:
                raise ValueError("history clock rollback")
            if now-then > dt.timedelta(hours=48):
                before = {}
                out["history_status"] = "STALE_BASELINE_RESET"
                out["alerts"].append({"source":"history","alert":"STALE_BASELINE_RESET"})
            else:
                out["status"] = "COMPARED"
        except (ValueError, KeyError, TypeError, OverflowError):
            before = {}
            out["status"] = "HISTORY_UNAVAILABLE"
            out["history_status"] = "PREVIOUS_REFUSED_OR_STALE"
    elif history_status in ("PREVIOUS_ARTIFACT_MISSING","PREVIOUS_OBSERVATION_MISSING"):
        # A visible gap is not continuity evidence. A valid current observation
        # can become the next reference without permanently bricking monitoring.
        out["alerts"].append({"source":"history","alert":history_status})
    elif history_status not in ("NO_PREVIOUS_SUCCESS","PREVIOUS_SCHEMA_INCOMPATIBLE"):
        out["status"] = "HISTORY_UNAVAILABLE"
    for name, obs in sources.items():
        alerts = []
        old = before.get(name)
        entry = {"observed":obs is not None, "count_delta":None, "body_changed":None, "clock_state":None}
        if obs is None:
            alerts.append("SOURCE_UNAVAILABLE")
        else:
            digest, count, state, published = obs
            entry["clock_state"] = state
            if state in ("FUTURE", "STALE_DECLARATION", "INVALID", "UNKNOWN"):
                alerts.append("CLOCK_"+state)
            if name in before and old is None:
                alerts.append("SOURCE_RECOVERED")
            if old:
                old_digest, old_count, _, old_published = old
                entry["count_delta"] = count-old_count
                entry["body_changed"] = digest != old_digest
                if e.drift(old_count,count):
                    alerts.append("POPULATION_DRIFT")
                if digest == old_digest and count != old_count:
                    alerts.append("INCONSISTENT_BODY_COUNT")
                if published and old_published:
                    if published < old_published:
                        alerts.append("CLOCK_ROLLBACK")
                    elif published == old_published and digest != old_digest:
                        alerts.append("BODY_CHANGED_WITHOUT_CLOCK_ADVANCE")
                    elif published > old_published and digest == old_digest:
                        alerts.append("CLOCK_ADVANCED_WITHOUT_BODY_CHANGE")
        out["sources"][name] = entry
        out["alerts"].extend({"source":name,"alert":a} for a in alerts)
    if out["alerts"] and out["status"] in ("COMPARED","BASELINE_ONLY"):
        out["status"] = "REVIEW_REQUIRED"
    return out


def archive(raw):
    if not 0 < len(raw) <= e.MAX_ZIP:
        raise ValueError("archive size")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names = z.namelist()
        if len(set(names)) != len(names) or not set(names) <= {"cycle.json","official-monitor.json","evolution.json","security-sources.json","security-evolution.json"}:
            raise ValueError("archive members")
        if any(x.file_size > e.MAX_JSON for x in z.infolist()):
            raise ValueError("archive expansion")
        return e.read_json(z.read("security-sources.json")) if "security-sources.json" in names else None


def previous(workflow, current_run, fetch=e.api):
    if workflow not in e.WORKFLOWS or type(current_run) is not int or current_run <= 0:
        raise ValueError("workflow")
    branch = e.WORKFLOWS[workflow]
    endpoint = f"repos/{e.REPO}/actions"
    # A refused feed often makes the whole workflow fail. Its independently
    # archived observation is still evidence of an outage, not of admission.
    for run in e.scan_runs(endpoint,workflow,branch,"completed",fetch):
        rid = run["id"]
        if rid == current_run or run["head_branch"] != branch or run["status"] != "completed" or run["head_repository"]["full_name"] != e.REPO:
            continue
        if run["conclusion"] not in ("success","failure","cancelled","timed_out"):
            continue
        if run["event"] not in ("push","schedule","workflow_dispatch"):
            continue
        arts = e.read_json(fetch(f"{endpoint}/runs/{rid}/artifacts?name=Filter-Lab-review&per_page=5"))["artifacts"]
        if not isinstance(arts,list) or len(arts)>5:
            raise ValueError("artifacts")
        matching = [a for a in arts if a["name"]=="Filter-Lab-review"]
        if len(matching)>1:
            raise ValueError("latest artifact ambiguous")
        if not matching or matching[0]["expired"] is True:
            return None,"PREVIOUS_ARTIFACT_MISSING",rid
        if matching[0]["expired"] is not False:
            raise ValueError("invalid expiration flag")
        a=matching[0]
        aid=a["id"]
        link=a["workflow_run"]
        if type(aid) is not int or aid<=0 or type(a["size_in_bytes"]) is not int or not 0<a["size_in_bytes"]<=e.MAX_ZIP:
            raise ValueError("artifact metadata")
        if link["id"]!=rid or link["head_branch"]!=branch or link["head_sha"]!=run["head_sha"]:
            raise ValueError("artifact provenance")
        expected=a.get("digest","")
        if not isinstance(expected,str) or not expected.startswith("sha256:"):
            raise ValueError("artifact digest")
        e.digest(expected[7:])
        raw=fetch(f"{endpoint}/artifacts/{aid}/zip")
        if len(raw)!=a["size_in_bytes"] or hashlib.sha256(raw).hexdigest()!=expected[7:]:
            raise ValueError("artifact hash")
        report=archive(raw)
        if report is None:
            return None,("PREVIOUS_SCHEMA_INCOMPATIBLE" if run["conclusion"]=="success" else "PREVIOUS_OBSERVATION_MISSING"),rid
        return report,"AVAILABLE",rid
    return None,"NO_PREVIOUS_SUCCESS",None


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--current",type=Path,required=True)
    p.add_argument("--report",type=Path,required=True)
    p.add_argument("--workflow",choices=tuple(e.WORKFLOWS),required=True)
    p.add_argument("--run-id",type=int,required=True)
    a=p.parse_args()
    prior=None; rid=None; status="NO_PREVIOUS_SUCCESS"
    try:
        with a.current.open("rb") as f:
            current=e.read_json(f.read(e.MAX_JSON+1))
        try:
            prior,status,rid=previous(a.workflow,a.run_id)
        except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError,zipfile.BadZipFile):
            status="HISTORY_FETCH_REFUSED"
        result=compare(current,prior,status,rid)
    except (ValueError,KeyError,TypeError,OSError):
        result=compare({})
    with a.report.open("x",encoding="utf-8") as f:
        json.dump(result,f,indent=2,sort_keys=True);f.write("\n")
    print("Security evolution:",result["status"],"alerts:",len(result["alerts"]))
    return 1 if result["status"] in ("CURRENT_REFUSED","HISTORY_UNAVAILABLE") else 0


if __name__=="__main__":
    raise SystemExit(main())
