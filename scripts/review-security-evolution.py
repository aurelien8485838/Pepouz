#!/usr/bin/env python3
"""Compare bounded aggregate Security observations without admitting any rule."""
import argparse
import datetime as dt
import hashlib
import importlib.util
import io
import json
import re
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


def cert_event_stamp(value):
    # The producer emits an explicit UTC ISO timestamp, possibly fractional.
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)", value
    ):
        raise ValueError("CERT event UTC")
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def cert_chronology(cert, checked, rows, active):
    oldest = cert_event_stamp(cert["oldest_insertion_utc"])
    latest = cert_event_stamp(cert["latest_event_utc"])
    adds, removals, recent_active = (e.count(cert[k]) for k in (
        "insertions_last_24h", "withdrawals_last_24h", "active_inserted_last_24h"))
    # The source monitor's outer clock precedes network acquisition; the
    # producer evaluates 24h counters using its own later observation clock.
    max_observation = checked + dt.timedelta(minutes=15)
    if not oldest <= latest <= max_observation:
        raise ValueError("CERT event chronology")
    if (adds > rows or removals > rows-active or recent_active > min(active, adds)
        or adds-recent_active > rows-active):
        raise ValueError("CERT recent event accounting")
    if "observed_utc" not in cert:
        # Legacy artifacts did not record the actual history acquisition time.
        # Keep event ordering, but never invent an exact age or freshness.
        return latest, None
    observed = cert_event_stamp(cert["observed_utc"])
    if not checked <= observed <= max_observation or latest > observed:
        raise ValueError("CERT observation clock")
    age = (observed-latest).total_seconds()
    if (age < 86400) != bool(adds or removals):
        raise ValueError("CERT recent event accounting")
    return latest, int(age)


def research_snapshot(report, sources, checked):
    """Validate optional aggregate evidence without treating event time as freshness."""
    result = {}
    cert = report.get("cert_history")
    if cert is not None:
        if cert["admissible"] is not False or cert["publication_authorized"] is not False:
            raise ValueError("CERT research admission")
        status = cert["status"]
        if status == "REFUSED":
            result["cert_history"] = (status, None, None)
        elif status in ("RECONCILED", "DIFFERENT_SNAPSHOT"):
            if cert["schema"] != "pepouz-cert-history-screen-v1" or any(
                cert[k] is not False for k in ("label_freshness_attested", "independence_attested")):
                raise ValueError("CERT history schema")
            rows, active, only_history, only_text, withdrawn, still, relisted = (
                e.count(cert[k]) for k in ("rows", "active_domains", "active_only_in_history",
                  "active_only_in_text", "withdrawn_only_domains", "withdrawn_only_still_in_text", "relisted_domains"))
            if sources["cert-polska"] is None or not 0 < active <= rows <= 500000:
                raise ValueError("CERT history population")
            observed = sources["cert-polska"][1]
            if (only_history > active or only_text > observed or active-only_history != observed-only_text
                or still > min(withdrawn, only_text) or active+withdrawn > rows or relisted > active
                or (status == "RECONCILED") != (only_history == only_text == 0)):
                raise ValueError("CERT history accounting")
            e.digest(cert["history_sha256"])
            result["cert_history"] = (status, withdrawn, cert_chronology(cert, checked, rows, active))
        else:
            raise ValueError("CERT history status")
    destroy = report.get("phishdestroy_research")
    if destroy is not None:
        if destroy["admissible"] is not False or destroy["publication_authorized"] is not False:
            raise ValueError("research admission")
        status = destroy["status"]
        if status == "REFUSED":
            result["phishdestroy_research"] = (status, None)
        elif status == "OBSERVED":
            if destroy["schema"] != "pepouz-phishdestroy-research-v1" or any(
                destroy[k] is not False for k in ("category_attested", "label_freshness_attested",
                "independence_attested", "rights_attested")) or e.count(destroy["c3_qualified"]) != 0:
                raise ValueError("research schema")
            observed, eligible, overlap, screened, groups = (e.count(destroy[k]) for k in (
                "observed","not_vetoed","cert_exact_overlap","cert_overlap_not_vetoed","cert_overlap_registrable_groups"))
            veto = destroy["veto"]
            if set(veto) != {"allowlist","protected_or_suffix","shared_descendant","unknown_registrable"}:
                raise ValueError("research veto roster")
            if (sources["cert-polska"] is None or not 0 < observed <= 200000
                or eligible+sum(e.count(v) for v in veto.values()) != observed
                or not groups <= screened <= min(eligible, overlap)
                or overlap > min(observed, sources["cert-polska"][1])):
                raise ValueError("research accounting")
            result["phishdestroy_research"] = (status, groups)
        else:
            raise ValueError("research status")
    return result


def compare(current, previous=None, history_status="NO_PREVIOUS_SUCCESS", run=None):
    out = {"schema":"pepouz-security-evolution-v1", "status":"BASELINE_ONLY",
           "history_status":history_status, "previous_run":run, "alerts":[], "sources":{},
           "automatic_admission":False, "publication_authorized":False, "signing_performed":False,
           "operational_approval":False, "label_freshness_attested":False}
    try:
        now, sources = snapshot(current)
        research = research_snapshot(current, sources, now)
    except (ValueError, KeyError, TypeError, OverflowError):
        out["status"] = "CURRENT_REFUSED"
        return out
    before = {}
    past_research = {}
    if previous is not None:
        try:
            then, before = snapshot(previous)
            past_research = research_snapshot(previous, before, then)
            if now <= then:
                raise ValueError("history clock rollback")
            if now-then > dt.timedelta(hours=48):
                before = {}
                past_research = {}
                out["history_status"] = "STALE_BASELINE_RESET"
                out["alerts"].append({"source":"history","alert":"STALE_BASELINE_RESET"})
            else:
                out["status"] = "COMPARED"
        except (ValueError, KeyError, TypeError, OverflowError):
            before = {}
            past_research = {}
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
            # CERT Polska publishes no date with its list, by design. Its dated register answers the same
            # question below (NO_RECENT_EVENT, EVENT_CLOCK_ROLLBACK): alerting forever would hide a real alert.
            register = research.get("cert_history") if name == "cert-polska" else None
            dated_elsewhere = state == "UNKNOWN" and register is not None and register[2] is not None and register[2][1] is not None
            if state in ("FUTURE", "STALE_DECLARATION", "INVALID", "UNKNOWN") and not dated_elsewhere:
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
    # These are research observations, never independent labels or approvals.
    out["research"] = {}
    for name in sorted(set(research) | set(past_research)):
        current_item = research.get(name)
        previous_item = past_research.get(name)
        status, n = current_item[:2] if current_item else ("MISSING", None)
        old_n = previous_item[1] if previous_item else None
        out["research"][name] = {"status":status, "count_kind":"withdrawn_only_domains" if name == "cert_history" else "cert_overlap_registrable_groups",
                                    "count_delta":n-old_n if n is not None and old_n is not None else None}
        if name == "cert_history":
            chronology = current_item[2] if current_item else None
            previous_chronology = previous_item[2] if previous_item else None
            entry = out["research"][name]
            entry["latest_event_age_seconds"] = chronology[1] if chronology else None
            age = chronology[1] if chronology else None
            entry["event_clock_state"] = ("UNKNOWN" if chronology is None else
                                           "OBSERVATION_CLOCK_UNKNOWN" if age is None else
                                           "RECENT_EVENT" if age < 86400 else "NO_RECENT_EVENT")
            entry["event_clock_advanced"] = (chronology[0] > previous_chronology[0]
                                               if chronology and previous_chronology else None)
            entry["label_freshness_attested"] = False
            if chronology and age is None:
                out["alerts"].append({"source":name,"alert":"EVENT_OBSERVATION_CLOCK_UNKNOWN"})
            if age is not None and age >= 86400:
                out["alerts"].append({"source":name,"alert":"NO_RECENT_EVENT"})
            if chronology and previous_chronology and chronology[0] < previous_chronology[0]:
                out["alerts"].append({"source":name,"alert":"EVENT_CLOCK_ROLLBACK"})
        if status in ("REFUSED", "MISSING", "DIFFERENT_SNAPSHOT"):
            out["alerts"].append({"source":name,"alert":"RESEARCH_"+status})
        elif previous_item and previous_item[0] in ("REFUSED","DIFFERENT_SNAPSHOT"):
            out["alerts"].append({"source":name,"alert":"RESEARCH_RECOVERED"})
        if n is not None and old_n is not None and e.drift(old_n,n):
            out["alerts"].append({"source":name,"alert":"RESEARCH_POPULATION_DRIFT"})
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
        matching = e.latest_attempt(run,[a for a in arts if a["name"]=="Filter-Lab-review"])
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

