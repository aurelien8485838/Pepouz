#!/usr/bin/env python3
"""Independent public-sector negative controls; aggregate-only, never admission."""
import csv
import hashlib
import http.client
import io
import re

MAX_RAW=4*1024*1024
MAX_ROWS=50000
SOURCES={
    "us_gov":{
        "url":"https://raw.githubusercontent.com/cisagov/dotgov-data/main/current-full.csv",
        "reference":"https://get.gov/about/data/",
        "license":"CC0-1.0", "suffix":b".gov", "headers":("Domain name",),
        "minimum":10000, "snapshot":"daily_registry"},
    "uk_gov":{
        "url":"https://assets.publishing.service.gov.uk/media/69cbd582024cdf09254f3f7d/List_of_.gov.uk_domain_names_as_of_31_March_2026_1.csv",
        "reference":"https://www.gov.uk/government/publications/list-of-gov-uk-domain-names",
        "license":"OGL-UK-3.0 declared on reference page", "suffix":b".gov.uk",
        "headers":("Domain: Domain Name","Domain Name","Domain name"),
        "minimum":1000, "snapshot":"2026-03-31"},
}
LABEL=re.compile(rb"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
SERVICE_LABEL=re.compile(rb"[a-z0-9_-]{1,63}")


def parse(raw, source, *, minimum=None):
    """Only registered host names; discard all owner/contact fields immediately."""
    cfg=SOURCES[source]
    if type(raw) is not bytes or not 0<len(raw)<=MAX_RAW:
        raise ValueError("registry size")
    minimum=cfg["minimum"] if minimum is None else minimum
    if type(minimum) is not int or not 1<=minimum<=MAX_ROWS:
        raise ValueError("invalid minimum")
    reader=csv.reader(io.StringIO(raw.decode("utf-8-sig"),newline=""),strict=True)
    header=next(reader,[])
    if not 1<=len(header)<=32 or header[0] not in cfg["headers"]:
        raise ValueError("registry schema")
    names=set()
    rows=duplicates=non_host=0
    for row in reader:
        rows+=1
        if rows>MAX_ROWS or len(row)!=len(header):
            raise ValueError("registry framing")
        name=row[0].strip().lower().encode("ascii")
        suffix=cfg["suffix"]
        if not name.endswith(suffix):
            raise ValueError("registry namespace")
        label=name[:-len(suffix)]
        if LABEL.fullmatch(label):
            if name in names:
                duplicates+=1
            names.add(name)
        elif source=="uk_gov" and b"_" in label and SERVICE_LABEL.fullmatch(label):
            # GOV.UK includes service/DNS records with underscores; these are
            # not host names that the signed feed accepts. Never relabel them.
            non_host+=1
        else:
            raise ValueError("registry domain")
    if len(names)<minimum:
        raise ValueError("registry underfilled")
    return names, {"input_rows":rows,"unique_domains":len(names),"duplicates":duplicates,
                   "non_host_records_excluded":non_host,"source_sha256":hashlib.sha256(raw).hexdigest(),
                   "domain_set_sha256":hashlib.sha256(b"\n".join(sorted(names))+b"\n").hexdigest()}


def covered(name, roots):
    labels=name.split(b".")
    return any(b".".join(labels[i:]) in roots for i in range(len(labels)))


def screen(base, additions, roots, remaining, fetch, *, minimum=None):
    """Exact baseline, exact overlay and hypothetical suffix projection separately."""
    results={}
    for source,cfg in SOURCES.items():
        identity={k:cfg[k] for k in ("url","reference","license","snapshot")}
        try:
            names,stats=parse(fetch(cfg["url"],MAX_RAW),source,minimum=minimum)
            base_hits=names & base
            added_hits=names & additions if additions is not None else None
            hypothetical={name for name in names if name in remaining or covered(name,roots)} if roots is not None else None
            results[source]={**identity,**stats,"status":"SCREENED",
                             "baseline_matches":len(base_hits),
                             "selective_exact_addition_matches":None if added_hits is None else len(added_hits),
                             "hypothetical_suffix_matches":None if hypothetical is None else len(hypothetical),
                             "hypothetical_new_matches":None if hypothetical is None else len(hypothetical-base_hits)}
        except (ValueError,OSError,UnicodeError,csv.Error,http.client.HTTPException):
            # No exception text, URLs derived from data, domains or contacts are emitted.
            results[source]={**identity,"status":"UNAVAILABLE","failure_category":"REGISTRY_ACQUISITION_OR_FORMAT_REFUSED"}
    complete=all(r["status"]=="SCREENED" for r in results.values())
    counts=sum(r.get("unique_domains",0) for r in results.values())
    baseline_hits=sum(r.get("baseline_matches",0) for r in results.values())
    overlay_complete=complete and additions is not None
    overlay_hits=sum(r.get("selective_exact_addition_matches") or 0 for r in results.values())
    return {"schema":"pepouz-independent-public-services-v1","sources":results,
            "status":"SCREENED" if complete else "INCOMPLETE","registered_controls":counts,
            "baseline_matches":baseline_hits,"baseline_screen_passed":complete and baseline_hits==0,
            "selective_exact_screen_passed":overlay_complete and baseline_hits==0 and overlay_hits==0,
            "representativeness_attested":False,"global_false_positive_rate_estimated":False,
            "operational_approval":False,"publication_authorized":False,
            "scope":"registered public-sector host names only; not a global benign corpus or proof of active services"}
