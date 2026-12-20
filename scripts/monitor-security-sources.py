#!/usr/bin/env python3
"""Independent review-only Security availability/qualification probe; no admission."""
import argparse
import datetime
import http.client
import importlib.util
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"filter-lab"))
import security_source_screen as screening
import cert_history
import phishdestroy_research

PSL="16b42002aa6f83a7763c4cdbd399ecf738460377d447e362884495545afd60a3"
CORE=("cert-polska","urlhaus-online")
ALL=(*CORE,"phishing-filter")


def load():
    spec=importlib.util.spec_from_file_location("security_review",Path(__file__).with_name("review-heuristic-candidates.py"))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    return m


def monitor(output, *, psl=None, psl_hash=PSL, fetch=None, at=None, history_fetch=None, destroy_fetch=None):
    output=Path(output)
    if output.exists():
        raise ValueError("report already exists")
    m=load()
    now=at or datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    screening.r.stamp(now)
    if fetch is None:
        from collect import download
        def fetch(source):
            if source=="cert-polska":
                return download(m.CERT,max_bytes=4194304,seconds=60)
            return m.malware_download(source="urlhaus" if source=="urlhaus-online" else "phishing")
    sources={};populations={}
    for source in ALL:
        try:
            raw=fetch(source)
            if type(raw) is not bytes or not 0<len(raw)<=4194304:
                raise ValueError("body bounds")
            if source=="cert-polska":
                evidence,names=m.q.parse_domains(raw,max_domains=m.CERT_LIMIT)
                clock={"state":"UNKNOWN","published_utc":None}
            else:
                names,evidence=(m.urlhaus_online(raw) if source=="urlhaus-online" else m.phishing_filter(raw))
                clock=m.lifecycle.declared_urlhaus_clock(raw)
            populations[source]=names
            sources[source]={"status":"OBSERVED","sha256":evidence["sha256"],
                             "domains":len(names),"bytes":len(raw),
                             **screening.SOURCES[source],
                             "publication_clock":screening.header_freshness(clock,now),
                             "unsupported_rows":evidence.get("unsupported_rows",0),
                             "rights_status":"REVIEW_REQUIRED","lineage_attested":False,
                             "admissible":False}
        except (ValueError,OSError,http.client.HTTPException):
            sources[source]={"status":"REFUSED"}
    result={"schema":"pepouz-security-source-monitor-v2",
            "checked_utc":now,"status":"OBSERVED" if all(x["status"]=="OBSERVED" for x in sources.values()) else "INCOMPLETE",
            "core_sources_observed":all(sources[s]["status"]=="OBSERVED" for s in CORE),
            "sources":sources,"source_freshness_attested":False,
            "license_review_required":True,"operational_approval":False,
            "signing_performed":False,"publication_authorized":False}
    if history_fetch is not None:
        try:
            if "cert-polska" not in populations:raise ValueError("active source unavailable")
            history=history_fetch()
            current=at or screening.r.now_stamp()
            result["cert_history"]=cert_history.compare(history,populations["cert-polska"],current)
        except (ValueError,OSError,http.client.HTTPException,OverflowError):
            result["cert_history"]={"status":"REFUSED","admissible":False,"publication_authorized":False}
    if destroy_fetch is not None:
        try:
            if "cert-polska" not in populations:raise ValueError("CERT source unavailable")
            result["phishdestroy_research"]=phishdestroy_research.compare(destroy_fetch,
                populations["cert-polska"],psl,psl_hash,at or screening.r.now_stamp())
        except (ValueError,OSError,http.client.HTTPException,TypeError,KeyError,OverflowError):
            result["phishdestroy_research"]={"status":"REFUSED","admissible":False,"publication_authorized":False}
    try:
        result["qualification_screen"]=screening.screen(populations,psl,psl_hash,now) if psl is not None else {"status":"PSL_NOT_PROVIDED"}
    except (ValueError,OSError,TypeError):
        result["qualification_screen"]={"status":"REFUSED"}
    with output.open("x",encoding="utf-8") as f:
        json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report",required=True,type=Path)
    p.add_argument("--psl",type=Path,required=True)
    p.add_argument("--allow-network",action="store_true")
    args=p.parse_args()
    if not args.allow_network:
        p.error("explicit network consent required")
    from collect import download
    result=monitor(args.report,psl=args.psl,
                   history_fetch=lambda:download(cert_history.URL,max_bytes=cert_history.MAX_BYTES,seconds=60),
                   destroy_fetch=lambda name:download(phishdestroy_research.BASE+name,
                       max_bytes=phishdestroy_research.META_LIMIT if name=="meta.json" else phishdestroy_research.LIMIT,seconds=30))
    print(result["status"])
    # The additional research-only endpoint cannot veto the established core monitor.
    # Its failure and missing C3 evidence remain visible in the report.
    return 0 if result["core_sources_observed"] and result["qualification_screen"].get("schema") else 1


if __name__=="__main__":
    raise SystemExit(main())
