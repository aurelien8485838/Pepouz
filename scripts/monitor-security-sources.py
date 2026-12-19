#!/usr/bin/env python3
"""Independent review-only Security availability probe; never admit or publish."""
import argparse
import datetime
import http.client
import importlib.util
import json
from pathlib import Path

def load():
    spec=importlib.util.spec_from_file_location("security_review",Path(__file__).with_name("review-heuristic-candidates.py"))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    return m

def monitor(output, *, fetch=None):
    output=Path(output)
    if output.exists():
        raise ValueError("report already exists")
    m=load()
    if fetch is None:
        from collect import download
        fetch=lambda source: download(m.CERT,max_bytes=4194304,seconds=60) if source=="cert-polska" else m.malware_download(source="urlhaus")
    sources={}
    for source in ("cert-polska","urlhaus-online"):
        try:
            raw=fetch(source)
            if type(raw) is not bytes or not 0<len(raw)<=4194304:
                raise ValueError("body bounds")
            if source=="cert-polska":
                evidence,names=m.q.parse_domains(raw,max_domains=m.CERT_LIMIT)
            else:
                names,evidence=m.urlhaus_online(raw)
            sources[source]={"status":"OBSERVED","sha256":evidence["sha256"],
                             "domains":len(names),"bytes":len(raw)}
        except (ValueError,OSError,http.client.HTTPException):
            sources[source]={"status":"REFUSED"}
    result={"schema":"pepouz-security-source-monitor-v1",
            "checked_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "status":"OBSERVED" if all(x["status"]=="OBSERVED" for x in sources.values()) else "INCOMPLETE",
            "sources":sources,"source_freshness_attested":False,
            "license_review_required":True,"operational_approval":False,
            "signing_performed":False,"publication_authorized":False}
    with output.open("x",encoding="utf-8") as f:
        json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report",required=True,type=Path)
    p.add_argument("--allow-network",action="store_true")
    args=p.parse_args()
    if not args.allow_network:
        p.error("explicit network consent required")
    result=monitor(args.report)
    print(result["status"])
    return 0 if result["status"]=="OBSERVED" else 1

if __name__=="__main__":
    raise SystemExit(main())
