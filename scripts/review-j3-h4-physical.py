#!/usr/bin/env python3
"""Review the exact CI616/CI639 fixed H4 physical report, offline; never admit production."""
import argparse
import hashlib
import json
import re
from pathlib import Path
from statistics import median

APK = "fda066163f1112937f846a8adf3c7c8e100d1a5e658ddb49452d9f209410bda0"
PROBE = "a7520dd31910311483731feab1a220ded5ee124af51f87490aab5f61077e35d0"
MODES = ("h4-protected", "h4-standard", "h4-protected")
EXPECTED = {(s,t,n) for s in ("10.231.0.2","fd42:4250::2")
            for t in ("UDP","TCP") for n in ("example.com","malware.testcategory.com")}

def unique(pairs):
    result = {}
    for key,value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result

def require(condition):
    if not condition:
        raise ValueError("incomplete or inconsistent physical differential")

def review(raw):
    require(len(raw) <= 65536)
    p = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(p,dict) and p.get("schema") == "pepouz-h4-physical-v1"
            and p.get("status") == "FIXED_H4_TUN_DIFFERENTIAL_PASS"
            and p.get("apk_sha256") == APK and p.get("probe_sha256") == PROBE
            and p.get("operational_approval") is False
            and p.get("network_independence_independently_verified") is False
            and p.get("unverified") == ["backup failover on physical network","general efficacy","endurance","battery"])
    networks=p.get("networks")
    require(isinstance(networks,list) and len(networks)==2)
    nonces=set()
    results=[]
    all_times=[]
    for network,label in zip(networks,("wifi","mobile")):
        require(isinstance(network,dict) and network.get("operator_declared_network")==label)
        modes=network.get("modes")
        require(isinstance(modes,list) and len(modes)==3)
        for mode,expected in zip(modes,MODES):
            require(isinstance(mode,dict) and mode.get("mode")==expected and mode.get("status")=="PASS")
            nonce=mode.get("nonce")
            require(isinstance(nonce,str) and re.fullmatch("[a-f0-9]{32}",nonce) and nonce not in nonces)
            nonces.add(nonce)
            rows=mode.get("records")
            require(isinstance(rows,list) and len(rows)==len(EXPECTED))
            seen=set()
            times=[]
            for row in rows:
                require(isinstance(row,dict) and set(row)=={"server","transport","name","latency_us"})
                key=tuple(row[k] for k in ("server","transport","name"))
                require(all(isinstance(x,str) for x in key) and key in EXPECTED and key not in seen)
                seen.add(key)
                us=row["latency_us"]
                require(type(us) is int and 0<=us<=120000000)
                times.append(us)
            all_times.extend(times)
            results.append({"network":label,"mode":expected,"checks":len(times),"median_us":median(times),
                            "max_us":max(times)})
    return {"schema":"pepouz-h4-physical-review-v1","report_sha256":hashlib.sha256(raw).hexdigest(),
            "apk_sha256":APK,"probe_sha256":PROBE,"checks":len(all_times),
            "median_us":median(all_times),"min_us":min(all_times),"max_us":max(all_times),
            "groups":results,"status":"REPORTED_DIFFERENTIAL_PASS",
            "report_origin_independently_verified":False,"network_independence_verified":False,
            "operational_approval":False,"unverified":p["unverified"]}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report",type=Path)
    args=parser.parse_args()
    try:
        if args.report.stat().st_size>65536:raise ValueError("oversized report")
        print(json.dumps(review(args.report.read_bytes()),indent=2))
    except (OSError,ValueError,TypeError):
        parser.exit(1,"Review refused; no operational approval.\n")

if __name__=="__main__":main()
