#!/usr/bin/env python3
"""Offline public-only preparation of the first delegated Ads generation."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"filter-lab"))
import ads_initial_transition as transition
import ads_pages_layout as layout
import ads_pages_worker as worker
import trust_policy as trust


def run(args, now_ms):
    record,inputs=worker.load_request(args.review_dir,args.record,args.record_sha256)
    if args.previous.is_symlink() or not args.previous.is_dir() or {p.name for p in args.previous.iterdir()}!=set(layout.LIMITS):
        raise ValueError("exact independently reviewed predecessor directory required")
    previous={n:worker.bounded(args.previous/n,limit) for n,limit in layout.LIMITS.items()}
    direct=worker.bounded(args.previous_direct_public,16384)
    msg,review,_,_=transition.prepare(record,inputs,previous,direct,args.previous_direct_sha256,
                                     args.expires_ms,now_ms=now_ms)
    pin=trust.digest(trust.canonical(review))
    files={"seed-message.txt":msg,"request.json":trust.canonical(review)}
    report={"status":"OFFLINE_SEED_REQUEST","request_sha256":pin,"publication_authorized":False}
    if args.seed_signature is not None:
        if args.request_sha256!=pin:raise ValueError("independent reviewed request pin required")
        sig=worker.bounded(args.seed_signature,512)
        assets,public,successor,report=transition.assemble(record,inputs,previous,direct,args.previous_direct_sha256,
            args.expires_ms,msg+sig.hex().encode("ascii")+b"\n",pin,now_ms=now_ms)
        files.update({"android/"+n:b for n,b in assets.items()})
        files.update({"hosting/"+n:b for n,b in public.items()})
        files.update({"next-worker-record.json":trust.canonical(successor),"handoff.json":trust.canonical(report)})
    elif args.request_sha256 is not None:
        raise ValueError("request pin is only for signed seed assembly")
    dest=args.output.resolve()
    if dest==ROOT or ROOT in dest.parents or not dest.parent.is_dir():
        raise ValueError("new output outside checkout required")
    dest.mkdir(mode=0o700)
    for n,data in files.items():
        path=dest/n;path.parent.mkdir(exist_ok=True)
        with path.open("xb") as f:f.write(data)
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("review-dir","record","previous","previous-direct-public","output"):
        p.add_argument("--"+n,type=Path,required=True)
    for n in ("record-sha256","previous-direct-sha256"):
        p.add_argument("--"+n,required=True)
    p.add_argument("--expires-ms",required=True,type=int)
    p.add_argument("--seed-signature",type=Path);p.add_argument("--request-sha256")
    try:
        report=run(p.parse_args(),time.time_ns()//1000000)
        print(json.dumps(report,indent=2,sort_keys=True));return 0
    except (ValueError,OSError,TypeError,KeyError,subprocess.SubprocessError):
        print("Offline transition refused; no publication.");return 1

if __name__=="__main__":raise SystemExit(main())
