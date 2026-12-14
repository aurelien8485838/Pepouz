#!/usr/bin/env python3
"""Prepare the next Ads package using an independently reviewed candidate and prior signed delivery.
No network, publication, trust rotation or automatic approval.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import time

ROOT=Path(__file__).resolve().parent
def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/(name+".py"))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def prepare(a):
    delivery=load("prepare-j3-offline-delivery")
    verifier=load("verify-filter-bundle")
    acquisition=load("acquire-j3-adaway")
    previous=a.previous.resolve()
    with (previous/"delivery-review.json").open("rb") as f:
        raw=f.read(65537)
    if len(raw)>65536:
        raise ValueError("previous report too large")
    report=json.loads(raw)
    if report.get("schema")!="pepouz-j3-offline-delivery-v1" or report.get("operational_approval") is not False or report.get("publication_authorized") is not False:
        raise ValueError("invalid previous report")
    if report.get("reviewed_key_sha256")!=a.key_sha256 or report.get("reviewed_psl_sha256")!=a.psl_sha256:
        raise ValueError("trust or PSL changed; separate review required")
    if report.get("source")!=a.source or report.get("body_url")!=a.body_url or report.get("manifest_url")!=a.manifest_url:
        raise ValueError("source or route changed")
    seq=report.get("sequence")
    expiry=report.get("expires_ms")
    if type(seq) is not int or not 1<=seq<9223372036854775807 or type(expiry) is not int:
        raise ValueError("invalid previous sequence or expiry")
    # Verify the previous record at an explicit historical instant, solely to
    # authenticate continuity. This does not claim that it remains fresh now.
    dist=previous/"distribution"
    manifest=dist/"signed-advertising-manifest.txt"
    body=dist/"signed-advertising-domains.txt"
    if hashlib.sha256(verifier.v.bounded(manifest,2048)).hexdigest()!=a.previous_manifest_sha256:
        raise ValueError("previous manifest differs from independently retained pin")
    prior=verifier.verify_ads_only((manifest,body,a.public_key,a.source,seq-1,a.key_sha256,
        report["reviewed_body_sha256"]),a.psl,a.psl_sha256,expiry-1)["advertising"]
    if prior["sequence"]!=seq or prior["expires_ms"]!=expiry:
        raise ValueError("previous signed identity mismatch")
    if expiry>time.time_ns()//1000000+30*86400000:
        raise ValueError("previous expiry implausible")
    candidate=acquisition.verify_acquired(a.candidate,a.psl,a.psl_sha256,require_recent=True)
    if candidate["candidate_sha256"]!=a.body_sha256 or candidate["attribution_sha256"]!=a.attribution_sha256:
        raise ValueError("new candidate differs from independent review")
    if not a.rights_reviewed:
        raise ValueError("operator rights review required")
    return delivery.prepare(SimpleNamespace(feed=a.candidate/"candidate.txt",private_key=a.private_key,
        public_key=a.public_key,psl=a.psl,output=a.output,source=a.source,body_sha256=a.body_sha256,
        public_key_sha256=a.key_sha256,psl_sha256=a.psl_sha256,body_url=a.body_url,
        manifest_url=a.manifest_url,sequence=seq+1,floor=seq,valid_days=a.valid_days))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("previous","candidate","private-key","public-key","psl","output"):
        p.add_argument("--"+n,type=Path,required=True)
    for n in ("source","key-sha256","psl-sha256","body-sha256","attribution-sha256","previous-manifest-sha256","body-url","manifest-url"):
        p.add_argument("--"+n,required=True)
    p.add_argument("--rights-reviewed",action="store_true",required=True)
    p.add_argument("--valid-days",type=int,default=14)
    a=p.parse_args()
    result=prepare(a)
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main()
