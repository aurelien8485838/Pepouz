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
import tempfile
import shutil

ROOT=Path(__file__).resolve().parent
def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/(name+".py"))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def preflight(a):
    """Read-only continuity and candidate verification; no private key access."""
    verifier=load("verify-filter-bundle")
    acquisition=load("acquire-j3-adaway")
    previous=a.previous.resolve()
    with (previous/"delivery-review.json").open("rb") as f:
        raw=f.read(65537)
    if len(raw)>65536:
        raise ValueError("previous report too large")
    report=json.loads(raw)
    if not isinstance(report,dict):
        raise ValueError("invalid previous report")
    if report.get("schema")!="pepouz-j3-offline-delivery-v1" or report.get("operational_approval") is not False or report.get("publication_authorized") is not False:
        raise ValueError("invalid previous report")
    if report.get("reviewed_key_sha256")!=a.key_sha256 or report.get("reviewed_psl_sha256")!=a.psl_sha256:
        raise ValueError("trust or PSL changed; separate review required")
    if report.get("source")!=a.source or report.get("body_url")!=a.body_url or report.get("manifest_url")!=a.manifest_url:
        raise ValueError("source or route changed")
    route=load("prepare-ads-distribution").route
    if route(a.body_url)==route(a.manifest_url):
        raise ValueError("distinct distribution routes required")
    seq=report.get("sequence")
    expiry=report.get("expires_ms")
    if type(seq) is not int or not 1<=seq<9223372036854775807 or type(expiry) is not int or not 1<=expiry<2**63:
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
    now=time.time_ns()//1000000
    if expiry>now+30*86400000:
        raise ValueError("previous expiry implausible")
    candidate=acquisition.verify_acquired(a.candidate,a.psl,a.psl_sha256,require_recent=True)
    if candidate["candidate_sha256"]!=a.body_sha256 or candidate["attribution_sha256"]!=a.attribution_sha256:
        raise ValueError("new candidate differs from independent review")
    if type(a.valid_days) is not int or not 1<=a.valid_days<=30:
        raise ValueError("invalid renewal validity")
    if now+a.valid_days*86400000<=expiry:
        raise ValueError("renewal must extend the previous signed expiry")
    return dict(schema="pepouz-j3-renewal-preflight-v1",technical_checks="passed",
        previous_sequence=seq,next_sequence=seq+1,previous_expires_ms=expiry,
        evaluated_ms=now,proposed_expires_ms=now+a.valid_days*86400000,
        previous_manifest_sha256=a.previous_manifest_sha256,
        candidate_sha256=candidate["candidate_sha256"],source_sha256=candidate["source_sha256"],
        attribution_sha256=candidate["attribution_sha256"],public_key_sha256=a.key_sha256,
        psl_sha256=a.psl_sha256,rights_reviewed=a.rights_reviewed is True,
        private_key_accessed=False,signing_performed=False,operational_approval=False,
        publication_authorized=False)

def prepare(a):
    checked=preflight(a)
    if not checked["rights_reviewed"]:
        raise ValueError("operator rights review required")
    delivery=load("prepare-j3-offline-delivery")
    seq=checked["previous_sequence"]
    expiry=checked["previous_expires_ms"]
    return delivery.prepare(SimpleNamespace(feed=a.candidate/"candidate.txt",private_key=a.private_key,
        public_key=a.public_key,psl=a.psl,output=a.output,source=a.source,body_sha256=a.body_sha256,
        public_key_sha256=a.key_sha256,psl_sha256=a.psl_sha256,body_url=a.body_url,
        manifest_url=a.manifest_url,sequence=seq+1,floor=seq,valid_days=a.valid_days,previous_expiry_ms=expiry))

def prepare_package(a):
    """Orchestrate reviewed renewal, export and preflight; never deploy.
    A newly signed manifest digest is derived here, not an independent review.
    Retain the package and its digest for subsequent independent approval.
    """
    output=a.output.resolve()
    checkout=ROOT.parent
    if output.exists() or output==checkout or checkout in output.parents:
        raise ValueError("use a new output directory outside checkout")
    for item in (a.previous,a.candidate,a.private_key,a.public_key,a.psl):
        item=item.resolve()
        if output==item or item in output.parents or output in item.parents:
            raise ValueError("output must be independent of input")
    exporter=load("export-j3-static-hosting")
    profile=getattr(a,"hosting_profile","generic")
    if profile not in ("generic","cloudflare-static"):
        raise ValueError("invalid hosting profile")
    if profile=="cloudflare-static":
        exporter.cloudflare_headers(a.body_url,a.manifest_url)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage=Path(tmp)
        delivery=stage/"delivery"
        hosting=stage/"hosting"
        renewed=prepare(SimpleNamespace(**{**vars(a),"output":delivery}))
        manifest=delivery/"distribution/signed-advertising-manifest.txt"
        manifest_pin=hashlib.sha256(manifest.read_bytes()).hexdigest()
        args=SimpleNamespace(delivery=delivery,candidate=a.candidate,public_key=a.public_key,
            psl=a.psl,output=hosting,source=a.source,key_sha256=a.key_sha256,
            psl_sha256=a.psl_sha256,body_sha256=a.body_sha256,attribution_sha256=a.attribution_sha256,
            manifest_sha256=manifest_pin,body_url=a.body_url,manifest_url=a.manifest_url,
            floor=renewed["previous_floor"],rights_reviewed=a.rights_reviewed,hosting_profile=profile)
        exported=exporter.export(args)
        args.export=hosting
        checked=exporter.verify_export(args)
        if not renewed["sequence"]==exported["sequence"]==checked["sequence"]:
            raise ValueError("renewal sequence mismatch")
        if not renewed["expires_ms"]==exported["expires_ms"]==checked["expires_ms"]:
            raise ValueError("renewal expiry mismatch")
        report={"schema":"pepouz-j3-renewal-package-v1","technical_checks":"passed",
                "operational_approval":False,"publication_authorized":False,
                "independent_manifest_review":False,"manifest_sha256":manifest_pin,
                "previous_manifest_sha256":a.previous_manifest_sha256,
                "sequence":checked["sequence"],"expires_ms":checked["expires_ms"],
                "hosting_profile":profile,"preflight":checked}
        # Recheck the copied package, not just its temporary source. A copy
        # failure or altered destination must never leave a successful package.
        output.mkdir()
        try:
            shutil.copytree(delivery,output/"delivery")
            shutil.copytree(hosting,output/"hosting")
            copied_manifest=output/"delivery/distribution/signed-advertising-manifest.txt"
            if hashlib.sha256(copied_manifest.read_bytes()).hexdigest()!=manifest_pin:
                raise ValueError("copied delivery manifest mismatch")
            copied_args=SimpleNamespace(**{**vars(args),"delivery":output/"delivery","export":output/"hosting"})
            if exporter.verify_export(copied_args)!=checked:
                raise ValueError("copied hosting preflight mismatch")
            (output/"renewal-review.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n",encoding="utf-8")
        except BaseException:
            shutil.rmtree(output)
            raise
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("previous","candidate","public-key","psl"):
        p.add_argument("--"+n,type=Path,required=True)
    for n in ("source","key-sha256","psl-sha256","body-sha256","attribution-sha256","previous-manifest-sha256","body-url","manifest-url"):
        p.add_argument("--"+n,required=True)
    p.add_argument("--private-key",type=Path)
    p.add_argument("--output",type=Path)
    p.add_argument("--rights-reviewed",action="store_true")
    p.add_argument("--valid-days",type=int,default=14)
    mode=p.add_mutually_exclusive_group()
    mode.add_argument("--package",action="store_true",help="also export and verify static hosting files")
    mode.add_argument("--preflight",action="store_true",help="verify public inputs only; no key or output required")
    p.add_argument("--hosting-profile",choices=("generic","cloudflare-static"),default="generic")
    a=p.parse_args()
    if a.preflight:
        if a.private_key is not None or a.output is not None:
            p.error("preflight requires no private key or output")
        result=preflight(a)
    else:
        if a.private_key is None or a.output is None or not a.rights_reviewed:
            p.error("signing requires private key, output and explicit rights review")
        result=prepare_package(a) if a.package else prepare(a)
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main()
