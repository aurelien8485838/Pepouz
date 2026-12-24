#!/usr/bin/env python3
"""Read-only G4 activation preflight: exact public bytes, no key or deployment."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/"scripts"/(name+".py"))
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    return mod

host=load("qualify-official-ads-host")
ref=load("qualify-g4-local")
exporter=load("export-j3-static-hosting")
crypto=load("verify-filter-bundle")
MANIFEST="signed-advertising-manifest.txt"
BODY="signed-advertising-domains.txt"
NOTICE="PEPOUZE-CHANGES.txt"
ATTR="ATTRIBUTION.txt"
DAY=86400000
EXPECTED_DOMAINS=6538
LIMITS={MANIFEST:2048,BODY:4194304,NOTICE:65536,ATTR:65536}
def digest(data):
    return hashlib.sha256(data).hexdigest()

def inspect(signed, independent_pin, psl, public_key, now, fetch=None):
    """Prepare only the exact unchanged-content successor, or observe it idempotently.

    The new manifest digest must come from an independent review, never from
    the host or this routine. No private key, credential or API is accepted.
    """
    if (type(signed) is not bytes or not 0<len(signed)<=LIMITS[MANIFEST]
            or not isinstance(independent_pin,str) or not re.fullmatch(r"[0-9a-f]{64}",independent_pin)
            or digest(signed)!=independent_pin or independent_pin==host.MANIFESTS[3]):
        raise ValueError("unapproved successor manifest")
    if type(now) is not int or not 0<=now<2**63:
        raise ValueError("invalid evaluation time")
    if digest(crypto.v.bounded(public_key,16384))!=host.KEY:
        raise ValueError("unapproved public key")
    if fetch is None:
        probe=host.load()
        fetch=lambda url,limit:probe.fetch(url,limit,require_nosniff=True)
    def get(name):
        data=fetch(host.BASE+name,LIMITS[name])
        if type(data) is not bytes or not 0<len(data)<=LIMITS[name]:
            raise ValueError("invalid observed size")
        return data
    first=get(MANIFEST)
    actual=digest(first)
    if actual not in (host.MANIFESTS[3],independent_pin):
        raise ValueError("unexpected hosted generation")
    already=actual==independent_pin
    if not already and not host.G3_EXPIRY-7*DAY<=now<host.G3_EXPIRY:
        raise ValueError("activation window closed")
    next_notice=exporter.transformation_notice("adaway",4,host.BODY)
    observed={MANIFEST:first}
    expected={MANIFEST:actual,BODY:host.BODY,ATTR:host.G3_NOTICES[ATTR],
              NOTICE:digest(next_notice) if already else host.G3_NOTICES[NOTICE]}
    for name in (BODY,ATTR,NOTICE):
        observed[name]=get(name)
        if digest(observed[name])!=expected[name]:
            raise ValueError("hosted file differs from independent pin: "+name)
    if get(MANIFEST)!=first:
        raise ValueError("hosted generation changed during observation")
    def verify(wire, floor, sequence):
        with tempfile.TemporaryDirectory(prefix="pepouz-g4-public-") as work:
            root=Path(work)
            (root/"manifest").write_bytes(wire)
            (root/"body").write_bytes(observed[BODY])
            r=crypto.verify_ads_only((root/"manifest",root/"body",public_key,"adaway",floor,host.KEY,host.BODY),
                                      psl,ref.PSL,now)["advertising"]
        if r["sequence"]!=sequence or r["domains"]!=EXPECTED_DOMAINS:
            raise ValueError("unexpected verified sequence or domain count")
        return r
    if not already:
        prior=verify(first,2,3)
        if prior["expires_ms"]!=host.G3_EXPIRY:
            raise ValueError("unexpected predecessor expiry")
    successor=verify(signed,3,4)
    if not host.G3_EXPIRY+7*DAY<=successor["expires_ms"]<host.G3_EXPIRY+14*DAY:
        raise ValueError("unexpected successor expiry")
    files=dict(observed,**{MANIFEST:signed,NOTICE:next_notice})
    files["_headers"]=exporter.cloudflare_headers(host.BASE+BODY,host.BASE+MANIFEST)
    receipt={"schema":"pepouz-g4-activation-preflight-v1",
             "status":"ALREADY_PRESENT" if already else "READY_FOR_SEPARATE_REVIEW",
             "checked_ms":now,"sequence":4,"expires_ms":successor["expires_ms"],
             "observed_files_sha256":expected,"target_files_sha256":{n:digest(b) for n,b in files.items()},
             "manifest_stable_during_read":True,"signature_verified":True,
             "domains":successor["domains"],"private_key_accessed":False,
             "deployment_performed":False,"publication_authorized":False,"operational_approval":False}
    return files,receipt

def stage(output,files,receipt):
    """New public tree only; no overwrite, no upload."""
    supplied=Path(output)
    if supplied.is_symlink():
        raise ValueError("output must not be a symlink")
    output=supplied.resolve()
    if output.exists() or output==ROOT or ROOT in output.parents:
        raise ValueError("new output outside checkout required")
    if set(files)!=set(LIMITS)|{"_headers"} or receipt.get("target_files_sha256")!={n:digest(b) for n,b in files.items()}:
        raise ValueError("staging receipt mismatch")
    output.mkdir()
    try:
        public=output/"public";public.mkdir()
        for name,data in files.items():
            (public/name).write_bytes(data)
        if {n:digest((public/n).read_bytes()) for n in files}!=receipt["target_files_sha256"]:
            raise ValueError("staged readback mismatch")
        (output/"activation-preflight.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    except BaseException:
        shutil.rmtree(output)
        raise

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest",type=Path,required=True)
    parser.add_argument("--manifest-sha256",required=True)
    parser.add_argument("--psl",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--allow-network",action="store_true",required=True)
    args=parser.parse_args()
    files,receipt=inspect(crypto.v.bounded(args.manifest,2048),args.manifest_sha256,args.psl,
                          ROOT/"docs/codex/anchors/ads-public.pem",time.time_ns()//1000000)
    stage(args.output,files,receipt)
    print(json.dumps(receipt,sort_keys=True))
    return 0

if __name__=="__main__":
    raise SystemExit(main())
