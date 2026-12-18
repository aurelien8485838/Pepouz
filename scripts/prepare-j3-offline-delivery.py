#!/usr/bin/env python3
"""Prepare a signed Ads distribution and Android review overlay in one offline operation."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parent
def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/(name+".py"))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def prepare(a):
    output=a.output.resolve()
    checkout=ROOT.parent
    if output.exists() or output==checkout or checkout in output.parents:
        raise ValueError("use a new output directory outside checkout")
    if not 1<=a.valid_days<=30 or not 0<=a.floor<a.sequence:
        raise ValueError("invalid expiry or sequence")
    # Explicit reviewed digests are never inferred from the candidate itself.
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        root=Path(tmp)
        distribution=root/"distribution"
        overlay=root/"android-review"
        now=time.time_ns()//1000000
        expires=now+a.valid_days*86400000
        minimum=getattr(a,"previous_expiry_ms",None)
        if minimum is not None and (type(minimum) is not int or expires<=minimum):
            raise ValueError("renewal must extend the previous signed expiry")
        argv=[sys.executable,str(ROOT/"prepare-ads-distribution.py")]
        values={"feed":a.feed,"private-key":a.private_key,"public-key":a.public_key,
                "psl":a.psl,"output":distribution,"source":a.source,
                "body-sha256":a.body_sha256,"public-key-sha256":a.public_key_sha256,
                "psl-sha256":a.psl_sha256,"sequence":a.sequence,"floor":a.floor,
                "expires-ms":expires,"body-url":a.body_url,"manifest-url":a.manifest_url}
        subprocess.run(argv+[v for k,x in values.items() for v in ("--"+k,str(x))],check=True,timeout=180)
        stage=load("stage-j3-android-overlay")
        args=(distribution/"signed-advertising-manifest.txt",distribution/"signed-advertising-domains.txt",
              a.public_key,a.source,a.floor,a.public_key_sha256,a.body_sha256)
        report=stage.stage(args,a.psl,a.psl_sha256,a.manifest_url,a.body_url,overlay,time.time_ns()//1000000)
        # Bind the two packages by exact file identity.
        for name,digest in report["assets_sha256"].items():
            if sha(distribution/name)!=digest or sha(overlay/"assets"/name)!=digest:
                raise ValueError("package mismatch")
        if report["verification"]["sequence"]!=a.sequence or report["verification"]["expires_ms"]!=expires:
            raise ValueError("signed sequence or expiry differs from requested delivery")
        index={"schema":"pepouz-j3-offline-delivery-v1","operational_approval":False,
               "source":a.source,"sequence":a.sequence,"previous_floor":a.floor,
               "assets_sha256":report["assets_sha256"],"expires_ms":report["verification"]["expires_ms"],
               "reviewed_body_sha256":a.body_sha256,"reviewed_key_sha256":a.public_key_sha256,
               "reviewed_psl_sha256":a.psl_sha256,"manifest_url":report["manifest_url"],"body_url":report["body_url"],
               "bootstrap_review_sha256":report["bootstrap_review_sha256"],
               "publication_authorized":False,
               "next":"qualify HTTPS distribution on two networks; independently approve rights, DNS and trust before activation"}
        (root/"delivery-review.json").write_text(json.dumps(index,indent=2,sort_keys=True)+"\n",encoding="utf-8")
        output.mkdir()
        try:
            shutil.copytree(distribution,output/"distribution")
            shutil.copytree(overlay,output/"android-review")
            # Verify the actual delivered bytes, not just the temporary originals.
            for name,digest in index["assets_sha256"].items():
                if sha(output/"distribution"/name)!=digest or sha(output/"android-review"/"assets"/name)!=digest:
                    raise ValueError("copied signed asset mismatch")
            if sha(output/"android-review"/"bootstrap-review.txt")!=index["bootstrap_review_sha256"]:
                raise ValueError("copied bootstrap review mismatch")
            shutil.copyfile(root/"delivery-review.json",output/"delivery-review.json")
            if (output/"delivery-review.json").read_bytes()!=(root/"delivery-review.json").read_bytes():
                raise ValueError("copied delivery review mismatch")
            if (output/"android-review"/"overlay-review.json").read_bytes()!=(overlay/"overlay-review.json").read_bytes():
                raise ValueError("copied overlay review mismatch")
        except BaseException:
            shutil.rmtree(output)
            raise
    return index

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("feed","private-key","public-key","psl","output"):
        p.add_argument("--"+n,type=Path,required=True)
    for n in ("source","body-sha256","public-key-sha256","psl-sha256","body-url","manifest-url"):
        p.add_argument("--"+n,required=True)
    for n in ("sequence","floor"):
        p.add_argument("--"+n,type=int,required=True)
    p.add_argument("--valid-days",type=int,default=14)
    a=p.parse_args()
    try:
        prepare(a)
    except (ValueError,OSError,subprocess.SubprocessError):
        p.exit(1,"Offline preparation refused; no publication or activation.\n")
    print("Signed distribution and Android review overlay prepared. No operational approval.")

if __name__=="__main__":
    main()
