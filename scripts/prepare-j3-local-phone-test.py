#!/usr/bin/env python3
"""Prepare a real-corpus local phone test in one command, using disposable trust.
No publication, official signing key, production activation or automatic renewal.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/"scripts"/(name+".py"))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("candidate","psl","output","sdk"):
        p.add_argument("--"+name,type=Path,required=True)
    for name in ("psl-sha256","body-sha256","attribution-sha256"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--rights-reviewed",action="store_true",required=True)
    p.add_argument("--gradle",default="gradle")
    p.add_argument("--qualification-keystore",type=Path)
    p.add_argument("--qualification-cert-sha256")
    a=p.parse_args()
    if (a.qualification_keystore is None)!=(a.qualification_cert_sha256 is None):
        p.error("qualification keystore and certificate pin must be provided together")
    password_names=("PEPOUZ_QUALIFICATION_STORE_PASSWORD","PEPOUZ_QUALIFICATION_KEY_PASSWORD")
    if a.qualification_keystore is not None and any(not os.environ.get(k) for k in password_names):
        p.error("qualification passwords required in environment")
    if a.qualification_keystore is None and any(k in os.environ for k in password_names):
        p.error("refusing silent fallback to temporary debug signer")
    # Keep APK-signing passwords out of all acquisition and corpus-signing
    # subprocesses. Only the local APK constructor receives them.
    signing_env=os.environ.copy()
    for name in password_names:
        os.environ.pop(name,None)
    output=a.output.resolve()
    candidate=a.candidate.resolve()
    if os.environ.get("CI") or os.environ.get("BP_KEYSTORE"):
        p.error("local experimental use only")
    if output.exists() or ROOT in output.parents or output==ROOT or not output.parent.is_dir():
        p.error("new output outside checkout required")
    if ROOT in candidate.parents or candidate==ROOT:
        p.error("candidate must be outside checkout")
    if candidate==output or candidate in output.parents or output in candidate.parents:
        p.error("candidate and output must be separate")
    acquisition=load("acquire-j3-adaway")
    result=acquisition.verify_acquired(candidate,a.psl,a.psl_sha256)
    if result["candidate_sha256"]!=a.body_sha256 or result["attribution_sha256"]!=a.attribution_sha256:
        p.error("reviewed corpus or attribution mismatch")
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        work=Path(tmp)
        # Snapshot reviewed bytes before signing; downstream tools verify the explicit pins.
        body=work/"body.txt"
        notice=work/"ATTRIBUTION.txt"
        for target,source,limit in ((body,candidate/"candidate.txt",4194304),
                                    (notice,candidate/"ATTRIBUTION.txt",65536)):
            with source.open("rb") as stream:
                data=stream.read(limit+1)
            if not data or len(data)>limit:
                p.error("candidate snapshot outside size limits")
            target.write_bytes(data)
        if sha(body)!=a.body_sha256 or sha(notice)!=a.attribution_sha256:
            p.error("candidate changed after reconstruction")
        private=work/"ephemeral.pem"
        public=work/"public.pem"
        subprocess.run(["openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",str(private)],check=True,capture_output=True,timeout=60)
        subprocess.run(["openssl","pkey","-in",str(private),"-pubout","-out",str(public)],check=True,capture_output=True,timeout=15)
        pin=sha(public)
        dist=work/"signed"
        def run(script, values, flags=(), env=None):
            subprocess.run([sys.executable,str(ROOT/"scripts"/script)]+[v for k,x in values.items() for v in ("--"+k,str(x))]+list(flags),check=True,cwd=ROOT,env=env)
        try:
            run("prepare-ads-distribution.py",{"feed":body,"private-key":private,"public-key":public,
                "psl":a.psl,"output":dist,"source":"j3-phone-preview","body-sha256":a.body_sha256,
                "public-key-sha256":pin,"psl-sha256":a.psl_sha256,"sequence":1,"floor":0,
                "expires-ms":time.time_ns()//1000000+14*86400000})
        finally:
            private.unlink(missing_ok=True)
        staged=work/"staged"
        run("stage-j3-phone-preview.py",{"manifest":dist/"signed-advertising-manifest.txt",
            "body":dist/"signed-advertising-domains.txt","key":public,"psl":a.psl,"attribution":notice,
            "output":staged,"key-sha256":pin,"body-sha256":a.body_sha256,
            "psl-sha256":a.psl_sha256,"attribution-sha256":a.attribution_sha256},("--rights-reviewed",))
        build={"staged":staged,"output":output,"sdk":a.sdk,"gradle":a.gradle}
        if a.qualification_keystore is not None:
            build.update({"qualification-keystore":a.qualification_keystore.resolve(),
                          "qualification-cert-sha256":a.qualification_cert_sha256})
        run("build-j3-local-phone-preview.py",build,env=signing_env)
    print("Local test package only; no official trust, distribution or renewal.")

if __name__=="__main__":
    main()
