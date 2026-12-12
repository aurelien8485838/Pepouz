#!/usr/bin/env python3
"""Stage a reviewed, signed Ads-only preview locally, without publication or production activation."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

def stage(a):
    checkout=Path(__file__).resolve().parents[1]
    output=a.output.resolve()
    if output.exists() or output==checkout or checkout in output.parents:
        raise ValueError("use a new output directory outside checkout")
    if not a.rights_reviewed:
        raise ValueError("explicit operator rights review required")
    with a.attribution.open("rb") as f:
        notice=f.read(65537)
    if not notice or len(notice)>65536 or hashlib.sha256(notice).hexdigest()!=a.attribution_sha256:
        raise ValueError("attribution digest mismatch")
    notice.decode("utf-8")
    spec=importlib.util.spec_from_file_location("seed",Path(__file__).with_name("prepare-ads-android.py"))
    seed=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(seed)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        assets=Path(tmp)/"assets"
        result=seed.prepare((a.manifest,a.body,a.key,"j3-phone-preview",0,a.key_sha256,a.body_sha256),
                            a.psl,a.psl_sha256,time.time_ns()//1000000,assets)
        if result["sequence"]!=1:
            raise ValueError("fresh preview requires sequence 1")
        (assets/"recipe-ads-pin.txt").write_text(result["der_sha256"],encoding="ascii")
        (assets/"recipe-ads-phone-preview.txt").write_text("j3-phone-preview",encoding="ascii")
        (assets/"ADS-ATTRIBUTION.txt").write_bytes(notice)
        report={"schema":"pepouz-j3-local-preview-v1","operational_approval":False,
                "publication_authorized":False,"rights_review_operator_declared":True,
                "verification":result,"attribution_sha256":a.attribution_sha256,
                "assets_sha256":{p.name:hashlib.sha256(p.read_bytes()).hexdigest()
                                 for p in sorted(assets.iterdir()) if p.name!="review.json"}}
        (assets/"review.json").unlink()
        output.mkdir()
        try:
            shutil.copytree(assets,output/"assets")
            (output/"preview-review.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n",encoding="utf-8")
        except BaseException:
            shutil.rmtree(output)
            raise
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("manifest","body","key","psl","attribution","output"):
        p.add_argument("--"+n,type=Path,required=True)
    for n in ("key-sha256","body-sha256","psl-sha256","attribution-sha256"):
        p.add_argument("--"+n,required=True)
    p.add_argument("--rights-reviewed",action="store_true",required=True)
    a=p.parse_args()
    try:
        stage(a)
    except (ValueError,OSError,subprocess.SubprocessError):
        p.exit(1,"Preview staging refused; no publication or activation.\n")
    print("Local preview assets staged; no official approval or publication.")

if __name__=="__main__":
    main()
