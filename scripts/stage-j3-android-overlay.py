#!/usr/bin/env python3
"""Stage a reviewed Ads-only Android overlay outside the checkout; never activate or publish."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import tempfile
import time

def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name+".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def sha(data):
    return hashlib.sha256(data).hexdigest()

def stage(args, psl, psl_pin, manifest_url, body_url, output, now):
    output = Path(output).resolve()
    checkout = Path(__file__).resolve().parents[1]
    if output.exists() or output == checkout or checkout in output.parents:
        raise ValueError("use a new output directory outside the checkout")
    prep = load("prepare-ads-android")
    route = load("prepare-ads-distribution").route
    manifest_url, body_url = route(manifest_url), route(body_url)
    source = args[3]
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", source) or manifest_url == body_url or args[4] < 0:
        raise ValueError("invalid source, floor or routes")
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        root = Path(tmp)
        assets = root/"assets"
        result = prep.prepare(args, psl, psl_pin, now, assets)
        pin = result["der_sha256"]
        # Routes and source have already been restricted to Java literal-safe characters.
        declaration = ('static final Configuration APPROVED = new Configuration(null,\n'
                       '        new Profile("%s", "%s", "%s", "%s"));\n'
                       % (source, body_url, manifest_url, pin))
        (root/"bootstrap-review.txt").write_text(declaration, encoding="ascii")
        files = {}
        for name in ("signed-advertising-public.der", "signed-advertising-manifest.txt", "signed-advertising-domains.txt"):
            files[name] = sha((assets/name).read_bytes())
        report = {"schema":"pepouz-j3-overlay-v1", "operational_approval":False,
                  "source":source, "manifest_url":manifest_url, "body_url":body_url,
                  "previous_floor":args[4], "psl_sha256":psl_pin, "verification":result,
                  "assets_sha256":files, "bootstrap_review_sha256":sha((root/"bootstrap-review.txt").read_bytes()),
                  "remaining":["source rights", "DNS provider conditions", "independent trust approval",
                               "HTTPS distribution and second network", "reviewed build activation", "physical qualification"]}
        (root/"overlay-review.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n",encoding="utf-8")
        output.mkdir()
        try:
            shutil.copytree(assets,output/"assets")
            for name in ("bootstrap-review.txt","overlay-review.json"):
                shutil.copyfile(root/name,output/name)
        except BaseException:
            shutil.rmtree(output)
            raise
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("manifest","body","key","psl","output"):
        p.add_argument("--"+n,type=Path,required=True)
    for n in ("source","key-sha256","body-sha256","psl-sha256","manifest-url","body-url"):
        p.add_argument("--"+n,required=True)
    p.add_argument("--floor",type=int,required=True)
    a=p.parse_args()
    stage((a.manifest,a.body,a.key,a.source,a.floor,a.key_sha256,a.body_sha256),
          a.psl,a.psl_sha256,a.manifest_url,a.body_url,a.output,time.time_ns()//1000000)
    print("Review overlay staged outside checkout; no activation or publication.")

if __name__=="__main__":
    main()
