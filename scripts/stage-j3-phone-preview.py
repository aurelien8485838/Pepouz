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

OFFICIAL_PINS = {
    "key_sha256":"e4fe85b88fa2e4d75b579e9e3d87801cf03af79aec1ca9491f36b3c0e305dd36",
    "body_sha256":"89884d23414c56418ebc2701b2503fa3875d808ccd68aa72831a456c57c7fb3c",
    "psl_sha256":"16b42002aa6f83a7763c4cdbd399ecf738460377d447e362884495545afd60a3",
    "attribution_sha256":"46d6408668a2af79659a16b55b83b68bf5cd0d8aebfdb532a7d84539eea1e301",
}
OFFICIAL_GENERATIONS={
    1:("1b6f38e196295dc7ba4f0150537165790e18103c4d0f2298cc9c8f0cc13ee234","1d11216b1d055270eea508658c190a8507d4cfbd11655035d35975c9b95c877a"),
    2:("555608541e15e1a386f3edb828596c9d06fef73a9d4be0a4d6260b802486ab49","25ab35224b0145900d9143ed923803f727b5b0e42548346d8c50e1a07f6f9318"),
    3:("ce6afbb1023cf1bffd0b8430b025c22154b945f1105e26547a804ea5a558ab98","91947e3e550f7fc14141ba3b96b5bdf28f66d7bb8f59368c15202de0008aa5c1"),
}
OFFICIAL_DER="416af051202d96d7da8be16de5dd25597696297ebfd20a0d0640aa5fedef7c10"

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
    official=getattr(a,"official",False)
    source="adaway" if official else "j3-phone-preview"
    sequence=getattr(a,"official_sequence",1)
    if not official and sequence!=1:
        raise ValueError("official sequence requires official mode")
    if official:
        if sequence not in OFFICIAL_GENERATIONS:
            raise ValueError("unreviewed official generation")
        manifest_pin,changes_pin=OFFICIAL_GENERATIONS[sequence]
        if any(getattr(a,k)!=v for k,v in OFFICIAL_PINS.items()):
            raise ValueError("official pins differ")
        with a.manifest.open("rb") as f:
            manifest=f.read(2049)
        if hashlib.sha256(manifest).hexdigest()!=manifest_pin:
            raise ValueError("official manifest differs")
        with a.changes.open("rb") as f:
            changes=f.read(65537)
        if hashlib.sha256(changes).hexdigest()!=changes_pin:
            raise ValueError("official transformation notice differs")
        changes.decode("utf-8")
        notice=notice+b"\n"+changes
    elif getattr(a,"changes",None) is not None:
        raise ValueError("unexpected transformation notice")
    spec=importlib.util.spec_from_file_location("seed",Path(__file__).with_name("prepare-ads-android.py"))
    seed=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(seed)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        assets=Path(tmp)/"assets"
        result=seed.prepare((a.manifest,a.body,a.key,source,0,a.key_sha256,a.body_sha256),
                            a.psl,a.psl_sha256,time.time_ns()//1000000,assets)
        if result["sequence"]!=sequence:
            raise ValueError("unexpected seed sequence")
        if official and result["der_sha256"]!=OFFICIAL_DER:
            raise ValueError("official DER differs")
        (assets/"recipe-ads-pin.txt").write_text(result["der_sha256"],encoding="ascii")
        (assets/"recipe-ads-phone-preview.txt").write_text("j3-phone-preview",encoding="ascii")
        (assets/"ADS-ATTRIBUTION.txt").write_bytes(notice)
        report={"schema":"pepouz-j3-local-preview-v1","operational_approval":False,
                "publication_authorized":False,"rights_review_operator_declared":True,
                "verification":result,"attribution_sha256":hashlib.sha256(notice).hexdigest(),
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
    p.add_argument("--official",action="store_true")
    p.add_argument("--changes",type=Path)
    p.add_argument("--official-sequence",type=int,choices=tuple(OFFICIAL_GENERATIONS),default=1)
    a=p.parse_args()
    if a.official and a.changes is None: p.error("official transformation notice required")
    try:
        stage(a)
    except (ValueError,OSError,subprocess.SubprocessError):
        p.exit(1,"Preview staging refused; no publication or activation.\n")
    print("Local preview assets staged; no official approval or publication.")

if __name__=="__main__":
    main()
