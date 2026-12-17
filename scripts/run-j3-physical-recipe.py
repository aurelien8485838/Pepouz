#!/usr/bin/env python3
"""One operator-driven physical recipe; no release approval or automated VPN consent."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT=Path(__file__).resolve().parent
PKG="fr.bloquepub.app.experimental"

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def run(script,*args):
    subprocess.run([sys.executable,str(ROOT/script),*map(str,args)],check=True)

def recipe(a,confirm=input):
    output=a.output.resolve()
    if output.exists() or not output.parent.is_dir() or output==ROOT.parent or ROOT.parent in output.parents:
        raise ValueError("use a new report directory outside checkout")
    for tool in ("adb","aapt","openssl"):
        if not shutil.which(tool):
            raise ValueError("missing prerequisite: "+tool)
    for path,pin in ((a.apk,a.apk_sha256),(a.probe_apk,a.probe_sha256),(a.psl,a.psl_sha256)):
        if not re.fullmatch(r"[0-9a-f]{64}",pin) or sha(path)!=pin:
            raise ValueError("input digest mismatch")
    if not 1<=a.samples<=60 or not 1<=a.interval<=60:
        raise ValueError("invalid sampling parameters")
    local=getattr(a,"candidate",None)
    body_pin=getattr(a,"body_sha256",None)
    notice_pin=getattr(a,"attribution_sha256",None)
    rights=getattr(a,"rights_reviewed",False)
    local_args=[]
    if local is not None:
        if not rights or not all(isinstance(pin,str) and re.fullmatch(r"[0-9a-f]{64}",pin)
                                 for pin in (body_pin,notice_pin)):
            raise ValueError("reviewed candidate requires rights and both pins")
        if not local.is_dir() or sha(local/"candidate.txt")!=body_pin or sha(local/"ATTRIBUTION.txt")!=notice_pin:
            raise ValueError("local candidate digest mismatch")
        local_args=["--candidate",local,"--body-sha256",body_pin,
                    "--attribution-sha256",notice_pin,"--rights-reviewed"]
    elif body_pin or notice_pin or rights:
        raise ValueError("local review arguments require candidate")
    output.mkdir()
    setup=output/"installation.json"
    probes=output/"probes.json"
    resources=output/"resources.json"
    phase_reports=[]
    index={"schema":"pepouz-physical-recipe-v1","operational_approval":False,
           "publication_authorized":False,"status":"INCOMPLETE","apk_sha256":a.apk_sha256,
           "probe_sha256":a.probe_sha256}
    try:
        run("install-j3-device-recipe.py","--apk",a.apk,"--apk-sha256",a.apk_sha256,
            "--psl",a.psl,"--psl-sha256",a.psl_sha256,"--output",setup,"--consent-install-and-network",*local_args)
        print("On the test phone, accept Android VPN consent manually. Do not use a critical device.")
        print("Start the experimental VPN with: adb shell am start -n "+PKG+"/fr.bloquepub.app.VpnRecipeActivity")
        if confirm("Type READY only after checking the VPN is active: ").strip()!="READY":
            return index
        run("run-j3-physical-probes.py","--setup",setup,"--apk-sha256",a.apk_sha256,
            "--probe-apk",a.probe_apk,"--probe-sha256",a.probe_sha256,
            "--output",probes,"--consent-probes")
        run("collect-j3-device.py","--apk-sha256",a.apk_sha256,"--samples",a.samples,
            "--interval",a.interval,"--output",resources,"--consent","--extended")
        sr=json.loads(setup.read_text(encoding="utf-8"))
        pr=json.loads(probes.read_text(encoding="utf-8"))
        rr=json.loads(resources.read_text(encoding="utf-8"))
        if pr.get("status")!="FIXED_PROBES_PASS" or pr.get("passed")!=24 or pr.get("expected")!=24 or not pr.get("latency_us"):
            raise ValueError("incomplete probe evidence")
        if rr.get("status")!="OBSERVATIONS_ONLY" or rr.get("apk_sha256")!=a.apk_sha256:
            raise ValueError("incomplete resource evidence")
        if (sr.get("status")!="INSTALLED_NOT_QUALIFIED" or sr.get("apk_sha256")!=a.apk_sha256
                or pr.get("apk_sha256")!=a.apk_sha256 or pr.get("probe_sha256")!=a.probe_sha256
                or not re.fullmatch(r"[0-9a-f]{64}",str(sr.get("candidate_sha256","")))
                or pr.get("candidate_sha256")!=sr.get("candidate_sha256")):
            raise ValueError("inconsistent setup and probe identity")
        if local is not None and sr["candidate_sha256"]!=body_pin:
            raise ValueError("physical recipe did not use reviewed corpus")
        if getattr(a,"resource_phases",False):
            for phase,instruction in (
                ("foreground","Open Pépouz\u0027 with VPN active."),
                ("background-vpn","Return to Android home; keep VPN active."),
                ("background-stopped","Stop the experimental VPN manually and return to Android home; keep the process alive.")):
                print(instruction)
                if confirm("Type READY once this condition is established: ").strip()!="READY":
                    return index
                path=output/("resources-"+phase+".json")
                phase_reports.append(path)
                run("collect-j3-device.py","--apk-sha256",a.apk_sha256,"--samples",a.samples,
                    "--interval",a.interval,"--output",path,"--consent","--extended","--phase",phase)
                data=json.loads(path.read_text(encoding="utf-8"))
                if (data.get("status")!="OBSERVATIONS_ONLY" or data.get("apk_sha256")!=a.apk_sha256
                    or data.get("operator_declared_phase")!=phase or data.get("phase_independently_verified") is not False):
                    raise ValueError("inconsistent resource phase evidence")
            index["resource_phases_collected"]=True
        index["candidate_sha256"]=sr["candidate_sha256"]
        index["status"]="FIXED_PROBES_AND_OBSERVATIONS_COMPLETE"
        return index
    finally:
        index["reports_sha256"]={f.name:sha(f) for f in (setup,probes,resources,*phase_reports) if f.is_file()}
        with (output/"recipe-index.json").open("x",encoding="utf-8") as out:
            json.dump(index,out,sort_keys=True,indent=2)
        print("Stop the experimental VPN when finished: adb shell am start -a stop -n "+PKG+"/fr.bloquepub.app.VpnRecipeActivity")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("apk","probe-apk","psl","output"):p.add_argument("--"+n,type=Path,required=True)
    for n in ("apk-sha256","probe-sha256","psl-sha256"):p.add_argument("--"+n,required=True)
    p.add_argument("--candidate",type=Path)
    p.add_argument("--body-sha256")
    p.add_argument("--attribution-sha256")
    p.add_argument("--rights-reviewed",action="store_true")
    p.add_argument("--resource-phases",action="store_true",help="Collect three explicitly confirmed PSS measurement conditions")
    p.add_argument("--samples",type=int,default=5)
    p.add_argument("--interval",type=int,default=10)
    p.add_argument("--consent-physical-recipe",action="store_true",required=True)
    a=p.parse_args()
    try:
        r=recipe(a)
        if r["status"]=="INCOMPLETE":p.exit(1,"Recipe incomplete; no release approval.\n")
    except (ValueError,OSError,EOFError,KeyboardInterrupt,subprocess.SubprocessError):
        p.exit(1,"Recipe refused or incomplete; retain partial reports. No release approval.\n")
    print(r["status"]+"; not an operational approval.")

if __name__=="__main__":main()
