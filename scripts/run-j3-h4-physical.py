#!/usr/bin/env python3
"""Read-only target APK qualification with an independent, explicitly consented H4 probe.
The operator changes network and protection choices manually. No production admission.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import secrets
import subprocess
import time

ROOT=Path(__file__).resolve().parent
PKG="fr.bloquepub.app.experimental"
PROBE=PKG+".test"
MODES=("h4-protected","h4-standard","h4-protected")
EXPECTED={(server,transport,name) for server in ("10.231.0.2","fd42:4250::2")
          for transport in ("TCP","UDP") for name in ("example.com","malware.testcategory.com")}

def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/(name+".py"))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def command(*args):
    return subprocess.run(list(map(str,args)),stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          check=True,timeout=120).stdout

def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()

def verdict(log,nonce,mode):
    if mode not in MODES or not re.fullmatch(r"[a-f0-9]{32}",nonce):
        raise ValueError("invalid probe context")
    prefix="H4 "+nonce+" "+mode+" "
    lines=[]
    for line in log.splitlines():
        match=re.fullmatch(r"I/PepouzVpnProbe\(\s*\d+\): (.*)",line)
        if match and match[1].startswith(prefix):
            lines.append(match[1][len(prefix):])
    rows=[]
    for line in lines:
        if line=="COMPLETE" or line=="FAIL":continue
        row=re.fullmatch(r"PASS (\S+) (TCP|UDP) (\S+) (\d+)",line)
        if not row or int(row[4])>120000000:return None
        rows.append(row.groups())
    if (lines.count("COMPLETE")!=1 or "FAIL" in lines or lines[-1]!="COMPLETE"
        or len(rows)!=len(EXPECTED) or {tuple(row[:3]) for row in rows}!=EXPECTED):
        return None
    return [{"server":s,"transport":t,"name":n,"latency_us":int(us)} for s,t,n,us in rows]

def qualify(a,confirm=input):
    dev=load("collect-j3-device")
    output=a.output.resolve()
    if output.exists() or not output.parent.is_dir() or output==ROOT.parent or ROOT.parent in output.parents:
        raise ValueError("new report outside checkout required")
    if not a.consent_probes:
        raise ValueError("explicit consent required")
    for value in (a.apk_sha256,a.probe_sha256):
        if not re.fullmatch(r"[0-9a-f]{64}",value):raise ValueError("invalid digest")
    if sha(a.probe_apk)!=a.probe_sha256:raise ValueError("probe digest mismatch")
    # Exact CI639 probe already exercised as this package on Android in CI.
    # For any other binary, retain the independent manifest check.
    if a.probe_sha256!="a7520dd31910311483731feab1a220ded5ee124af51f87490aab5f61077e35d0":
        info=command("aapt","dump","badging",a.probe_apk).decode("utf-8","replace")
        if not re.search(r"(?m)^package: name='fr\.bloquepub\.app\.experimental\.test' ",info):
            raise ValueError("unexpected probe package")
    def identity():
        dev.require_physical()
        if dev.installed_apk_hash(PKG)!=a.apk_sha256 or dev.installed_apk_hash(PROBE)!=a.probe_sha256:
            raise ValueError("installed APK changed")
    dev.require_physical()
    if dev.installed_apk_hash(PKG)!=a.apk_sha256:raise ValueError("VPN APK mismatch")
    if "package:"+PROBE not in dev.adb("shell","pm","list","packages",PROBE).splitlines():
        if sha(a.probe_apk)!=a.probe_sha256:raise ValueError("probe changed")
        # Install only the separately pinned test package, after checking absence.
        # Android versions differ in support for --no-reinstall. Require an
        # explicit operator installation rather than risk an implicit replacement.
        raise ValueError("Install the verified test probe manually with adb install -t, then restart the recipe")
    identity()
    result={"schema":"pepouz-h4-physical-v1","apk_sha256":a.apk_sha256,
            "probe_sha256":a.probe_sha256,"networks":[],"status":"INCOMPLETE",
            "operational_approval":False,"network_independence_independently_verified":False,
            "unverified":["backup failover on physical network","general efficacy","endurance","battery"]}
    try:
        for network in ("wifi","mobile"):
            if confirm("Select "+network+" only on the test phone. Type READY: ").strip()!="READY":
                return result
            record={"operator_declared_network":network,"modes":[]}
            result["networks"].append(record)
            for mode in MODES:
                label="enabled" if mode=="h4-protected" else "disabled"
                if confirm("Keep VPN and ads active; set cyberprotection "+label+". Type READY when settled: ").strip()!="READY":
                    return result
                identity()
                if not dev.adb("shell","pidof",PKG):raise ValueError("VPN process unavailable")
                nonce=secrets.token_hex(16)
                command("adb","shell","am","force-stop",PROBE)
                command("adb","shell","am","start","-W","-a",mode,"--es","h4_nonce",nonce,
                        "-n",PROBE+"/fr.bloquepub.app.VpnProbeActivity")
                pid=dev.adb("shell","pidof",PROBE)
                if not re.fullmatch(r"[1-9][0-9]*",pid):raise ValueError("probe PID unavailable")
                rows=None
                for attempt in range(90):
                    log=command("adb","logcat","-d","--pid="+pid,"-v","brief","-s","PepouzVpnProbe:I").decode("utf-8","replace")
                    rows=verdict(log,nonce,mode)
                    if rows is not None or "H4 "+nonce+" "+mode+" FAIL" in log or "H4 "+nonce+" "+mode+" COMPLETE" in log:break
                    time.sleep(2)
                identity()
                record["modes"].append({"mode":mode,"nonce":nonce,"records":rows,
                                        "status":"PASS" if rows is not None else "INCONCLUSIVE_OR_FAILED"})
                if rows is None:return result
        result["status"]="FIXED_H4_TUN_DIFFERENTIAL_PASS"
        return result
    finally:
        with output.open("x",encoding="utf-8") as out:
            json.dump(result,out,sort_keys=True,indent=2)
        print("Restore the desired cyberprotection setting manually; report is not release approval.")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("probe-apk","output"):p.add_argument("--"+n,type=Path,required=True)
    for n in ("apk-sha256","probe-sha256"):p.add_argument("--"+n,required=True)
    p.add_argument("--consent-probes",action="store_true",required=True)
    a=p.parse_args()
    try:
        result=qualify(a)
        if result["status"]!="FIXED_H4_TUN_DIFFERENTIAL_PASS":
            p.exit(1,"Physical differential incomplete; no release approval.\n")
    except (ValueError,OSError,RuntimeError,EOFError,KeyboardInterrupt,subprocess.SubprocessError):
        p.exit(1,"H4 physical qualification refused or incomplete; no release approval.\n")
    print(result["status"]+"; no release approval.")

if __name__=="__main__":main()
