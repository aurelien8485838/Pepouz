#!/usr/bin/env python3
"""Consent-based independent VPN probe on an already provisioned physical test phone."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import time

ROOT=Path(__file__).resolve().parent
PKG="fr.pepouz.app.experimental"
PROBE=PKG+".test"
DOMAINS=("example.com","malware.testcategory.com","googleads.g.doubleclick.net",
         "securepubads.g.doubleclick.net","pagead2.googlesyndication.com","ad.doubleclick.net")
EXPECTED={(server,transport,name) for server in ("10.231.0.2","fd42:4250::2")
          for transport in ("TCP","UDP") for name in DOMAINS}

def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/(name+".py"))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def command(*args):
    return subprocess.run(list(map(str,args)),stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          check=True,timeout=120).stdout

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def verdict(log):
    # Only accept records from the current probe PID, selected by logcat.
    records=re.findall(r"(?m)^I/PepouzVpnProbe\(\s*\d+\): PASS (\S+) (TCP|UDP) (\S+)\s*$",log)
    failed="PEPOUZ_VPN_PACKETS_FAIL" in log
    complete="PEPOUZ_VPN_PACKETS_PASS" in log
    return complete and not failed and len(records)==len(EXPECTED) and set(records)==EXPECTED,len(set(records)&EXPECTED)

def latency(log):
    records=re.findall(r"(?m)^I/PepouzVpnProbe\(\s*\d+\): LATENCY_US (\S+) (TCP|UDP) (\S+) (\d+)\s*$",log)
    if len(records)!=len(EXPECTED) or {tuple(r[:3]) for r in records}!=EXPECTED:
        return None
    if any(int(r[3])>120000000 for r in records):
        return None
    groups={"legitimate":[],"security_demo":[],"local_ads":[]}
    for _,_,name,value in records:
        group="legitimate" if name==DOMAINS[0] else "security_demo" if name==DOMAINS[1] else "local_ads"
        groups[group].append(int(value))
    import statistics
    return {k:{"samples_us":sorted(v),"median_us":statistics.median(v),"max_us":max(v)} for k,v in groups.items()}

def qualify(a):
    dev=load("collect-j3-device")
    if a.output.exists() or not a.output.parent.is_dir() or ROOT.parent in a.output.resolve().parents:
        raise ValueError("use a new report outside checkout")
    for value in (a.apk_sha256,a.probe_sha256):
        if not re.fullmatch(r"[0-9a-f]{64}",value):raise ValueError("invalid digest")
    if sha(a.probe_apk)!=a.probe_sha256:raise ValueError("probe digest mismatch")
    info=command("aapt","dump","badging",a.probe_apk).decode("utf-8","replace")
    if not re.search(r"(?m)^package: name='fr\.pepouz\.app\.experimental\.test' ",info):
        raise ValueError("unexpected probe package")
    dev.require_physical()
    if dev.installed_apk_hash(PKG)!=a.apk_sha256:raise ValueError("VPN APK mismatch")
    # Require the local live corpus and its unexpired manifest before probing.
    setup=json.loads(a.setup.read_text(encoding="utf-8"))
    if setup.get("status")!="INSTALLED_NOT_QUALIFIED" or setup.get("apk_sha256")!=a.apk_sha256:
        raise ValueError("setup report mismatch")
    if setup["expires_ms"]<=time.time_ns()//1000000:raise ValueError("recipe expired")
    names=("signed-advertising-public.der","signed-advertising-manifest.txt","signed-advertising-domains.txt")
    if set(setup["assets_sha256"])!=set(names):raise ValueError("unexpected assets")
    for name in names:
        raw=command("adb","exec-out","run-as",PKG,"cat","files/live-ads-input/"+name)
        if hashlib.sha256(raw).hexdigest()!=setup["assets_sha256"][name]:raise ValueError("installed corpus mismatch")
    if not dev.adb("shell","pidof",PKG):raise ValueError("start VPN manually before probing")
    if "package:"+PROBE in dev.adb("shell","pm","list","packages",PROBE).splitlines():
        if dev.installed_apk_hash(PROBE)!=a.probe_sha256:raise ValueError("existing probe mismatch")
    else:
        if sha(a.probe_apk)!=a.probe_sha256:raise ValueError("probe changed")
        command("adb","install","--no-reinstall",a.probe_apk)
    if dev.installed_apk_hash(PROBE)!=a.probe_sha256:raise ValueError("installed probe mismatch")
    command("adb","shell","am","force-stop",PROBE)
    command("adb","shell","am","start","-W","-a","live-ads","-n",PROBE+"/fr.pepouz.app.VpnProbeActivity")
    pid=dev.adb("shell","pidof",PROBE)
    if not re.fullmatch(r"\d+",pid):raise ValueError("probe PID unavailable")
    passed=False; count=0; log=""
    for attempt in range(90):
        log=command("adb","logcat","-d","--pid="+pid,"-v","brief","-s","PepouzVpnProbe:I").decode("utf-8","replace")
        passed,count=verdict(log)
        if passed or "PEPOUZ_VPN_PACKETS_FAIL" in log or "PEPOUZ_VPN_PACKETS_PASS" in log:break
        time.sleep(2)
    if dev.installed_apk_hash(PKG)!=a.apk_sha256 or dev.installed_apk_hash(PROBE)!=a.probe_sha256:
        raise ValueError("APK changed during probes")
    timing=latency(log) if passed else None
    result={"schema":"pepouz-physical-probes-v2","latency_us":timing,"apk_sha256":a.apk_sha256,
            "probe_sha256":a.probe_sha256,"candidate_sha256":setup["candidate_sha256"],
            "passed":count,"expected":len(EXPECTED),"status":"FIXED_PROBES_PASS" if passed else "INCONCLUSIVE_OR_FAILED",
            "operational_approval":False,"unverified":["representative efficacy","battery","representative latency","accessibility","long-term stability"]}
    with a.output.open("x",encoding="utf-8") as out:json.dump(result,out,indent=2,sort_keys=True)
    return passed

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("setup","probe-apk","output"):p.add_argument("--"+n,type=Path,required=True)
    for n in ("apk-sha256","probe-sha256"):p.add_argument("--"+n,required=True)
    p.add_argument("--consent-probes",action="store_true",required=True)
    a=p.parse_args()
    try:
        if not qualify(a):p.exit(1,"Fixed probes incomplete or failed; see report.\n")
    except (ValueError,OSError,RuntimeError,KeyError,subprocess.SubprocessError):
        p.exit(1,"Physical probe refused or incomplete; no release approval.\n")
    print("FIXED_PROBES_PASS; not a release approval.")

if __name__=="__main__":main()
