#!/usr/bin/env python3
"""Read-only proof of a later signed Ads generation on the exact candidate APK.

No refresh command, installation, network probe, VPN change, UI navigation or
phone file write. Only settings UI metadata is retained; raw XML is discarded.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile

import importlib.util
ROOT=Path(__file__).resolve().parent


def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/(name+".py"))
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod


recipe=load("qualify-private-candidate")
scope=load("scoped-ads-handoff")
PIN=re.compile(r"[0-9a-f]{64}")
NONCE=re.compile(r"[0-9a-f]{32}")
LABEL=re.compile(r"Filtre publicitaire vérifié \(génération ([1-9][0-9]{0,18})\), valable jusqu’au [^\r\n]+?\.")
CHECKED="Dernière vérification publicitaire réussie :"


def require(ok,reason):
    if not ok:raise ValueError(reason)


def parse_ui(raw):
    require(isinstance(raw,str) and len(raw)<=1048576 and "<!DOCTYPE" not in raw and "<!ENTITY" not in raw,
            "UI_XML_REJECTED")
    start=raw.find("<hierarchy");end=raw.find("</hierarchy>")
    require(start>=0 and end>start and raw.count("<hierarchy")==1 and raw.count("</hierarchy>")==1,
            "UI_HIERARCHY_UNAVAILABLE")
    root=ET.fromstring(raw[start:end+len("</hierarchy>")])
    rows=[]
    for node in root.iter("node"):
        if node.attrib.get("package")!=recipe.PKG:continue
        text=node.attrib.get("text","")
        matches=LABEL.findall(text)
        if matches:
            require(len(matches)==1,"AMBIGUOUS_GENERATION")
            sequence=int(matches[0])
            require(scope.integer(sequence),"GENERATION_BOUNDS")
            rows.append({"sequence":sequence,"successful_check_shown":CHECKED in text})
    require(len(rows)==1,"OPEN_PEPouz_SETTINGS_UPDATES")
    return rows[0]


def verify_successor(handoff,hand_pin,manifest,manifest_pin,psl,now):
    """Authenticate first successor against the same root-authorized corpus."""
    r=scope.load_report(handoff,hand_pin)
    files=scope.read_assets(Path(handoff).parent/"android",r)
    final=load("verify-final-apk")
    scope.review(files,r,psl,final.PSL,now)
    wire=scope.bounded(manifest,2048)
    require(isinstance(manifest_pin,str) and PIN.fullmatch(manifest_pin) and scope.sha(wire)==manifest_pin,
            "INDEPENDENT_SUCCESSOR_PIN_REQUIRED")
    terms=files[scope.SCOPE].split(b"\n")
    minimum,maximum=int(terms[9]),int(terms[10])
    mandate_expiry=int(terms[6])
    with tempfile.TemporaryDirectory() as work:
        t=Path(work)
        m,b,k=t/"manifest",t/"body",t/"public.pem"
        m.write_bytes(wire);b.write_bytes(files[scope.BODY])
        der=t/"public.der";der.write_bytes(files[scope.DELEGATE])
        k.write_bytes(scope.openssl("pkey","-pubin","-inform","DER","-in",der,"-pubout"))
        bundle=load("verify-filter-bundle")
        verified=bundle.verify_ads_only((m,b,k,"adaway",r["sequence"],scope.sha(k.read_bytes()),
             r["assets_sha256"][scope.BODY]),Path(psl),final.PSL,now)["advertising"]
    require(verified["sequence"]==r["sequence"]+1 and minimum<=verified["sequence"]<=maximum and
            r["expires_ms"]<verified["expires_ms"]<=mandate_expiry and
            verified["der_sha256"]==r["delegate_der_sha256"],"SUCCESSOR_SCOPE_OR_SEQUENCE")
    return {"sequence":verified["sequence"],"expires_ms":verified["expires_ms"],
            "manifest_sha256":manifest_pin,"body_sha256":verified["body_sha256"]}


def collect(dev,owner,identity,nonce,expected,*,after=False):
    user=recipe.bind_device(dev)
    serial=dev.adb("get-serialno")
    require(re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",serial) is not None,"DEVICE_UNAVAILABLE")
    # Salted binding only; no raw serial or Android user exported.
    binding=hashlib.sha256((nonce+":"+serial+":"+user).encode()).hexdigest()
    before=recipe.observed(dev,lambda:recipe.snapshot(dev,owner,identity["apk_sha256"],user))
    # No persistent device file. If /dev/tty isn't supported, refuse and
    # retain no raw hierarchy rather than using /sdcard or making a UI action.
    shown=parse_ui(dev.adb("shell","uiautomator","dump","/dev/tty"))
    final=recipe.observed(dev,lambda:recipe.snapshot(dev,owner,identity["apk_sha256"],user))
    require(shown["sequence"]==expected and (not after or shown["successful_check_shown"]),"EXPECTED_ACTIVE_GENERATION_NOT_OBSERVED")
    require(before.get("boot_id") is not None and before["boot_id"]==final.get("boot_id") and
            before["uptime_seconds"]<=final["uptime_seconds"],"DEVICE_REBOOTED_DURING_OBSERVATION")
    return {"device_binding":binding,"boot_id":before["boot_id"],
            "uptime_before":before["uptime_seconds"],"uptime_after":final["uptime_seconds"],
            "vpn_owner_before":True,"vpn_owner_after":True,**shown}


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()


def baseline_read(path,pin,identity,seed):
    raw=scope.bounded(path,16384)
    require(isinstance(pin,str) and PIN.fullmatch(pin) and scope.sha(raw)==pin,"BASELINE_PIN_REQUIRED")
    r=json.loads(raw,object_pairs_hook=recipe.unique)
    require(canonical(r)==raw and r.get("schema")=="pepouz.ads-renewal-device.v1" and
            r.get("status")=="BASELINE_OBSERVED" and r.get("identity")==identity and
            r.get("seed_sequence")==seed and NONCE.fullmatch(r.get("nonce","")) is not None,
            "BASELINE_IDENTITY_MISMATCH")
    o=r["observation"]
    require(o.get("sequence")==seed and o.get("vpn_owner_before") is True and o.get("vpn_owner_after") is True and
            PIN.fullmatch(o.get("device_binding","")) is not None and isinstance(o.get("boot_id"),str) and
            0<=o["uptime_before"]<=o["uptime_after"] and type(r.get("observed_ms")) is int,
            "BASELINE_OBSERVATION_INVALID")
    return r


def compare(baseline,observed,now):
    before=baseline["observation"]
    require(observed["device_binding"]==before["device_binding"] and observed["boot_id"]==before["boot_id"] and
            observed["uptime_before"]>before["uptime_after"] and now>baseline["observed_ms"],"DEVICE_OR_INTERVAL_CHANGED")
    require(observed["sequence"]==before["sequence"]+1 and observed["successful_check_shown"] is True,
            "AUTOMATIC_SUCCESSOR_NOT_OBSERVED")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("phase",choices=("baseline","after"))
    for name in ("unsigned-apk","signed-apk","verification","sdk","psl","scoped-handoff","output"):
        p.add_argument("--"+name,type=Path,required=True)
    for name in ("expected-unsigned-sha256","scoped-handoff-sha256"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--baseline",type=Path);p.add_argument("--baseline-sha256")
    p.add_argument("--successor-manifest",type=Path);p.add_argument("--successor-sha256")
    a=p.parse_args();a.candidate_version="0.9.4"
    try:
        require(not a.output.exists() and not a.output.is_symlink() and a.output.parent.is_dir(),"NEW_REPORT_REQUIRED")
        identity=recipe.verify_local(a)
        r=scope.load_report(a.scoped_handoff,a.scoped_handoff_sha256)
        seed=r["sequence"];now=time.time_ns()//1000000;started=now
        if a.phase=="after":
            require(all(x is not None for x in (a.baseline,a.baseline_sha256,a.successor_manifest,a.successor_sha256)),
                    "AFTER_EVIDENCE_REQUIRED")
            prior=baseline_read(a.baseline,a.baseline_sha256,identity,seed)
            target=verify_successor(a.scoped_handoff,a.scoped_handoff_sha256,a.successor_manifest,a.successor_sha256,a.psl,now)
            nonce=prior["nonce"];expected=target["sequence"]
            require(input("Confirmer AUCUNE actualisation manuelle, reinstallation ou redemarrage depuis la baseline ? OUI : ").strip()=="OUI",
                    "AUTOMATION_DECLARATION_REQUIRED")
        else:
            require(all(x is None for x in (a.baseline,a.baseline_sha256,a.successor_manifest,a.successor_sha256)),
                    "BASELINE_ONLY")
            nonce=secrets.token_hex(16);expected=seed
        require(input("Telephone de test, Pepouz Reglages > Mises a jour visibles, protections actives, lecture locale unique ? OUI : ").strip()=="OUI",
                "CONSENT_REQUIRED")
        dev=load("collect-j3-device");owner=load("qualify-private-vpn-owner")
        # Use the known SDK path on Windows rather than requiring adb on PATH.
        adb=a.sdk/"platform-tools"/("adb.exe" if os.name=="nt" else "adb")
        require(adb.is_file(),"ADB_UNAVAILABLE")
        def command(*args):
            result=subprocess.run([str(adb),*args],capture_output=True,text=True,encoding="utf-8",errors="replace",timeout=30)
            require(result.returncode==0,"ADB_READ_FAILED")
            return result.stdout.strip()
        dev.adb=command
        observed=collect(dev,owner,identity,nonce,expected,after=a.phase=="after")
        now=time.time_ns()//1000000
        require(started<=now<r["expires_ms"] and (a.phase=="baseline" or now<target["expires_ms"]),"OBSERVATION_TIME_INVALID")
        report={"schema":"pepouz.ads-renewal-device.v1","identity":identity,"seed_sequence":seed,
                "nonce":nonce,"observed_ms":now,"observation":observed,
                "operational_approval":False,"publication_authorized":False}
        if a.phase=="after":
            compare(prior,observed,now)
            report.update(status="REPORTED_AUTOMATIC_ADS_SUCCESSOR_OBSERVED",baseline_sha256=a.baseline_sha256,
                          successor=target,operator_declared_no_manual_refresh=True,
                          continuous_vpn_ownership_verified=False)
        else:report["status"]="BASELINE_OBSERVED"
        raw=canonical(report)
        with a.output.open("xb") as f:f.write(raw)
        print("Rapport public :",a.output)
        print("SHA256 :",scope.sha(raw))
        print("Etat :",report["status"])
        return 0
    except (ValueError,TypeError,KeyError,OSError,RuntimeError,ET.ParseError,zipfile.BadZipFile,subprocess.SubprocessError,EOFError):
        print("Recette de renouvellement refusee ou incomplete. Aucune modification du VPN.")
        return 1


if __name__=="__main__":raise SystemExit(main())
