#!/usr/bin/env python3
"""Explicitly consented installation on a disposable physical Android test device."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import shutil
import tempfile
import time

ROOT=Path(__file__).resolve().parent
PKG="fr.bloquepub.app.experimental"
FILES=("signed-advertising-public.der","signed-advertising-manifest.txt","signed-advertising-domains.txt")

def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/(name+".py"))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def run(*args, data=None, timeout=120):
    return subprocess.run(list(map(str,args)),input=data,stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,check=True,timeout=timeout).stdout

def install(a):
    device=load("collect-j3-device")
    acquisition=load("acquire-j3-adaway")
    if a.output.exists() or not a.output.parent.is_dir() or ROOT.parent in a.output.resolve().parents:
        raise ValueError("use a new report outside checkout")
    if not re.fullmatch(r"[0-9a-f]{64}",a.apk_sha256) or sha(a.apk)!=a.apk_sha256:
        raise ValueError("APK digest mismatch")
    # Inspect the exact package before any installation. Never accept production APKs.
    info=run("aapt","dump","badging",a.apk).decode("utf-8","replace")
    if not re.search(r"(?m)^package: name='fr\.bloquepub\.app\.experimental' ",info) or "application-debuggable" not in info:
        raise ValueError("expected experimental debug APK")
    device.require_physical()
    existing=device.adb("shell","pm","list","packages",PKG).splitlines()
    if "package:"+PKG in existing:
        raise ValueError("experimental package already installed; explicitly uninstall it before a fresh recipe")
    with tempfile.TemporaryDirectory() as work:
        root=Path(work)
        # Work from one immutable local snapshot, not an operator path that
        # can change while the source is acquired.
        apk=root/"candidate.apk"
        shutil.copyfile(a.apk,apk)
        if sha(apk)!=a.apk_sha256:
            raise ValueError("APK snapshot mismatch")
        candidate=root/"candidate"
        # Reuse an independently reviewed local acquisition when available;
        # never silently fetch a different corpus if the operator selected one.
        local=getattr(a,"candidate",None)
        if local is None:
            report=acquisition.acquire(a.psl,a.psl_sha256,candidate)
        else:
            local=local.resolve()
            if not getattr(a,"rights_reviewed",False):
                raise ValueError("local candidate requires explicit rights review")
            for name,limit in (("source.hosts",16777216),("candidate.txt",4194304),
                               ("ATTRIBUTION.txt",65536),("review.json",65536)):
                with (local/name).open("rb") as stream:
                    data=stream.read(limit+1)
                if len(data)>limit:
                    raise ValueError("candidate file too large")
                candidate.mkdir(exist_ok=True)
                (candidate/name).write_bytes(data)
            verified=acquisition.verify_acquired(candidate,a.psl,a.psl_sha256)
            if verified["candidate_sha256"]!=getattr(a,"body_sha256",None) or verified["attribution_sha256"]!=getattr(a,"attribution_sha256",None):
                raise ValueError("local candidate differs from reviewed pins")
            report=json.loads((candidate/"review.json").read_text(encoding="utf-8"))
        # Preserve the source declaration and conversion review before the
        # temporary acquisition directory disappears. No private key in evidence.
        attribution=(candidate/"ATTRIBUTION.txt").read_text(encoding="utf-8")
        if not attribution.strip() or len(attribution.encode("utf-8"))>65536:
            raise ValueError("invalid attribution evidence")
        if sha(candidate/"candidate.txt")!=report["candidate_sha256"]:
            raise ValueError("candidate digest mismatch")
        private=root/"temporary-private.pem"
        public=root/"public.pem"
        signed=root/"signed"
        run("openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",private)
        run("openssl","pkey","-in",private,"-pubout","-out",public)
        expiry=time.time_ns()//1000000+7*86400000
        options={"feed":candidate/"candidate.txt","private-key":private,"public-key":public,
                 "psl":a.psl,"psl-sha256":a.psl_sha256,"body-sha256":report["candidate_sha256"],
                 "public-key-sha256":sha(public),"source":"j3-live-recipe","sequence":1,"floor":0,
                 "expires-ms":expiry,"output":signed}
        run(sys.executable,ROOT/"prepare-ads-distribution.py",*[v for k,x in options.items() for v in ("--"+k,x)])
        private.unlink()
        if sha(apk)!=a.apk_sha256:
            raise ValueError("APK changed before installation")
        device.require_physical()
        if "package:"+PKG in device.adb("shell","pm","list","packages",PKG).splitlines():
            raise ValueError("experimental package appeared during preparation")
        # No replacement, no uninstall, no automatic consent or VPN launch.
        # Modern adb defaults to reinstall; explicitly opt out. Unsupported
        # platform-tools must fail closed instead of retrying with replacement.
        run("adb","install","--no-reinstall",apk)
        if device.installed_apk_hash(PKG)!=a.apk_sha256:
            raise ValueError("installed APK mismatch")
        try:
            run("adb","shell","run-as",PKG,"mkdir","-p","files/live-ads-input")
            for name in FILES:
                data=(signed/name).read_bytes()
                run("adb","shell","-T",f"run-as {PKG} sh -c 'cat > files/live-ads-input/{name}'",data=data)
                returned=run("adb","exec-out","run-as",PKG,"cat","files/live-ads-input/"+name)
                if returned!=data:
                    raise ValueError("device file mismatch")
            run("adb","shell","run-as",PKG,"touch","files/live-ads-input/vpn-recipe-enabled")
        except BaseException:
            # Do not mask the original failure if the device disconnects.
            try:
                run("adb","shell","run-as",PKG,"rm","-rf","files/live-ads-input")
            except (OSError,subprocess.SubprocessError):
                pass
            raise
        result={"schema":"pepouz-physical-setup-v1","apk_sha256":a.apk_sha256,
                "source_sha256":report["source_sha256"],"candidate_sha256":report["candidate_sha256"],
                "source_review":report,"source_attribution":attribution,
                "rules":report["conversion"]["candidate_domains"],"expires_ms":expiry,
                "assets_sha256":{n:sha(signed/n) for n in FILES},
                "status":"INSTALLED_NOT_QUALIFIED","operational_approval":False,
                "publication_authorized":False,"vpn_started":False}
        with a.output.open("x",encoding="utf-8") as out:
            json.dump(result,out,indent=2,sort_keys=True)
        return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("apk","psl","output"):
        p.add_argument("--"+n,type=Path,required=True)
    for n in ("apk-sha256","psl-sha256"):
        p.add_argument("--"+n,required=True)
    p.add_argument("--candidate",type=Path)
    p.add_argument("--body-sha256")
    p.add_argument("--attribution-sha256")
    p.add_argument("--rights-reviewed",action="store_true")
    p.add_argument("--consent-install-and-network",action="store_true",required=True)
    a=p.parse_args()
    if a.candidate is None and (a.body_sha256 or a.attribution_sha256 or a.rights_reviewed):
        p.error("local review arguments require --candidate")
    if a.candidate is not None and not (a.body_sha256 and a.attribution_sha256 and a.rights_reviewed):
        p.error("local candidate requires both reviewed pins and rights review")
    try:
        install(a)
    except (ValueError,OSError,RuntimeError,subprocess.SubprocessError):
        p.exit(1,"Setup refused or incomplete; check device and prerequisites. No release approval.\n")
    print("INSTALLED_NOT_QUALIFIED. Launch the experimental app and grant VPN consent manually.")

if __name__=="__main__":
    main()
