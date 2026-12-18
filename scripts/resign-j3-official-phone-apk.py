#!/usr/bin/env python3
"""Re-sign a verified private G2/G3 qualification APK locally, without rebuilding.
The operator owns the persistent test key. Never sign a production package here.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PASSWORDS = ("PEPOUZ_QUALIFICATION_STORE_PASSWORD", "PEPOUZ_QUALIFICATION_KEY_PASSWORD")
MAX_APK = 5 * 1024 * 1024

def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT/"scripts"/(name+".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()

def payload(apk):
    """Compare every non-signature ZIP entry, not only the filter assets."""
    out, total = {}, 0
    with zipfile.ZipFile(apk) as z:
        if len(z.namelist()) != len(set(z.namelist())):
            raise ValueError("duplicate APK entry")
        for entry in z.infolist():
            name = entry.filename
            if re.fullmatch(r"META-INF/(?:MANIFEST\.MF|[^/]+\.(?:SF|RSA|DSA|EC)|SIG-[^/]+)",name,re.I):
                continue
            total += entry.file_size
            if total > 128*1024*1024:
                raise ValueError("APK expanded size exceeds bound")
            with z.open(entry) as stream:
                out[name] = hashlib.file_digest(stream,"sha256").hexdigest()
    return out

def resign(a):
    if not a.consent_local_signing:
        raise ValueError("explicit local signing consent required")
    if os.environ.get("CI") or os.environ.get("BP_KEYSTORE"):
        raise ValueError("local qualification only")
    output, key = a.output.resolve(), a.qualification_keystore.resolve()
    if output.exists() or not output.parent.is_dir() or ROOT in output.parents or output==ROOT:
        raise ValueError("new output directory outside checkout required")
    if a.qualification_keystore.is_symlink() or not key.is_file() or ROOT in key.parents:
        raise ValueError("dedicated local keystore required")
    if not all(re.fullmatch(r"[a-fA-F0-9]{64}",p) for p in (a.apk_sha256,a.qualification_cert_sha256)):
        raise ValueError("independent input and signer pins required")
    env = os.environ.copy()
    if any(not env.get(p) for p in PASSWORDS):
        raise ValueError("qualification passwords required")
    public_env = {k:v for k,v in env.items() if k not in PASSWORDS}
    for p in PASSWORDS:
        os.environ.pop(p,None)
    with a.evidence.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw)>65536:
        raise ValueError("evidence too large")
    evidence = json.loads(raw)
    if (evidence.get("schema")!="pepouz-j3-preview-apk-verification-v1" or
        evidence.get("apk_sha256")!=a.apk_sha256.lower() or
        evidence.get("apk_signature_verified") is not True or
        evidence.get("asset_identity_verified") is not True or
        evidence.get("publication_authorized") is not False):
        raise ValueError("invalid input build evidence")
    sdk = a.sdk.resolve()/"build-tools"/"35.0.0"
    signer = sdk/("apksigner.bat" if os.name=="nt" else "apksigner")
    aligner = sdk/("zipalign.exe" if os.name=="nt" else "zipalign")
    aapt = sdk/("aapt.exe" if os.name=="nt" else "aapt")
    if not all(p.is_file() for p in (signer,aligner,aapt)):
        raise ValueError("Android build-tools 35.0.0 required")
    builder = load("build-j3-local-phone-preview")
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        work = Path(tmp)
        source, candidate = work/"source.apk",work/"Pepouz-qualification.apk"
        with a.apk.open("rb") as stream:
            data = stream.read(MAX_APK+1)
        if not 0<len(data)<MAX_APK or hashlib.sha256(data).hexdigest()!=a.apk_sha256.lower():
            raise ValueError("input APK pin or size mismatch")
        source.write_bytes(data)
        del data
        original_signer = builder.signer_fingerprint(signer,source,public_env)
        if original_signer!=evidence.get("apk_signer_certificate_sha256"):
            raise ValueError("source signer mismatch")
        badging = subprocess.check_output([str(aapt),"dump","badging",str(source)],env=public_env,text=True,timeout=60)
        if not re.search(r"^package: name='fr\.bloquepub\.app\.experimental' ",badging,re.M):
            raise ValueError("not a qualification package")
        review = work/"review.json"
        review.write_text(json.dumps({"schema":"pepouz-j3-local-preview-v1",
            "operational_approval":False,"publication_authorized":False,
            "rights_review_operator_declared":True,"assets_sha256":evidence.get("assets_sha256")}),encoding="utf-8")
        verifier = load("verify-j3-phone-preview-apk")
        verifier.verify(source,review)
        stage = load("stage-j3-phone-preview")
        sequence=getattr(a,"official_sequence",3)
        if sequence not in (2,3):
            raise ValueError("unreviewed official generation")
        with zipfile.ZipFile(source) as z:
            for name,pin in (("signed-advertising-domains.txt",stage.OFFICIAL_PINS["body_sha256"]),
                             ("signed-advertising-manifest.txt",stage.OFFICIAL_GENERATIONS[sequence][0]),
                             ("signed-advertising-public.der",stage.OFFICIAL_DER)):
                if hashlib.sha256(z.read("assets/"+name)).hexdigest()!=pin:
                    raise ValueError("not reviewed official generation")
            lines = z.read("assets/signed-advertising-manifest.txt").decode("ascii").splitlines()
            if lines[2]!=str(sequence) or int(lines[3]) <= time.time_ns()//1000000:
                raise ValueError("reviewed generation differs or has expired")
        subprocess.run([str(signer),"sign","--ks",str(key),"--ks-key-alias","pepouz-qualification",
                        "--ks-pass","env:"+PASSWORDS[0],"--key-pass","env:"+PASSWORDS[1],
                        "--out",str(candidate),str(source)],env=env,check=True,timeout=60)
        pin = builder.signer_fingerprint(signer,candidate,public_env)
        if pin!=a.qualification_cert_sha256.lower():
            raise ValueError("qualification signer mismatch")
        subprocess.run([str(aligner),"-c","-P","16","4",str(candidate)],env=public_env,check=True,timeout=60)
        if candidate.stat().st_size>=MAX_APK or payload(source)!=payload(candidate):
            raise ValueError("APK payload changed or exceeds size limit")
        result = verifier.verify(candidate,review)
        result.update(apk_signature_verified=True,apk_alignment_verified=True,
            apk_signer_certificate_sha256=pin,apk_signer_mode="operator-pinned-qualification",
            source_apk_sha256=a.apk_sha256.lower(),source_apk_signer_certificate_sha256=original_signer,
            checkout_commit=evidence.get("checkout_commit"),payload_unchanged=True)
        output.mkdir()
        try:
            shutil.copyfile(candidate,output/candidate.name)
            (output/"verification.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n",encoding="utf-8")
        except BaseException:
            shutil.rmtree(output)
            raise

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("apk","evidence","sdk","qualification-keystore","output"):
        p.add_argument("--"+name,type=Path,required=True)
    for name in ("apk-sha256","qualification-cert-sha256"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--official-sequence",type=int,choices=(2,3),default=3)
    p.add_argument("--consent-local-signing",action="store_true",required=True)
    a=p.parse_args()
    try:
        resign(a)
    except (ValueError,OSError,KeyError,zipfile.BadZipFile,subprocess.SubprocessError):
        p.exit(1,"Qualification signing refused or incomplete; no APK delivered.\n")
    print("Private APK re-signed locally; payload verified, no release authorization.")

if __name__=="__main__":
    main()
