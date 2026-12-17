#!/usr/bin/env python3
"""Build a reviewed local experimental phone APK; never upload or activate official trust."""
import argparse
import importlib.util
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
QUALIFICATION_PASSWORDS = ('PEPOUZ_QUALIFICATION_STORE_PASSWORD', 'PEPOUZ_QUALIFICATION_KEY_PASSWORD')

def signer_fingerprint(signer, apk, env):
    report = subprocess.check_output([str(signer), 'verify', '--verbose', '--print-certs', str(apk)], env=env, text=True, timeout=60)
    pins = re.findall(r'^Signer #\d+ certificate SHA-256 digest: ([0-9a-fA-F]{64})\s*
def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--staged", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--sdk", required=True, type=Path)
    p.add_argument("--gradle", default="gradle")
    p.add_argument("--qualification-keystore", type=Path, help="Operator-owned dedicated persistent test key, outside checkout")
    p.add_argument("--qualification-cert-sha256", help="Independently recorded expected APK signer certificate SHA256")
    a = p.parse_args()
    if (a.qualification_keystore is None) != (a.qualification_cert_sha256 is None):
        p.error("qualification keystore and certificate pin must be provided together")
    qualification_key = None
    if a.qualification_keystore is not None:
        qualification_key = a.qualification_keystore.resolve()
        if a.qualification_keystore.is_symlink() or not qualification_key.is_file() or ROOT in qualification_key.parents:
            p.error("dedicated local keystore must be a regular file outside checkout")
        if not re.fullmatch(r"[a-fA-F0-9]{64}", a.qualification_cert_sha256):
            p.error("invalid qualification certificate pin")
        if any(not os.environ.get(k) for k in QUALIFICATION_PASSWORDS):
            p.error("qualification passwords required in environment, never command arguments")
    elif any(k in os.environ for k in QUALIFICATION_PASSWORDS):
        p.error("refusing silent fallback to temporary debug signer")
    staged, output = a.staged.resolve(), a.output.resolve()
    if os.environ.get("CI") or os.environ.get("BP_KEYSTORE"):
        p.error("local experimental build only; no release credentials")
    if ROOT in output.parents or output == ROOT or output.exists() or ROOT in staged.parents or staged == ROOT:
        p.error("use reviewed staging and new output outside checkout")
    if not (staged/"preview-review.json").is_file() or not (staged/"assets").is_dir():
        p.error("missing reviewed staging")
    if staged in output.parents or output in staged.parents or output == staged:
        p.error("staging and output must be separate")
    sdk = a.sdk.resolve()
    suffix = ".bat" if os.name == "nt" else ""
    signer = sdk/"build-tools"/"35.0.0"/("apksigner"+suffix)
    aligner = sdk/"build-tools"/"35.0.0"/("zipalign"+(".exe" if os.name=="nt" else ""))
    if not signer.is_file() or not aligner.is_file():
        p.error("Android build-tools 35.0.0 required")
    gradle = shutil.which(a.gradle)
    if gradle is None:
        p.error("Gradle executable unavailable")
    for abi in ("arm64-v8a","armeabi-v7a","x86","x86_64"):
        if not (ROOT/"app/src/main/jniLibs"/abi/"libbloquepub_tcp_spike.so").is_file():
            p.error("all four prebuilt native libraries required")
    spec = importlib.util.spec_from_file_location("verify",ROOT/"scripts/verify-j3-phone-preview-apk.py")
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)
    env = dict(os.environ, ANDROID_HOME=str(sdk), ANDROID_SDK_ROOT=str(sdk))
    # Never expose signing credentials to Gradle or verifier subprocesses.
    signing_env = env.copy()
    for key in QUALIFICATION_PASSWORDS:
        env.pop(key, None)
    if not output.parent.is_dir():
        p.error("output parent must exist")
    apk = ROOT/"app/build/outputs/apk/debug/app-debug.apk"
    try:
        # Never mistake an older APK for a successful build.
        apk.unlink(missing_ok=True)
        subprocess.run([gradle,"--no-daemon","--no-build-cache","--no-configuration-cache",
                        "--dependency-verification","strict",":app:assembleDebug",
                        "-PpepouzExperimental=true","-PpepouzVpnRecipe=true",
                        "-PpepouzLocalPreviewAssets="+str(staged/"assets")],
                        cwd=ROOT,env=env,check=True)
        with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
            candidate=Path(tmp)/"Pepouze-local-preview.apk"
            shutil.copyfile(apk,candidate)
            if qualification_key is not None:
                # The SDK re-signs the debug APK in the private temporary directory.
                # A password is never part of argv or the output report.
                subprocess.run([str(signer),"sign","--ks",str(qualification_key),
                                "--ks-key-alias","pepouz-qualification",
                                "--ks-pass","env:"+QUALIFICATION_PASSWORDS[0],
                                "--key-pass","env:"+QUALIFICATION_PASSWORDS[1],
                                str(candidate)],env=signing_env,check=True,timeout=60)
            pin=signer_fingerprint(signer,candidate,env)
            if qualification_key is not None and pin!=a.qualification_cert_sha256.lower():
                raise ValueError("Qualification signer certificate mismatch; no APK delivered")
            result=verifier.verify(candidate,staged/"preview-review.json")
            result["apk_signer_certificate_sha256"]=pin
            result["apk_signer_mode"]="operator-pinned-qualification" if qualification_key is not None else "debug-unpinned"
            subprocess.run([str(aligner),"-c","-P","16","4",str(candidate)],env=env,check=True)
            result["apk_signature_verified"]=True
            result["apk_alignment_verified"]=True
            result["checkout_commit"]=subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True).strip()
            output.mkdir()
            try:
                shutil.copyfile(candidate,output/candidate.name)
                (output/"verification.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n",encoding="utf-8")
                (output/"SHA256SUMS").write_bytes((result["apk_sha256"]+"  "+candidate.name+"\n").encode("ascii"))
            except BaseException:
                shutil.rmtree(output)
                raise
    finally:
        apk.unlink(missing_ok=True)
    print("Local experimental APK verified; physical execution and publication not authorized.")

if __name__=="__main__":
    main()
, report, re.MULTILINE)
    if len(pins) != 1:
        raise ValueError('Expected exactly one verified APK signing certificate')
    return pins[0].lower()

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--staged", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--sdk", required=True, type=Path)
    p.add_argument("--gradle", default="gradle")
    a = p.parse_args()
    staged, output = a.staged.resolve(), a.output.resolve()
    if os.environ.get("CI") or os.environ.get("BP_KEYSTORE"):
        p.error("local experimental build only; no release credentials")
    if ROOT in output.parents or output == ROOT or output.exists() or ROOT in staged.parents or staged == ROOT:
        p.error("use reviewed staging and new output outside checkout")
    if not (staged/"preview-review.json").is_file() or not (staged/"assets").is_dir():
        p.error("missing reviewed staging")
    if staged in output.parents or output in staged.parents or output == staged:
        p.error("staging and output must be separate")
    sdk = a.sdk.resolve()
    suffix = ".bat" if os.name == "nt" else ""
    signer = sdk/"build-tools"/"35.0.0"/("apksigner"+suffix)
    aligner = sdk/"build-tools"/"35.0.0"/("zipalign"+(".exe" if os.name=="nt" else ""))
    if not signer.is_file() or not aligner.is_file():
        p.error("Android build-tools 35.0.0 required")
    gradle = shutil.which(a.gradle)
    if gradle is None:
        p.error("Gradle executable unavailable")
    for abi in ("arm64-v8a","armeabi-v7a","x86","x86_64"):
        if not (ROOT/"app/src/main/jniLibs"/abi/"libbloquepub_tcp_spike.so").is_file():
            p.error("all four prebuilt native libraries required")
    spec = importlib.util.spec_from_file_location("verify",ROOT/"scripts/verify-j3-phone-preview-apk.py")
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)
    env = dict(os.environ, ANDROID_HOME=str(sdk), ANDROID_SDK_ROOT=str(sdk))
    if not output.parent.is_dir():
        p.error("output parent must exist")
    apk = ROOT/"app/build/outputs/apk/debug/app-debug.apk"
    try:
        # Never mistake an older APK for a successful build.
        apk.unlink(missing_ok=True)
        subprocess.run([gradle,"--no-daemon","--no-build-cache","--no-configuration-cache",
                        "--dependency-verification","strict",":app:assembleDebug",
                        "-PpepouzExperimental=true","-PpepouzVpnRecipe=true",
                        "-PpepouzLocalPreviewAssets="+str(staged/"assets")],
                        cwd=ROOT,env=env,check=True)
        with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
            candidate=Path(tmp)/"Pepouze-local-preview.apk"
            shutil.copyfile(apk,candidate)
            result=verifier.verify(candidate,staged/"preview-review.json")
            subprocess.run([str(signer),"verify","--verbose",str(candidate)],env=env,check=True)
            subprocess.run([str(aligner),"-c","-P","16","4",str(candidate)],env=env,check=True)
            result["apk_signature_verified"]=True
            result["apk_alignment_verified"]=True
            result["checkout_commit"]=subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True).strip()
            output.mkdir()
            try:
                shutil.copyfile(candidate,output/candidate.name)
                (output/"verification.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n",encoding="utf-8")
                (output/"SHA256SUMS").write_bytes((result["apk_sha256"]+"  "+candidate.name+"\n").encode("ascii"))
            except BaseException:
                shutil.rmtree(output)
                raise
    finally:
        apk.unlink(missing_ok=True)
    print("Local experimental APK verified; physical execution and publication not authorized.")

if __name__=="__main__":
    main()
