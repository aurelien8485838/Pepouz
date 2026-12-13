#!/usr/bin/env python3
"""Build a reviewed local experimental phone APK; never upload or activate official trust."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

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
