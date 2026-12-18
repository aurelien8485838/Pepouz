#!/usr/bin/env python3
"""Verify exact reviewed preview assets in a locally compiled APK; no publication."""
import argparse
import hashlib
import importlib.util
import json
import re
from pathlib import Path
import zipfile

EXPECTED={"signed-advertising-public.der","signed-advertising-manifest.txt",
          "signed-advertising-domains.txt","recipe-ads-pin.txt",
          "recipe-ads-phone-preview.txt","ADS-ATTRIBUTION.txt"}
FORBIDDEN={"recipe-ads-revision.txt","recipe-ads-next-body.txt","recipe-ads-next-manifest.txt"}

def verify(apk, review):
    with Path(review).open("rb") as f:
        raw=f.read(65537)
    if len(raw)>65536:
        raise ValueError("review too large")
    report=json.loads(raw)
    if (report.get("schema")!="pepouz-j3-local-preview-v1" or
        report.get("operational_approval") is not False or
        report.get("publication_authorized") is not False or
        report.get("rights_review_operator_declared") is not True):
        raise ValueError("invalid review")
    hashes=report.get("assets_sha256")
    if not isinstance(hashes,dict) or set(hashes)!=EXPECTED:
        raise ValueError("invalid asset inventory")
    with zipfile.ZipFile(apk) as z:
        names=z.namelist()
        if len(names)!=len(set(names)):
            raise ValueError("duplicate APK entries")
        for name in FORBIDDEN:
            if "assets/"+name in names:
                raise ValueError("technical fixture leaked into preview")
        for name,digest in hashes.items():
            entry=z.getinfo("assets/"+name)
            if not 0<entry.file_size<=4194304:
                raise ValueError("invalid asset size")
            if hashlib.sha256(z.read(entry)).hexdigest()!=digest:
                raise ValueError("APK asset digest mismatch: "+name)
        if z.read("assets/recipe-ads-phone-preview.txt")!=b"j3-phone-preview":
            raise ValueError("wrong preview marker")
        if any(n.lower().endswith((".pem",".key",".p12",".jks")) for n in names if n.startswith("assets/")):
            raise ValueError("unexpected key material")
    with Path(apk).open("rb") as f:
        apk_hash=hashlib.file_digest(f,"sha256").hexdigest()
    return {"schema":"pepouz-j3-preview-apk-verification-v1","apk_sha256":apk_hash,
            "assets_sha256":hashes,"asset_identity_verified":True,
            "apk_signature_verified":False,"android_execution_verified":False,
            "publication_authorized":False}

def verify_lean(apk, badging, tree):
    packages=re.findall(r"(?m)^package: name='([^']+)'",badging)
    if packages!=["fr.bloquepub.app.experimental.lean"]:
        raise ValueError("Wrong lean qualification package")
    if re.search(r"(?m)^application-debuggable\b",badging) or any(x in tree for x in ("TestCenterActivity","DohRecipeActivity","VpnRecipeActivity")):
        raise ValueError("Development activity in lean qualification")
    for attr in ("debuggable","testOnly","allowBackup","usesCleartextTraffic"):
        values=re.findall(r"(?m)^\s*A: android:"+attr+r"\([^)]*\)=\(type 0x12\)(0x[0-9a-fA-F]+)\s*$",tree)
        if len(values)>1 or (not values and (attr in ("allowBackup","usesCleartextTraffic") or re.search(r"android:"+attr+r"\(",tree))) or any(int(v,16)!=0 for v in values):
            raise ValueError("Unsafe lean manifest: "+attr)
    # Same merged-manifest security contract as production, with the distinct
    # lean application ID for the private APK provider authority.
    spec=importlib.util.spec_from_file_location('final_apk_review',Path(__file__).with_name('verify-final-apk.py'))
    review=importlib.util.module_from_spec(spec);spec.loader.exec_module(review)
    review.manifest_surface(badging,tree,application_id=packages[0])
    with zipfile.ZipFile(apk) as z:
        dex=[z.read(n) for n in z.namelist() if re.fullmatch(r"classes\d*\.dex",n)]
        markers=(b"PEPOUZE TEST REPORT v2",b"PEPOUZ TEST REPORT v2",b"bp-memory-foreground",b"bp-memory-background",b"endurance-report.txt",b"PEPOUZ_OFFICIAL_ADS_FRESH_PASS",b"PEPOUZ_OFFICIAL_ADS_RENEWAL_PASS")
        if not dex or any(marker in d for d in dex for marker in markers):
            raise ValueError("Development diagnostics in lean APK")
        if z.read("assets/recipe-ads-pin.txt")!=b"416af051202d96d7da8be16de5dd25597696297ebfd20a0d0640aa5fedef7c10":
            raise ValueError("Non-official lean anchor")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--apk",required=True,type=Path)
    p.add_argument("--review",required=True,type=Path)
    a=p.parse_args()
    try:
        print(json.dumps(verify(a.apk,a.review),sort_keys=True))
    except (ValueError,OSError,KeyError,zipfile.BadZipFile):
        p.exit(1,"Preview APK verification refused.\n")

if __name__=="__main__":
    main()
