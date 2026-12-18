#!/usr/bin/env python3
"""Read-only independent final APK checks. Never signs, installs or publishes.
A successful report is binary evidence, not approval of operation or delivery.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time
import zipfile

ROOT=Path(__file__).resolve().parents[1]
PACKAGE="fr.bloquepub.app"
G3={"signed-advertising-manifest.txt":"ce6afbb1023cf1bffd0b8430b025c22154b945f1105e26547a804ea5a558ab98",
    "signed-advertising-domains.txt":"89884d23414c56418ebc2701b2503fa3875d808ccd68aa72831a456c57c7fb3c",
    "signed-advertising-public.der":"416af051202d96d7da8be16de5dd25597696297ebfd20a0d0640aa5fedef7c10",
    "ADS-ATTRIBUTION.txt":"0842cc9c10f66fcb57aa62254c6081609ff64146b580fe1ddb7f76a61423ddbf"}
KEY="e4fe85b88fa2e4d75b579e9e3d87801cf03af79aec1ca9491f36b3c0e305dd36"
PSL="16b42002aa6f83a7763c4cdbd399ecf738460377d447e362884495545afd60a3"
MARKERS=(b"PEPOUZE TEST REPORT v2",b"bp-memory-foreground",b"bp-memory-background",b"endurance-report.txt",b"PEPOUZ_OFFICIAL_ADS_FRESH_PASS",b"PEPOUZ_OFFICIAL_ADS_RENEWAL_PASS")

def load(name):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/f'{name}.py')
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

def digest(data): return hashlib.sha256(data).hexdigest()

def identity(badging, tree, signature, version, code, cert):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+",version) or not 1<=code<=2100000000 or not re.fullmatch(r"[0-9a-f]{64}",cert):
        raise ValueError("Invalid independent expectations")
    lines=re.findall(r"(?m)^package: name='([^']+)' versionCode='([^']+)' versionName='([^']+)'(?:\s|$)",badging)
    if lines!=[(PACKAGE,str(code),version)]: raise ValueError("Final package/version mismatch")
    if re.search(r"(?m)^application-debuggable\b",badging) or any(x in tree for x in ('DohRecipeActivity','VpnRecipeActivity','TestCenterActivity')):
        raise ValueError("Development activity or debuggable APK")
    for attr in ('debuggable','testOnly','allowBackup','usesCleartextTraffic'):
        values=re.findall(r"(?m)^\s*A: android:"+attr+r"\([^)]*\)=\(type 0x12\)(0x[0-9a-fA-F]+)\s*$",tree)
        # Default Android debuggable/testOnly false; allowBackup/cleartext must be explicit false.
        if len(values)>1 or (not values and (attr in ('allowBackup','usesCleartextTraffic') or re.search(r'android:'+attr+r'\(',tree))) or any(int(v,16)!=0 for v in values):
            raise ValueError("Unsafe or ambiguous manifest attribute: "+attr)
    pins=re.findall(r"(?m)^Signer #\d+ certificate SHA-256 digest: ([0-9a-fA-F]{64})\s*$",signature)
    if [p.lower() for p in pins]!=[cert]: raise ValueError("Unexpected APK signer")
    if not re.search(r"(?m)^Verified using v[23](?:\.1)? scheme .*: true\s*$",signature): raise ValueError("APK v2/v3 signature required")

def contents(z, pins=G3):
    names=z.namelist()
    if len(names)!=len(set(names)): raise ValueError("Duplicate APK entries")
    for n in names:
        if n.startswith('assets/'):
            base=n.removeprefix('assets/')
            if base.startswith(('recipe-ads-','experimental-','signed-security-')) or base.lower().endswith(('.pem','.key','.p12','.jks')):
                raise ValueError("Unapproved or development asset: "+base)
            if base.startswith('signed-advertising-') and base not in pins: raise ValueError("Unreviewed advertising asset")
    data={name:z.read('assets/'+name) for name in pins}
    if any(digest(data[name])!=pin for name,pin in pins.items()): raise ValueError("Reviewed asset mismatch")
    if not z.getinfo('assets/RUST-NOTICES.txt').file_size: raise ValueError("Missing notices")
    dex=[z.read(n) for n in names if re.fullmatch(r'classes\d*\.dex',n)]
    if not dex or any(marker in d for d in dex for marker in MARKERS): raise ValueError("Development code in final binary")
    return data

def verify(apk,sdk,psl,version,code,cert,expected_hash):
    if not re.fullmatch(r'[0-9a-f]{64}',expected_hash): raise ValueError('Expected independent APK SHA-256 required')
    with tempfile.TemporaryDirectory(prefix='pepouz-final-verify-') as tmp:
        root=Path(tmp); snapshot=root/'candidate.apk'
        with Path(apk).open('rb') as f: data=f.read(5*1024*1024+1)
        if not 0<len(data)<5*1024*1024 or digest(data)!=expected_hash: raise ValueError('APK size or identity mismatch')
        snapshot.write_bytes(data);load('check-tcp-apk').check(snapshot)
        tools=Path(sdk)/'build-tools'/'35.0.0'
        def tool(name,*args):
            import os
            suffix=('.bat' if name=='apksigner' else '.exe') if os.name=='nt' else ''
            return subprocess.check_output([str(tools/(name+suffix)),*args],text=True,timeout=60)
        sig=tool('apksigner','verify','--verbose','--print-certs',str(snapshot))
        identity(tool('aapt','dump','badging',str(snapshot)),tool('aapt','dump','xmltree',str(snapshot),'AndroidManifest.xml'),sig,version,code,cert)
        tool('zipalign','-c','-P','16','4',str(snapshot))
        with zipfile.ZipFile(snapshot) as z: files=contents(z)
        for name,raw in files.items(): (root/name).write_bytes(raw)
        review=load('verify-filter-bundle').verify_ads_only((root/'signed-advertising-manifest.txt',root/'signed-advertising-domains.txt',ROOT/'docs/codex/anchors/ads-public.pem','adaway',2,KEY,G3['signed-advertising-domains.txt']),Path(psl),PSL,time.time_ns()//1000000)['advertising']
        if review['sequence']!=3 or review['der_sha256']!=G3['signed-advertising-public.der']: raise ValueError('Unexpected signed generation or key')
        return {'schema':'pepouz-final-apk-binary-review-v1','apk_sha256':expected_hash,'apk_bytes':len(data),'package':PACKAGE,'version':version,'version_code':code,'signer_sha256':cert,'signed_ads':review,'binary_checks':'passed','runtime_qualification':False,'publication_authorized':False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('apk','sdk','psl','report'):p.add_argument('--'+name,type=Path,required=True)
    for name in ('version','cert-sha256','apk-sha256'):p.add_argument('--'+name,required=True)
    p.add_argument('--version-code',type=int,required=True);a=p.parse_args()
    if a.report.exists():p.error('new report required')
    try:
        result=verify(a.apk,a.sdk,a.psl,a.version,a.version_code,a.cert_sha256,a.apk_sha256)
        with a.report.open('x',encoding='utf-8') as f:json.dump(result,f,indent=2,sort_keys=True);f.write('\n')
    except (ValueError,KeyError,OSError,zipfile.BadZipFile,subprocess.SubprocessError) as e:p.exit(1,'Final binary verification refused: '+str(e)+'\n')
    print('PEPOUZ_FINAL_BINARY_CHECKS_PASS (not operational approval)')

if __name__=='__main__':main()
