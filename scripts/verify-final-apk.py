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
PACKAGE="fr.pepouz.app"
G3={"signed-advertising-manifest.txt":"ce6afbb1023cf1bffd0b8430b025c22154b945f1105e26547a804ea5a558ab98",
    "signed-advertising-domains.txt":"89884d23414c56418ebc2701b2503fa3875d808ccd68aa72831a456c57c7fb3c",
    "signed-advertising-public.der":"416af051202d96d7da8be16de5dd25597696297ebfd20a0d0640aa5fedef7c10",
    "ADS-ATTRIBUTION.txt":"0842cc9c10f66fcb57aa62254c6081609ff64146b580fe1ddb7f76a61423ddbf"}
KEY="e4fe85b88fa2e4d75b579e9e3d87801cf03af79aec1ca9491f36b3c0e305dd36"
PSL="16b42002aa6f83a7763c4cdbd399ecf738460377d447e362884495545afd60a3"
MARKERS=(b"PEPOUZ TEST REPORT v2",b"PEPOUZ TEST REPORT v2",b"bp-memory-foreground",b"bp-memory-background",b"endurance-report.txt",b"PEPOUZ_OFFICIAL_ADS_FRESH_PASS",b"PEPOUZ_OFFICIAL_ADS_RENEWAL_PASS")

def load(name):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/f'{name}.py')
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

def digest(data): return hashlib.sha256(data).hexdigest()

# Independent release surface contract, reviewed against app/src/main/AndroidManifest.xml.
PERMISSIONS = frozenset('android.permission.'+p for p in (
    'INTERNET','ACCESS_NETWORK_STATE','FOREGROUND_SERVICE','FOREGROUND_SERVICE_SPECIAL_USE',
    'POST_NOTIFICATIONS','RECEIVE_BOOT_COMPLETED','REQUEST_INSTALL_PACKAGES'))
COMPONENTS = {
    ('activity','MainActivity'):(True,None),
    ('service','DnsVpn'):(True,'android.permission.BIND_VPN_SERVICE'),
    ('service','RefreshJob'):(True,'android.permission.BIND_JOB_SERVICE'),
    ('receiver','BootReceiver'):(False,None),
    ('receiver','QuickReceiver'):(False,None),
    ('service','QuickTile'):(True,'android.permission.BIND_QUICK_SETTINGS_TILE'),
    ('provider','ApkProvider'):(False,None),
}

def manifest_surface(badging, tree, application_id=PACKAGE):
    # aapt badging returns the permissions of the merged binary manifest.
    # Require the exact reviewed surface; missing permissions are regressions too.
    permissions=re.findall(r"(?m)^uses-permission(?:-sdk-23)?: name='([^']+)'",badging)
    if len(permissions)!=len(PERMISSIONS) or set(permissions)!=PERMISSIONS:
        raise ValueError("Unexpected or missing manifest permissions")
    for label,expected in (('sdkVersion','26'),('targetSdkVersion','35')):
        if re.findall(r"(?m)^"+label+r":'([^']+)'",badging)!=[expected]:
            raise ValueError("Unexpected Android SDK floor or target")
    # Parse direct attributes on each component, not nested intent-filter
    # attributes. Component names may be relative or fully qualified.
    nodes=[]
    stack=[]
    for line in tree.splitlines():
        element=re.match(r"^( *)E: ([^ ]+)(?: |$)",line)
        attr=re.match(r"^( +)A: android:([A-Za-z]+)\([^)]*\)=(.*)$",line)
        if element:
            depth=len(element[1])
            while stack and stack[-1][0]>=depth: stack.pop()
            node=(depth,element[2],{},stack[-1][1] if stack else None)
            nodes.append(node);stack.append(node)
        elif attr and stack:
            name=attr[2]; values=stack[-1][2]
            if name in values: raise ValueError("Duplicate manifest attribute")
            values[name]=attr[3]
    def string(attrs,name):
        if name not in attrs: return None
        m=re.fullmatch(r'"([^"]+)"(?: \(Raw: "[^"]+"\))?',attrs[name])
        if not m: raise ValueError("Ambiguous manifest string: "+name)
        return m[1]
    def boolean(attrs,name):
        m=re.fullmatch(r'\(type 0x12\)0x([0-9a-fA-F]+)',attrs.get(name,''))
        if not m or int(m[1],16) not in (0,1,0xffffffff):
            raise ValueError("Explicit manifest boolean required: "+name)
        return bool(int(m[1],16))
    applications=[n for n in nodes if n[1]=='application' and n[3]=='manifest']
    if len(applications)!=1: raise ValueError("Unexpected application declaration")
    if 'permission' in applications[0][2]: raise ValueError("Unexpected application permission")
    actual={}
    for _,kind,attrs,parent in nodes:
        if kind not in ('activity','activity-alias','service','receiver','provider'): continue
        if parent!='application': raise ValueError("Unexpected component nesting")
        name=string(attrs,'name')
        if not name: raise ValueError("Missing component name")
        if name.startswith('.'): name=PACKAGE+name
        elif '.' not in name: name=PACKAGE+'.'+name
        if not name.startswith(PACKAGE+'.'): raise ValueError("Unexpected component namespace")
        component=(kind,name[len(PACKAGE)+1:])
        if component in actual: raise ValueError("Duplicate manifest component")
        actual[component]=(boolean(attrs,'exported'),string(attrs,'permission'))
        if component==('provider','ApkProvider'):
            if (string(attrs,'authorities')!=application_id+'.apk' or boolean(attrs,'grantUriPermissions')
                    or any(p in attrs for p in ('readPermission','writePermission'))):
                raise ValueError("Unexpected APK provider access")
    if actual!=COMPONENTS: raise ValueError("Unexpected or unprotected Android component")
    grants=[attrs for _,kind,attrs,parent in nodes if kind=='grant-uri-permission' and parent=='provider']
    if len(grants)!=1 or set(grants[0])!={'pathPrefix'} or string(grants[0],'pathPrefix')!='/update/':
        raise ValueError("Unexpected APK URI grant scope")
    if any(kind=='path-permission' for _,kind,_,_ in nodes):
        raise ValueError("Unexpected APK path permission")

def manifest_identity(badging, tree, version, code):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+",version) or not 1<=code<=2100000000:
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
    manifest_surface(badging,tree)

def identity(badging, tree, signature, version, code, cert):
    manifest_identity(badging,tree,version,code)
    if not re.fullmatch(r"[0-9a-f]{64}",cert): raise ValueError("Invalid independent certificate pin")
    pins=re.findall(r"(?m)^Signer #\d+ certificate SHA-256 digest: ([0-9a-fA-F]{64})\s*$",signature)
    if [p.lower() for p in pins]!=[cert]: raise ValueError("Unexpected APK signer")
    if not re.search(r"(?m)^Verified using v[23](?:\.1)? scheme .*: true\s*$",signature): raise ValueError("APK v2/v3 signature required")

def threats_anchor():
    """The reviewed public key of the threat list, or None while the owner has not created it."""
    p=ROOT/'docs/codex/anchors/threats-public.der'
    if not p.is_file(): return None
    raw=p.read_bytes()
    # DER of an RSA-3072 public key: fixed header, 384-byte modulus, exponent 65537.
    if len(raw)!=422 or raw[:33]!=bytes.fromhex('308201a2300d06092a864886f70d01010105000382018f003082018a0282018100') or raw[-5:]!=bytes.fromhex('0203010001'):
        raise ValueError("Invalid threat-list public key")
    return raw

def contents(z, pins=G3):
    names=z.namelist()
    if len(names)!=len(set(names)): raise ValueError("Duplicate APK entries")
    for n in names:
        if n.startswith('assets/'):
            base=n.removeprefix('assets/')
            if base=='signed-security-public.der' and threats_anchor() is not None and z.read(n)==threats_anchor(): continue
            if base.startswith(('recipe-ads-','experimental-','signed-security-')) or base.lower().endswith(('.pem','.key','.p12','.jks')):
                raise ValueError("Unapproved or development asset: "+base)
            if base.startswith('signed-') and base not in pins: raise ValueError("Unreviewed advertising asset")
    # Rules written by us and shipped as they are: absent from versions up to 0.9.5, never different from the reviewed source.
    for name in ('never-blocked.txt','reinforced.txt'):
        if 'assets/'+name in names and z.read('assets/'+name)!=(ROOT/'app/src/main/assets'/name).read_bytes():
            raise ValueError("Shipped rules differ from source: "+name)
    limits=load('scoped-ads-handoff').LIMITS
    if any(not 0<z.getinfo('assets/'+name).file_size<=limits[name] for name in pins):
        raise ValueError("Reviewed asset size")
    data={name:z.read('assets/'+name) for name in pins}
    if any(digest(data[name])!=pin for name,pin in pins.items()): raise ValueError("Reviewed asset mismatch")
    if not z.getinfo('assets/RUST-NOTICES.txt').file_size: raise ValueError("Missing notices")
    dex=[z.read(n) for n in names if re.fullmatch(r'classes\d*\.dex',n)]
    if not dex or any(marker in d for d in dex for marker in MARKERS): raise ValueError("Development code in final binary")
    if 'signed-root-public.der' in pins:
        v2=load('scoped-ads-handoff')
        # Presence is an extra sanity check, not proof of control flow.
        if any(not any(pins[name].encode("ascii") in d for d in dex) for name in v2.PINS.values()):
            raise ValueError("Missing compiled scoped profile pins")
    return data

def scoped_report(version,code,scoped):
    v2=(("0.9.6",43),("0.9.7",44),("0.9.8",45),("0.9.9",46),("0.9.10",47),("0.9.11",48),("0.9.0",49),("0.9.1",50),("0.9.2",51),("0.9.3",52),("0.9.4",53),("0.9.5",54))
    if (version in dict(v2) or code in dict(v2).values() or scoped is not None):
        if (version,code) not in v2 or scoped is None:
            raise ValueError("V2 candidate requires independent scoped handoff")
        return load('scoped-ads-handoff').load_report(*scoped)
    return None

def ads_review(root,files,psl,report):
    if report is not None:
        return load('scoped-ads-handoff').review(files,report,psl,PSL,time.time_ns()//1000000)
    for name,raw in files.items(): (root/name).write_bytes(raw)
    review=load('verify-filter-bundle').verify_ads_only((root/'signed-advertising-manifest.txt',root/'signed-advertising-domains.txt',ROOT/'docs/codex/anchors/ads-public.pem','adaway',2,KEY,G3['signed-advertising-domains.txt']),Path(psl),PSL,time.time_ns()//1000000)['advertising']
    if review['sequence']!=3 or review['der_sha256']!=G3['signed-advertising-public.der']: raise ValueError('Unexpected signed generation or key')
    return review

def inspect_unsigned(apk,sdk,psl,version,code,expected_hash,*,scoped=None):
    """Same package/assets/architecture checks before local signing; no signer claim."""
    import os
    report=scoped_report(version,code,scoped)
    if not re.fullmatch(r'[0-9a-f]{64}',expected_hash): raise ValueError('Expected independent APK SHA-256 required')
    with tempfile.TemporaryDirectory(prefix='pepouz-private-unsigned-') as tmp:
        root=Path(tmp);snapshot=root/'candidate.apk'
        with Path(apk).open('rb') as f: data=f.read(5*1024*1024+1)
        if not 0<len(data)<5*1024*1024 or digest(data)!=expected_hash: raise ValueError('APK size or identity mismatch')
        snapshot.write_bytes(data);load('check-tcp-apk').check(snapshot)
        tools=Path(sdk)/'build-tools'/'35.0.0'
        def tool(name,*args):
            suffix=('.bat' if name=='apksigner' else '.exe') if os.name=='nt' else ''
            return subprocess.check_output([str(tools/(name+suffix)),*args],text=True,timeout=60)
        manifest_identity(tool('aapt','dump','badging',str(snapshot)),tool('aapt','dump','xmltree',str(snapshot),'AndroidManifest.xml'),version,code)
        tool('zipalign','-c','-P','16','4',str(snapshot))
        with zipfile.ZipFile(snapshot) as z:
            files=contents(z,G3 if report is None else report["assets_sha256"])
            if any(re.fullmatch(r'META-INF/(?:[^/]+\.(?:RSA|DSA|EC|SF)|SIG-[^/]+|MANIFEST\.MF)',n,re.I) for n in z.namelist()):
                raise ValueError('Unexpected APK signature entry')
            if b'APK Sig Block 42' in data: raise ValueError('Unexpected APK signing block')
        review=ads_review(root,files,psl,report)
        result={'schema':'pepouz-private-production-unsigned-v1','apk_sha256':expected_hash,'apk_bytes':len(data),
                'package':PACKAGE,'version':version,'version_code':code,'signed_ads':review,
                'unsigned_binary_checks':'passed','apk_signature_verified':False,
                'runtime_qualification':False,'publication_authorized':False,'operational_approval':False}
        if report is not None:result['scoped_handoff_sha256']=scoped[1]
        return result


def verify(apk,sdk,psl,version,code,cert,expected_hash,*,scoped=None):
    report=scoped_report(version,code,scoped)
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
        with zipfile.ZipFile(snapshot) as z: files=contents(z,G3 if report is None else report["assets_sha256"])
        review=ads_review(root,files,psl,report)
        result={'schema':'pepouz-final-apk-binary-review-v1','apk_sha256':expected_hash,'apk_bytes':len(data),'package':PACKAGE,'version':version,'version_code':code,'signer_sha256':cert,'signed_ads':review,'binary_checks':'passed','runtime_qualification':False,'publication_authorized':False}
        if report is not None:result['scoped_handoff_sha256']=scoped[1]
        return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('apk','sdk','psl','report'):p.add_argument('--'+name,type=Path,required=True)
    for name in ('version','cert-sha256','apk-sha256'):p.add_argument('--'+name,required=True)
    p.add_argument('--version-code',type=int,required=True)
    p.add_argument('--scoped-handoff',type=Path);p.add_argument('--scoped-handoff-sha256')
    a=p.parse_args()
    if (a.scoped_handoff is None)!=(a.scoped_handoff_sha256 is None):p.error('both scoped handoff arguments required')
    scoped=None if a.scoped_handoff is None else (a.scoped_handoff,a.scoped_handoff_sha256)
    if a.report.exists():p.error('new report required')
    try:
        result=verify(a.apk,a.sdk,a.psl,a.version,a.version_code,a.cert_sha256,a.apk_sha256,scoped=scoped)
        with a.report.open('x',encoding='utf-8') as f:json.dump(result,f,indent=2,sort_keys=True);f.write('\n')
    except (ValueError,KeyError,OSError,zipfile.BadZipFile,subprocess.SubprocessError) as e:p.exit(1,'Final binary verification refused: '+str(e)+'\n')
    print('PEPOUZ_FINAL_BINARY_CHECKS_PASS (not operational approval)')

if __name__=='__main__':main()
