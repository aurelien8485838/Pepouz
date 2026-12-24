"""Offline verifier for an independently pinned Pépouz’ Filter Lab initial V2 handoff."""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import tempfile

PREFIX="signed-advertising-"
ROOT_KEY="signed-root-public.der"
DELEGATE=PREFIX+"public.der"
DIRECT=PREFIX+"previous-direct.der"
SCOPE=PREFIX+"delegation-v2.txt"
SIGNATURE=PREFIX+"delegation-v2.sig"
MANIFEST=PREFIX+"manifest.txt"
BODY=PREFIX+"domains.txt"
ATTR="ADS-ATTRIBUTION.txt"
LIMITS={ROOT_KEY:1024,DELEGATE:1024,DIRECT:1024,SCOPE:1024,SIGNATURE:512,
        MANIFEST:2048,BODY:4194304,ATTR:131073}
DIRECT_PIN="416af051202d96d7da8be16de5dd25597696297ebfd20a0d0640aa5fedef7c10"
FIELDS={"schema","request_sha256","root_der_sha256","scope_sha256","delegate_der_sha256",
        "previous_direct_der_sha256","assets_sha256","hosting_sha256","checkpoint_sha256",
        "sequence","expires_ms","local_seed_verified","host_readback_verified",
        "publication_authorized","operational_approval"}
PINS={"root_der_sha256":ROOT_KEY,"scope_sha256":SCOPE,"delegate_der_sha256":DELEGATE,
      "previous_direct_der_sha256":DIRECT}
DAY=86400000

def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(obj):return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
def pin(value):return isinstance(value,str) and re.fullmatch(r"[0-9a-f]{64}",value) is not None
def integer(value):return type(value) is int and 0<=value<2**63

def bounded(path,limit):
    path=Path(path)
    if path.is_symlink() or not path.is_file():raise ValueError("regular public file required")
    with path.open("rb") as f:raw=f.read(limit+1)
    if not 0<len(raw)<=limit:raise ValueError("public file bounds")
    return raw

def report(raw,expected):
    if not pin(expected) or sha(raw)!=expected:raise ValueError("independent handoff SHA256 required")
    r=json.loads(raw)
    if (type(r) is not dict or set(r)!=FIELDS or canonical(r)!=raw or
        r["schema"]!="pepouz.initial-ads-transition-handoff.v1" or
        r["local_seed_verified"] is not True or any(r[k] is not False for k in
            ("host_readback_verified","publication_authorized","operational_approval")) or
        not integer(r["sequence"]) or r["sequence"]<=3 or not integer(r["expires_ms"])):
        raise ValueError("invalid private transition report")
    p=r["assets_sha256"]
    if (type(p) is not dict or set(p)!=set(LIMITS) or any(not pin(x) for x in p.values()) or
        any(r[field]!=p[name] for field,name in PINS.items()) or p[DIRECT]!=DIRECT_PIN or
        not pin(r["request_sha256"]) or not pin(r["checkpoint_sha256"])):
        raise ValueError("transition inventory or predecessor mismatch")
    hosting=r["hosting_sha256"]
    if (type(hosting) is not dict or set(hosting)!={"_headers",MANIFEST,BODY,"ATTRIBUTION.txt","PEPOUZE-CHANGES.txt"} or
        any(not pin(x) for x in hosting.values()) or any(hosting[n]!=p[n] for n in (MANIFEST,BODY))):
        raise ValueError("hosting inventory mismatch")
    return r

def load_report(path,expected):return report(bounded(path,16384),expected)

def openssl(*args, data=None):
    return subprocess.run(["openssl",*map(str,args)],input=data,check=True,capture_output=True,timeout=15).stdout

def review(files,r,psl,psl_pin,now):
    if set(files)!=set(LIMITS) or any(type(b) is not bytes or not 0<len(b)<=LIMITS[n] or
            sha(b)!=r["assets_sha256"][n] for n,b in files.items()):
        raise ValueError("scoped asset inventory mismatch")
    scope=files[SCOPE].split(b"\n")
    if len(scope)!=12 or scope[:3]!=[b"pepouze.feed-delegation.v2",b"pepouze.advertising-feed.v1",b"adaway"] or scope[-1]:
        raise ValueError("invalid scope envelope")
    numeric=[scope[i] for i in (3,4,5,6,9,10)]
    if any(not re.fullmatch(rb"0|[1-9][0-9]{0,18}",x) for x in numeric):
        raise ValueError("noncanonical scope number")
    epoch,floor,issued,expires,minimum,maximum=map(int,numeric)
    if (not all(integer(x) for x in (epoch,floor,issued,expires,minimum,maximum,now)) or
        epoch<=0 or floor<3 or minimum!=floor+1 or minimum!=r["sequence"] or maximum<minimum or maximum-minimum>=8 or
        not issued<=now<expires or expires-issued>90*DAY or not now<r["expires_ms"]<=expires or
        scope[7]!=sha(files[DELEGATE]).encode() or scope[8]!=sha(files[BODY]).encode()):
        raise ValueError("scope bounds or corpus mismatch")
    spec=importlib.util.spec_from_file_location("static_export",Path(__file__).with_name("export-j3-static-hosting.py"))
    exporter=importlib.util.module_from_spec(spec);spec.loader.exec_module(exporter)
    notice=exporter.transformation_notice("adaway",r["sequence"],sha(files[BODY]))
    suffix=b"\n"+notice
    if not files[ATTR].endswith(suffix):raise ValueError("transformation notice absent")
    original=files[ATTR][:-len(suffix)]
    if not 0<len(original)<=65536 or sha(original)!=r["hosting_sha256"]["ATTRIBUTION.txt"] or sha(notice)!=r["hosting_sha256"]["PEPOUZE-CHANGES.txt"]:
        raise ValueError("attribution differs from hosting")
    with tempfile.TemporaryDirectory() as tmp:
        work=Path(tmp);mods=[]
        for n in (ROOT_KEY,DELEGATE,DIRECT):
            der=work/n;der.write_bytes(files[n])
            pem=work/(n+".pem");pem.write_bytes(openssl("pkey","-pubin","-inform","DER","-in",der,"-pubout"))
            if openssl("pkey","-pubin","-in",pem,"-outform","DER")!=files[n]:
                raise ValueError("noncanonical public key")
            match=re.fullmatch(rb"Modulus=([0-9A-Fa-f]+)\r?\n",openssl("rsa","-pubin","-in",pem,"-modulus","-noout"))
            if not match or not 2048<=int(match[1],16).bit_length()<=4096:raise ValueError("invalid RSA key")
            mods.append(int(match[1],16))
        if len(set(mods))!=3:raise ValueError("independent key roles required")
        sig=work/SIGNATURE;sig.write_bytes(files[SIGNATURE])
        openssl("dgst","-sha256","-verify",work/(ROOT_KEY+".pem"),"-signature",sig,
                "-sigopt","rsa_padding_mode:pkcs1",data=files[SCOPE])
        for n in (MANIFEST,BODY):(work/n).write_bytes(files[n])
        spec=importlib.util.spec_from_file_location("bundle",Path(__file__).with_name("verify-filter-bundle.py"))
        bundle=importlib.util.module_from_spec(spec);spec.loader.exec_module(bundle)
        pem=work/(DELEGATE+".pem")
        result=bundle.verify_ads_only((work/MANIFEST,work/BODY,pem,"adaway",floor,sha(pem.read_bytes()),sha(files[BODY])),
                     Path(psl),psl_pin,now)["advertising"]
        if (result["sequence"],result["expires_ms"],result["der_sha256"])!=(r["sequence"],r["expires_ms"],r["delegate_der_sha256"]):
            raise ValueError("seed differs from reviewed handoff")
    return dict(result,profile="ads-scoped-v2",scope_sha256=r["scope_sha256"],root_der_sha256=r["root_der_sha256"],
                previous_direct_der_sha256=r["previous_direct_der_sha256"],scope_expires_ms=expires)

def read_assets(directory,r):
    directory=Path(directory)
    if directory.is_symlink() or not directory.is_dir() or {p.name for p in directory.iterdir()}!=set(LIMITS):
        raise ValueError("exact public Android handoff required")
    return {n:bounded(directory/n,limit) for n,limit in LIMITS.items()}

def declaration(r):
    # All interpolated values independently validated hex pins, not arbitrary Java.
    for field in PINS:
        if not pin(r[field]):raise ValueError("invalid source pin")
    return ('static final Configuration APPROVED = Configuration.scopedAdvertising(new Profile("adaway",\n'
            '            "https://pepouze-filters.pages.dev/signed-advertising-domains.txt",\n'
            '            "https://pepouze-filters.pages.dev/signed-advertising-manifest.txt",\n'
            f'            "{r["delegate_der_sha256"]}"), "{r["root_der_sha256"]}",\n'
            f'            "{r["scope_sha256"]}", "{r["previous_direct_der_sha256"]}",\n'
            '            "https://pepouze-filters.pages.dev/signed-advertising-mandate.txt");')
