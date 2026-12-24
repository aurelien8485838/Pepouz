#!/usr/bin/env python3
"""Export/verify only public evidence before the first offline root signature."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import zipfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"filter-lab"))
import ads_pages_layout as layout
import ads_pages_worker as worker
import recovery
import trust_policy as trust

spec=importlib.util.spec_from_file_location("capture",ROOT/"scripts/capture-ads-transition-inputs.py")
capture=importlib.util.module_from_spec(spec);spec.loader.exec_module(capture)
ROLES=("root","delegate","security-reserved")
LIMITS={**{"capture/previous/"+n:l for n,l in layout.LIMITS.items()},
        "capture/previous-pins.json":16384,"capture/direct-public.pem":16384,
        "capture/public_suffix_list.dat":4194304,"capture/capture.json":16384}
for role in ROLES:
    LIMITS.update({role+"-anchor/ads-public.pem":16384,role+"-anchor/ads-public.der":1024,
                   role+"-anchor/anchor-review.json":4096})
REPORT="public-review.json"
ARCHIVE_LIMIT=sum(LIMITS.values())+65536


def canonical_json(raw):
    obj=json.loads(raw)
    if raw!=trust.canonical(obj):
        raise ValueError("noncanonical public evidence")
    return obj


def review(files,generation,manifest_pin,now_ms,*,expected_pins=None,
           expected_key=capture.official.KEY,expected_der=capture.DIRECT_DER,
           expected_psl=capture.reference.PSL):
    if (set(files)!=set(LIMITS) or any(type(b)!=bytes or not 0<len(b)<=LIMITS[n] for n,b in files.items())
            or not trust.number(now_ms)):
        raise ValueError("public evidence inventory or clock")
    pins=capture.pins_for(generation,manifest_pin) if expected_pins is None else expected_pins
    raw=files["capture/previous-pins.json"]
    if canonical_json(raw)!=pins:
        raise ValueError("independent direct inventory mismatch")
    previous={n:files["capture/previous/"+n] for n in layout.LIMITS}
    if layout.identity(previous)!=pins or layout.generation(previous)!=generation:
        raise ValueError("previous snapshot changed")
    direct=files["capture/direct-public.pem"];psl=files["capture/public_suffix_list.dat"]
    if (trust.digest(direct)!=expected_key or trust.identity(direct,expected_key)[1]!=expected_der
            or trust.digest(psl)!=expected_psl):
        raise ValueError("direct key or PSL mismatch")
    with tempfile.TemporaryDirectory() as work:
        t=Path(work)
        for n,b in {"manifest":previous[layout.MANIFEST],"body":previous[layout.BODY],
                    "direct":direct,"psl":psl}.items():
            (t/n).write_bytes(b)
        verified=recovery.crypto.verifier.verify_ads_only(
            (t/"manifest",t/"body",t/"direct","adaway",generation-1,expected_key,pins[layout.BODY]),
            t/"psl",expected_psl,now_ms)["advertising"]
        if verified["sequence"]!=generation or verified["der_sha256"]!=expected_der:
            raise ValueError("direct signature identity")
        if expected_pins is None and (verified["domains"]!=6538 or
                (generation==3 and verified["expires_ms"]!=capture.official.G3_EXPIRY)):
            raise ValueError("official direct generation identity")
        checked_capture={"schema":"pepouz.ads-transition-capture.v1","generation":generation,
            "previous_pins_sha256":trust.digest(raw),"direct_sha256":expected_key,
            "direct_der_sha256":expected_der,"psl_sha256":expected_psl,
            "expires_ms":verified["expires_ms"],"domains":verified["domains"],
            "publication_authorized":False,"operational_approval":False}
        if canonical_json(files["capture/capture.json"])!=checked_capture:
            raise ValueError("capture report changed")
        identities={trust.identity(direct,expected_key)[0]}
        anchors={}
        for role in ROLES:
            prefix=role+"-anchor/"
            pem=files[prefix+"ads-public.pem"];der=files[prefix+"ads-public.der"]
            path=t/"key.pem";path.write_bytes(pem)
            # Canonical public SPKI only, no appended PEM blocks or metadata.
            canonical=subprocess.run(["openssl","pkey","-pubin","-in",str(path),"-pubout"],
                check=True,capture_output=True,timeout=15).stdout
            if canonical.replace(b"\r\n",b"\n")!=pem.replace(b"\r\n",b"\n"):
                raise ValueError("noncanonical public PEM")
            modulus,der_pin=recovery.crypto.verifier.key_identity(path,trust.digest(pem))
            if modulus.bit_length()!=3072 or trust.digest(der)!=der_pin:
                raise ValueError("public RSA-3072 identity differs")
            identity=trust.digest(str(modulus).encode("ascii"))
            if identity in identities:
                raise ValueError("root, direct and family keys must be distinct")
            identities.add(identity)
            info={"schema":"pepouz-ads-anchor-v1","family":"advertising","algorithm":"RSA-3072",
                  "pem_sha256":trust.digest(pem),"der_sha256":der_pin,"operational_approval":False}
            # Require the precise generated receipt, not arbitrary fields.
            if files[prefix+"anchor-review.json"].replace(b"\r\n",b"\n")!=(json.dumps(info,indent=2,sort_keys=True)+"\n").encode():
                raise ValueError("public anchor report differs")
            anchors[role]={"pem_sha256":info["pem_sha256"],"der_sha256":der_pin}
    return {"schema":"pepouz.ads-offline-public-review.v1","capture":checked_capture,
            "anchors":anchors,"files_sha256":{n:trust.digest(b) for n,b in files.items()},
            "publication_authorized":False,"operational_approval":False}


def export(workspace,archive,generation,manifest_pin,now_ms):
    public=Path(workspace)/"public"
    if public.is_symlink() or not public.is_dir():
        raise ValueError("public workspace required")
    files={}
    for n,limit in LIMITS.items():
        path=public/n
        if any(p.is_symlink() for p in path.parents if p!=public.parent):
            raise ValueError("symlinked public evidence refused")
        files[n]=worker.bounded(path,limit)
    report=review(files,generation,manifest_pin,now_ms)
    archive=Path(archive)
    if archive.suffix.lower()!=".zip" or archive.is_symlink() or archive.exists():
        raise ValueError("new public review ZIP required")
    with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_STORED) as z:
        for n,b in sorted(dict(files,**{REPORT:trust.canonical(report)}).items()):
            z.writestr(n,b)
    return report


def verify(archive,generation,manifest_pin,now_ms):
    archive=Path(archive)
    if archive.is_symlink() or not archive.is_file() or not 0<archive.stat().st_size<=ARCHIVE_LIMIT:
        raise ValueError("public review archive bounds")
    with zipfile.ZipFile(archive) as z:
        limits=dict(LIMITS,**{REPORT:32768})
        entries=z.infolist()
        if len(entries)!=len(limits) or {i.filename for i in entries}!=set(limits):
            raise ValueError("unexpected public review archive entries")
        for i in entries:
            if (i.compress_type!=zipfile.ZIP_STORED or i.flag_bits&1
                    or not 0<i.file_size<=limits[i.filename] or i.compress_size!=i.file_size):
                raise ValueError("public review archive entry bounds")
        files={n:z.read(n) for n in LIMITS}
        report=review(files,generation,manifest_pin,now_ms)
        if z.read(REPORT)!=trust.canonical(report):
            raise ValueError("public review report changed")
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode",choices=("export","verify"))
    p.add_argument("--workspace",type=Path)
    p.add_argument("--archive",required=True,type=Path)
    p.add_argument("--generation",type=int,choices=(3,4),default=3)
    p.add_argument("--manifest-sha256")
    a=p.parse_args()
    try:
        now=time.time_ns()//1000000
        if a.mode=="export" and a.workspace is not None:
            result=export(a.workspace,a.archive,a.generation,a.manifest_sha256,now)
        elif a.mode=="verify" and a.workspace is None:
            result=verify(a.archive,a.generation,a.manifest_sha256,now)
        else:
            raise ValueError("workspace only for export")
        print(json.dumps(result,indent=2,sort_keys=True))
        return 0
    except (ValueError,TypeError,KeyError,OSError,zipfile.BadZipFile,subprocess.SubprocessError):
        print("Public review refused. Preserve keys; never share the private directory.")
        return 1


if __name__=="__main__":
    raise SystemExit(main())
