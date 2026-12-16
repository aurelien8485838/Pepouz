#!/usr/bin/env python3
"""Export only the reviewed public static files, never publish them."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import time
from urllib.parse import urlsplit

def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+".py"))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def cloudflare_headers(body_url, manifest_url):
    """Static-only root deployment; the config never contains private material."""
    routes=load("prepare-ads-distribution")
    body=urlsplit(routes.route(body_url))
    manifest=urlsplit(routes.route(manifest_url))
    if (body.hostname!=manifest.hostname
            or body.path!="/signed-advertising-domains.txt"
            or manifest.path!="/signed-advertising-manifest.txt"):
        raise ValueError("Cloudflare profile requires one host and canonical root filenames")
    return ("/*\n"
            "  Cache-Control: no-store\n"
            "  X-Content-Type-Options: nosniff\n").encode("ascii")

def transformation_notice(source, sequence, body_sha256):
    """Deterministic supplement; original upstream attribution remains unchanged."""
    if source != "adaway":
        raise ValueError("transformation notice requires reviewed AdAway source")
    return (
        f"Pépouz’ — Advertising filter, generation {sequence}\n"
        "Derived from the AdAway default blocklist by Kicelo, Dominik Schuermann and upstream contributors.\n"
        "Source: https://adaway.org/hosts.txt\n"
        "Contributor history: https://github.com/AdAway/adaway.github.io/commits/master\n"
        "License: CC BY 3.0 Unported, https://creativecommons.org/licenses/by/3.0/\n"
        "Changes by Pépouz’: hostname extraction, normalization, deduplication, exclusion of local entries and conversion into exact-domain rules without suffix expansion.\n"
        "Adapted list under CC BY 3.0; no additional restrictions on licensed reuse. Signature authenticates distribution, not endorsement.\n"
        "Original attribution retained in ATTRIBUTION.txt.\n"
        f"Adapted list SHA-256: {body_sha256}\n"
    ).encode("utf-8")

def export(a):
    verifier=load("verify-filter-bundle")
    acquisition=load("acquire-j3-adaway")
    delivery=a.delivery.resolve()
    output=a.output.resolve()
    checkout=Path(__file__).resolve().parents[1]
    if output.exists() or output==checkout or checkout in output.parents or delivery in output.parents or output in delivery.parents:
        raise ValueError("use new independent output outside checkout")
    if not a.rights_reviewed:
        raise ValueError("operator review required")
    report=json.loads(verifier.v.bounded(delivery/"delivery-review.json",65536))
    if report.get("schema")!="pepouz-j3-offline-delivery-v1" or report.get("operational_approval") is not False or report.get("publication_authorized") is not False:
        raise ValueError("invalid delivery report")
    for field,value in (("source",a.source),("reviewed_key_sha256",a.key_sha256),
        ("reviewed_body_sha256",a.body_sha256),("reviewed_psl_sha256",a.psl_sha256),
        ("body_url",a.body_url),("manifest_url",a.manifest_url)):
        if report.get(field)!=value:
            raise ValueError("delivery identity differs: "+field)
    reviewed=acquisition.verify_acquired(a.candidate,a.psl,a.psl_sha256)
    if reviewed["candidate_sha256"]!=a.body_sha256 or reviewed["attribution_sha256"]!=a.attribution_sha256:
        raise ValueError("candidate differs from review")
    profile=getattr(a,"hosting_profile","generic")
    if profile not in ("generic","cloudflare-static"):
        raise ValueError("unsupported hosting profile")
    headers=cloudflare_headers(a.body_url,a.manifest_url) if profile=="cloudflare-static" else None
    dist=delivery/"distribution"
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        root=Path(tmp)
        names=("signed-advertising-domains.txt","signed-advertising-manifest.txt","ATTRIBUTION.txt")
        for name,src,limit in ((names[0],dist/names[0],4194304),(names[1],dist/names[1],2048),
                (names[2],a.candidate/names[2],65536)):
            (root/name).write_bytes(verifier.v.bounded(src,limit))
        sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
        if sha(root/names[2])!=a.attribution_sha256:
            raise ValueError("attribution changed")
        result=verifier.verify_ads_only((root/names[1],root/names[0],a.public_key,a.source,
            a.floor,a.key_sha256,a.body_sha256),a.psl,a.psl_sha256,time.time_ns()//1000000)["advertising"]
        if result["sequence"]!=report.get("sequence") or result["expires_ms"]!=report.get("expires_ms"):
            raise ValueError("signed identity mismatch")
        if sha(root/names[1])!=a.manifest_sha256:
            raise ValueError("manifest differs from independently reviewed pin")
        routes=load("prepare-ads-distribution")
        if routes.route(a.body_url)==routes.route(a.manifest_url):
            raise ValueError("distinct routes required")
        index={"schema":"pepouz-j3-static-export-v1","publication_authorized":False,
            "operational_approval":False,"body_url":a.body_url,"manifest_url":a.manifest_url,
            "sequence":result["sequence"],"expires_ms":result["expires_ms"],
            "files_sha256":{n:sha(root/n) for n in names}}
        notice = transformation_notice(a.source,result["sequence"],a.body_sha256) if a.source=="adaway" else None
        if notice is not None:
            index["files_sha256"]["PEPOUZE-CHANGES.txt"]=hashlib.sha256(notice).hexdigest()
        if headers is not None:
            index["hosting_profile"]=profile
            index["deployment_config_sha256"]={"_headers":hashlib.sha256(headers).hexdigest()}
        output.mkdir()
        try:
            public=output/"public"
            public.mkdir()
            for n in names:
                shutil.copyfile(root/n,public/n)
            if notice is not None:
                (public/"PEPOUZE-CHANGES.txt").write_bytes(notice)
            if headers is not None:
                (public/"_headers").write_bytes(headers)
            (output/"export-review.json").write_text(json.dumps(index,indent=2,sort_keys=True)+"\n",encoding="utf-8")
        except BaseException:
            shutil.rmtree(output)
            raise
    return index

def verify_export(a):
    verifier=load("verify-filter-bundle")
    routes=load("prepare-ads-distribution")
    root=a.export.resolve()
    public=root/"public"
    if public.is_symlink() or not public.is_dir():
        raise ValueError("invalid public directory")
    report_file=root/"export-review.json"
    if report_file.is_symlink():
        raise ValueError("symlinked review")
    report=json.loads(verifier.v.bounded(report_file,65536))
    if (report.get("schema")!="pepouz-j3-static-export-v1"
            or report.get("publication_authorized") is not False
            or report.get("operational_approval") is not False):
        raise ValueError("invalid export review")
    for field in ("body_url","manifest_url"):
        if report.get(field)!=routes.route(getattr(a,field)):
            raise ValueError("route differs from independent review")
    if a.body_url==a.manifest_url:
        raise ValueError("distinct routes required")
    names={"signed-advertising-domains.txt":(4194304,a.body_sha256),
           "signed-advertising-manifest.txt":(2048,a.manifest_sha256),
           "ATTRIBUTION.txt":(65536,a.attribution_sha256)}
    profile=getattr(a,"hosting_profile","generic")
    if profile not in ("generic","cloudflare-static"):
        raise ValueError("unsupported hosting profile")
    headers=cloudflare_headers(a.body_url,a.manifest_url) if profile=="cloudflare-static" else None
    expected=set(names)
    if a.source=="adaway":
        expected.add("PEPOUZE-CHANGES.txt")
    if headers is not None:
        expected.add("_headers")
    if {x.name for x in public.iterdir()}!=expected:
        raise ValueError("unexpected deployment entries")
    if any(x.is_symlink() or not x.is_file() for x in public.iterdir()):
        raise ValueError("nonregular deployment entry")
    digests={}
    with tempfile.TemporaryDirectory() as work:
        stage=Path(work)
        for name,(limit,pin) in names.items():
            data=verifier.v.bounded(public/name,limit)
            digests[name]=hashlib.sha256(data).hexdigest()
            if digests[name]!=pin:
                raise ValueError("deployment differs from independent pin: "+name)
            (stage/name).write_bytes(data)
        if a.source=="adaway":
            sequence=report.get("sequence")
            if type(sequence) is not int or sequence<1:
                raise ValueError("invalid notice sequence")
            notice=verifier.v.bounded(public/"PEPOUZE-CHANGES.txt",65536)
            if notice!=transformation_notice(a.source,sequence,a.body_sha256):
                raise ValueError("transformation notice differs")
            digests["PEPOUZE-CHANGES.txt"]=hashlib.sha256(notice).hexdigest()
        if report.get("files_sha256")!=digests:
            raise ValueError("export review digests differ")
        if headers is not None:
            actual=verifier.v.bounded(public/"_headers",1024)
            if actual!=headers or report.get("hosting_profile")!=profile or report.get("deployment_config_sha256")!={"_headers":hashlib.sha256(headers).hexdigest()}:
                raise ValueError("deployment configuration differs")
        elif "hosting_profile" in report or "deployment_config_sha256" in report:
            raise ValueError("unexpected deployment profile")
        result=verifier.verify_ads_only((stage/"signed-advertising-manifest.txt",
            stage/"signed-advertising-domains.txt",a.public_key,a.source,a.floor,
            a.key_sha256,a.body_sha256),a.psl,a.psl_sha256,time.time_ns()//1000000)["advertising"]
        if result["sequence"]!=report.get("sequence") or result["expires_ms"]!=report.get("expires_ms"):
            raise ValueError("signed identity differs from export review")
    return {"schema":"pepouz-j3-static-preflight-v1","technical_checks":"passed",
            "publication_authorized":False,"operational_approval":False,
            "sequence":result["sequence"],"expires_ms":result["expires_ms"],
            "files_sha256":digests,"hosting_profile":profile,
            "body_url":a.body_url,"manifest_url":a.manifest_url}

def verify_cli(argv):
    p=argparse.ArgumentParser(description="Revalidate a prepared static deployment offline; no publication")
    for n in ("export","public-key","psl"):
        p.add_argument("--"+n,type=Path,required=True)
    for n in ("source","key-sha256","body-sha256","psl-sha256","attribution-sha256","manifest-sha256","body-url","manifest-url"):
        p.add_argument("--"+n,required=True)
    p.add_argument("--floor",type=int,required=True)
    p.add_argument("--hosting-profile",choices=("generic","cloudflare-static"),default="generic")
    print(json.dumps(verify_export(p.parse_args(argv)),sort_keys=True))

def main():
    import sys
    if sys.argv[1:2]==["verify"]:
        return verify_cli(sys.argv[2:])
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("delivery","candidate","public-key","psl","output"):
        p.add_argument("--"+n,type=Path,required=True)
    for n in ("source","key-sha256","body-sha256","psl-sha256","attribution-sha256","manifest-sha256","body-url","manifest-url"):
        p.add_argument("--"+n,required=True)
    p.add_argument("--floor",type=int,required=True)
    p.add_argument("--hosting-profile",choices=("generic","cloudflare-static"),default="generic")
    p.add_argument("--rights-reviewed",action="store_true",required=True)
    print(json.dumps(export(p.parse_args()),sort_keys=True))

if __name__=="__main__":
    main()
