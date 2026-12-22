#!/usr/bin/env python3
"""Explicit G4 Pages promotion. Default is key-free, read-only qualification.
No signing. No deploy unless separately authorized; never retries a deployment POST.
"""
import argparse
import base64
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import time
import urllib.error
import urllib.request
import uuid

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("preflight",ROOT/"scripts/prepare-g4-activation.py")
pre=importlib.util.module_from_spec(spec);spec.loader.exec_module(pre)
PROJECT="/accounts/81b4e8b5cc7a09489833801fdc27619e/pages/projects/pepouze-filters"
API="https://api.cloudflare.com/client/v4"
ASSETS={"/pages/assets/check-missing","/pages/assets/upload","/pages/assets/upsert-hashes"}

MANDATE="signed-advertising-mandate.txt"

def inventory_id(pins):
    return hashlib.sha256(json.dumps(pins,sort_keys=True,separators=(",",":")).encode("ascii")).hexdigest()

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kw):
        return None

def api(path,token,body=None,content_type="application/json"):
    if (path not in {PROJECT,PROJECT+"/upload-token",PROJECT+"/deployments"}|ASSETS
            or not isinstance(token,str) or not re.fullmatch(r"[A-Za-z0-9._~-]{16,8192}",token)):
        raise ValueError("invalid API route or credential")
    req=urllib.request.Request(API+path,data=body,
        headers={"Authorization":"Bearer "+token,"Content-Type":content_type})
    try:
        with urllib.request.build_opener(NoRedirect()).open(req,timeout=30) as resp:
            raw=resp.read(2097153)
        if not 0<len(raw)<=2097152:
            raise ValueError("API response size")
        result=json.loads(raw)
    except (OSError,ValueError) as exc:
        # Never log HTTP body, headers, token, or JWT.
        raise RuntimeError("Cloudflare request failed") from None
    if type(result) is not dict or result.get("success") is not True:
        raise RuntimeError("Cloudflare refused request")
    return result.get("result")

def asset_key(encoded):
    # Same reviewed Direct Upload hash convention as official G3.
    result=subprocess.check_output(["b3sum","--no-names"],input=encoded+b"txt",timeout=10).decode("ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{64}",result):
        raise ValueError("unexpected BLAKE3 output")
    return result[:32]

def transient(operation, sleep, attempts=3):
    """Retry a read or content-addressed upload; never used for a deployment."""
    for i in range(attempts):
        try:
            return operation()
        except (RuntimeError,OSError,http.client.HTTPException):
            if i==attempts-1:raise
            sleep(5*(i+1))

def project_branch(token, call=api):
    """Read-only project identity check, before trusting a Pages credential."""
    project=call(PROJECT,token)
    if (type(project) is not dict or project.get("name")!="pepouze-filters"
            or project.get("subdomain")!="pepouze-filters.pages.dev" or project.get("source")):
        raise ValueError("unexpected Pages project")
    branch=project.get("production_branch")
    if not isinstance(branch,str) or not re.fullmatch(r"[A-Za-z0-9._/-]{1,100}",branch):
        raise ValueError("invalid production branch")
    return branch

def upload_credential(token, call=api):
    data=call(PROJECT+"/upload-token",token)
    jwt=data.get("jwt") if type(data) is dict else None
    if not isinstance(jwt,str) or not re.fullmatch(r"[A-Za-z0-9._~-]{16,8192}",jwt):
        raise ValueError("invalid scoped upload credential")
    return jwt

def promotion(observe, expected_inventory, *, consent, token_supplier, attempt,
              call=api, key=asset_key, sleep=time.sleep, clock_ms=lambda:time.time_ns()//1000000):
    def check_window():
        now=clock_ms()
        if type(now) is not int or not pre.host.G3_EXPIRY-7*pre.DAY<=now<pre.host.G3_EXPIRY:
            raise ValueError("activation window closed before deployment")
    return _promotion(observe,expected_inventory,consent=consent,token_supplier=token_supplier,
                      attempt=attempt,check_window=check_window,call=call,key=key,sleep=sleep)


def _promotion(observe, expected_inventory, *, consent, token_supplier, attempt,
               check_window, call=api, key=asset_key, sleep=time.sleep):
    """Observe -> authorize exact inventory -> stage assets -> re-observe -> one POST -> readback.
    External concurrent writers cannot be atomically excluded by this API.
    A durable attempt record prevents ambiguous POST retries on this operator host.
    """
    files,receipt=observe()
    pins=receipt["target_files_sha256"]
    if (not isinstance(expected_inventory,str) or not re.fullmatch(r"[0-9a-f]{64}",expected_inventory)
            or inventory_id(pins)!=expected_inventory
            or set(files)-{MANDATE}!=set(pre.LIMITS)|{"_headers"}
            or {n:pre.digest(b) for n,b in files.items()}!=pins
            or receipt.get("signature_verified") is not True):
        raise ValueError("independently reviewed inventory mismatch")
    if receipt["status"]=="ALREADY_PRESENT":
        return {"status":"ALREADY_PRESENT","deployment_performed":False,"public_readback_verified":True}
    if receipt["status"]!="READY_FOR_SEPARATE_REVIEW":
        raise ValueError("preflight refused")
    if consent is not True:
        return {"status":"QUALIFICATION_ONLY","deployment_performed":False,"public_readback_verified":False}
    check_window()
    attempt=Path(attempt)
    if attempt.exists() or attempt.is_symlink() or not attempt.parent.is_dir():
        raise ValueError("prior or invalid attempt record; reconcile before retrying")
    token=token_supplier()
    branch=transient(lambda:project_branch(token,call),sleep)
    jwt=transient(lambda:upload_credential(token,call),sleep)
    mapping={};assets={}
    for name in sorted(set(files)-{"_headers"}):
        encoded=base64.b64encode(files[name]);k=key(encoded)
        if not re.fullmatch(r"[0-9a-f]{32}",k):
            raise ValueError("invalid asset hash")
        asset={"key":k,"value":encoded.decode("ascii"),"base64":True,"metadata":{"contentType":"text/plain; charset=utf-8"}}
        if k in assets and assets[k]!=asset:
            raise ValueError("asset hash collision")
        assets[k]=asset;mapping["/"+name]=k
    def post(path,obj):
        # Content-addressed asset staging is idempotent and invisible to clients.
        return transient(lambda:call(path,jwt,json.dumps(obj,separators=(",",":")).encode("ascii")),sleep)
    missing=post("/pages/assets/check-missing",{"hashes":list(assets)})
    if type(missing) is not list or any(type(x) is not str or x not in assets for x in missing) or len(set(missing))!=len(missing):
        raise ValueError("unexpected missing hashes")
    if missing:
        post("/pages/assets/upload",[assets[k] for k in missing])
    post("/pages/assets/upsert-hashes",{"hashes":list(assets)})
    # Reject any host mutation since the initial read, even after asset upload.
    fresh,second=transient(observe,sleep)
    if fresh!=files or second["target_files_sha256"]!=pins:
        raise ValueError("staged candidate changed")
    if second["status"]=="ALREADY_PRESENT":
        return {"status":"ALREADY_PRESENT","deployment_performed":False,"public_readback_verified":True}
    if second["status"]!="READY_FOR_SEPARATE_REVIEW" or second["observed_files_sha256"]!=receipt["observed_files_sha256"]:
        raise ValueError("host changed before activation")
    boundary=uuid.uuid4().hex;payload=b""
    for name,value,filename in (("manifest",json.dumps(mapping).encode("ascii"),None),
                                ("branch",branch.encode("ascii"),None),("_headers",files["_headers"],"_headers")):
        head='Content-Disposition: form-data; name="'+name+'"'
        if filename: head+='; filename="'+filename+'"'
        payload+=("--"+boundary+"\r\n"+head+"\r\n\r\n").encode("ascii")+value+b"\r\n"
    payload+=("--"+boundary+"--\r\n").encode("ascii")
    # Persist before making the non-idempotent request; no deletion on failure.
    with attempt.open("x",encoding="utf-8") as f:
        json.dump({"schema":"pepouz-g4-deployment-attempt-v1","inventory_sha256":expected_inventory,
                   "status":"POST_MAY_HAVE_OCCURRED"},f,sort_keys=True)
        f.flush();os.fsync(f.fileno())
    # On POSIX, persist the directory entry as well as file content before POST.
    if os.name!="nt":
        fd=os.open(attempt.parent,os.O_RDONLY|getattr(os,"O_DIRECTORY",0))
        try:os.fsync(fd)
        finally:os.close(fd)
    # After recording the attempt, recheck the complete public predecessor and
    # the wall clock. A failure keeps the record and prevents blind retries.
    final,third=transient(observe,sleep)
    if final!=files or third["target_files_sha256"]!=pins or third.get("signature_verified") is not True:
        raise ValueError("candidate changed before deployment")
    if third["status"]=="ALREADY_PRESENT":
        return {"status":"ALREADY_PRESENT","deployment_performed":False,"public_readback_verified":True}
    if third["status"]!="READY_FOR_SEPARATE_REVIEW" or third["observed_files_sha256"]!=receipt["observed_files_sha256"]:
        raise ValueError("host changed before deployment")
    check_window()
    try:
        result=call(PROJECT+"/deployments",token,payload,"multipart/form-data; boundary="+boundary)
        deployment_id=result.get("id") if type(result) is dict else None
        if not isinstance(deployment_id,str) or not re.fullmatch(r"[a-zA-Z0-9-]{1,128}",deployment_id):
            raise ValueError("missing deployment receipt")
    except (ValueError,OSError,RuntimeError):
        # A network failure after POST can still mean success; only read back.
        deployment_id=None
    for i in range(12):
        try:
            actual,checked=observe()
            if actual==files and checked["status"]=="ALREADY_PRESENT" and checked["target_files_sha256"]==pins:
                return {"status":"PUBLIC_READBACK_VERIFIED","deployment_performed":deployment_id is not None,
                        "deployment_id":deployment_id,"public_readback_verified":True}
        except (ValueError,OSError,RuntimeError,subprocess.SubprocessError):
            pass
        if i!=11:sleep(5)
    raise RuntimeError("deployment outcome unconfirmed; retain attempt record, do not retry automatically")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--manifest",type=Path,required=True)
    p.add_argument("--manifest-sha256",required=True)
    p.add_argument("--inventory-sha256",required=True)
    p.add_argument("--psl",type=Path,required=True)
    p.add_argument("--attempt",type=Path,required=True)
    p.add_argument("--allow-network",action="store_true",required=True)
    p.add_argument("--execute-reviewed-publication",action="store_true")
    a=p.parse_args()
    signed=pre.crypto.v.bounded(a.manifest,2048)
    def observe():
        return pre.inspect(signed,a.manifest_sha256,a.psl,ROOT/"docs/codex/anchors/ads-public.pem",time.time_ns()//1000000)
    result=promotion(observe,a.inventory_sha256,consent=a.execute_reviewed_publication,
                     token_supplier=lambda:os.environ["CLOUDFLARE_API_TOKEN"],attempt=a.attempt)
    print(json.dumps(result,sort_keys=True))
    return 0

if __name__=="__main__":
    try:
        raise SystemExit(main())
    except (ValueError,OSError,RuntimeError,KeyError,subprocess.SubprocessError):
        raise SystemExit("Qualification or deployment refused; no automatic retry.")
