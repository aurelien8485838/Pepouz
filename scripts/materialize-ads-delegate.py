#!/usr/bin/env python3
"""Decrypt only the pinned Ads delegate in a disposable CI private directory."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"filter-lab"))
import ads_delegate_scope as scoped
import ads_pages_worker as worker
import trust_policy as trust


def materialize(output, review_dir, record_path, pin, pem, password, *, now_ms):
    output=Path(output)
    if (output.is_symlink() or output.exists() or not output.parent.is_dir()
            or output.parent.is_symlink() or ROOT in output.resolve().parents
            or (os.name!="nt" and output.parent.stat().st_mode & 0o077)):
        raise ValueError("new secret file in private ephemeral directory required")
    record,inputs=worker.load_request(review_dir,record_path,pin)
    assets,scope=scoped.verify_public_scope(inputs["scope_signature"],inputs["scope_sha256"],
        **dict({k:inputs[k] for k in worker.SCOPE_FIELDS},now_ms=now_ms))
    if not scope["minimum_sequence"]<=record["accepted_sequence"]<=scope["maximum_sequence"]:
        raise ValueError("delegated seed record required")
    if (not isinstance(pem,bytes) or not 0<len(pem)<=16384
            or not pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
            or not isinstance(password,str) or not password or any(c in password for c in ("\r","\n","\x00"))):
        raise ValueError("encrypted delegate and passphrase required")
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        encrypted=Path(temp)/"encrypted.pem"
        encrypted.write_bytes(pem)
        secret=(password+"\n").encode("utf-8")
        derived=subprocess.run(["openssl","pkey","-in",str(encrypted),"-passin","stdin",
                                "-pubout","-outform","DER"],input=secret,check=True,
                               stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30).stdout
        if derived!=assets["signed-advertising-public.der"]:
            raise ValueError("not the authorized Ads delegate")
        plain=subprocess.run(["openssl","pkey","-in",str(encrypted),"-passin","stdin"],
                             input=secret,check=True,stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL,timeout=30).stdout
        if not 0<len(plain)<=16384 or not plain.startswith(b"-----BEGIN PRIVATE KEY-----"):
            raise ValueError("unexpected private key format")
        check=subprocess.run(["openssl","pkey","-passin","pass:","-pubout","-outform","DER"],
                             input=plain,check=True,stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL,timeout=30).stdout
        if check!=derived:
            raise ValueError("delegate changed during decryption")
        fd=os.open(output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"wb") as stream:
            stream.write(plain)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("output","review-dir","record"):
        p.add_argument("--"+n,type=Path,required=True)
    p.add_argument("--record-sha256",required=True)
    a=p.parse_args()
    try:
        # Never pass the delegate secrets to a child through argv or env.
        pem=os.environ.pop("PEPOUZ_ADS_DELEGATE_PEM").encode("utf-8")
        password=os.environ.pop("PEPOUZ_ADS_DELEGATE_PASSPHRASE")
        materialize(a.output,a.review_dir,a.record,a.record_sha256,pem,password,
                    now_ms=time.time_ns()//1000000)
        return 0
    except (ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError):
        print("CI delegate rejected; no signing or publication.")
        return 1


if __name__=="__main__":
    raise SystemExit(main())
