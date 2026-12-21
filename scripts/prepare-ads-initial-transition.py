#!/usr/bin/env python3
"""Offline public-only preparation of the first delegated Ads generation."""
import argparse
import getpass
import os
import json
from pathlib import Path
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"filter-lab"))
import ads_initial_transition as transition
import ads_pages_layout as layout
import ads_pages_worker as worker
import trust_policy as trust
import recovery


def sign_local(path, message, expected_der, passphrase_reader):
    path = Path(path)
    resolved = path.resolve()
    if (path.is_symlink() or ROOT in resolved.parents or not resolved.is_file()
            or (os.name != "nt" and resolved.stat().st_mode & 0o077)):
        raise ValueError("protected encrypted delegate outside source checkout required")
    if not worker.bounded(resolved, 16384).startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
        raise ValueError("encrypted offline delegate required")
    phrase = passphrase_reader("Mot de passe de la cle Ads DELEGUEE : ")
    if not phrase or any(c in phrase for c in ("\n", "\r", "\x00")):
        raise ValueError("invalid passphrase")
    derived = subprocess.run(["openssl", "pkey", "-in", str(resolved), "-passin", "stdin",
                              "-pubout", "-outform", "DER"], input=(phrase + "\n").encode("utf-8"),
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=30).stdout
    if not 0 < len(derived) <= 1024 or trust.digest(derived) != expected_der:
        raise ValueError("private key is not the authorized Ads delegate")
    return recovery.crypto.signer.sign_bytes(resolved, message, passphrase_reader=lambda _: phrase)


def run(args, now_ms, *, passphrase_reader=None, clock_ms=None):
    dest=args.output.resolve()
    if args.output.is_symlink() or dest==ROOT or ROOT in dest.parents or not dest.parent.is_dir() or dest.exists():
        raise ValueError("new output outside checkout required")
    delegated=getattr(args,"delegate_private",None)
    consent=getattr(args,"consent_offline_delegate_signing",False)
    if (delegated is not None) != (consent is True) or (delegated is not None and args.seed_signature is not None):
        raise ValueError("explicit local delegated signing only")
    record,inputs=worker.load_request(args.review_dir,args.record,args.record_sha256)
    if args.previous.is_symlink() or not args.previous.is_dir() or {p.name for p in args.previous.iterdir()}!=set(layout.LIMITS):
        raise ValueError("exact independently reviewed predecessor directory required")
    previous={n:worker.bounded(args.previous/n,limit) for n,limit in layout.LIMITS.items()}
    direct=worker.bounded(args.previous_direct_public,16384)
    msg,review,_,_=transition.prepare(record,inputs,previous,direct,args.previous_direct_sha256,
                                     args.expires_ms,now_ms=now_ms)
    pin=trust.digest(trust.canonical(review))
    files={"seed-message.txt":msg,"request.json":trust.canonical(review)}
    report={"status":"OFFLINE_SEED_REQUEST","request_sha256":pin,"publication_authorized":False}
    if args.seed_signature is not None or delegated is not None:
        if args.request_sha256!=pin:raise ValueError("independent reviewed request pin required")
        if delegated is None:
            sig=worker.bounded(args.seed_signature,512)
        else:
            if passphrase_reader is None:
                if not sys.stdin.isatty():
                    raise ValueError("interactive offline operator required")
                passphrase_reader=getpass.getpass
            expected_der=trust.identity(inputs["family_keys"]["advertising"],
                                        trust.digest(inputs["family_keys"]["advertising"]))[1]
            sig=sign_local(delegated,msg,expected_der,passphrase_reader)
        now=clock_ms() if clock_ms is not None else now_ms
        if not trust.number(now) or now<now_ms:
            raise ValueError("invalid signing clock")
        assets,public,successor,report=transition.assemble(record,inputs,previous,direct,args.previous_direct_sha256,
            args.expires_ms,msg+sig.hex().encode("ascii")+b"\n",pin,now_ms=now)
        files.update({"android/"+n:b for n,b in assets.items()})
        files.update({"hosting/"+n:b for n,b in public.items()})
        files.update({"next-worker-record.json":trust.canonical(successor),"handoff.json":trust.canonical(report)})
    elif args.request_sha256 is not None:
        raise ValueError("request pin is only for signed seed assembly")
    dest.mkdir(mode=0o700)
    for n,data in files.items():
        path=dest/n;path.parent.mkdir(exist_ok=True)
        with path.open("xb") as f:f.write(data)
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("review-dir","record","previous","previous-direct-public","output"):
        p.add_argument("--"+n,type=Path,required=True)
    for n in ("record-sha256","previous-direct-sha256"):
        p.add_argument("--"+n,required=True)
    p.add_argument("--expires-ms",required=True,type=int)
    key=p.add_mutually_exclusive_group()
    key.add_argument("--seed-signature",type=Path)
    key.add_argument("--delegate-private",type=Path)
    p.add_argument("--consent-offline-delegate-signing",action="store_true")
    p.add_argument("--request-sha256")
    try:
        clock=lambda:time.time_ns()//1000000
        report=run(p.parse_args(),clock(),clock_ms=clock)
        display=dict(report)
        if report.get("local_seed_verified") is True:
            display["handoff_sha256"]=trust.digest(trust.canonical(report))
        print(json.dumps(display,indent=2,sort_keys=True));return 0
    except (ValueError,OSError,TypeError,KeyError,subprocess.SubprocessError):
        print("Offline transition refused; no publication.");return 1

if __name__=="__main__":raise SystemExit(main())
