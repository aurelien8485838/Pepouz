#!/usr/bin/env python3
"""Create the first root-reviewed Ads mandate locally; only public outputs."""
import argparse
import getpass
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"filter-lab"))
import ads_offline_review as review
import ads_pages_layout as layout
import ads_pages_worker as worker
import recovery
import trust_policy as trust


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("previous","previous-pins","direct-public","root-public","root-private",
              "delegate-public","security-public","psl","output"):
        p.add_argument("--"+n,type=Path,required=True)
    for n in ("previous-pins-sha256","direct-sha256","root-sha256","psl-sha256"):
        p.add_argument("--"+n,required=True)
    p.add_argument("--duration-days",type=int,default=80)
    p.add_argument("--generations",type=int,default=4)
    p.add_argument("--consent-offline-root-signing",action="store_true",required=True)
    p.add_argument("--rights-reviewed",action="store_true",required=True)
    a=p.parse_args()
    try:
        if not sys.stdin.isatty():raise ValueError("trusted interactive offline operator required")
        private=a.root_private.resolve();out=a.output.resolve()
        if (a.root_private.is_symlink() or not private.is_file() or ROOT in private.parents or
            ROOT in out.parents or out==ROOT or out.exists() or not out.parent.is_dir() or
            (os.name!="nt" and private.stat().st_mode & 0o077)):
            raise ValueError("separate local key and new public destination required")
        if not worker.bounded(private,16384).startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
            raise ValueError("encrypted offline root required")
        raw=worker.bounded(a.previous_pins,16384);pins=json.loads(raw)
        if trust.canonical(pins)!=raw or trust.digest(raw)!=a.previous_pins_sha256:
            raise ValueError("independent canonical predecessor inventory required")
        if a.previous.is_symlink() or not a.previous.is_dir() or {x.name for x in a.previous.iterdir()}!=set(layout.LIMITS):
            raise ValueError("exact predecessor directory required")
        previous={n:worker.bounded(a.previous/n,l) for n,l in layout.LIMITS.items()}
        direct,root,delegate,peer=[worker.bounded(path,16384) for path in
                                 (a.direct_public,a.root_public,a.delegate_public,a.security_public)]
        phrase=None
        def sign(message):
            nonlocal phrase
            if phrase is None:
                phrase=getpass.getpass("Mot de passe racine HORS LIGNE : ")
                if not phrase or any(c in phrase for c in ("\n","\r","\x00")):
                    raise ValueError("invalid root passphrase")
                expected=trust.identity(root,a.root_sha256)[1]
                derived=subprocess.run(["openssl","pkey","-in",str(private),"-passin","stdin",
                    "-pubout","-outform","DER"],input=(phrase+"\n").encode("utf-8"),
                    stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True,timeout=30).stdout
                if trust.digest(derived)!=expected:
                    raise ValueError("private key is not the reviewed offline root")
            return recovery.crypto.signer.sign_bytes(private,message,passphrase_reader=lambda _:phrase)
        now=time.time_ns()//1000000
        files,record,report=review.create(previous,pins,direct,a.direct_sha256,root,a.root_sha256,
            delegate,peer,a.psl,a.psl_sha256,now,now+a.duration_days*86400000,a.generations,sign,
            rights_reviewed=a.rights_reviewed)
        out.mkdir(mode=0o700);(out/"review").mkdir()
        for n,b in files.items():(out/"review"/n).write_bytes(b)
        (out/"transition-record.json").write_bytes(trust.canonical(record))
        (out/"root-review.json").write_bytes(trust.canonical(report))
        print(json.dumps(report,indent=2,sort_keys=True));return 0
    except (ValueError,OSError,TypeError,KeyError,subprocess.SubprocessError):
        print("Root review refused. No publication. Keep private keys offline.");return 1

if __name__=="__main__":raise SystemExit(main())
