#!/usr/bin/env python3
"""Ads-only remote worker. No publication without explicit consent."""
import argparse
import json
import os
from pathlib import Path
import sys
import shutil
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"filter-lab"))
import ads_remote_state as remote
import ads_pages_worker as worker

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--seed",type=Path,required=True)
    p.add_argument("--seed-sha256",required=True)
    p.add_argument("--review-dir",type=Path,required=True)
    p.add_argument("--delegated-key",type=Path)
    p.add_argument("--initialize-head")
    p.add_argument("--allow-network",action="store_true",required=True)
    p.add_argument("--execute-reviewed-publication",action="store_true")
    a=p.parse_args()
    def key(*_):
        if a.delegated_key is None or a.delegated_key.is_symlink() or not a.delegated_key.is_file():
            raise ValueError("delegated key required")
        if os.name!="nt" and a.delegated_key.stat().st_mode & 0o077:
            raise ValueError("private key permissions")
        return a.delegated_key
    try:
        if not shutil.which("openssl") or (a.execute_reviewed_publication and not shutil.which("b3sum")):
            raise ValueError("required reviewed tools unavailable")
        seed,inputs=worker.load_request(a.review_dir,a.seed,a.seed_sha256)
        result=remote.cycle(remote.GitState(os.environ["PEPOUZ_ADS_STATE_TOKEN"]),seed,inputs,key,
            lambda:os.environ["CLOUDFLARE_API_TOKEN"],clock_ms=lambda:time.time_ns()//1000000,
            allow_network=True,consent=a.execute_reviewed_publication,initialize_head=a.initialize_head)
        print(json.dumps(result,sort_keys=True))
        return 1 if result.get("status")=="MANDATE_EXHAUSTED" else 0
    except Exception:
        # Never emit token, URL, response body or key path. No retry.
        print("Ads remote operation refused or unconfirmed; preserve branch and reconcile.")
        return 1

if __name__=="__main__":raise SystemExit(main())
