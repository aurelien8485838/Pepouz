#!/usr/bin/env python3
"""Ads-only remote worker. No publication without explicit consent."""
import argparse
import importlib.util
import tempfile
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
    key_option=p.add_mutually_exclusive_group()
    key_option.add_argument("--delegated-key",type=Path)
    key_option.add_argument("--encrypted-delegate-env",action="store_true")
    p.add_argument("--initialize-head")
    p.add_argument("--allow-network",action="store_true",required=True)
    p.add_argument("--execute-reviewed-publication",action="store_true")
    a=p.parse_args()
    secret_dir=None
    loaded=None
    encrypted=None
    password=None
    def key(family,expected_der):
        nonlocal secret_dir,loaded
        if a.encrypted_delegate_env:
            if family!="advertising":raise ValueError("Ads delegate only")
            if loaded is None:
                spec=importlib.util.spec_from_file_location("materialize_delegate",Path(__file__).with_name("materialize-ads-delegate.py"))
                adapter=importlib.util.module_from_spec(spec);spec.loader.exec_module(adapter)
                secret_dir=tempfile.TemporaryDirectory(prefix="pepouz-ads-delegate-")
                loaded=Path(secret_dir.name)/"delegate.pem"
                adapter.materialize(loaded,a.review_dir,a.seed,a.seed_sha256,encrypted,password,
                                    now_ms=time.time_ns()//1000000)
            return loaded
        if a.delegated_key is None or a.delegated_key.is_symlink() or not a.delegated_key.is_file():
            raise ValueError("delegated key required")
        if os.name!="nt" and a.delegated_key.stat().st_mode & 0o077:
            raise ValueError("private key permissions")
        return a.delegated_key
    try:
        # Keep these secrets out of child-process environments. Decryption
        # itself is deferred until the authenticated worker requests its key.
        if a.encrypted_delegate_env:
            encrypted=os.environ.pop("PEPOUZ_ADS_DELEGATE_PEM","").encode("utf-8")
            password=os.environ.pop("PEPOUZ_ADS_DELEGATE_PASSPHRASE","")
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
    finally:
        if secret_dir is not None:secret_dir.cleanup()

if __name__=="__main__":raise SystemExit(main())
