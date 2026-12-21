#!/usr/bin/env python3
"""Single-writer local Ads operator. No root key, no implicit publication."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import zipfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"filter-lab"))
import ads_pages_checkpoint as checkpoint
import ads_pages_publish as publisher
import ads_pages_worker as worker
import sequence_journal
import trust_policy as trust


def protected(path, directory=False):
    if path.is_symlink() or not (path.is_dir() if directory else path.is_file()):
        raise ValueError("existing regular private state required")
    if os.name!="nt" and path.stat().st_mode & 0o077:
        raise ValueError("private permissions required")


def connect(path):
    protected(path)
    return sqlite3.connect(path.resolve().as_uri()+"?mode=rw",uri=True,isolation_level=None)


def new_file(path):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.close(fd)


def run(a, clock, fetcher=None, call=None, key=None, sleep=None):
    state=a.state.resolve()
    if state==ROOT or ROOT in state.parents or a.state.is_symlink():
        raise ValueError("state must be outside source checkout")
    network=dict(clock_ms=clock,allow_network=a.allow_network,fetcher=fetcher)
    if a.mode=="initialize":
        if not a.record or not a.review_dir or not a.checkpoint_sha256 or not a.allow_network:
            raise ValueError("require independent seed record and authenticated live host")
        record,inputs=worker.load_request(a.review_dir,a.record,a.checkpoint_sha256)
        worker.inspect(record,inputs,**network)
        state.mkdir(mode=0o700)
        new_file(state/"checkpoint.sqlite");new_file(state/"sequence.sqlite")
        with closing(connect(state/"checkpoint.sqlite")) as db,closing(connect(state/"sequence.sqlite")) as journal:
            checkpoint.initialize(db,record,a.checkpoint_sha256)
            journal.execute("BEGIN IMMEDIATE");sequence_journal.prepare(journal);journal.commit()
        return dict(checkpoint_sha256=a.checkpoint_sha256,status="INITIALIZED_FROM_VERIFIED_HOST")
    protected(state,True)
    with closing(connect(state/"checkpoint.sqlite")) as db:
        if a.mode=="status":return checkpoint.inspect(db)
        if not a.checkpoint_sha256 or not a.review_dir or not a.allow_network:
            raise ValueError("exact checkpoint, review inputs and explicit network consent required")
        record,pin,pending,rp,_=checkpoint._read(db)
        if pin!=a.checkpoint_sha256:raise ValueError("checkpoint pin conflict")
        with tempfile.TemporaryDirectory() as work:
            public_record=Path(work)/"record.json";public_record.write_bytes(trust.canonical(record))
            _,inputs=worker.load_request(a.review_dir,public_record,pin)
        # PSL remains in the reviewed directory; record copy only was temporary.
        seq=record["accepted_sequence"]
        private=state/f"after-{seq}-private.zip";pages=state/f"after-{seq}-pages.zip"
        attempt=state/f"after-{seq}-attempt.json"
        if a.mode=="stage":
            if a.delegated_key is None:raise ValueError("only the delegated Ads key is accepted")
            def supplier(*_):
                protected(a.delegated_key)
                return a.delegated_key
            with closing(connect(state/"sequence.sqlite")) as journal:
                result=checkpoint.stage(db,pin,inputs,journal,private,pages,supplier,**network)
            return dict(result,checkpoint=checkpoint.inspect(db))
        if pending is None or rp!=a.receipt_sha256:
            raise ValueError("exact pending receipt pin required")
        kwargs={**network,"consent":a.execute_reviewed_publication}
        for name,value in (("call",call),("key",key),("sleep",sleep)):
            if value is not None:kwargs[name]=value
        return publisher.publish(db,pin,rp,inputs,pages,attempt,
                lambda:os.environ["CLOUDFLARE_API_TOKEN"],**kwargs)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode",choices=("initialize","status","stage","publish"))
    p.add_argument("--state",type=Path,required=True)
    for n in ("record","review-dir","delegated-key"):p.add_argument("--"+n,type=Path)
    p.add_argument("--checkpoint-sha256");p.add_argument("--receipt-sha256")
    p.add_argument("--allow-network",action="store_true")
    p.add_argument("--execute-reviewed-publication",action="store_true")
    a=p.parse_args()
    if a.execute_reviewed_publication and a.mode!="publish":p.error("publication consent only for publish")
    if a.delegated_key is not None and a.mode!="stage":p.error("private key only for stage")
    if a.record is not None and a.mode!="initialize":p.error("initial record only for initialize")
    try:
        result=run(a,lambda:time.time_ns()//1000000)
        print(json.dumps(result,indent=2,sort_keys=True));return 0
    except (ValueError,TypeError,KeyError,OSError,RuntimeError,sqlite3.Error,zipfile.BadZipFile,subprocess.SubprocessError):
        print("Ads operation refused or unconfirmed; preserve state, reconcile before retry.");return 1

if __name__=="__main__":raise SystemExit(main())
