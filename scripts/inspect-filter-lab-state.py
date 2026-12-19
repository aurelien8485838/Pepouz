#!/usr/bin/env python3
"""Operator-only read-only inspection; never prints a secret or individual domain."""
import argparse
import datetime as dt
import getpass
import json
import os
from pathlib import Path
import sys
import warnings

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"filter-lab"))
import heuristic_state as state
import heuristic_state_github as remote

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--anchor-slot",type=int)
    p.add_argument("--anchor-sha256")
    p.add_argument("--allow-network",action="store_true",required=True)
    a=p.parse_args(argv)
    if os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS") or not sys.stdin.isatty():
        p.exit(2,"Local interactive terminal required; never run in CI.\n")
    if (a.anchor_slot is None)!=(a.anchor_sha256 is None):
        p.error("both independent anchor fields required")
    try:
        # Never accept credentials through argv, environment, chat, logs, or files.
        # Fail rather than letting getpass fall back to echoed keyboard input.
        with warnings.catch_warnings():
            warnings.simplefilter("error",getpass.GetPassWarning)
            token=getpass.getpass("Dedicated GitHub fine-grained token: ")
            key=state.master(getpass.getpass("Offline 256-bit encryption key (64 hex characters): "))
        client=remote.GitHub(token,remote.RELEASE_ID)
        del token
        receipt=remote.inspect_history(client,key,dt.datetime.now(dt.timezone.utc).isoformat(),
                                       anchor_slot=a.anchor_slot,anchor_sha256=a.anchor_sha256)
        del key
    except (ValueError,TypeError,KeyError,OSError,EOFError,KeyboardInterrupt,getpass.GetPassWarning):
        p.exit(2,"Inspection refused. No changes were made. Check secure configuration and network.\n")
    print(json.dumps(receipt,sort_keys=True,indent=2))
    return 0 if receipt["status"] in ("EMPTY_READ_ONLY","AUTHENTICATED_ANCHORED") else 1

if __name__=="__main__":
    raise SystemExit(main())
