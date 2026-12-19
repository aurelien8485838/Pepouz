#!/usr/bin/env python3
"""Read-only pre-bootstrap check via a manually dispatched trusted main workflow."""
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"filter-lab"))
import heuristic_state as state
import heuristic_state_github as remote

REPO="aurelien8485838/Pepouze"
WORKFLOW=REPO+"/.github/workflows/filter-lab-state-preflight.yml@refs/heads/main"

class ReadOnlyGitHub(remote.GitHub):
    def request(self,method,url,**kwargs):
        if method!="GET":
            raise ValueError("read-only preflight")
        return super().request(method,url,**kwargs)

def check(env):
    required={"GITHUB_ACTIONS":"true","GITHUB_EVENT_NAME":"workflow_dispatch",
              "GITHUB_REPOSITORY":REPO,"GITHUB_REF":"refs/heads/main",
              "GITHUB_WORKFLOW_REF":WORKFLOW}
    if any(env.get(k)!=v for k,v in required.items()):
        raise ValueError("trusted manual main workflow required")
    # Validate presence and format, not strength/provenance or recovery.
    state.master(env.get("PEPOUZ_FILTER_STATE_KEY"))
    release=env.get("PEPOUZ_STATE_RELEASE_ID")
    if release!=str(remote.RELEASE_ID):
        raise ValueError("qualified draft required")
    client=ReadOnlyGitHub(env.get("PEPOUZ_STATE_TOKEN"),remote.RELEASE_ID)
    # No attempts to read, overwrite or authenticate existing history here.
    if remote.inventory(client) or remote.inventory(client):
        raise ValueError("expected empty draft")

def main():
    try:
        check(os.environ)
    except (ValueError,TypeError,KeyError,OSError):
        print("Private state preflight refused; no writes performed.",file=sys.stderr)
        return 2
    print("EMPTY_READ_ONLY: private draft verified; key format accepted.")
    print("No writes, no restoration proof, no operational approval or publication.")
    return 0

if __name__=="__main__":
    raise SystemExit(main())
