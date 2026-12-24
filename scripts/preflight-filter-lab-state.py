#!/usr/bin/env python3
"""Read-only pre-bootstrap check via a manually dispatched trusted main workflow."""
import os
from pathlib import Path
import re
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"filter-lab"))
import heuristic_state as state
import heuristic_state_github as remote

# The owner's repository, also while GitHub is renaming it.
_NAME=os.environ.get("GITHUB_REPOSITORY","")
REPO=_NAME if re.fullmatch(r"aurelien8485838/Pepouz[a-z]?",_NAME) else "aurelien8485838/Pepouz"
WORKFLOW=REPO+"/.github/workflows/filter-lab-state-preflight.yml@refs/heads/main"

class Refused(ValueError):
    """Fixed reason codes only; never emit the underlying exception or input."""
    CODES=frozenset(("CONTEXT_ACTIONS","CONTEXT_EVENT","CONTEXT_REPOSITORY","CONTEXT_REF",
                     "CONTEXT_WORKFLOW","KEY_MISSING","KEY_FORMAT","RELEASE_ID",
                     "TOKEN_MISSING","TOKEN_FORMAT","REPOSITORY_READ","DRAFT_READ",
                     "ASSETS_READ","REPOSITORY_IDENTITY","DRAFT_IDENTITY",
                     "INVENTORY_INVALID","DRAFT_NOT_EMPTY","UNEXPECTED")) | frozenset(
                        stage+"_"+reason for stage in ("REPOSITORY","DRAFT","ASSETS")
                        for reason in ("HTTP_401","HTTP_403","HTTP_404","HTTP_429","HTTP_OTHER","NETWORK"))
    def __init__(self,code):
        super().__init__(code if code in self.CODES else "UNEXPECTED")

class ReadOnlyGitHub(remote.GitHub):
    def request(self,method,url,**kwargs):
        if method!="GET":
            raise ValueError("read-only preflight")
        return super().request(method,url,**kwargs)
    def _read(self,stage,method):
        try:return method()
        except remote.HttpRefused as exc:
            code=str(exc.status) if exc.status in remote.HttpRefused.CODES else "OTHER"
            raise Refused(stage+"_HTTP_"+code) from None
        except OSError:raise Refused(stage+"_NETWORK") from None
        except (ValueError,TypeError,KeyError):raise Refused(stage+"_READ") from None
    def repo(self):return self._read("REPOSITORY",super().repo)
    def release(self):return self._read("DRAFT",super().release)
    def assets(self):return self._read("ASSETS",super().assets)


def check(env):
    required={"GITHUB_ACTIONS":("true","CONTEXT_ACTIONS"),
              "GITHUB_EVENT_NAME":("workflow_dispatch","CONTEXT_EVENT"),
              "GITHUB_REPOSITORY":(REPO,"CONTEXT_REPOSITORY"),
              "GITHUB_REF":("refs/heads/main","CONTEXT_REF"),
              "GITHUB_WORKFLOW_REF":(WORKFLOW,"CONTEXT_WORKFLOW")}
    for k,(expected,code) in required.items():
        if env.get(k)!=expected:raise Refused(code)
    # Validate presence and format, not strength/provenance or recovery.
    if not env.get("PEPOUZ_FILTER_STATE_KEY"):raise Refused("KEY_MISSING")
    try:state.master(env.get("PEPOUZ_FILTER_STATE_KEY"))
    except ValueError:raise Refused("KEY_FORMAT") from None
    release=env.get("PEPOUZ_STATE_RELEASE_ID")
    if release!=str(remote.RELEASE_ID):raise Refused("RELEASE_ID")
    if not env.get("PEPOUZ_STATE_TOKEN"):raise Refused("TOKEN_MISSING")
    try:client=ReadOnlyGitHub(env.get("PEPOUZ_STATE_TOKEN"),remote.RELEASE_ID)
    except ValueError:raise Refused("TOKEN_FORMAT") from None
    # No attempts to read, overwrite or authenticate existing history here.
    for _ in range(2):
        try:items=remote.inventory(client)
        except Refused:raise
        except (ValueError,TypeError,KeyError,OSError) as exc:
            code={"private dedicated target required":"REPOSITORY_IDENTITY",
                  "unpublished dedicated draft required":"DRAFT_IDENTITY"}.get(str(exc),"INVENTORY_INVALID")
            raise Refused(code) from None
        if items:raise Refused("DRAFT_NOT_EMPTY")

def main():
    try:
        check(os.environ)
    except Refused as exc:
        # Even if the error was constructed elsewhere, only an allowlisted code.
        code=str(exc) if str(exc) in Refused.CODES else "UNEXPECTED"
        print(f"Private state preflight refused [{code}]; no writes performed.",file=sys.stderr)
        return 2
    except (ValueError,TypeError,KeyError,OSError):
        print("Private state preflight refused [UNEXPECTED]; no writes performed.",file=sys.stderr)
        return 2
    print("EMPTY_READ_ONLY: private draft verified; key format accepted.")
    print("No writes, no restoration proof, no operational approval or publication.")
    return 0

if __name__=="__main__":
    raise SystemExit(main())
