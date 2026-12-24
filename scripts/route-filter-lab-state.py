#!/usr/bin/env python3
"""Select exactly one public or private review method on trusted main."""
import os
from pathlib import Path
import re
import sys

# The owner's repository, also while GitHub is renaming it. Nobody else can create a name under this account.
REPOSITORY=r"aurelien8485838/Pepouz[a-z]?"

def route(env):
    repository=env.get("GITHUB_REPOSITORY","")
    if (env.get("GITHUB_ACTIONS")!="true" or
        not re.fullmatch(REPOSITORY,repository) or
        env.get("GITHUB_REF")!="refs/heads/main" or
        env.get("GITHUB_WORKFLOW_REF")!=repository+"/.github/workflows/filter-lab-scheduled.yml@refs/heads/main"):
        raise ValueError("trusted workflow required")
    enabled=env.get("REMOTE_ENABLED","")
    if enabled not in ("","false","true"):raise ValueError("invalid activation setting")
    event=env.get("GITHUB_EVENT_NAME")
    mode=env.get("STATE_MODE","")
    slot=env.get("STATE_SLOT","")
    digest=env.get("STATE_SHA256","")
    if event=="schedule":
        if mode or slot or digest:raise ValueError("unexpected scheduled inputs")
        return "auto" if enabled=="true" else "public"
    if event!="workflow_dispatch" or mode not in ("normal","bootstrap","qualify","recover"):
        raise ValueError("invalid manual mode")
    if mode=="recover":
        if not re.fullmatch(r"[1-9][0-9]{0,11}",slot) or not re.fullmatch(r"[0-9a-f]{64}",digest):
            raise ValueError("recovery requires exact independent anchor")
        return "recover"
    if slot or digest:raise ValueError("unexpected anchor fields")
    if mode=="bootstrap":
        if enabled=="true":raise ValueError("bootstrap forbidden after activation")
        return "bootstrap"
    if mode=="qualify" or enabled=="true":return "auto"
    return "public"

def main():
    try:
        mode=route(os.environ)
        with Path(os.environ["GITHUB_OUTPUT"]).open("a",encoding="utf-8") as out:
            out.write("mode="+mode+"\n")
    except (ValueError,KeyError,OSError):
        print("Pépouz’ Filter Lab state routing refused.",file=sys.stderr)
        return 2
    print("Pépouz’ Filter Lab review mode:",mode)
    return 0

if __name__=="__main__":raise SystemExit(main())
