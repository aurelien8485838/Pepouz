#!/usr/bin/env python3
"""Build a private, locally signed G2/G3 qualification APK from the reviewed official corpus.
No production credentials, new feed signature, publication or implicit signer fallback.
"""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
HOST = "https://pepouze-filters.pages.dev/"
PASSWORDS = ("PEPOUZ_QUALIFICATION_STORE_PASSWORD", "PEPOUZ_QUALIFICATION_KEY_PASSWORD")

def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT/"scripts"/(name+".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def pinned_inputs(work, pins, generations, fetch, sequence=3):
    if sequence not in (2,3) or sequence not in generations:
        raise ValueError("unreviewed official generation")
    manifest, changes = generations[sequence]
    for name, limit, pin in (
        ("signed-advertising-manifest.txt", 2048, manifest),
        ("signed-advertising-domains.txt", 4194304, pins["body_sha256"]),
        ("ATTRIBUTION.txt", 65536, pins["attribution_sha256"]),
        ("PEPOUZE-CHANGES.txt", 65536, changes),
    ):
        raw = fetch(HOST+name, limit)
        if not 0 < len(raw) <= limit or hashlib.sha256(raw).hexdigest() != pin:
            raise ValueError("official generation pin mismatch: "+name)
        with (work/name).open("xb") as out:
            out.write(raw)

def prepare(a):
    if not a.rights_reviewed or not a.allow_network:
        raise ValueError("explicit review and network consent required")
    if os.environ.get("CI") or os.environ.get("BP_KEYSTORE"):
        raise ValueError("local qualification only")
    output, key = a.output.resolve(), a.qualification_keystore.resolve()
    if output.exists() or not output.parent.is_dir() or output == ROOT or ROOT in output.parents:
        raise ValueError("new output outside checkout required")
    if a.qualification_keystore.is_symlink() or not key.is_file() or ROOT in key.parents:
        raise ValueError("local dedicated keystore outside checkout required")
    if not re.fullmatch(r"[a-fA-F0-9]{64}", a.qualification_cert_sha256):
        raise ValueError("expected certificate pin required")
    signing_env = os.environ.copy()
    if any(not signing_env.get(name) for name in PASSWORDS):
        raise ValueError("local qualification passwords required")
    public_env = {k:v for k,v in signing_env.items() if k not in PASSWORDS}
    # All acquisition and staging occurs without access to the APK signing passwords.
    # Parent Python process also drops its environment copies before network I/O.
    for name in PASSWORDS:
        os.environ.pop(name, None)
    stage = load("stage-j3-phone-preview")
    pins = stage.OFFICIAL_PINS
    public_key = ROOT/"docs/codex/anchors/ads-public.pem"
    for path, limit, pin in ((a.psl, 4194304, pins["psl_sha256"]),
                             (public_key, 16384, pins["key_sha256"])):
        with path.open("rb") as stream:
            raw = stream.read(limit+1)
        if not 0 < len(raw) <= limit or hashlib.sha256(raw).hexdigest() != pin:
            raise ValueError("local trust input differs")
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        work = Path(tmp)
        sequence = getattr(a,"official_sequence",3)
        pinned_inputs(work, pins, stage.OFFICIAL_GENERATIONS, load("probe-security-host").fetch, sequence)
        staged = work/"staged"
        def run(script, values, flags=(), env=None):
            subprocess.run([sys.executable,str(ROOT/"scripts"/script)]+
                           [v for k,x in values.items() for v in ("--"+k,str(x))]+list(flags),
                           check=True,cwd=ROOT,env=env)
        run("stage-j3-phone-preview.py", {
            "manifest":work/"signed-advertising-manifest.txt",
            "body":work/"signed-advertising-domains.txt",
            "attribution":work/"ATTRIBUTION.txt", "changes":work/"PEPOUZE-CHANGES.txt",
            "psl":a.psl.resolve(),"key":public_key,"output":staged,"official-sequence":sequence,
            **{k.replace("_","-"):v for k,v in pins.items()}
        },("--official","--rights-reviewed"),public_env)
        run("build-j3-local-phone-preview.py", {
            "staged":staged,"output":output,"sdk":a.sdk.resolve(),"gradle":a.gradle,
            "qualification-keystore":key,"qualification-cert-sha256":a.qualification_cert_sha256
        },env=signing_env)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("psl","sdk","output","qualification-keystore"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--qualification-cert-sha256",required=True)
    p.add_argument("--gradle",default="gradle")
    p.add_argument("--official-sequence",type=int,choices=(2,3),default=3)
    p.add_argument("--rights-reviewed",action="store_true",required=True)
    p.add_argument("--allow-network",action="store_true",required=True)
    a = p.parse_args()
    try:
        prepare(a)
    except (ValueError,OSError,subprocess.SubprocessError):
        p.exit(1,"Official qualification build refused or incomplete; no publication.\n")
    print("Local qualification APK prepared with operator-pinned certificate; not a release.")

if __name__ == "__main__":
    main()
