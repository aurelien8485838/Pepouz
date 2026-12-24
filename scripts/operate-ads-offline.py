#!/usr/bin/env python3
"""One workspace, five explicit stages; offline root and public handoff never mixed."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "filter-lab"))
import ads_pages_worker as worker
import trust_policy as trust

spec = importlib.util.spec_from_file_location("capture",ROOT/"scripts/capture-ads-transition-inputs.py")
capture_tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capture_tool)


def captured(path):
    report=read_json(path/"capture.json")
    if (report.get("schema")!="pepouz.ads-transition-capture.v1"
            or report.get("direct_sha256")!=capture_tool.official.KEY
            or report.get("direct_der_sha256")!=capture_tool.DIRECT_DER
            or report.get("psl_sha256")!=capture_tool.reference.PSL):
        raise ValueError("capture differs from official direct anchor or PSL")
    return report


ROLES = ("root", "delegate", "security-reserved")


def directory(path):
    if path.is_symlink() or not path.is_dir() or (os.name != "nt" and path.stat().st_mode & 0o077):
        raise ValueError("private operator directory required")
    return path


def workspace(path):
    path = Path(path)
    resolved = path.resolve()
    if (path.is_symlink() or resolved == ROOT or ROOT in resolved.parents or not resolved.parent.is_dir()):
        raise ValueError("operator workspace outside checkout required")
    if not resolved.exists():
        resolved.mkdir(mode=0o700)
    directory(resolved)
    for name in ("private", "public"):
        path = resolved / name
        if not path.exists():
            path.mkdir(mode=0o700)
        directory(path)
    return resolved


def run_script(name, args):
    subprocess.run([sys.executable, str(ROOT / "scripts" / name), *map(str, args)], check=True)


def read_json(path, pin=None):
    raw = worker.bounded(path, worker.RECEIPT_LIMIT)
    result = json.loads(raw)
    if raw != trust.canonical(result) or (pin is not None and trust.digest(raw) != pin):
        raise ValueError("independently reviewed canonical input required")
    return result


def require_pin(pin):
    if not trust.hexhash(pin):
        raise ValueError("independent SHA256 required")
    return pin


def operate(a, invoke=run_script):
    w = workspace(a.workspace)
    public, private = w / "public", w / "private"
    snap, review, request, handoff = (public / n for n in ("capture", "root-review", "request", "handoff"))
    if a.mode == "capture":
        if a.allow_network is not True or a.psl is None:
            raise ValueError("explicit capture and PSL path required")
        args = ["--output", snap, "--psl", a.psl, "--generation", a.generation, "--allow-network"]
        if a.direct_public is not None:
            args += ["--direct-public", a.direct_public]
        if a.manifest_sha256 is not None:
            args += ["--manifest-sha256", a.manifest_sha256]
        invoke("capture-ads-transition-inputs.py", args)
        return
    if a.mode == "keys":
        if a.consent_offline is not True:
            raise ValueError("explicit local key generation consent required")
        for role in ROLES:
            secret, anchor = private / role, public / (role + "-anchor")
            if secret.exists() or anchor.exists() or secret.is_symlink() or anchor.is_symlink():
                directory(secret);directory(anchor)
                if (set(p.name for p in secret.iterdir()) != {"ads-private.pem"}
                        or set(p.name for p in anchor.iterdir()) != {"ads-public.pem","ads-public.der","anchor-review.json"}
                        or not worker.bounded(secret/"ads-private.pem",16384).startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")):
                    raise ValueError("partial or changed key role; preserve and inspect")
                print("Existing key role preserved:", role)
                continue
            print("Creating distinct offline role:", role, flush=True)
            invoke("create-ads-signing-key.py", ["--private-dir",secret,"--public-dir",anchor])
        return
    if a.mode == "root":
        if a.consent_offline is not True or a.rights_reviewed is not True:
            raise ValueError("explicit offline signature and rights review required")
        capture = captured(snap)
        pins = require_pin(a.previous_pins_sha256)
        if capture["previous_pins_sha256"] != pins:
            raise ValueError("capture differs from independent inventory pin")
        # No capture receipt is a trust anchor. The child verifies all pins,
        # exact signed direct predecessor, PSL and public identities again.
        invoke("prepare-ads-root-review.py",
               ["--previous",snap/"previous","--previous-pins",snap/"previous-pins.json",
                "--previous-pins-sha256",pins,"--direct-public",snap/"direct-public.pem",
                "--direct-sha256",capture["direct_sha256"],"--psl",snap/"public_suffix_list.dat",
                "--psl-sha256",capture["psl_sha256"],"--root-public",public/"root-anchor"/"ads-public.pem",
                "--root-private",private/"root"/"ads-private.pem","--root-sha256",require_pin(a.root_sha256),
                "--delegate-public",public/"delegate-anchor"/"ads-public.pem",
                "--security-public",public/"security-reserved-anchor"/"ads-public.pem",
                "--output",review,"--consent-offline-root-signing","--rights-reviewed"])
        return
    capture = captured(snap)
    record_pin = require_pin(a.record_sha256)
    args = ["--review-dir",review/"review","--record",review/"transition-record.json",
            "--record-sha256",record_pin,"--previous",snap/"previous",
            "--previous-direct-public",snap/"direct-public.pem","--previous-direct-sha256",capture["direct_sha256"]]
    if a.mode == "request":
        expiry = a.expires_ms if a.expires_ms is not None else capture["expires_ms"] + 14*86400000
        args += ["--output",request,"--expires-ms",expiry]
    elif a.mode == "sign":
        if a.consent_offline is not True:
            raise ValueError("explicit offline delegated signature required")
        pin = require_pin(a.request_sha256)
        reviewed = read_json(request/"request.json",pin)
        args += ["--output",handoff,"--expires-ms",reviewed["expires_ms"],
                 "--delegate-private",private/"delegate"/"ads-private.pem",
                 "--request-sha256",pin,"--consent-offline-delegate-signing"]
    else:
        raise ValueError("unknown mode")
    invoke("prepare-ads-initial-transition.py", args)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("capture","keys","root","request","sign"))
    p.add_argument("--workspace", type=Path, required=True)
    p.add_argument("--psl", type=Path)
    p.add_argument("--direct-public", type=Path)
    p.add_argument("--generation", type=int, choices=(3,4), default=3)
    p.add_argument("--manifest-sha256")
    p.add_argument("--allow-network", action="store_true")
    p.add_argument("--consent-offline", action="store_true")
    p.add_argument("--rights-reviewed", action="store_true")
    for n in ("previous-pins-sha256","root-sha256","record-sha256","request-sha256"):
        p.add_argument("--"+n)
    p.add_argument("--expires-ms", type=int)
    a=p.parse_args()
    try:
        # Capture is the only stage accepting network consent.
        if a.mode!="capture" and a.allow_network:
            raise ValueError("go offline for key generation and signatures")
        operate(a)
        return 0
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        print("Operator stage refused; preserve existing private keys and public evidence.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
