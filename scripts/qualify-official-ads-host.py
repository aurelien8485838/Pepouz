#!/usr/bin/env python3
"""Read-only qualification of the reviewed official Ads generation 2 or 3."""
import argparse
import hashlib
import http.client
import importlib.util
import json
from pathlib import Path
import tempfile
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
BASE = "https://pepouze-filters.pages.dev/"
KEY = "e4fe85b88fa2e4d75b579e9e3d87801cf03af79aec1ca9491f36b3c0e305dd36"
MANIFESTS = {2: "555608541e15e1a386f3edb828596c9d06fef73a9d4be0a4d6260b802486ab49",
             3: "ce6afbb1023cf1bffd0b8430b025c22154b945f1105e26547a804ea5a558ab98"}
BODY = "89884d23414c56418ebc2701b2503fa3875d808ccd68aa72831a456c57c7fb3c"
# These are reference expiry times, not evidence of live availability.
# Only G3 is monitored until the next generation receives independent review.
G3_EXPIRY = 1798788048995
RENEWAL_WINDOW_MS = 7 * 86400000

def load():
    spec = importlib.util.spec_from_file_location("probe", ROOT / "scripts/probe-security-host.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def qualify(report, *, generation=3, fetch=None):
    if generation not in MANIFESTS:
        raise ValueError("unreviewed official generation")
    manifest_pin = MANIFESTS[generation]
    report = Path(report)
    if report.exists():
        raise ValueError("report already exists")
    m = load()
    fetch = m.fetch if fetch is None else fetch
    public = ROOT / "docs/codex/anchors/ads-public.pem"
    def digest(data):
        return hashlib.sha256(data).hexdigest()
    if digest(public.read_bytes()) != KEY:
        raise ValueError("reviewed public anchor mismatch")
    with tempfile.TemporaryDirectory(prefix="pepouz-official-host-") as tmp:
        root = Path(tmp)
        envelope = fetch(BASE + "signed-advertising-manifest.txt", 2048)
        if digest(envelope) != manifest_pin:
            raise ValueError("reviewed generation manifest mismatch")
        body = fetch(BASE + "signed-advertising-domains.txt", 4194304)
        if digest(body) != BODY:
            raise ValueError("reviewed generation body mismatch")
        manifest_path = root / "manifest"
        body_path = root / "body"
        manifest_path.write_bytes(envelope)
        body_path.write_bytes(body)
        now = time.time_ns() // 1000000
        sequence, expires, size = m.verifier.verify(manifest_path, body_path, public, "adaway", generation-1, now, KEY, "advertising")
        if sequence != generation or size != len(body):
            raise ValueError("unexpected generation or body size")
        # Same valid record must be rejected when it does not advance the floor.
        try:
            m.verifier.verify(manifest_path, body_path, public, "adaway", generation, now, KEY, "advertising")
        except ValueError:
            pass
        else:
            raise ValueError("non-advancing generation accepted")
        # Check the verifier independently of the preflight digest pin.
        body_path.write_bytes(body[:-1] + bytes([body[-1] ^ 1]))
        try:
            m.verifier.verify(manifest_path, body_path, public, "adaway", generation-1, now, KEY, "advertising")
        except ValueError:
            pass
        else:
            raise ValueError("tampered corpus accepted")
        result = {
            "schema": "pepouz-official-host-qualification-v1",
            "checked_ms": now, "sequence": sequence, "expires_ms": expires,
            "body_bytes": size, "manifest_sha256": manifest_pin, "body_sha256": BODY,
            "public_key_sha256": KEY, "signature_verified": True,
            "non_advancing_generation_rejected": True, "tampered_body_rejected": True,
            "android_renewal_verified": False, "production_admission": False,
        }
        with report.open("x", encoding="utf-8") as f:
            json.dump(result, f, indent=2, sort_keys=True)
            f.write("\n")
    return result

def monitor(report, *, fetch=None, clock=None):
    """Report authenticated availability or an explicit refusal; never publish."""
    report = Path(report)
    if report.exists():
        raise ValueError("report already exists")
    clock = (lambda: time.time_ns() // 1000000) if clock is None else clock
    now = clock()
    if type(now) is not int or not 0 <= now < 2**63:
        raise ValueError("invalid monitoring time")
    checked = None
    failure = None
    with tempfile.TemporaryDirectory(prefix="pepouz-ads-monitor-") as tmp:
        try:
            checked = qualify(Path(tmp) / "host.json", generation=3, fetch=fetch)
        except (ValueError, OSError, http.client.HTTPException, subprocess.SubprocessError):
            failure = "HOST_QUALIFICATION_REFUSED"
    if checked is not None:
        if (checked.get("sequence") != 3 or checked.get("signature_verified") is not True
                or checked.get("expires_ms") != G3_EXPIRY):
            checked = None
            failure = "REFERENCE_MISMATCH"
        else:
            now = max(now, checked["checked_ms"])
    remaining = G3_EXPIRY - now
    renewal = ("EXPIRED_REFERENCE" if remaining <= 0 else
               "RENEWAL_DUE" if remaining <= RENEWAL_WINDOW_MS else "NOT_DUE")
    status = "VERIFIED" if checked is not None and remaining > 0 else "UNVERIFIED"
    result = {
        "schema": "pepouz-official-ads-monitor-v1",
        "checked_ms": now,
        "reference_sequence": 3,
        "reference_expires_ms": G3_EXPIRY,
        "remaining_ms": remaining,
        "renewal_status": renewal,
        "hosting_status": status,
        "qualification": checked,
        "failure_category": failure,
        "operational_approval": False,
        "signing_performed": False,
        "publication_authorized": False,
    }
    with report.open("x", encoding="utf-8") as f:
        json.dump(result, f, indent=2, sort_keys=True)
        f.write("\n")
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--generation", type=int, choices=tuple(MANIFESTS), default=3)
    p.add_argument("--report", type=Path, required=True)
    p.add_argument("--allow-network", action="store_true", required=True)
    p.add_argument("--monitor", action="store_true", help="Write a G3 expiry and availability report, including refusal")
    args = p.parse_args()
    if args.monitor:
        if args.generation != 3:
            p.error("monitor supports only the reviewed G3 reference")
        result = monitor(args.report)
        print("Hosting:", result["hosting_status"], "Renewal:", result["renewal_status"])
        return 0 if result["hosting_status"] == "VERIFIED" else 1
    qualify(args.report, generation=args.generation)
    print(f"PEPOUZ_OFFICIAL_ADS_HOST_G{args.generation}_PASS")

if __name__ == "__main__":
    raise SystemExit(main())
