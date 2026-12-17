#!/usr/bin/env python3
"""Read-only qualification of the reviewed official Ads generation 2."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
BASE = "https://pepouze-filters.pages.dev/"
KEY = "e4fe85b88fa2e4d75b579e9e3d87801cf03af79aec1ca9491f36b3c0e305dd36"
MANIFEST = "555608541e15e1a386f3edb828596c9d06fef73a9d4be0a4d6260b802486ab49"
BODY = "89884d23414c56418ebc2701b2503fa3875d808ccd68aa72831a456c57c7fb3c"

def load():
    spec = importlib.util.spec_from_file_location("probe", ROOT / "scripts/probe-security-host.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def qualify(report, *, fetch=None):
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
        if digest(envelope) != MANIFEST:
            raise ValueError("reviewed G2 manifest mismatch")
        body = fetch(BASE + "signed-advertising-domains.txt", 4194304)
        if digest(body) != BODY:
            raise ValueError("reviewed G2 body mismatch")
        manifest_path = root / "manifest"
        body_path = root / "body"
        manifest_path.write_bytes(envelope)
        body_path.write_bytes(body)
        now = time.time_ns() // 1000000
        sequence, expires, size = m.verifier.verify(manifest_path, body_path, public, "adaway", 1, now, KEY, "advertising")
        if sequence != 2 or size != len(body):
            raise ValueError("unexpected generation or body size")
        # Same valid record must be rejected when it does not advance the floor.
        try:
            m.verifier.verify(manifest_path, body_path, public, "adaway", 2, now, KEY, "advertising")
        except ValueError:
            pass
        else:
            raise ValueError("non-advancing generation accepted")
        # Check the verifier independently of the preflight digest pin.
        body_path.write_bytes(body[:-1] + bytes([body[-1] ^ 1]))
        try:
            m.verifier.verify(manifest_path, body_path, public, "adaway", 1, now, KEY, "advertising")
        except ValueError:
            pass
        else:
            raise ValueError("tampered corpus accepted")
        result = {
            "schema": "pepouz-official-host-qualification-v1",
            "checked_ms": now, "sequence": sequence, "expires_ms": expires,
            "body_bytes": size, "manifest_sha256": MANIFEST, "body_sha256": BODY,
            "public_key_sha256": KEY, "signature_verified": True,
            "non_advancing_generation_rejected": True, "tampered_body_rejected": True,
            "android_renewal_verified": False, "production_admission": False,
        }
        with report.open("x", encoding="utf-8") as f:
            json.dump(result, f, indent=2, sort_keys=True)
            f.write("\n")
    return result

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report", type=Path, required=True)
    p.add_argument("--allow-network", action="store_true", required=True)
    args = p.parse_args()
    qualify(args.report)
    print("PEPOUZ_OFFICIAL_ADS_HOST_G2_PASS")

if __name__ == "__main__":
    main()
