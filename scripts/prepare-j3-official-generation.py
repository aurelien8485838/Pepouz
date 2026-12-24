#!/usr/bin/env python3
"""Prepare generation 1 from independently pinned inputs; no publishing."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent
PINS = {
    "source_sha256": "ab12df220d2c20e659b66e65f8a015cb4c6eafa863d7312c605d7efefbe93d55",
    "candidate_sha256": "89884d23414c56418ebc2701b2503fa3875d808ccd68aa72831a456c57c7fb3c",
    "attribution_sha256": "46d6408668a2af79659a16b55b83b68bf5cd0d8aebfdb532a7d84539eea1e301",
}
PSL = "16b42002aa6f83a7763c4cdbd399ecf738460377d447e362884495545afd60a3"
KEY = "e4fe85b88fa2e4d75b579e9e3d87801cf03af79aec1ca9491f36b3c0e305dd36"
DER = "416af051202d96d7da8be16de5dd25597696297ebfd20a0d0640aa5fedef7c10"
HOST = "https://pepouze-filters.pages.dev/"
SOURCE = "adaway"  # Stable signed identifier; provenance URL is in acquisition report.

def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def verify_inputs(candidate, psl, public):
    result = load("acquire-j3-adaway").verify_acquired(candidate, psl, PSL, require_recent=True)
    if any(result.get(k) != v for k, v in PINS.items()) or result.get("candidate_domains") != 6538:
        raise ValueError("candidate differs from independently reviewed snapshot")
    if public.is_symlink() or hashlib.sha256(public.read_bytes()).hexdigest() != KEY:
        raise ValueError("public key differs from operator pin")
    return result

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("phase", choices=("acquire", "check", "sign"))
    p.add_argument("--root", type=Path, default=Path("C:/Pepouze-Crypto"))
    p.add_argument("--psl", type=Path, required=True)
    p.add_argument("--allow-network", action="store_true")
    p.add_argument("--rights-reviewed", action="store_true")
    a = p.parse_args()
    root = a.root.resolve()
    candidate = root / "Candidate-1"
    public = root / "Public" / "ads-public.pem"
    if a.phase == "acquire":
        if not a.allow_network:
            p.error("explicit network permission required")
        load("acquire-j3-adaway").acquire(a.psl, PSL, candidate)
    result = verify_inputs(candidate, a.psl, public)
    print(json.dumps(result, sort_keys=True))
    if a.phase != "sign":
        return
    if a.allow_network or not a.rights_reviewed:
        p.error("offline signing requires completed rights review and no network option")
    load("prepare-j3-offline-delivery").prepare(SimpleNamespace(
        feed=candidate/"candidate.txt", private_key=root/"Prive"/"ads-private.pem",
        public_key=public, psl=a.psl, output=root/"Delivery-1",
        source=SOURCE, body_sha256=PINS["candidate_sha256"], public_key_sha256=KEY,
        psl_sha256=PSL, sequence=1, floor=0, valid_days=14,
        body_url=HOST+"signed-advertising-domains.txt",
        manifest_url=HOST+"signed-advertising-manifest.txt"))
    report = json.loads((root/"Delivery-1"/"delivery-review.json").read_text(encoding="utf-8"))
    if report["assets_sha256"]["signed-advertising-public.der"] != DER:
        raise ValueError("signed delivery public DER differs from operator pin")
    manifest = root/"Delivery-1"/"distribution"/"signed-advertising-manifest.txt"
    manifest_pin = hashlib.sha256(manifest.read_bytes()).hexdigest()
    export = SimpleNamespace(delivery=root/"Delivery-1", candidate=candidate,
        public_key=public, psl=a.psl, output=root/"Hosting-1", source=SOURCE,
        key_sha256=KEY, body_sha256=PINS["candidate_sha256"], psl_sha256=PSL,
        attribution_sha256=PINS["attribution_sha256"], manifest_sha256=manifest_pin,
        body_url=HOST+"signed-advertising-domains.txt",
        manifest_url=HOST+"signed-advertising-manifest.txt", floor=0,
        hosting_profile="cloudflare-static", rights_reviewed=True)
    exporter = load("export-j3-static-hosting")
    exporter.export(export)
    export.export = export.output
    print(json.dumps(exporter.verify_export(export), sort_keys=True))
    print("Signed generation 1 and static hosting package prepared. No publication.")

if __name__ == "__main__":
    main()
