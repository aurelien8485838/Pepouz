#!/usr/bin/env python3
"""Capture public-only, independently pinned direct Ads inputs before going offline."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "filter-lab"))
import ads_pages_layout as layout
import ads_pages_worker as worker
import recovery
import trust_policy as trust


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


official = load("qualify-official-ads-host")
reference = load("qualify-g4-local")
DIRECT_DER = "416af051202d96d7da8be16de5dd25597696297ebfd20a0d0640aa5fedef7c10"


def pins_for(generation, manifest_pin=None):
    if generation == 3 and manifest_pin in (None, official.MANIFESTS[3]):
        manifest_pin = official.MANIFESTS[3]
    elif generation == 4 and trust.hexhash(manifest_pin) and manifest_pin != official.MANIFESTS[3]:
        pass
    else:
        raise ValueError("G3 or independently reviewed direct G4 manifest required")
    return {"_headers": trust.digest(layout.host.HEADERS),
            layout.MANIFEST: manifest_pin, layout.BODY: official.BODY,
            layout.ATTR: official.G3_NOTICES[layout.ATTR],
            layout.NOTICE: trust.digest(layout.exporter.transformation_notice("adaway", generation, official.BODY))}


def capture(output, direct_public, psl, generation, manifest_pin, *, now_ms,
            allow_network=False, fetcher=None, expected_key=official.KEY,
            expected_der=DIRECT_DER, expected_psl=reference.PSL, inventory=None):
    """No secret or credential input. The public host never establishes trust."""
    output = Path(output)
    dest = output.resolve()
    if (output.is_symlink() or dest.exists() or dest == ROOT or ROOT in dest.parents
            or not dest.parent.is_dir()):
        raise ValueError("new public output outside source checkout required")
    pins = pins_for(generation, manifest_pin) if inventory is None else inventory
    direct = worker.bounded(direct_public, 16384)
    psl_bytes = worker.bounded(psl, worker.PUBLIC_INPUTS["public_suffix_list.dat"])
    if (not direct.startswith(b"-----BEGIN PUBLIC KEY-----") or trust.digest(direct) != expected_key
            or trust.identity(direct, expected_key)[1] != expected_der
            or trust.digest(psl_bytes) != expected_psl):
        raise ValueError("official direct anchor or PSL differs from review")
    if not trust.number(now_ms):
        raise ValueError("trusted clock required")
    files = layout.observe(pins, allow_network=allow_network, fetcher=fetcher)
    if layout.generation(files) != generation:
        raise ValueError("hosted generation differs from review")
    # Verify exact direct signature, domain classification and expiry, using a
    # stable copy of all public inputs. No peer key is needed for Ads-only.
    import tempfile
    with tempfile.TemporaryDirectory() as work:
        t = Path(work)
        for n, data in {"manifest": files[layout.MANIFEST], "body": files[layout.BODY],
                        "direct": direct, "psl": psl_bytes}.items():
            (t / n).write_bytes(data)
        verified = recovery.crypto.verifier.verify_ads_only(
            (t / "manifest", t / "body", t / "direct", "adaway", generation - 1,
             expected_key, pins[layout.BODY]), t / "psl", expected_psl, now_ms)["advertising"]
    if verified["sequence"] != generation or verified["der_sha256"] != expected_der:
        raise ValueError("verified generation or key differs")
    if inventory is None and (verified["domains"] != 6538 or
            (generation == 3 and verified["expires_ms"] != official.G3_EXPIRY)):
        raise ValueError("official generation identity mismatch")
    raw = trust.canonical(pins)
    report = {"schema": "pepouz.ads-transition-capture.v1", "generation": generation,
              "previous_pins_sha256": trust.digest(raw), "direct_sha256": expected_key,
              "direct_der_sha256": expected_der, "psl_sha256": expected_psl,
              "expires_ms": verified["expires_ms"], "domains": verified["domains"],
              "publication_authorized": False, "operational_approval": False}
    dest.mkdir(mode=0o700)
    (dest / "previous").mkdir()
    for name, data in files.items():
        (dest / "previous" / name).write_bytes(data)
    for name, data in {"previous-pins.json": raw, "direct-public.pem": direct,
                       "public_suffix_list.dat": psl_bytes, "capture.json": trust.canonical(report)}.items():
        with (dest / name).open("xb") as f:
            f.write(data)
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--direct-public", type=Path, default=ROOT / "docs/codex/anchors/ads-public.pem")
    p.add_argument("--psl", type=Path, required=True)
    p.add_argument("--generation", type=int, choices=(3, 4), default=3)
    p.add_argument("--manifest-sha256")
    p.add_argument("--allow-network", action="store_true", required=True)
    a = p.parse_args()
    try:
        report = capture(a.output, a.direct_public, a.psl, a.generation, a.manifest_sha256,
                         now_ms=time.time_ns() // 1000000, allow_network=a.allow_network)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        print("Public capture refused. No hosting or private key changes.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
