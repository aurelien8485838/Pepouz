#!/usr/bin/env python3
"""Collect and independently reconstruct an Ads candidate; never sign or publish."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile

PSL = "16b42002aa6f83a7763c4cdbd399ecf738460377d447e362884495545afd60a3"
BASELINE = "89884d23414c56418ebc2701b2503fa3875d808ccd68aa72831a456c57c7fb3c"
ATTRIBUTION = "46d6408668a2af79659a16b55b83b68bf5cd0d8aebfdb532a7d84539eea1e301"
def load():
    spec = importlib.util.spec_from_file_location("acquire", Path(__file__).with_name("acquire-j3-adaway.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def cycle(psl, output, *, fetch=None, pin=PSL, adguard=False):
    """Report only hashes and counts; raw candidate stays in temporary workspace."""
    output = Path(output)
    if output.exists():
        raise ValueError("report already exists")
    m = load()
    with tempfile.TemporaryDirectory(prefix="pepouz-filter-lab-") as tmp:
        candidate = Path(tmp) / "candidate"
        kwargs = {} if fetch is None else {"fetch": fetch}
        acquired = m.acquire(psl, pin, candidate, **kwargs)
        verified = m.verify_acquired(candidate, psl, pin, require_recent=True)
        changed = verified["candidate_sha256"] != BASELINE
        attribution_changed = verified["attribution_sha256"] != ATTRIBUTION
        report = {
            "schema": "pepouz-filter-lab-cycle-v1",
            "collected_utc": acquired["collected_utc"],
            "source": acquired["source"],
            "declared_license": acquired["declared_license"],
            "source_sha256": verified["source_sha256"],
            "candidate_sha256": verified["candidate_sha256"],
            "attribution_sha256": verified["attribution_sha256"],
            "candidate_domains": verified["candidate_domains"],
            "baseline_sha256": BASELINE,
            "body_changed": changed,
            "attribution_changed": attribution_changed,
            "offline_reconstruction_verified": True,
            "review_required": changed or attribution_changed,
            "signing_performed": False,
            "publication_authorized": False,
        }
        if adguard:
            spec = importlib.util.spec_from_file_location("adguard", Path(__file__).with_name("review-adguard-ads.py"))
            extension = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(extension)
            get = (lambda url: m.download(url, max_bytes=extension.RAW_LIMIT, seconds=60)) if fetch is None else fetch
            report["adguard"] = extension.compare((candidate / "candidate.txt").read_bytes(),
                get(extension.DNS), get(extension.MOBILE), psl, pin)
            # Projection refers to the freshly reconstructed AdAway bytes.
            # Do not call it an unchanged G3 overlay when body or notice changed.
            report["adguard"]["reference_matches_reviewed_g3"] = not (changed or attribution_changed)
            report["adguard"]["reference_change_requires_review"] = changed or attribution_changed
            report["review_required"] = True
        with output.open("x", encoding="utf-8") as f:
            json.dump(report, f, sort_keys=True, indent=2)
            f.write("\n")
    return report

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--psl", type=Path, required=True)
    p.add_argument("--report", type=Path, required=True)
    p.add_argument("--allow-network", action="store_true", required=True)
    p.add_argument("--adguard-review", action="store_true")
    args = p.parse_args()
    report = cycle(args.psl, args.report, adguard=args.adguard_review)
    print("PEPOUZ_FILTER_LAB_CYCLE_PASS")
    print("Review required:", report["review_required"])

if __name__ == "__main__":
    main()
