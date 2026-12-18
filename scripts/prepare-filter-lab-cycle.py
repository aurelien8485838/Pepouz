#!/usr/bin/env python3
"""Collect and independently reconstruct an Ads candidate; never sign or publish."""
import argparse
import hashlib
import http.client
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

def cycle(psl, output, *, fetch=None, pin=PSL, adguard=False, popular=False):
    """Report only hashes and counts; raw candidate stays in temporary workspace."""
    if popular and not adguard:
        raise ValueError("popularity screen requires AdGuard review")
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
            ranking = None
            ranking_failure = None
            if popular:
                rank_spec = importlib.util.spec_from_file_location("popular", Path(__file__).with_name("review-popular-domains.py"))
                rank_module = importlib.util.module_from_spec(rank_spec)
                rank_spec.loader.exec_module(rank_module)
                rank_fetch = rank_module.download if fetch is None else (lambda url, limit: fetch(url))
                try:
                    ranking = rank_module.acquire(rank_fetch)
                    rank_module.parse(ranking[1], rank_module.TOP)
                except rank_module.RankingFetchError as exc:
                    ranking_failure = str(exc)
                    ranking = None
                except (ValueError, OSError, http.client.HTTPException):
                    ranking_failure = "RANKING_FORMAT_OR_NETWORK_REFUSED"
                    ranking = None
            report["adguard"] = extension.compare((candidate / "candidate.txt").read_bytes(),
                get(extension.DNS), get(extension.MOBILE), psl, pin, popular=ranking)
            if popular and ranking is None:
                report["adguard"]["popular_screen"] = {"status": "UNAVAILABLE", "failure_category": ranking_failure, "operational_approval": False}
            # Projection refers to the freshly reconstructed AdAway bytes.
            # Do not call it an unchanged G3 overlay when body or notice changed.
            report["adguard"]["reference_matches_reviewed_g3"] = not (changed or attribution_changed)
            report["adguard"]["reference_change_requires_review"] = changed or attribution_changed
            report["review_required"] = True
        with output.open("x", encoding="utf-8") as f:
            json.dump(report, f, sort_keys=True, indent=2)
            f.write("\n")
    return report

def public_cycle(psl, output, **kwargs):
    """Persist a sanitized failure report for scheduled public CI."""
    output = Path(output)
    if output.exists():
        raise ValueError("report already exists")
    try:
        return cycle(psl, output, **kwargs)
    except (ValueError, OSError, http.client.HTTPException):
        report = {"schema": "pepouz-filter-lab-cycle-v1",
                  "status": "REFUSED", "failure_category": "ACQUISITION_OR_RECONSTRUCTION_REFUSED",
                  "review_required": True, "signing_performed": False,
                  "publication_authorized": False}
        # Never reproduce source data or exception messages in public CI.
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
    p.add_argument("--popular-screen", action="store_true")
    args = p.parse_args()
    report = public_cycle(args.psl, args.report, adguard=args.adguard_review, popular=args.popular_screen)
    if report.get("status") == "REFUSED":
        print("Filter Lab acquisition or reconstruction refused; sanitized report retained.")
        return 1
    if args.popular_screen and report["adguard"]["popular_screen"]["status"] != "SCREENED":
        print("Popularity screen unavailable or projection refused; report retained, no admission.")
        return 1
    print("PEPOUZ_FILTER_LAB_CYCLE_PASS")
    print("Review required:", report["review_required"])

if __name__ == "__main__":
    raise SystemExit(main())
