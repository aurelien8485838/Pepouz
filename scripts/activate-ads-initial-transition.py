#!/usr/bin/env python3
"""Qualify or explicitly activate the exact offline first delegated Ads handoff."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "filter-lab"))
import ads_initial_publish as publisher
import ads_pages_layout as layout
import ads_pages_worker as worker


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("review-dir", "record", "previous", "previous-direct-public", "handoff", "state"):
        p.add_argument("--" + name, type=Path, required=True)
    for name in ("record-sha256", "previous-direct-sha256", "handoff-sha256"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--allow-network", action="store_true", required=True)
    p.add_argument("--execute-reviewed-publication", action="store_true")
    p.add_argument("--migration-reviewed", action="store_true",
                   help="operator has qualified the compatible APK and approved old-client migration")
    a = p.parse_args()
    try:
        state = a.state.resolve()
        if (a.state.is_symlink() or not state.is_dir() or state == ROOT or ROOT in state.parents
                or (os.name != "nt" and state.stat().st_mode & 0o077)):
            raise ValueError("existing private state directory outside checkout required")
        if (a.previous.is_symlink() or not a.previous.is_dir()
                or {p.name for p in a.previous.iterdir()} != set(layout.LIMITS)):
            raise ValueError("exact previous inventory required")
        record, inputs = worker.load_request(a.review_dir, a.record, a.record_sha256)
        previous = {n: worker.bounded(a.previous / n, limit) for n, limit in layout.LIMITS.items()}
        direct = worker.bounded(a.previous_direct_public, 16384)
        # One fixed attempt path per predecessor: do not create a fresh state
        # directory following an uncertain response.
        attempt = state / ("initial-after-%d-attempt.json" % record["accepted_sequence"])
        result = publisher.activate(a.handoff, a.handoff_sha256, record, inputs, previous, direct,
            a.previous_direct_sha256, attempt, lambda: os.environ["CLOUDFLARE_API_TOKEN"],
            clock_ms=lambda: time.time_ns() // 1000000, allow_network=a.allow_network,
            consent=a.execute_reviewed_publication, migration_reviewed=a.migration_reviewed)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, subprocess.SubprocessError):
        print("Initial Ads activation refused or unconfirmed; preserve state, reconcile before retry.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
