#!/usr/bin/env python3
"""Acquire the AdAway candidate locally. No signing, approval, or publication."""
import argparse
import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "filter-lab"))
from collect import download

spec = importlib.util.spec_from_file_location("converter", ROOT / "scripts" / "prepare-advertising-candidate.py")
converter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(converter)
URL = "https://adaway.org/hosts.txt"

def sha(data):
    return hashlib.sha256(data).hexdigest()

def acquire(psl, pin, output, fetch=download):
    output = Path(output)
    if output.exists():
        raise ValueError("output already exists")
    # Validate the independently reviewed PSL before any network request.
    converter.suffixes.load(psl, pin)
    raw = fetch(URL)
    header = []
    for line in raw.decode("utf-8-sig").splitlines():
        if line.startswith("#") or not line.strip():
            header.append(line)
        else:
            break
    notice = "\n".join(header) + "\n"
    if not header or len(header) > 500 or len(notice.encode()) > 65536:
        raise ValueError("missing or oversized attribution")
    if "creativecommons.org/licenses/by/3.0/" not in notice.lower() or "adaway" not in notice.lower():
        raise ValueError("source attribution or declared license changed")
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp)
        source = stage / "source.hosts"
        source.write_bytes(raw)
        review, body = converter.prepare_exact_hosts(source, psl, pin)
        if body is None or review["source_sha256"] != sha(raw):
            raise ValueError("conversion refused")
        if review["candidate_sha256"] != sha(body):
            raise ValueError("candidate digest mismatch")
        (stage / "candidate.txt").write_bytes(body)
        (stage / "ATTRIBUTION.txt").write_text(notice, encoding="utf-8")
        report = {"schema": "pepouz-j3-adaway-candidate-v1",
                  "source": URL, "collected_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                  "declared_license": "CC-BY-3.0",
                  "license_uri": "https://creativecommons.org/licenses/by/3.0/",
                  "transformation": "normalize and deduplicate exact hosts; no suffix expansion",
                  "source_sha256": sha(raw), "candidate_sha256": sha(body),
                  "attribution_sha256": sha(notice.encode("utf-8")),
                  "upstream_repository": "https://github.com/AdAway/adaway.github.io",
                  "declared_license_reference": "https://creativecommons.org/licenses/by/3.0/",
                  "psl_sha256": pin, "conversion": review,
                  "operational_approval": False, "redistribution_authorized": False}
        (stage / "review.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        output.mkdir()
        try:
            for name in ("source.hosts", "candidate.txt", "ATTRIBUTION.txt", "review.json"):
                shutil.copyfile(stage / name, output / name)
        except BaseException:
            shutil.rmtree(output)
            raise
    return report

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--psl", type=Path, required=True)
    p.add_argument("--psl-sha256", required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--allow-network", action="store_true", required=True)
    a = p.parse_args()
    try:
        report = acquire(a.psl, a.psl_sha256, a.output)
    except (ValueError, OSError) as exc:
        p.exit(1, "Candidate refused: " + str(exc) + "\n")
    print(json.dumps(report, sort_keys=True))

if __name__ == "__main__":
    main()
