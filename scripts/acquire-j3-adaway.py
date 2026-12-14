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
        # Preserve the reviewed bytes on Windows as well as Linux (no CRLF conversion).
        (stage / "ATTRIBUTION.txt").write_bytes(notice.encode("utf-8"))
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

def require_recent_collection(report, now=None):
    """Check declared local acquisition time; not authenticated upstream freshness."""
    now = datetime.datetime.now(datetime.timezone.utc) if now is None else now
    value = report.get("collected_utc")
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError("missing acquisition timestamp")
    try:
        collected = datetime.datetime.fromisoformat(value)
        if collected.tzinfo is None or collected.utcoffset() != datetime.timedelta(0):
            raise ValueError("UTC timestamp required")
        age = now - collected
    except (ValueError, TypeError, OverflowError) as exc:
        raise ValueError("invalid acquisition timestamp") from exc
    if not datetime.timedelta(0) <= age <= datetime.timedelta(hours=24):
        raise ValueError("acquisition timestamp outside 24-hour review window")
    return value

def verify_acquired(directory, psl, pin, *, require_recent=False):
    """Reconstruct exact candidate and attribution from the original bytes, offline."""
    directory = Path(directory)
    with (directory / "review.json").open("rb") as f:
        raw_report = f.read(65537)
    if len(raw_report) > 65536:
        raise ValueError("review too large")
    report = json.loads(raw_report)
    if (report.get("schema") != "pepouz-j3-adaway-candidate-v1"
            or report.get("source") != URL
            or report.get("declared_license") != "CC-BY-3.0"
            or report.get("operational_approval") is not False
            or report.get("redistribution_authorized") is not False
            or report.get("psl_sha256") != pin):
        raise ValueError("unexpected acquisition report")
    if require_recent:
        require_recent_collection(report)
    def bounded(name, limit):
        with (directory / name).open("rb") as f:
            data = f.read(limit + 1)
        if not data or len(data) > limit:
            raise ValueError("unexpected acquisition file size")
        return data
    source = bounded("source.hosts", 16 * 1024 * 1024)
    body = bounded("candidate.txt", 4194304)
    notice = bounded("ATTRIBUTION.txt", 65536)
    for data, field in ((source, "source_sha256"), (body, "candidate_sha256"),
                        (notice, "attribution_sha256")):
        if sha(data) != report.get(field):
            raise ValueError("acquisition digest mismatch: " + field)
    # Re-run the exact same acquisition and conversion using local bytes only.
    with tempfile.TemporaryDirectory() as tmp:
        rebuilt = Path(tmp) / "rebuilt"
        fresh = acquire(psl, pin, rebuilt, fetch=lambda url: source)
        if (rebuilt / "candidate.txt").read_bytes() != body or (rebuilt / "ATTRIBUTION.txt").read_bytes() != notice:
            raise ValueError("candidate or attribution differs from original source")
        if fresh["conversion"] != report.get("conversion"):
            raise ValueError("conversion report mismatch")
    return {"source_sha256": sha(source), "candidate_sha256": sha(body),
            "attribution_sha256": sha(notice), "candidate_domains": fresh["conversion"]["candidate_domains"],
            "offline_reconstruction_verified": True, "redistribution_authorized": False}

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
