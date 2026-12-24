#!/usr/bin/env python3
"""Check an Ads operational candidate offline and online; never approve or publish."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import time

def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def compare_reports(first, second, now):
    """Compare local evidence, never authenticate its origin or network independence."""
    import re
    identity = ("source", "advertising", "manifest_sha256", "body_url",
                "manifest_url", "previous_floor", "hosting_policy",
                "reviewed_body_sha256", "reviewed_key_sha256", "reviewed_psl_sha256")
    for report in (first, second):
        if not isinstance(report, dict) or report.get("schema") != "pepouz-j3-operational-candidate-v1":
            raise ValueError("unexpected report schema")
        if report.get("technical_checks") != "passed" or report.get("operational_approval") is not False or report.get("network_independence_verified") is not False:
            raise ValueError("unexpected report verdict")
        if any(k not in report for k in identity):
            raise ValueError("missing identity")
        for key in ("manifest_sha256", "reviewed_body_sha256", "reviewed_key_sha256", "reviewed_psl_sha256"):
            if not isinstance(report[key], str) or not re.fullmatch(r"[0-9a-f]{64}", report[key]):
                raise ValueError("invalid digest")
        checked = report.get("checked_at_utc_ms")
        ad = report["advertising"]
        if not isinstance(ad, dict) or type(checked) is not int or type(ad.get("expires_ms")) is not int or not 0 < checked <= now < ad["expires_ms"]:
            raise ValueError("expired or invalid evidence")
        if ad.get("body_sha256") != report["reviewed_body_sha256"]:
            raise ValueError("body identity mismatch")
        if not isinstance(ad.get("der_sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", ad["der_sha256"]):
            raise ValueError("invalid DER digest")
        floor, sequence = report["previous_floor"], ad.get("sequence")
        if type(floor) is not int or type(sequence) is not int or not 0 <= floor < sequence <= 2**63-1:
            raise ValueError("invalid sequence continuity")
        if type(ad.get("bytes")) is not int or not 0 < ad["bytes"] <= 4194304:
            raise ValueError("invalid body length")
        if type(ad.get("domains")) is not int or not 0 < ad["domains"] <= 100000:
            raise ValueError("invalid domain count")
        if not isinstance(report["source"], str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", report["source"]):
            raise ValueError("invalid source")
        if report["hosting_policy"] not in ("strict-no-store", "short-cache-candidate-age-zero"):
            raise ValueError("invalid hosting policy")
        if now - checked > 86400000 or ad["expires_ms"] - checked > 30 * 86400000:
            raise ValueError("evidence outside review window")
        if not all(isinstance(report[k], str) for k in ("body_url", "manifest_url")):
            raise ValueError("invalid route type")
        routes = load("prepare-ads-distribution")
        if routes.route(report["body_url"]) == routes.route(report["manifest_url"]):
            raise ValueError("duplicate distribution route")
    if {first.get("network_label"), second.get("network_label")} != {"network-1", "network-2"}:
        raise ValueError("two different operator labels required")
    if any(first[k] != second[k] for k in identity):
        raise ValueError("reports refer to different candidates")
    return {"schema": "pepouz-j3-https-comparison-v1", "status": "MATCHING_REPORTS_ONLY",
            "operational_approval": False, "network_independence_verified": False,
            "manifest_sha256": first["manifest_sha256"],
            "advertising": first["advertising"],
            "remaining": ["independent review of report origin and network independence",
                          "source rights", "DNS provider conditions", "physical qualification"]}


def compare_cli(argv):
    parser = argparse.ArgumentParser(description="Compare two HTTPS evidence reports offline")
    for name in ("first", "second", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        reports = []
        for path in (args.first, args.second):
            with path.open("rb") as stream:
                raw = stream.read(65537)
            if len(raw) > 65536:
                raise ValueError("report too large")
            reports.append(json.loads(raw))
        result = compare_reports(*reports, time.time_ns() // 1000000)
        with args.output.open("x", encoding="utf-8") as out:
            json.dump(result, out, sort_keys=True, indent=2)
            out.write("\n")
    except (ValueError, OSError, TypeError):
        parser.exit(1, "Reports refused; no operational approval.\n")
    print("MATCHING_REPORTS_ONLY; no operational approval.")


def main(argv=None):
    import sys
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "compare":
        return compare_cli(argv[1:])
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("manifest", "body", "key", "psl", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("source", "key-sha256", "body-sha256", "psl-sha256", "manifest-url", "body-url"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--floor", required=True, type=int)
    parser.add_argument("--network-label", choices=("network-1", "network-2"), default=None,
                        help="Operator-assigned label; does not prove network independence")
    parser.add_argument("--allow-network", required=True, action="store_true")
    parser.add_argument("--allow-short-cache-candidate", action="store_true",
                        help="Technical candidate only: max-age <=300, Age still zero")
    args = parser.parse_args(argv)
    bundle = load("verify-filter-bundle")
    host = load("probe-security-host")
    if args.output.exists() or args.floor < 0:
        parser.error("existing output or invalid floor")
    routes = load("prepare-ads-distribution")
    try:
        # Apply the same exact route contract before any network request and in report comparison.
        manifest_route = routes.route(args.manifest_url)
        body_route = routes.route(args.body_url)
        if host.endpoint(manifest_route) == host.endpoint(body_route):
            raise ValueError("duplicate route")
    except ValueError:
        parser.error("distinct canonical HTTPS distribution routes required")
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        manifest, body, key, psl = (root / n for n in ("manifest", "body", "key", "psl"))
        for src, dst, limit in ((args.manifest, manifest, 2048), (args.body, body, 4194304),
                                (args.key, key, 16384), (args.psl, psl, 4194304)):
            dst.write_bytes(bundle.v.bounded(src, limit))
        def verify():
            return bundle.verify_ads_only(
                (manifest, body, key, args.source, args.floor, args.key_sha256, args.body_sha256),
                psl, args.psl_sha256, time.time_ns() // 1000000)["advertising"]
        result = verify()
        def fetch(url, limit):
            if args.allow_short_cache_candidate:
                return host.fetch(url, limit, allow_short_cache=True)
            return host.fetch(url, limit)
        if fetch(args.manifest_url, 2048) != manifest.read_bytes():
            raise ValueError("remote manifest differs from reviewed candidate")
        if fetch(args.body_url, 4194304) != body.read_bytes():
            raise ValueError("remote body differs from reviewed candidate")
        if verify() != result:
            raise ValueError("candidate changed during verification")
        report = {"schema": "pepouz-j3-operational-candidate-v1",
                  "technical_checks": "passed", "operational_approval": False,
                  "hosting_policy": "short-cache-candidate-age-zero" if args.allow_short_cache_candidate else "strict-no-store",
                  "source": args.source, "advertising": result,
                  "network_label": args.network_label,
                  "network_independence_verified": False,
                  "checked_at_utc_ms": time.time_ns() // 1000000,
                  "reviewed_body_sha256": args.body_sha256,
                  "reviewed_key_sha256": args.key_sha256,
                  "reviewed_psl_sha256": args.psl_sha256,
                  "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
                  "body_url": args.body_url, "manifest_url": args.manifest_url,
                  "previous_floor": args.floor,
                  "remaining": ["source rights", "DNS provider conditions",
                                "independent operator trust approval", "second network",
                                "operational Android APK", "physical device qualification"]}
        with args.output.open("x", encoding="utf-8") as out:
            json.dump(report, out, sort_keys=True, indent=2)
            out.write("\n")
    print("Technical candidate verified; no operational approval.")

if __name__ == "__main__":
    main()
