#!/usr/bin/env python3
"""Read-only qualification of historic direct G2/G3 and delegated Ads monitoring."""
import argparse
import datetime
import hashlib
import http.client
import importlib.util
import json
import re
import sys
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
# G3 is the last direct generation; production monitoring uses the delegated mandate.
G3_EXPIRY = 1798788048995
# Independent references from the authorized G3 deployment workflow.
G3_NOTICES = {
    "ATTRIBUTION.txt": "46d6408668a2af79659a16b55b83b68bf5cd0d8aebfdb532a7d84539eea1e301",
    "PEPOUZE-CHANGES.txt": "91947e3e550f7fc14141ba3b96b5bdf28f66d7bb8f59368c15202de0008aa5c1",
}

def read_snapshot(generation, fetch):
    """Bounded public observation, not an atomic hosting/deployment claim."""
    if generation not in MANIFESTS:
        raise ValueError("unreviewed official generation")
    manifest = "signed-advertising-manifest.txt"
    body_name = "signed-advertising-domains.txt"
    pins = {manifest:MANIFESTS[generation], body_name:BODY}
    if generation==3:
        pins.update(G3_NOTICES)
    limits = {manifest:2048,body_name:4194304,
              "ATTRIBUTION.txt":65536,"PEPOUZE-CHANGES.txt":65536}
    files={}
    for name,pin in pins.items():
        data=fetch(BASE+name,limits[name])
        if type(data) is not bytes or not 0<len(data)<=limits[name] or hashlib.sha256(data).hexdigest()!=pin:
            raise ValueError("reviewed static file mismatch: "+name)
        files[name]=data
    # A generation change while reading cannot be treated as a coherent snapshot.
    second=fetch(BASE+manifest,limits[manifest])
    if second!=files[manifest]:
        raise ValueError("manifest changed during snapshot observation")
    return files,pins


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
    fetch = (lambda url,limit: m.fetch(url,limit,require_nosniff=True)) if fetch is None else fetch
    public = ROOT / "docs/codex/anchors/ads-public.pem"
    def digest(data):
        return hashlib.sha256(data).hexdigest()
    if digest(public.read_bytes()) != KEY:
        raise ValueError("reviewed public anchor mismatch")
    with tempfile.TemporaryDirectory(prefix="pepouz-official-host-") as tmp:
        root = Path(tmp)
        files,pins = read_snapshot(generation,fetch)
        envelope=files["signed-advertising-manifest.txt"]
        body=files["signed-advertising-domains.txt"]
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
            "observed_files_sha256": pins, "manifest_stable_during_read": True,
            "non_advancing_generation_rejected": True, "tampered_body_rejected": True,
            "android_renewal_verified": False, "production_admission": False,
        }
        with report.open("x", encoding="utf-8") as f:
            json.dump(result, f, indent=2, sort_keys=True)
            f.write("\n")
    return result

def public_service_status(candidate):
    """Verify aggregate screen binding; no implied full-corpus attestation."""
    a=candidate.get("adguard",{})
    r=a.get("public_services_screen",{}) if isinstance(a,dict) else {}
    if not isinstance(r,dict) or r.get("schema")!="pepouz-independent-public-services-v1" or r.get("status")!="SCREENED" or r.get("baseline_sha256")!=candidate.get("candidate_sha256"):
        return "PUBLIC_SERVICE_SCREEN_UNAVAILABLE"
    sources=r.get("sources")
    if not isinstance(sources,dict) or set(sources)!={"us_gov","uk_gov"}:
        return "PUBLIC_SERVICE_SCREEN_UNAVAILABLE"
    counts=hits=0
    for name,minimum in (("us_gov",10000),("uk_gov",1000)):
        v=sources[name]
        if not isinstance(v,dict) or v.get("status")!="SCREENED":
            return "PUBLIC_SERVICE_SCREEN_UNAVAILABLE"
        n,k=v.get("unique_domains"),v.get("baseline_matches")
        if type(n) is not int or type(k) is not int or not minimum<=n<=50000 or not 0<=k<=n:
            return "PUBLIC_SERVICE_SCREEN_UNAVAILABLE"
        counts+=n;hits+=k
    if r.get("registered_controls")!=counts or r.get("baseline_matches")!=hits or r.get("baseline_screen_passed") is not (hits==0):
        return "PUBLIC_SERVICE_SCREEN_UNAVAILABLE"
    return "PUBLIC_SERVICE_CONFLICT" if hits else None


AD_GROUPS = {"google_ad_serving":3, "google_ad_requests":1,
             "microsoft_ad_measurement":1, "tiktok_ad_measurement":1,
             "linkedin_ad_measurement":2, "snapchat_ad_measurement":1}

def documented_ad_status(candidate):
    """Check all independent witness groups, not just a favourable total."""
    ad = candidate.get("adguard", {})
    r = ad.get("documented_ad_screen", {}) if isinstance(ad, dict) else {}
    if (not isinstance(r, dict) or r.get("schema")!="pepouz-independent-documented-ad-endpoints-v1"
            or type(r.get("controls")) is not int or r["controls"]!=9
            or type(r.get("baseline_matches")) is not int
            or type(r.get("network_requests_to_endpoints")) is not int
            or r["network_requests_to_endpoints"]!=0):
        return "DOCUMENTED_AD_SCREEN_UNAVAILABLE"
    groups = r.get("groups")
    if not isinstance(groups, dict) or set(groups)!=set(AD_GROUPS):
        return "DOCUMENTED_AD_SCREEN_UNAVAILABLE"
    hits = 0
    for name,n in AD_GROUPS.items():
        g=groups[name]
        if (not isinstance(g,dict) or type(g.get("controls")) is not int or g["controls"]!=n
                or type(g.get("baseline_matches")) is not int or not 0<=g["baseline_matches"]<=n):
            return "DOCUMENTED_AD_SCREEN_UNAVAILABLE"
        hits+=g["baseline_matches"]
    if r["baseline_matches"]!=hits:
        return "DOCUMENTED_AD_SCREEN_UNAVAILABLE"
    return "DOCUMENTED_AD_COVERAGE_REGRESSION" if hits<8 else None


def corpus_status(candidate_report, now, body=BODY, attribution=G3_NOTICES["ATTRIBUTION.txt"]):
    """Compare a fresh acquisition with the corpus covered by the Ads mandate.

    A changed source is review information: the mandate only renews the exact
    corpus. This never authorizes a new body, a signature or a publication.
    """
    spec = importlib.util.spec_from_file_location("corpus_reference", ROOT/"scripts/qualify-g4-local.py")
    ref = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ref)
    try:
        with Path(candidate_report).open("rb") as f:
            raw=f.read(4*1024*1024+1)
        if not raw or len(raw)>4*1024*1024:
            raise ValueError("report size")
        c=json.loads(raw)
        if (not isinstance(c,dict) or c.get("schema")!="pepouz-filter-lab-cycle-v1"
                or c.get("status")=="REFUSED" or c.get("offline_reconstruction_verified") is not True
                or c.get("signing_performed") is not False or c.get("publication_authorized") is not False
                or c.get("source")!="https://adaway.org/hosts.txt" or c.get("declared_license")!="CC-BY-3.0"
                or c.get("psl_sha256")!=ref.PSL or type(c.get("candidate_domains")) is not int
                or not 1<=c["candidate_domains"]<=100000):
            raise ValueError("candidate context")
        fields=("source_sha256","candidate_sha256","attribution_sha256")
        if any(not isinstance(c.get(k),str) or not re.fullmatch(r"[0-9a-f]{64}",c[k]) for k in fields):
            raise ValueError("candidate pin format")
        stamp=c.get("collected_utc")
        if not isinstance(stamp,str) or len(stamp)>40:
            raise ValueError("acquisition timestamp")
        collected=datetime.datetime.fromisoformat(stamp)
        at=datetime.datetime.fromtimestamp(now/1000,datetime.timezone.utc)
        if collected.tzinfo is None or collected.utcoffset()!=datetime.timedelta(0) or not datetime.timedelta(0)<=at-collected<=datetime.timedelta(hours=24):
            raise ValueError("stale acquisition")
        # A source comment may change alone; only the served rules and notice matter.
        if (c["candidate_sha256"],c["attribution_sha256"])!=(body,attribution):
            return "SOURCE_CHANGED_REVIEW_REQUIRED"
        return public_service_status(c) or documented_ad_status(c) or "CORPUS_UNCHANGED"
    except (ValueError,OSError,TypeError,OverflowError,RecursionError):
        return "CANDIDATE_UNAVAILABLE"


def monitor(report, *, fetcher=None, clock=None, candidate_report=None, production=None):
    """Write the delegated-channel report, including an explicit refusal."""
    sys.path.insert(0,str(ROOT/"filter-lab"))
    import ads_delegated_monitor as delegated
    report = Path(report)
    if report.exists():
        raise ValueError("report already exists")
    clock = (lambda: time.time_ns() // 1000000) if clock is None else clock
    chain = delegated.load_production() if production is None else production
    result = delegated.monitor_chain(chain, clock_ms=clock, fetcher=fetcher, allow_network=True)
    if candidate_report is not None:
        result["corpus_status"] = corpus_status(candidate_report, result["checked_ms"],
                                                result["body_sha256"], result["attribution_sha256"])
    with report.open("x", encoding="utf-8") as f:
        json.dump(result, f, indent=2, sort_keys=True)
        f.write("\n")
    return result, delegated.healthy(result)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--generation", type=int, choices=tuple(MANIFESTS), default=3)
    p.add_argument("--report", type=Path, required=True)
    p.add_argument("--allow-network", action="store_true", required=True)
    p.add_argument("--monitor", action="store_true", help="Authenticate the delegated production generation and report its deadlines")
    p.add_argument("--candidate-report",type=Path,help="Optional same-cycle aggregate report for corpus continuity")
    p.add_argument("--mandate-deadline",action="store_true",help="Also fail from 30 days before the offline mandate must be signed again")
    args = p.parse_args()
    if args.mandate_deadline and not args.monitor:
        p.error("the mandate deadline requires monitoring mode")
    if args.monitor:
        result, healthy = monitor(args.report,candidate_report=args.candidate_report)
        if args.candidate_report is not None:
            print("Corpus:",result["corpus_status"])
        print("Hosting:", result["hosting_status"], "Generation:", result.get("sequence", "unknown"),
              "Renewal:", result["renewal_status"], "Mandate:", result["mandate_status"])
        if result["failure_category"]:
            print("Failure:", result["failure_category"])
        if args.mandate_deadline and result["mandate_status"] != "VALID":
            print("::error::A new list mandate must be signed offline by the owner")
            return 1
        return 0 if healthy else 1
    if args.candidate_report is not None:
        p.error("candidate report requires monitoring mode")
    qualify(args.report, generation=args.generation)
    print(f"PEPOUZ_OFFICIAL_ADS_HOST_G{args.generation}_PASS")

if __name__ == "__main__":
    raise SystemExit(main())
