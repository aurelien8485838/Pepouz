#!/usr/bin/env python3
"""Collect and independently reconstruct an Ads candidate; never sign or publish."""
import argparse
import datetime
import hashlib
import http.client
import importlib.util
import json
import os
import re
from pathlib import Path
import tempfile
import subprocess
import time
import urllib.parse
import zipfile

PSL = "16b42002aa6f83a7763c4cdbd399ecf738460377d447e362884495545afd60a3"
SOURCE_BASELINE = "ab12df220d2c20e659b66e65f8a015cb4c6eafa863d7312c605d7efefbe93d55"
def _production_corpus():
    """Corpus of the newest committed mandate; the host monitor authenticates it."""
    base = Path(__file__).resolve().parents[1]/"filter-lab/production-ads"
    epochs = sorted((base/"epochs").glob("[0-9]*"), key=lambda p: int(p.name)) if (base/"epochs").is_dir() else []
    pins = json.loads(((epochs or [base])[-1]/"seed-record.json").read_bytes())["snapshot_sha256"]
    return pins["signed-advertising-domains.txt"], pins["ATTRIBUTION.txt"]
BASELINE, ATTRIBUTION = _production_corpus()

def corpus_continuity(report):
    """Compare this acquisition with the exact corpus covered by the Ads mandate.

    Deadlines belong to the delegated host monitor. A changed source is review
    information, never a promotion of AdGuard, heuristics or a new body.
    """
    unchanged = (report["candidate_sha256"], report["attribution_sha256"], report["psl_sha256"]) == (
                     BASELINE, ATTRIBUTION, PSL)
    # Use the same evidence gates as the independent host monitor.
    spec=importlib.util.spec_from_file_location("renewal_evidence",Path(__file__).with_name("qualify-official-ads-host.py"))
    gate=importlib.util.module_from_spec(spec);spec.loader.exec_module(gate)
    public_ok=gate.public_service_status(report) is None
    witness_ok=gate.documented_ad_status(report) is None
    reasons = []
    if not unchanged: reasons.append("BASELINE_CHANGED_OR_UNPINNED")
    if report.get("offline_reconstruction_verified") is not True: reasons.append("RECONSTRUCTION_UNVERIFIED")
    if not public_ok: reasons.append("INDEPENDENT_PUBLIC_SERVICE_SCREEN_INCOMPLETE_OR_CONFLICT")
    if not witness_ok: reasons.append("DOCUMENTED_AD_COVERAGE_UNCONFIRMED")
    return {"schema": "pepouz-ads-corpus-continuity-v1",
            "baseline_sha256": report["candidate_sha256"],
            "status": "REVIEW_REQUIRED" if reasons else "CORPUS_UNCHANGED",
            "reasons": reasons, "baseline_unchanged": unchanged,
            "independent_public_service_screen_passed": public_ok, "documented_ad_spot_check_passed": witness_ok,
            "adguard_or_heuristic_promotion": False, "signature_authorized": False,
            "operational_approval": False, "publication_authorized": False}

def load():
    spec = importlib.util.spec_from_file_location("acquire", Path(__file__).with_name("acquire-j3-adaway.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

RETRY_SECONDS = 20
SOURCES = {"adaway.org": "ADAWAY", "adguardteam.github.io": "ADGUARD_DNS", "raw.githubusercontent.com": "ADGUARD_MOBILE"}

class SourceUnavailable(ValueError):
    """Carries a fixed label only: never an address, an answer or an exception message."""
    def __init__(self, step):
        super().__init__(step)
        self.step = step

def patient(download, url, *, pause=time.sleep, **bounds):
    """One public source silent for a moment must not lose the whole cycle: a second attempt, never a third.

    Bounds, TLS and content checks are those of the downloader, unchanged, on both attempts.
    """
    for last in (False, True):
        try:
            return download(url, **bounds)
        except (ValueError, OSError, http.client.HTTPException):
            if last:
                raise SourceUnavailable(SOURCES.get(urllib.parse.urlsplit(url).hostname, "OTHER_SOURCE")) from None
            pause(RETRY_SECONDS)

def cycle(psl, output, *, fetch=None, pin=PSL, adguard=False, popular=False, heuristic=False, public_services=False, local_review=None, local_history=None, remote_history=None, supplement=None):
    """Report only hashes and counts; raw candidate stays in temporary workspace.

    With the project supplement, the corpus compared and screened is the one really served: AdAway plus our own rules.
    """
    if heuristic and not (adguard and popular):
        raise ValueError("discovery requires AdGuard and independent popularity review")
    if (local_review is not None or local_history is not None or remote_history is not None) and not heuristic:
        raise ValueError("local review requires discovery")
    if public_services and not adguard:
        raise ValueError("public-services screen requires AdGuard review")
    if popular and not adguard:
        raise ValueError("popularity screen requires AdGuard review")
    output = Path(output)
    if output.exists():
        raise ValueError("report already exists")
    if local_history is not None and remote_history is not None:raise ValueError("one history backend")
    if local_history is not None:
        if os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS"):
            raise ValueError("private history forbidden in CI")
        if Path(local_history).resolve()==output.resolve() or (local_review is not None and Path(local_history).resolve()==Path(local_review).resolve()):
            raise ValueError("distinct output paths required")
    m = load()
    with tempfile.TemporaryDirectory(prefix="pepouz-filter-lab-") as tmp:
        candidate = Path(tmp) / "candidate"
        kwargs = {"fetch": (lambda url: patient(m.download, url)) if fetch is None else fetch}
        acquired = m.acquire(psl, pin, candidate, **kwargs)
        verified = m.verify_acquired(candidate, psl, pin, require_recent=True)
        served, adaway_only = None, {}
        if supplement is not None:
            own = Path(supplement).read_bytes()
            extra = m.supplement_rules(own, psl, pin)
            served = m.merge((candidate / "candidate.txt").read_bytes(), extra)
            notice = (candidate / "ATTRIBUTION.txt").read_bytes() + m.SUPPLEMENT_NOTICE.format(len(extra)).encode("utf-8")
            adaway_only = {"adaway_candidate_sha256": verified["candidate_sha256"], "supplement_sha256": m.sha(own), "supplement_rules": len(extra)}
            verified.update(candidate_sha256=m.sha(served), attribution_sha256=m.sha(notice), candidate_domains=served.count(b"\n") - 1)
        source_changed = verified["source_sha256"] != SOURCE_BASELINE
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
            **adaway_only,
            "baseline_sha256": BASELINE,
            "psl_sha256": pin,
            "source_changed": source_changed,
            "body_changed": changed,
            "attribution_changed": attribution_changed,
            "offline_reconstruction_verified": True,
            "review_required": source_changed or changed or attribution_changed,
            "signing_performed": False,
            "publication_authorized": False,
        }
        if adguard:
            spec = importlib.util.spec_from_file_location("adguard", Path(__file__).with_name("review-adguard-ads.py"))
            extension = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(extension)
            get = (lambda url: patient(m.download, url, max_bytes=extension.RAW_LIMIT, seconds=60)) if fetch is None else fetch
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
            base_body = (candidate / "candidate.txt").read_bytes()
            dns_body, mobile_body = get(extension.DNS), get(extension.MOBILE)
            public_fetch=None
            if public_services:
                public_fetch=(lambda url,limit:m.download(url,max_bytes=limit,seconds=30)) if fetch is None else (lambda url,limit:fetch(url))
            report["adguard"] = extension.compare(base_body, dns_body, mobile_body, psl, pin,
                popular=ranking,public_services_fetch=public_fetch,served=served)
            if heuristic:
                hs = importlib.util.spec_from_file_location("heuristic", Path(__file__).with_name("review-heuristic-candidates.py"))
                h = importlib.util.module_from_spec(hs); hs.loader.exec_module(h)
                try:
                    if ranking is None:
                        raise ValueError("popularity unavailable")
                    cert = patient(m.download, h.CERT, max_bytes=4194304, seconds=60) if fetch is None else fetch(h.CERT)
                    # UT1 was refused twice in real CI; use the documented
                    # online URLhaus derivative, without silently relabelling it.
                    urlhaus = None
                    malware_failure = None
                    try:
                        urlhaus = h.malware_download(source="urlhaus") if fetch is None else fetch(h.URLHAUS_ONLINE)
                        h.urlhaus_online(urlhaus)
                    except (ValueError, OSError, http.client.HTTPException) as exc:
                        code = str(exc)
                        malware_failure = code if code in {"URLHAUS_HTTP_STATUS_REFUSED","URLHAUS_ENCODING_REFUSED",
                            "URLHAUS_BODY_BOUNDS","URLHAUS_FRAMING_REFUSED","URLHAUS_TRUNCATED",
                            "URLHAUS_FORMAT_REFUSED","URLHAUS_POLICY_REFUSED"} else "URLHAUS_NETWORK_REFUSED"
                        urlhaus = None
                    slot = int(datetime.datetime.fromisoformat(acquired["collected_utc"]).timestamp()) // 21600
                    summary, body = h.discover(base_body, dns_body, mobile_body, cert, psl, pin, ranking, urlhaus=urlhaus, slot=slot, collected_at=acquired["collected_utc"], local_history=local_history, remote_history=remote_history)
                    summary["sources"]["ut1_malware"]["failure_category"] = "NOT_RETRIED_AFTER_HTTP_REFUSAL"
                    if malware_failure is not None:
                        summary["sources"]["urlhaus_online"]["failure_category"] = malware_failure
                    if local_review is not None:
                        h.local_export(local_review, body)
                    report["heuristic_discovery"] = summary
                except (ValueError, OSError, http.client.HTTPException):
                    report["heuristic_discovery"] = {"status": "UNAVAILABLE",
                        "failure_category": "DISCOVERY_SOURCE_OR_POLICY_REFUSED",
                        "operational_approval": False, "publication_authorized": False}
            if popular and ranking is None:
                report["adguard"]["popular_screen"] = {"status": "UNAVAILABLE", "failure_category": ranking_failure, "operational_approval": False}
            # Projection refers to the freshly reconstructed AdAway bytes.
            # Do not call it an unchanged G3 overlay when body or notice changed.
            report["adguard"]["reference_matches_reviewed_g3"] = not (source_changed or changed or attribution_changed)
            report["adguard"]["reference_change_requires_review"] = source_changed or changed or attribution_changed
            report["review_required"] = True
        report["ads_corpus_continuity"] = corpus_continuity(report)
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
    except (ValueError, OSError, http.client.HTTPException) as refused:
        report = {"schema": "pepouz-filter-lab-cycle-v1",
                  "status": "REFUSED", "failure_category": "ACQUISITION_OR_RECONSTRUCTION_REFUSED",
                  "failed_step": refused.step if isinstance(refused, SourceUnavailable) else "RECONSTRUCTION",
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
    p.add_argument("--public-services-screen", action="store_true")
    p.add_argument("--heuristic-review", action="store_true")
    p.add_argument("--local-review", type=Path, help="Local-only research JSONL, outside any Git repository; not a filter")
    p.add_argument("--local-history", type=Path, help="Local-only private SQLite; outside Git, full research population; never a filter")
    p.add_argument("--remote-state",action="store_true",help="Explicit private GitHub draft state operation; never a filter")
    p.add_argument("--state-auto-anchor",action="store_true",help="Require last trusted completed acquisition checkpoint")
    p.add_argument("--state-minimum-slot",type=int,help="Independent minimum state slot; 0 only for explicit bootstrap")
    p.add_argument("--state-checkpoint-sha256",help="Independent encrypted backup SHA-256 for manual recovery")
    p.add_argument("--state-bootstrap",action="store_true")
    args = p.parse_args()
    remote_history=None
    if args.remote_state:
        if not args.heuristic_review or args.local_history is not None or (args.state_minimum_slot is not None)==args.state_auto_anchor:
            p.error("remote state needs heuristic review and exactly one anchor mode")
        if (args.state_minimum_slot==0)!=args.state_bootstrap or args.state_auto_anchor and args.state_bootstrap:
            p.error("zero minimum slot allowed only for bootstrap")
        if not args.state_auto_anchor and not args.state_bootstrap:
            if args.state_minimum_slot<=0 or not re.fullmatch(r"[0-9a-f]{64}",args.state_checkpoint_sha256 or ""):
                p.error("manual recovery requires positive slot and exact independent SHA-256")
        elif args.state_checkpoint_sha256 is not None:
            p.error("manual checkpoint hash forbidden for auto anchor or bootstrap")
        if os.environ.get("GITHUB_ACTIONS") and not args.state_auto_anchor and os.environ.get("GITHUB_EVENT_NAME")!="workflow_dispatch":
            p.error("manual state modes require workflow dispatch")
        if os.environ.get("GITHUB_ACTIONS") and (not re.fullmatch(r"aurelien8485838/Pepouz[a-z]?",os.environ.get("GITHUB_REPOSITORY","")) or os.environ.get("GITHUB_REF")!="refs/heads/main" or os.environ.get("GITHUB_EVENT_NAME") not in ("schedule","workflow_dispatch")):
            p.error("remote state restricted to trusted main schedule/dispatch")
        try:
            load()
            import heuristic_state as hs
            import heuristic_state_github as hg
            key=hs.master(os.environ.pop("PEPOUZ_FILTER_STATE_KEY",None))
            client=hg.GitHub(os.environ.pop("PEPOUZ_STATE_TOKEN",None),int(os.environ.pop("PEPOUZ_STATE_RELEASE_ID","")))
            if args.state_auto_anchor:
                if os.environ.get("GITHUB_ACTIONS")!="true":raise ValueError("automatic checkpoint requires trusted Actions")
                es=importlib.util.spec_from_file_location("evolution",Path(__file__).with_name("review-heuristic-evolution.py"))
                e=importlib.util.module_from_spec(es);es.loader.exec_module(e)
                run_id=int(os.environ.get("GITHUB_RUN_ID",""))
                def remote_history(rows,sources,at):
                    try:
                        checkpoint=e.checkpoint(run_id,hg.life.stamp(at)//21600)
                        return hg.advance(client,key,rows,sources,at,complete=True,minimum_slot=checkpoint["slot"],checkpoint_sha256=checkpoint["sha256"])
                    except (KeyError,AttributeError,zipfile.BadZipFile,subprocess.SubprocessError) as exc:
                        raise ValueError("checkpoint unavailable") from None
            else:
                remote_history=lambda rows,sources,at:hg.advance(client,key,rows,sources,at,complete=True,minimum_slot=args.state_minimum_slot,bootstrap=args.state_bootstrap,checkpoint_sha256=args.state_checkpoint_sha256)
        except (ValueError,OSError,TypeError):
            p.exit(2,"Private remote state configuration refused.\n")
    elif args.state_bootstrap or args.state_minimum_slot is not None or args.state_auto_anchor or args.state_checkpoint_sha256 is not None:
        p.error("state options require --remote-state")
    report = public_cycle(args.psl, args.report, adguard=args.adguard_review, popular=args.popular_screen, heuristic=args.heuristic_review, public_services=args.public_services_screen, local_review=args.local_review, local_history=args.local_history, remote_history=remote_history, supplement=load().SUPPLEMENT)
    if report.get("status") == "REFUSED":
        print("Pépouz’ Filter Lab acquisition or reconstruction refused; sanitized report retained. Step: "+report["failed_step"])
        return 1
    if args.popular_screen and report["adguard"]["popular_screen"]["status"] != "SCREENED":
        print("Popularity screen unavailable or projection refused; report retained, no admission.")
        return 1
    if args.heuristic_review and (report["heuristic_discovery"]["status"] != "REVIEW_ONLY" or not report["heuristic_discovery"].get("malware_source_review_complete")):
        print("Heuristic discovery unavailable; other review reports retained.")
        return 1
    if args.local_history and report["heuristic_discovery"].get("private_history",{}).get("status")!="PRIVATE_HISTORY_UPDATED":
        print("Private history not updated; research report retained.")
        return 1
    if args.remote_state and report["heuristic_discovery"].get("remote_history",{}).get("status") not in ("REMOTE_RESEARCH_HISTORY_UPDATED","REMOTE_RESEARCH_HISTORY_ALREADY_UPDATED","REMOTE_RESEARCH_HISTORY_RECOVERED"):
        print("Private remote state not updated; research report retained.")
        return 1
    if args.public_services_screen:
        g=report.get("adguard",{}).get("public_services_screen",{})
        for name,stats in g.get("sources",{}).items():
            print("Public-service controls:",name,stats["status"],"domains:",stats.get("unique_domains",0),
                  "baseline matches:",stats.get("baseline_matches"),"exact additions matches:",stats.get("selective_exact_addition_matches"))
        a=report.get("adguard",{}).get("documented_ad_screen",{})
        if a:
            print("Documented ad endpoints:",a["controls"],"baseline matches:",a["baseline_matches"],
                  "selective exact matches:",a["selective_exact_matches"],
                  "hypothetical suffix matches:",a["hypothetical_suffix_matches"])
    print("PEPOUZ_FILTER_LAB_CYCLE_PASS")
    print("Review required:", report["review_required"])

if __name__ == "__main__":
    raise SystemExit(main())
