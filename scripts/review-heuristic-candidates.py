#!/usr/bin/env python3
"""Pépouz' Filter Lab: bounded, explainable, review-only candidate discovery."""
from collections import Counter
import datetime as dt
import sys
import sqlite3
import subprocess
import hashlib
import gzip
import io
import tarfile
import os
import importlib.util
import json
import re
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"filter-lab"))
import heuristic_lifecycle as lifecycle

def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name+".py"))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod

ad = load("review-adguard-ads")
rank = load("review-popular-domains")
q = ad.converter.qualify
suffix = ad.converter.suffixes
CERT = "https://hole.cert.pl/domains/v2/domains.txt"
UT1_MALWARE = "https://dsi.ut-capitole.fr/blacklists/download/malware.tar.gz"
URLHAUS_ONLINE = "https://curbengh.github.io/malware-filter/urlhaus-filter-agh-online.txt"
PHISHING_FILTER = "https://curbengh.github.io/phishing-filter/phishing-filter-agh.txt"
ARCHIVE_LIMIT = 4*1024*1024
EXPANDED_LIMIT = 24*1024*1024
POLICY = "pepouz-discovery-heuristics-v3"
LIMIT = 2000  # priority worklist per family, never a production capacity
POOL_LIMIT = 800_000
CERT_LIMIT = 200_000
AD_TOKENS = frozenset(b"ads adserver adservice advertising adnetwork tracker tracking analytics telemetry pixel metrics".split())
SEC_TOKENS = frozenset(b"login signin verification verify secure account payment support update wallet recovery".split())
# Deliberately broad, descriptive signals; not classification or probabilities.
SOURCES = {"adguard-dns": "adguard-composite", "adguard-mobile": "adguard-composite",
           "cert-polska": "cert-polska-warning-list", "ut1-malware": "ut1-lineage-unresolved",
           "urlhaus-online": "urlhaus-derived-lineage-unresolved"}

def digest(raw): return hashlib.sha256(raw).hexdigest()

def features(name, family):
    labels = name.split(b".")
    # Ignore the top-level suffix and do not match substrings ("ads" in "roads").
    words = set(re.split(rb"[-.]", b".".join(labels[:-1])))
    result = []
    if any(len(x) >= 32 for x in labels): result.append("long_label")
    if any(len(x) >= 12 and 2*sum(48 <= c <= 57 for c in x) >= len(x) for x in labels):
        result.append("digit_heavy")
    if len(labels) >= 6: result.append("many_labels")
    if any(x.startswith(b"xn--") for x in labels): result.append("idn_encoding")
    if any(x.count(b"-") >= 4 for x in labels): result.append("many_hyphens")
    if words & (AD_TOKENS if family == "advertising" else SEC_TOKENS):
        result.append("category_vocabulary")
    return result

def malware_download(connect=None, *, source="ut1"):
    """Fixed research endpoints; no redirect or other external destination."""
    import time
    if connect is None:
        from collect import PinnedHTTPS
        connect = PinnedHTTPS
    host,path,tag = {"ut1":("dsi.ut-capitole.fr","/blacklists/download/malware.tar.gz","UT1"),
                     "urlhaus":("curbengh.github.io","/malware-filter/urlhaus-filter-agh-online.txt","URLHAUS"),
                     "phishing":("curbengh.github.io","/phishing-filter/phishing-filter-agh.txt","PHISHING")}[source]
    conn=connect(host, time.monotonic()+60)
    try:
        conn.request("GET",path,headers={"Accept-Encoding":"identity","User-Agent":"Pepouz-Filter-Lab/1.0","Connection":"close"})
        conn.transport.settimeout(conn.remaining())
        with conn.getresponse() as r:
            if r.status != 200: raise ValueError(tag+"_HTTP_STATUS_REFUSED")
            lengths=r.headers.get_all("Content-Length",[])
            encodings=r.headers.get_all("Content-Encoding",[])
            transfer=r.headers.get_all("Transfer-Encoding",[])
            if encodings not in ([],["identity"]): raise ValueError(tag+"_ENCODING_REFUSED")
            if transfer==["chunked"] and not lengths and r.chunked:
                length=None
            elif not transfer and len(lengths)==1 and re.fullmatch(r"[0-9]{1,10}",lengths[0]):
                length=int(lengths[0])
                if not 0<length<=ARCHIVE_LIMIT: raise ValueError(tag+"_BODY_BOUNDS")
            else: raise ValueError(tag+"_FRAMING_REFUSED")
            data=bytearray()
            while length is None or len(data)<length:
                conn.transport.settimeout(conn.remaining())
                size=min(65536,ARCHIVE_LIMIT+1-len(data))
                if length is not None: size=min(size,length-len(data))
                piece=r.read1(size)
                if not piece: break
                data.extend(piece)
                if len(data)>ARCHIVE_LIMIT: raise ValueError(tag+"_BODY_BOUNDS")
            conn.remaining()
            if not data or (length is not None and len(data)!=length): raise ValueError(tag+"_TRUNCATED")
            return bytes(data)
    finally:
        conn.close()

def malware_archive(raw):
    """Bounded, in-memory tar reader; never extract to filesystem or visit URLs."""
    if not 0 < len(raw) <= ARCHIVE_LIMIT:
        raise ValueError("archive size refused")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            expanded = stream.read(EXPANDED_LIMIT + 1)
        if len(expanded) > EXPANDED_LIMIT:
            raise ValueError("archive expansion refused")
        with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as archive:
            members = archive.getmembers()
            if len(members) > 100 or len({m.name for m in members}) != len(members):
                raise ValueError("archive members refused")
            for m in members:
                if not (m.isfile() or m.isdir()) or not re.fullmatch(r"(?:\./)?(?:blacklists/)?malware(?:/[A-Za-z0-9._-]+)?/?", m.name) or ".." in m.name:
                    raise ValueError("archive member refused")
            matches = [m for m in members if m.isfile() and m.name.removeprefix("./") in {"malware/domains","blacklists/malware/domains"}]
            if len(matches) != 1:
                raise ValueError("missing domain member")
            data = archive.extractfile(matches[0]).read(EXPANDED_LIMIT+1)
            named = set()
            count = 0
            invalid = 0
            for line in data.splitlines():
                if not line or line.startswith(b"#"): continue
                count += 1
                if count > 500_000: raise ValueError("malware domain budget")
                try:
                    named.add(q.normalized_domain(line))
                except ValueError:
                    invalid += 1
            if not named: raise ValueError("empty malware source")
            return named, {"sha256": digest(raw), "domain_sha256": digest(data), "domains":len(named),
                           "duplicate_rows":count-len(named)-invalid, "invalid_rows":invalid, "archive_member_mtime":matches[0].mtime,
                           "source_freshness_attested":False, "license_review_required":True}
    except (OSError, EOFError, tarfile.TarError) as exc:
        raise ValueError("malware archive refused") from exc

def urlhaus_online(raw):
    """Research-only online URLhaus derivative; simple domain declarations only."""
    if not 0 < len(raw) <= ARCHIVE_LIMIT or not raw.startswith(b"! Title: Online Malicious URL Blocklist (AdGuard Home)"):
        raise ValueError("URLHAUS_FORMAT_REFUSED")
    names, allow, disabled, unsupported, unresolved = ad.parse_rules(raw)
    if not names or allow or disabled or unresolved or len(names)>200_000:
        raise ValueError("URLHAUS_POLICY_REFUSED")
    return names, {"status":"REVIEWED", "sha256":digest(raw), "domains":len(names),
                   "unsupported_rows":unsupported, "source_freshness_attested":False,
                   "license_review_required":True}


def phishing_filter(raw):
    """Research-only DNS-list derivative; never reinterpret URL or IP as a domain."""
    if (not 0<len(raw)<=ARCHIVE_LIMIT or
        raw.split(b"\n",1)[0].rstrip(b"\r") not in
        (b"! Title: Phishing URL Blocklist (AdGuard Home)",b"! Title: Phishing URL Blocklist")):
        raise ValueError("PHISHING_FORMAT_REFUSED")
    names,allow,disabled,unsupported,unresolved=ad.parse_rules(raw)
    if not names or allow or disabled or unresolved or len(names)>CERT_LIMIT:
        raise ValueError("PHISHING_POLICY_REFUSED")
    return names,{"sha256":digest(raw),"domains":len(names),"unsupported_rows":unsupported,
                  "source_freshness_attested":False,"license_review_required":True}


def path_observations(raw):
    """Extract host observations from unconditional URL/path rules only.
    A URL rule is never a direct whole-domain accusation or DNS rule.
    """
    if not 0 < len(raw) <= ad.RAW_LIMIT:
        raise ValueError("URL source bounds")
    hosts = set()
    depth = 0
    for line in raw.decode("utf-8-sig").splitlines():
        line = line.strip()
        if line.startswith("!#"):
            directive = line[2:].split(None, 1)
            if directive and directive[0] == "if": depth += 1
            elif directive and directive[0] == "endif" and depth: depth -= 1
            continue
        if depth or not line or "$" in line or line.startswith(("@@", "!")):
            continue
        match = re.fullmatch(r"(?:\|\||\|https?://)([A-Za-z0-9.-]+)/(\S+)", line)
        if match:
            try: hosts.add(q.normalized_domain(match[1].encode("ascii")))
            except ValueError: pass
    return hosts

def local_export(path, body):
    """Explicit local-only 0600 review file, never during CI or inside Git."""
    if os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS"):
        raise ValueError("local export forbidden in CI")
    path = Path(path).absolute()
    parent = path.parent.resolve(strict=True)
    if any((part / ".git").exists() for part in (parent, *parent.parents)):
        raise ValueError("local export must be outside a Git working tree")
    target = parent / path.name
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os,"O_NOFOLLOW",0), 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(body)

def render(rows):
    # A review format, deliberately not accepted by Android's signed parser.
    return b"".join((json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True)+"\n").encode("ascii") for x in rows)

def population_summary(queue):
    """Fingerprint the entire exact review population, irrespective of rotation."""
    members = hashlib.sha256()
    evidence = hashlib.sha256()
    categories = Counter()
    priorities = Counter()
    for row in sorted(queue, key=lambda x:x["domain"]):
        members.update(row["domain"].encode("ascii")+b"\n")
        evidence.update(render([row]))
        categories[row["category_hint"]] += 1
        priorities[str(row["priority"])] += 1
    return {"members_sha256":members.hexdigest(), "evidence_sha256":evidence.hexdigest(),
            "categories":dict(sorted(categories.items())), "priorities":dict(sorted(priorities.items()))}


def review_window(queue, limit, slot):
    """Keep urgent head and rotate the remaining review budget deterministically."""
    if len(queue) <= limit:
        return queue, {"priority_head":len(queue),"rotating":0,"rotation_offset":0}
    head_count=(limit+1)//2
    tail=queue[head_count:]
    window=limit-head_count
    offset=(slot*window)%len(tail)
    selected=queue[:head_count]+[tail[(offset+i)%len(tail)] for i in range(window)]
    return selected, {"priority_head":head_count,"rotating":window,"rotation_offset":offset}

def discover(base, dns, mobile, cert, psl, pin, ranking, *, malware=None, urlhaus=None, rank_count=rank.TOP, limit=LIMIT, slot=0, collected_at=None, local_history=None, remote_history=None):
    if local_history is not None and remote_history is not None:raise ValueError("one history backend")
    if local_history is not None and (os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS")):
        raise ValueError("private history forbidden in CI")
    if type(limit) is not int or not 1 <= limit <= LIMIT or type(slot) is not int or not 0 <= slot < 2**31:
        raise ValueError("review limit")
    if not isinstance(ranking, tuple) or len(ranking) != 2 or not rank.ID.fullmatch(ranking[0].encode("ascii")):
        raise ValueError("reviewed popularity snapshot required")
    ranked, invalid_rank = rank.parse(ranking[1], rank_count)
    _, typed = q.parse_feed(base, "advertising")
    if not base.startswith(ad.HEADER) or any(t != b"e" for t, _ in typed):
        raise ValueError("exact Ads reference required")
    reference = {d for _, d in typed}
    d, a, off_d, _, ud = ad.parse_rules(dns)
    m, b, off_m, _, um = ad.parse_rules(mobile)
    # Header-only or wholly unsupported source is not a successful acquisition.
    # Check before applying cross-source disables; a legitimate intersection
    # can be empty, but an upstream file with zero interpreted declarations
    # cannot attest the absence of earlier observations.
    if not d or not m:
        raise ValueError("empty interpreted Ads source")
    disabled = off_d | off_m
    d -= disabled; m -= disabled
    cert_report, phishing = q.parse_domains(cert, max_domains=CERT_LIMIT)
    malware_names, malware_report = malware_archive(malware) if malware is not None else (set(), {"status":"UNAVAILABLE"})
    if malware is not None and urlhaus is not None: raise ValueError("one malware research source per cycle")
    urlhaus_names, urlhaus_report = urlhaus_online(urlhaus) if urlhaus is not None else (set(), {"status":"UNAVAILABLE"})
    malware_names |= urlhaus_names
    malware_id = "urlhaus-online" if urlhaus is not None else "ut1-malware"
    security = phishing | malware_names
    at=collected_at or dt.datetime.fromtimestamp(slot*21600,dt.timezone.utc).isoformat()
    if lifecycle.stamp(at)//21600!=slot:raise ValueError("collection slot")
    unknown={"state":"UNKNOWN","published_utc":None}
    source_context={sid:{"sha256":digest(raw),"clock":unknown} for sid,raw in
                    (("adguard-dns",dns),("adguard-mobile",mobile),("cert-polska",cert))}
    if malware is not None:source_context["ut1-malware"]={"sha256":digest(malware),"clock":unknown}
    if urlhaus is not None:source_context["urlhaus-online"]={"sha256":digest(urlhaus),"clock":lifecycle.declared_urlhaus_clock(urlhaus)}
    lifecycle_reports={}
    full_private_population=[] if local_history is not None or remote_history is not None else None
    roots = a | b | disabled
    ancestors = {b".".join(x.split(b".")[i:]) for x in roots for i in range(len(x.split(b".")))}
    namespace = suffix.load(psl, pin, conservative=False)
    guard = suffix.conservative_rules(namespace)
    def group(name): return suffix.registrable(name.decode("ascii"), namespace)
    popular_groups = {g for name in ranked if (g := group(name)) is not None}
    def policy_veto(name):
        g = group(name)
        if g is None or suffix.blocked(name.decode("ascii"), guard):
            return "protected_or_unknown_suffix"
        if name in ranked:
            return "popular_exact"
        # Conservative review queue: no domain belonging to a ranked root.
        if g in popular_groups:
            return "popular_related"
        # Explicit shared service descendants are held too; no tenant guessing.
        if any(name.decode("ascii").endswith("."+root) for root in suffix.ROOTS):
            return "shared_or_protected_service"
        return None
    def safe_ads(name):
        return not ad.covered(name, roots) and name not in ancestors and not suffix.blocked(name.decode("ascii"), guard)
    _, shared, historical = ad.selective_pool(reference, d, m, safe_ads)
    prior = reference | shared | historical
    pools = {"advertising": (d | m) - prior, "security": security}
    if sum(map(len, pools.values())) > POOL_LIMIT:
        raise ValueError("discovery pool limit")
    # Relation evidence: a registrable group with multiple *distinct explicitly
    # observed names*. This is correlated evidence, not independent attribution.
    counts = {}
    for family, pool in pools.items():
        anchors = (reference | d | m) if family == "advertising" else security
        counts[family] = Counter(g for name in anchors if (g := group(name)) is not None)
    # A separate discovery cohort from URL-specific observations, not in any
    # directly declared domain corpus. Never generate a DNS-rule candidate.
    path_d, path_m = path_observations(dns), path_observations(mobile)
    url_pool = (path_d | path_m) - (reference | d | m | security)
    if len(url_pool) + sum(map(len, pools.values())) > POOL_LIMIT:
        raise ValueError("total discovery pool limit")
    all_rows = []
    summaries = {}
    for family, pool in pools.items():
        stats = Counter()
        signals = Counter()
        queue = []
        for name in sorted(pool):
            if family == "advertising":
                sources = (["adguard-dns"] if name in d else []) + (["adguard-mobile"] if name in m else [])
                if not safe_ads(name):
                    stats["excluded_ads_exception_or_suffix"] += 1
                    continue
            else:
                sources = (["cert-polska"] if name in phishing else []) + ([malware_id] if name in malware_names else [])
            veto = policy_veto(name)
            if veto:
                stats[veto] += 1
                continue
            flags = features(name, family)
            related = counts[family].get(group(name), 0) >= 2
            if related: flags.append("multiple_observed_names_same_registrable_domain")
            if family=="security" and len(sources)>1: flags.append("multiple_source_reports_not_independent")
            signals.update(flags)
            # Direct candidate evidence exists; lexical signals alone do not
            # create candidates. Security source is a phishing warning list,
            # never labelled malware, and not a verified live verdict.
            if family == "advertising" and not flags:
                stats["no_additional_signal"] += 1
                continue
            # Overlapping security name gets an independent security review;
            # never infer advertising intent from a threat source and never
            # inherit Ads exceptions into Security.
            if family == "advertising" and name in security:
                stats["security_overlap_review_first"] += 1
                continue
            # Ordinal review priority, intentionally not calibrated probability.
            priority = min(9, 2 + len(flags) + (2 if family == "security" else 0))
            queue.append({"domain": name.decode("ascii"), "family": family,
                          "scope": "exact-review-only", "source_ids": sources,
                          "lineage_groups": sorted({SOURCES[x] for x in sources}),
                          "signals": flags, "priority": priority,
                          "category_hint": ("phishing-warning-and-malware-list" if len(sources) == 2 else
                                            "phishing-warning" if name in phishing else "malware-list")
                                           if family == "security" else "ads-or-tracker",
                          "status": "REVIEW_ONLY", "operational_approval": False})
        queue.sort(key=lambda x: (-x["priority"], x["domain"]))
        lifecycle_reports[family]=lifecycle.summarize(queue,source_context,at)
        if full_private_population is not None:full_private_population.extend(queue)
        retained, window = review_window(queue,limit,slot)
        stats["deferred_by_review_budget"] = len(queue) - len(retained)
        stats["selected_for_review"] = len(retained)
        if sum(stats.values()) != len(pool):
            raise ValueError("candidate accounting mismatch")
        summaries[family] = {"observed_pool": len(pool), "priority_candidates": len(queue),
                             "selected": len(retained), "population":population_summary(queue), "review_window":window, "disposition": dict(sorted(stats.items())),
                             "signal_counts": dict(sorted(signals.items())),
                             "priority_histogram_selected": dict(sorted(Counter(str(row["priority"]) for row in retained).items())),
                             "review_sha256": digest(render(retained))}
        all_rows.extend(retained)
    research = []
    url_stats = Counter()
    for name in sorted(url_pool):
        if not safe_ads(name):
            url_stats["excluded_ads_exception_or_suffix"] += 1
            continue
        veto = policy_veto(name)
        if veto:
            url_stats[veto] += 1
            continue
        flags = features(name, "advertising")
        if counts["advertising"].get(group(name), 0) >= 2:
            flags.append("multiple_observed_names_same_registrable_domain")
        if not flags:
            url_stats["no_additional_signal"] += 1
            continue
        src = (["adguard-dns"] if name in path_d else []) + (["adguard-mobile"] if name in path_m else [])
        research.append({"domain": name.decode("ascii"), "family": "advertising",
                         "scope": "url-observation-only", "source_ids": src,
                         "lineage_groups": ["adguard-composite"], "signals": flags,
                         "priority": min(9, len(flags)), "category_hint": "ads-or-tracker",
                         "status": "OBSERVATION_ONLY", "operational_approval": False})
    research.sort(key=lambda x: (-x["priority"], x["domain"]))
    url_stats["deferred_by_review_budget"] = max(0, len(research)-limit)
    url_stats["selected_for_research"] = min(limit, len(research))
    if sum(url_stats.values()) != len(url_pool):
        raise ValueError("URL observation accounting mismatch")
    lifecycle_reports["url-observation"]=lifecycle.summarize(research,source_context,at)
    if full_private_population is not None:full_private_population.extend(research)
    url_retained, url_window = review_window(research,limit,slot)
    all_rows.extend(url_retained)
    # No raw names or URL rows in the public report. Body is returned separately
    # for explicit local review and never uploaded by the CI workflow.
    body = render(all_rows)
    report = {"schema": POLICY, "status": "REVIEW_ONLY",
              "sources": {"adguard_dns_sha256": digest(dns), "adguard_mobile_sha256": digest(mobile),
                          "cert_polska_sha256": cert_report["sha256"],
                          "cert_polska_observed_domains": cert_report["unique_domains"],
                          "cert_polska_duplicate_rows": cert_report["duplicate_rows"],
                          "ut1_malware": malware_report, "urlhaus_online":urlhaus_report,
                          "active_malware_source":malware_id if malware_names else None,
                          "security_exact_source_overlap": len(phishing & malware_names),
                          "ranking_id": ranking[0], "ranking_sha256": digest(ranking[1]),
                          "ranking_count": rank_count, "ranking_invalid_rows": invalid_rank,
                          "source_lineage_independence_attested": False},
              "base_sha256": digest(base), "psl_sha256": pin,
              "advertising_reference_and_previous_selection": len(prior),
              "unresolved_ads_exceptions": ud+um, "review_budget_per_family": limit, "review_slot_utc_six_hours":slot,
              "families": summaries, "url_only_discovery": {"observed_pool": len(url_pool),
                  "disposition": dict(sorted(url_stats.items())),
                  "selected": min(limit, len(research)), "dns_rule_candidates": 0, "population":population_summary(research),
                  "review_window":url_window, "review_sha256": digest(render(url_retained))}, "worklist_sha256": digest(body), "worklist_bytes": len(body),
              "new_to_existing_ads_candidate_only": True, "malware_source_review_complete": malware is not None or urlhaus is not None, "unknown_to_all_upstream_sources": False,
              "no_candidate_network_requests": True, "false_positive_rate_established": False,
              "local_security_admission": False, "redistribution_authorized": False,
              "signing_performed": False, "operational_approval": False, "publication_authorized": False}
    report["individual_review"]={"schema":lifecycle.SCHEMA,"families":lifecycle_reports,
        "source_publication_clocks":{k:x["clock"] for k,x in source_context.items()},
        "candidate_ready":0,"operational_approval":False,"publication_authorized":False}
    if local_history is not None:
        history=None
        try:
            if urlhaus is None and malware is None:raise ValueError("incomplete")
            history=lifecycle.open_private(local_history)
            report["private_history"]=lifecycle.update(history,full_private_population,source_context,at,complete=True)
        except lifecycle.PopulationCollapse:
            report["private_history"]={"status":"HISTORY_NOT_UPDATED","failure_category":"POPULATION_COLLAPSE","operational_approval":False,"publication_authorized":False}
        except (ValueError,OSError,sqlite3.Error,TypeError):
            report["private_history"]={"status":"HISTORY_NOT_UPDATED","operational_approval":False,"publication_authorized":False}
        finally:
            if history is not None:history.close()
    if remote_history is not None:
        try:
            if urlhaus is None and malware is None:raise ValueError("incomplete")
            report["remote_history"]=remote_history(full_private_population,source_context,at)
        except lifecycle.PopulationCollapse:
            report["remote_history"]={"status":"REMOTE_HISTORY_NOT_UPDATED","failure_category":"POPULATION_COLLAPSE","operational_approval":False,"publication_authorized":False}
        except (ValueError,OSError,sqlite3.Error,TypeError,subprocess.SubprocessError):
            report["remote_history"]={"status":"REMOTE_HISTORY_NOT_UPDATED","operational_approval":False,"publication_authorized":False}
    return report, body
