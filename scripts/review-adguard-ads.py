#!/usr/bin/env python3
"""Review-only AdGuard extension of the existing scoped Ads corpus."""
from collections import Counter
import hashlib
import importlib.util
import re
from pathlib import Path

spec = importlib.util.spec_from_file_location("converter", Path(__file__).with_name("prepare-advertising-candidate.py"))
converter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(converter)
DNS = "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"
MOBILE = "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_11_Mobile/filter.txt"
HEADER = b"pepouz:ads:scope:v1\n"
RAW_LIMIT = 16 * 1024 * 1024
# Review workload cap, not an admission or Android limit. Refuse rather than truncate.
EXACT_REVIEW_LIMIT = 2000
# Public historical controls from the CI592 physical report, not browsing history.
MISSED_CONTROLS = tuple(x.encode("ascii") for x in (
    "adnxs.com", "inmobi.com", "openx.net", "outbrain.com", "pubmatic.com",
    "rubiconproject.com", "smartadserver.com", "taboola.com"))

def covered(domain, roots):
    parts = domain.split(b".")
    return any(b".".join(parts[i:]) in roots for i in range(len(parts)))

# Only an unambiguous ASCII host and an explicit host boundary are accepted.
# Recovered paths/URLs are *exclusions*, never new DNS blocking rules.
EXCEPTION_ANCHORS = (
    ("caret_root", re.compile(r"@@\|\|([A-Za-z0-9.-]+)\^")),
    ("path_root", re.compile(r"@@\|\|([A-Za-z0-9.-]+)/")),
    ("port_root", re.compile(r"@@\|\|([A-Za-z0-9.-]+):[0-9]{1,5}(?=[/\^|$]|$)")),
    ("url_root", re.compile(r"@@\|https?://([A-Za-z0-9.-]+)(?:/|:[0-9]{1,5}/)")),
)

def exception_anchor(line):
    for category, pattern in EXCEPTION_ANCHORS:
        match = pattern.match(line)
        if match:
            try:
                return category, converter.qualify.normalized_domain(match[1].encode("ascii"))
            except ValueError:
                return "unresolved_anchored", None
    if line.startswith("@@/"):
        return "unresolved_regex", None
    if line.startswith("@@|"):
        return "unresolved_anchored", None
    return "unresolved_unanchored", None

def parse_rules(raw, *, audit=None):
    if not 0 < len(raw) <= RAW_LIMIT:
        raise ValueError("source size")
    deny, allow, disabled = set(), set(), set()
    counts = Counter()
    unsupported, depth = 0, 0
    for line in raw.decode("utf-8-sig").splitlines():
        line = line.strip()
        if line.startswith("!#"):
            # Never interpret conditional or included deny rules as unconditional.
            directive = line[2:].split(None, 1)[0] if line[2:].strip() else ""
            if directive == "if": depth += 1
            elif directive == "endif" and depth: depth -= 1
            elif directive in ("else", "elif", "elseif") and depth: pass
            else: counts["unresolved_directive"] += 1
            continue
        if not line or line.startswith(("!", "[Adblock Plus")):
            continue
        off = re.fullmatch(r"\|\|([A-Za-z0-9.-]+)\^\$badfilter", line)
        if off:
            try:
                disabled.add(converter.qualify.normalized_domain(off[1].encode("ascii")))
                counts["disabled_simple_root"] += 1
            except ValueError:
                unsupported += 1
                counts["unresolved_disabled"] += 1
            continue
        m = re.fullmatch(r"(@@)?\|\|([A-Za-z0-9.-]+)\^", line)
        if m:
            try:
                domain = converter.qualify.normalized_domain(m[2].encode("ascii"))
            except ValueError:
                unsupported += 1
                if m[1]: counts["unresolved_anchored"] += 1
                continue
            if m[1]:
                allow.add(domain)
                counts["simple_root"] += 1
            elif depth: unsupported += 1
            else: deny.add(domain)
        else:
            unsupported += 1
            if line.startswith("@@"):
                category, domain = exception_anchor(line)
                counts[category] += 1
                if domain is not None:
                    allow.add(domain)
            elif re.search(r"[$,]badfilter(?:,|$)", line):
                # An unsupported disabling rule may affect the comparison.
                # Preserve the global review gate, never guess its target.
                counts["unresolved_disabled"] += 1
    if depth: counts["unresolved_unclosed_directive"] += 1
    unresolved = sum(n for k, n in counts.items() if k.startswith("unresolved_"))
    if audit is not None:
        audit.update(sorted(counts.items()))
    return deny - disabled, allow, disabled, unsupported, unresolved


def parse(raw):
    deny, allow, _, unsupported, unresolved = parse_rules(raw)
    return deny, allow, unsupported, unresolved

def selective_pool(exact, dns, mobile, safe):
    eligible_mobile = {q for q in mobile if q not in exact and safe(q)}
    shared = {q for q in eligible_mobile if q in dns}
    historical = {q for q in MISSED_CONTROLS
                  if q not in exact and (q in dns or q in mobile) and safe(q)}
    return eligible_mobile, shared, historical

def selective_review(base, exact, dns, mobile, safe, unresolved, conflicts):
    """Review-only exact overlay; no suffix expansion, no raw list export.

    A name must be directly declared by both sources, or be a documented
    historical control directly declared by at least one source. The upstream
    lists are related, so shared declarations do not establish independence.
    All other mobile entries remain research-only, not silently truncated.
    """
    eligible_mobile, shared, historical = selective_pool(exact, dns, mobile, safe)
    proposed = shared | historical
    result = {
        "schema": "pepouz-adguard-selective-exact-review-v1",
        "policy": "direct-shared-or-historical-exact-only",
        "baseline_rules": len(exact),
        "eligible_mobile_exact": len(eligible_mobile),
        "shared_direct_exact": len(shared),
        "historical_incremental_exact": len(historical - shared),
        "mobile_without_direct_dns_confirmation": len(eligible_mobile - shared),
        "proposed_additions": len(proposed),
        "review_limit": EXACT_REVIEW_LIMIT,
        "baseline_preserved": True,
        "suffix_rules_added": 0,
        "sources_independent": False,
        "unresolved_exceptions": unresolved,
        "baseline_exception_conflicts": len(conflicts),
        "semantic_review_blocked": bool(unresolved or conflicts),
        "license_review_required": True,
        "independent_false_positive_review_required": True,
        "candidate_ready_for_signature": False,
        "operational_approval": False,
        "redistribution_authorized": False,
        "body_materialized": False,
        "within_signed_limits": False,
        "projected_rules": len(exact) + len(proposed),
        "projected_bytes": len(HEADER) + sum(len(q) + 3 for q in exact | proposed),
        "projected_sha256": None,
        "historical_controls": {q.decode("ascii"): q in proposed for q in MISSED_CONTROLS},
    }
    if len(proposed) > EXACT_REVIEW_LIMIT:
        result["status"] = "REVIEW_BUDGET_EXCEEDED"
        return result
    if (result["projected_rules"] > converter.qualify.MAX_DOMAINS
            or result["projected_bytes"] > converter.qualify.MAX_BYTES):
        result["status"] = "FORMAT_LIMIT_EXCEEDED"
        return result
    body = HEADER + b"".join(b"e:" + q + b"\n" for q in sorted(exact | proposed))
    parsed, typed = converter.qualify.parse_feed(body, "advertising")
    if typed != {(b"e", q) for q in exact | proposed} or parsed["bytes"] != result["projected_bytes"]:
        raise ValueError("selective projection mismatch")
    result.update(status="REVIEW_ONLY", within_signed_limits=True,
                  body_materialized=True, projected_sha256=parsed["sha256"],
                  added_bytes=parsed["bytes"] - len(base))
    return result


def exception_review(exact, dns, mobile, allow_dns, allow_mobile,
                     disabled_dns, disabled_mobile, exceptions, ancestors, safe,
                     audit_dns, audit_mobile):
    """Count impacts without exporting exception strings or domain inventories."""
    dns_protected = allow_dns | disabled_dns
    mobile_protected = allow_mobile | disabled_mobile
    allow = allow_dns | allow_mobile
    disabled = disabled_dns | disabled_mobile
    baseline = Counter()
    for q in exact:
        origin_dns, origin_mobile = covered(q, dns_protected), covered(q, mobile_protected)
        if origin_dns or origin_mobile:
            baseline["at_protected_root" if q in exceptions else "descendant_of_protected_root"] += 1
            baseline["both_sources" if origin_dns and origin_mobile else
                     "dns_only" if origin_dns else "mobile_only"] += 1
            a, d = covered(q, allow), covered(q, disabled)
            baseline["allow_and_disabled" if a and d else "allow_only" if a else "disabled_only"] += 1
        elif q in ancestors:
            baseline["ancestor_only_not_exact_conflict"] += 1
    pool = ((dns & mobile) | {q for q in MISSED_CONTROLS if q in dns or q in mobile}) - exact
    eligibility = Counter()
    for q in pool:
        if covered(q, exceptions):
            eligibility["protected_root_or_descendant"] += 1
        elif q in ancestors:
            eligibility["protected_ancestor"] += 1
        elif not safe(q):
            eligibility["psl_or_protected_policy"] += 1
        else:
            eligibility["passes_known_exclusions"] += 1
    baseline_keys = ("at_protected_root", "descendant_of_protected_root", "ancestor_only_not_exact_conflict",
                     "both_sources", "dns_only", "mobile_only", "allow_and_disabled", "allow_only", "disabled_only")
    eligibility_keys = ("protected_root_or_descendant", "protected_ancestor",
                        "psl_or_protected_policy", "passes_known_exclusions")
    return {
        "schema": "pepouz-adguard-exception-impact-v1",
        "dns_rule_categories": audit_dns,
        "mobile_rule_categories": audit_mobile,
        "baseline": {k: baseline[k] for k in baseline_keys},
        "new_direct_pool": {**{k: eligibility[k] for k in eligibility_keys}, "total": len(pool)},
        "unresolved_global_review_required": any(k.startswith("unresolved_")
                                                 for audit in (audit_dns, audit_mobile) for k in audit),
        "baseline_preserved": True,
        "independent_review_required": True,
        "operational_approval": False,
    }


def compare(base, dns, mobile, psl, pin, *, popular=None, public_services_fetch=None, served=None):
    """The projections start from the exact AdAway names; the two safety screens judge the corpus really served."""
    if not base.startswith(HEADER):
        raise ValueError("expected scoped baseline")
    _, typed = converter.qualify.parse_feed(base, "advertising")
    if any(scope != b"e" for scope, _ in typed):
        raise ValueError("expected exact AdAway baseline")
    exact = {q for _, q in typed}
    screened = {scope: {q for s, q in converter.qualify.parse_feed(served or base, "advertising")[1] if s == scope} for scope in (b"e", b"s")}
    suffixes = converter.suffixes.load(psl, pin)
    audit_dns, audit_mobile = {}, {}
    d, a, off_dns, u, x = parse_rules(dns, audit=audit_dns)
    m, b, off_mobile, v, y = parse_rules(mobile, audit=audit_mobile)
    # A nonempty HTTP body may contain only comments/unsupported rules.
    # Do not present such acquisition as a successful comparison.
    if not d or not m:
        raise ValueError("empty interpreted Ads source")
    disabled = off_dns | off_mobile
    d -= disabled
    m -= disabled
    # Conservatively keep disabled roots and their descendants out of any
    # projected suffix rule from either source. Existing baseline is untouched.
    exceptions = a | b | disabled
    ancestors = {b".".join(e.split(b".")[i:]) for e in exceptions for i in range(len(e.split(b".")))}
    def safe(domain):
        return not covered(domain, exceptions) and domain not in ancestors and not converter.suffixes.blocked(domain.decode("ascii"), suffixes)
    def minimal(domains):
        return {q for q in domains if not covered(q.partition(b".")[2], domains)}
    dns_safe = minimal({q for q in d if safe(q)})
    dns_ancestors = {b".".join(q.split(b".")[i:]) for q in dns_safe for i in range(len(q.split(b".")))}
    mobile_safe = minimal({q for q in m if safe(q) and not covered(q, dns_safe) and q not in dns_ancestors})
    roots = minimal(dns_safe | mobile_safe)
    # Keep baseline untouched for comparison. Any conflicting baseline
    # entries are reported and require explicit review before a real merge.
    conflicts = {q for q in exact if covered(q, exceptions)}
    remaining = {q for q in exact if not covered(q, roots)}
    # Scope syntax is validated against the existing signed parser before admission.
    body = HEADER + b"".join(sorted([b"e:"+q+b"\n" for q in remaining]+[b"s:"+q+b"\n" for q in roots]))
    selective = selective_review(base, exact, d, m, safe, x+y, conflicts)
    impact = exception_review(exact, d, m, a, b, off_dns, off_mobile, exceptions, ancestors, safe, audit_dns, audit_mobile)
    if (impact["new_direct_pool"]["passes_known_exclusions"] != selective["proposed_additions"]
            or impact["baseline"]["at_protected_root"] + impact["baseline"]["descendant_of_protected_root"] != len(conflicts)):
        raise ValueError("exception audit and selective projection disagree")
    report = {
        "schema":"pepouz-adguard-review-v1",
        "selective_exact":selective,
        "exception_impact":impact,
        "dns_url":DNS,"mobile_url":MOBILE,
        "dns_sha256":hashlib.sha256(dns).hexdigest(),
        "mobile_sha256":hashlib.sha256(mobile).hexdigest(),
        "baseline_sha256":hashlib.sha256(base).hexdigest(),
        "baseline_exact":len(exact),"dns_simple":len(d),"mobile_simple":len(m),
        "dns_retained":len(dns_safe),"mobile_incremental":len(mobile_safe),
        "mobile_already_covered_by_dns":sum(covered(q,dns_safe) for q in m),
        "exceptions":len(a|b),"disabled_protected_roots":len(disabled),"baseline_exception_conflicts":len(conflicts),
        "historical_controls":{q.decode("ascii"): {
            "baseline_exact":q in exact, "dns_projected":covered(q,dns_safe),
            "mobile_projected":covered(q,mobile_safe), "protected_by_exception_or_disabled":not safe(q)
        } for q in MISSED_CONTROLS},
        "unsupported_dns":u,"unsupported_mobile":v,"unresolved_exceptions":x+y,
        "new_suffix_roots":len(roots),"baseline_exact_subsumed":len(exact)-len(remaining),
        "projected_rules":len(roots)+len(remaining),"projected_bytes":len(body),
        "projected_sha256":hashlib.sha256(body).hexdigest(),
        "within_signed_limits":len(roots)+len(remaining)<=converter.qualify.MAX_DOMAINS and len(body)<=converter.qualify.MAX_BYTES,
        "dns_bytes":len(dns),"mobile_bytes":len(mobile),
        "semantic_review_blocked":bool(x+y or conflicts),
        "license_review_required":True,"false_positive_review_required":True,
        "operational_approval":False,"redistribution_authorized":False,
    }
    if public_services_fetch is not None:
        spec = importlib.util.spec_from_file_location("public_services",Path(__file__).with_name("review-public-services.py"))
        controls=importlib.util.module_from_spec(spec);spec.loader.exec_module(controls)
        _,shared,historical=selective_pool(exact,d,m,safe)
        proposed=shared|historical
        if len(proposed)!=selective["proposed_additions"]:
            raise ValueError("public-service cohort mismatch")
        public_screen=controls.screen(screened[b"e"],proposed if selective["status"]=="REVIEW_ONLY" else None,
            roots if report["within_signed_limits"] else None,remaining if report["within_signed_limits"] else None,
            public_services_fetch,base_roots=screened[b"s"])
        public_screen["baseline_sha256"]=hashlib.sha256(served or base).hexdigest()
        public_screen["selective_exact_sha256"]=selective["projected_sha256"]
        report["public_services_screen"]=public_screen
        report["documented_ad_screen"]=controls.documented_ad_screen(screened[b"e"],
            proposed if selective["status"]=="REVIEW_ONLY" else None,
            roots if report["within_signed_limits"] else None,
            remaining if report["within_signed_limits"] else None,base_roots=screened[b"s"])
    if popular is not None:
        mod = importlib.util.spec_from_file_location("popular", Path(__file__).with_name("review-popular-domains.py"))
        screen = importlib.util.module_from_spec(mod)
        mod.loader.exec_module(screen)
        _, shared, historical = selective_pool(exact, d, m, safe)
        proposed = shared | historical
        if len(proposed) != selective["proposed_additions"]:
            raise ValueError("screen cohort mismatch")
        if selective["status"] == "REVIEW_ONLY":
            report["popular_screen"] = screen.screen(exact, proposed, psl, pin, *popular)
        else:
            report["popular_screen"] = {"status": "PROJECTION_REFUSED", "operational_approval": False}
    return report
