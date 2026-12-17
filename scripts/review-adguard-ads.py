#!/usr/bin/env python3
"""Review-only AdGuard extension of the existing scoped Ads corpus."""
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

def covered(domain, roots):
    return any(b".".join(domain.split(b".")[i:]) in roots for i in range(len(domain.split(b"."))))

def parse(raw):
    if not 0 < len(raw) <= 4194304:
        raise ValueError("source size")
    deny, allow = set(), set()
    unsupported, unresolved = 0, 0
    for line in raw.decode("utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith(("!", "[Adblock Plus")):
            continue
        m = re.fullmatch(r"(@@)?\|\|([A-Za-z0-9.-]+)\^", line)
        if m:
            try:
                domain = converter.qualify.normalized_domain(m[2].encode("ascii"))
            except ValueError:
                unsupported += 1
                unresolved += int(bool(m[1]))
                continue
            (allow if m[1] else deny).add(domain)
        else:
            unsupported += 1
            if line.startswith("@@"):
                # Conservatively protect the entire anchored exception domain,
                # even if the original exception was conditional.
                anchor = re.match(r"@@\|\|([A-Za-z0-9.-]+)\^", line)
                if anchor:
                    try:
                        allow.add(converter.qualify.normalized_domain(anchor[1].encode("ascii")))
                    except ValueError:
                        unresolved += 1
                else:
                    unresolved += 1
    return deny, allow, unsupported, unresolved

def compare(base, dns, mobile, psl, pin):
    if not base.startswith(HEADER):
        raise ValueError("expected scoped baseline")
    exact = set()
    for line in base[len(HEADER):].splitlines():
        if not line.startswith(b"e:"):
            raise ValueError("expected exact AdAway baseline")
        exact.add(converter.qualify.normalized_domain(line[2:]))
    suffixes = converter.suffixes.load(psl, pin)
    d, a, u, x = parse(dns)
    m, b, v, y = parse(mobile)
    exceptions = a | b
    ancestors = {b".".join(e.split(b".")[i:]) for e in exceptions for i in range(len(e.split(b".")))}
    def safe(domain):
        return not covered(domain, exceptions) and domain not in ancestors and not converter.suffixes.blocked(domain.decode("ascii"), suffixes)
    def minimal(domains):
        return {q for q in domains if not covered(q.partition(b".")[2], domains)}
    dns_safe = minimal({q for q in d if safe(q)})
    mobile_safe = minimal({q for q in m if safe(q) and not covered(q, dns_safe)})
    roots = minimal(dns_safe | mobile_safe)
    # Keep baseline untouched for comparison. Any conflicting baseline
    # entries are reported and require explicit review before a real merge.
    conflicts = {q for q in exact if covered(q, exceptions)}
    remaining = {q for q in exact if not covered(q, roots)}
    # Scope syntax is validated against the existing signed parser before admission.
    body = HEADER + b"".join(sorted([b"e:"+q+b"\n" for q in remaining]+[b"s:"+q+b"\n" for q in roots]))
    report = {
        "schema":"pepouz-adguard-review-v1",
        "dns_url":DNS,"mobile_url":MOBILE,
        "dns_sha256":hashlib.sha256(dns).hexdigest(),
        "mobile_sha256":hashlib.sha256(mobile).hexdigest(),
        "baseline_sha256":hashlib.sha256(base).hexdigest(),
        "baseline_exact":len(exact),"dns_simple":len(d),"mobile_simple":len(m),
        "dns_retained":len(dns_safe),"mobile_incremental":len(mobile_safe),
        "mobile_already_covered_by_dns":sum(covered(q,dns_safe) for q in m),
        "exceptions":len(exceptions),"baseline_exception_conflicts":len(conflicts),
        "unsupported_dns":u,"unsupported_mobile":v,"unresolved_exceptions":x+y,
        "new_suffix_roots":len(roots),"baseline_exact_subsumed":len(exact)-len(remaining),
        "projected_rules":len(roots)+len(remaining),"projected_bytes":len(body),
        "projected_sha256":hashlib.sha256(body).hexdigest(),
        "within_signed_limits":len(roots)+len(remaining)<=converter.qualify.MAX_DOMAINS and len(body)<=converter.qualify.MAX_BYTES,
        "license_review_required":True,"false_positive_review_required":True,
        "operational_approval":False,"redistribution_authorized":False,
    }
    return report
