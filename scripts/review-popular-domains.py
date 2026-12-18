#!/usr/bin/env python3
"""Candidate-blind popularity screen. Not a benign corpus or an admission gate."""
import hashlib
import importlib.util
import re
from pathlib import Path

def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name+".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

q = load("qualify-security-feed")
s = load("security-feed-suffixes")
ID_URL = "https://tranco-list.eu/top-1m-id"
TOP = 100_000
MAX_RAW = 4 * 1024 * 1024
ID = re.compile(rb"[A-Z0-9]{3,16}")

def acquire(fetch):
    """Use a stable list identifier, never requests to the ranked domains."""
    raw_id = fetch(ID_URL, 128)
    identifier = raw_id.strip()
    if not ID.fullmatch(identifier):
        raise ValueError("invalid ranking ID")
    list_id = identifier.decode("ascii")
    url = f"https://tranco-list.eu/download/{list_id}/{TOP}"
    raw = fetch(url, MAX_RAW)
    return list_id, raw

def parse(raw, count):
    if type(count) is not int or not 1 <= count <= TOP or not 0 < len(raw) <= MAX_RAW:
        raise ValueError("ranking bounds refused")
    ranks = {}
    invalid = 0
    lines = raw.splitlines()
    if len(lines) != count:
        raise ValueError("incomplete ranking")
    for pos, line in enumerate(lines, 1):
        # No headers, embedded quotes, host paths or ambiguous separators.
        rank, sep, name = line.partition(b",")
        if not sep or rank != str(pos).encode("ascii") or b"," in name:
            raise ValueError("nonconsecutive ranking")
        if not name or len(name) > 253:
            raise ValueError("invalid ranking row")
        try:
            canonical = q.normalized_domain(name)
        except ValueError:
            invalid += 1
            continue
        if canonical in ranks:
            raise ValueError("duplicate ranking domain")
        ranks[canonical] = pos
    if not ranks:
        raise ValueError("no valid ranked domains")
    return ranks, invalid

def screen(base, additions, psl, pin, identifier, raw, *, count=TOP):
    if not isinstance(identifier, str) or not ID.fullmatch(identifier.encode("ascii")):
        raise ValueError("invalid ranking identity")
    ranks, invalid = parse(raw, count)
    namespace = s.load(psl, pin, conservative=False)
    groups = {}
    for domain, rank in ranks.items():
        name = s.registrable(domain.decode("ascii"), namespace)
        if name is not None:
            groups[name] = min(rank, groups.get(name, rank))
    def cohort(domains):
        direct = {d for d in domains if d in ranks}
        related = set()
        unknown = 0
        for d in domains:
            name = s.registrable(d.decode("ascii"), namespace)
            if name is None:
                unknown += 1
            elif d not in direct and name in groups:
                related.add(d)
        return {
            "rules": len(domains),
            "ranked_exact_matches": len(direct),
            "ranked_exact_top_1000": sum(ranks[d] <= 1000 for d in direct),
            "ranked_exact_top_10000": sum(ranks[d] <= 10000 for d in direct),
            "related_registrable_domain_only": len(related),
            "registrable_unknown": unknown,
            "exact_match_review_required": bool(direct),
        }
    if base & additions:
        raise ValueError("screen cohorts overlap")
    return {
        "schema": "pepouz-popular-domain-screen-v1",
        "status": "SCREENED",
        "provider": "Tranco",
        "list_id": identifier,
        "list_url": f"https://tranco-list.eu/download/{identifier}/{count}",
        "raw_sha256": hashlib.sha256(raw).hexdigest(),
        "rows": count,
        "canonical_names": len(ranks),
        "invalid_domain_rows": invalid,
        "unique_registrable_groups": len(groups),
        "baseline": cohort(base),
        "additions": cohort(additions),
        "candidate_blind_source": True,
        "benign_labels_attested": False,
        "false_positive_rate_established": False,
        "operational_approval": False,
        "redistribution_authorized": False,
    }
