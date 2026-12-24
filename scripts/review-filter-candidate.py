#!/usr/bin/env python3
"""Offline review of a deny-only candidate, never approval, conversion or signature."""
import argparse
import importlib.util
import json
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


qualify = load('qualify-security-feed')
suffixes = load('security-feed-suffixes')
DIAGNOSTIC_LIMIT = 200_000  # Java parser ceiling, NOT the signing ceiling.


def covered(domain, rules):
    """Same label-boundary suffix relation as the DNS deny index."""
    while True:
        if domain in rules:
            return True
        if b'.' not in domain:
            return False
        domain = domain.split(b'.', 1)[1]


def review(candidate, psl, psl_sha256, previous=None, *, family="security"):
    limit = qualify.limit_for_family(family)
    rules = suffixes.load(psl, psl_sha256)
    report, current = qualify.read_domains(candidate, max_domains=DIAGNOSTIC_LIMIT)
    overbroad = sum(suffixes.blocked(d.decode('ascii'), rules) for d in current)
    redundant = sum(covered(d.split(b'.', 1)[1], current) for d in current)
    report.update({
        'redundant_descendants': redundant,
        'minimal_equivalent_deny_domains': len(current) - redundant,
        'suffix_reference_sha256': psl_sha256,
        'signing_domain_limit': limit,
        'diagnostic_domain_limit': DIAGNOSTIC_LIMIT,
        'overbroad_domains': overbroad,
        'signing_size_gate': len(current) <= limit,
        'suffix_gate': overbroad == 0,
    })
    if previous is not None:
        old_report, old = qualify.read_domains(previous, max_domains=DIAGNOSTIC_LIMIT)
        added, removed = current - old, old - current
        report['comparison'] = {
            'previous_sha256': old_report['sha256'],
            'previous_unique_domains': len(old),
            'added_exact': len(added), 'removed_exact': len(removed),
            'added_not_covered_before': sum(not covered(d, old) for d in added),
            'removed_not_covered_after': sum(not covered(d, current) for d in removed),
        }
    # No automatic approval: zero findings do not establish provenance, freshness,
    # redistribution rights, semantic compatibility or acceptable false positives.
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('candidate', type=Path)
    p.add_argument('--psl', required=True, type=Path)
    p.add_argument('--psl-sha256', required=True)
    p.add_argument('--previous', type=Path)
    p.add_argument('--family', choices=('security','advertising'), default='security')
    args = p.parse_args()
    try:
        result = review(args.candidate, args.psl, args.psl_sha256, args.previous, family=args.family)
    except (ValueError, OSError):
        p.exit(2, 'Candidate or reference rejected; no approval granted.\n')
    print(json.dumps(result, sort_keys=True))
    return 0 if result['signing_size_gate'] and result['suffix_gate'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
