#!/usr/bin/env python3
"""Conservative offline conversion of simple DNS rules, never approval or signature."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path


spec = importlib.util.spec_from_file_location('review', Path(__file__).with_name('review-filter-candidate.py'))
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)
qualify, suffixes = review.qualify, review.suffixes
MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_INPUT_RULES = 400_000
MAX_LINE = 4096


def parse(path, source_format="dns"):
    """Strict subset of the historical parser; unsupported semantics are counted, not ignored."""
    with Path(path).open('rb') as f:
        raw = f.read(MAX_INPUT_BYTES + 1)
    if not raw or len(raw) > MAX_INPUT_BYTES:
        raise ValueError('invalid source size')
    if source_format not in ("dns", "hosts"):
        raise ValueError("unsupported source format")
    deny, allow = set(), set()
    unsupported = 0
    local_rows = 0
    for i, line in enumerate(raw.split(b'\n')):
        if i == 0 and line.startswith(b'\xef\xbb\xbf'):
            line = line[3:]
        if len(line) > MAX_LINE or b'\x00' in line:
            unsupported += 1
            continue
        line = line.strip(b' \t\r')
        # The exact Adblock Plus format marker is metadata, only on the first line.
        if i == 0 and line == b'[Adblock Plus]':
            continue
        if not line or line.startswith((b'!', b'#')):
            continue
        if source_format == "hosts":
            fields = line.split(b'#', 1)[0].split()
            if fields in ([b'127.0.0.1', b'localhost'], [b'::1', b'localhost']):
                local_rows += 1
                continue
            if len(fields) != 2 or fields[0] not in (b'127.0.0.1', b'0.0.0.0', b'::1', b'::'):
                unsupported += 1
                continue
            domain, target = fields[1], deny
        elif line.startswith(b'@@||') and line.endswith(b'^'):
            domain, target = line[4:-1], allow
        elif line.startswith(b'||') and line.endswith(b'^'):
            domain, target = line[2:-1], deny
        else:
            domain, target = line, deny
        try:
            target.add(qualify.normalized_domain(domain))
        except ValueError:
            unsupported += 1
        if len(deny) > MAX_INPUT_RULES or len(allow) > MAX_INPUT_RULES:
            raise ValueError('too many source rules')
    return hashlib.sha256(raw).hexdigest(), deny, allow, unsupported, local_rows


def prepare(source, psl, psl_sha256, baseline=None, source_format="dns"):
    rules = suffixes.load(psl, psl_sha256)
    digest, deny, allow, unsupported, local_rows = parse(source, source_format)
    baseline_digest = None
    if baseline is not None:
        baseline_digest, base_deny, base_allow, base_unsupported, _ = parse(baseline)
        deny.update(base_deny)
        allow.update(base_allow)
        unsupported += base_unsupported
        if len(deny) > MAX_INPUT_RULES or len(allow) > MAX_INPUT_RULES:
            raise ValueError('too many combined source rules')
    # The historical filter gives any matching exception priority over deny.
    # An exception at or above a deny root removes the whole deny subtree.
    retained = {d for d in deny if not review.covered(d, allow)}
    # A narrower exception within a retained deny subtree cannot be expressed
    # by any finite deny-only suffix list without changing the decisions.
    partial = sum(review.covered(a, retained) for a in allow)
    overbroad = sum(suffixes.blocked(d.decode('ascii'), rules) for d in retained)
    minimal = {d for d in retained if not review.covered(d.split(b'.', 1)[1], retained)}
    body = b''.join(d + b'\n' for d in sorted(minimal))
    report = {
        'approval': 'not_assessed', 'source_sha256': digest,
        'source_format': source_format, 'local_hosts_rows_ignored': local_rows,
        'hosts_suffix_expansion_requires_review': source_format == 'hosts',
        'baseline_sha256': baseline_digest, 'suffix_reference_sha256': psl_sha256,
        'source_deny_domains': len(deny), 'source_allow_domains': len(allow),
        'unsupported_rows': unsupported, 'fully_exempt_deny_domains': len(deny)-len(retained),
        'partially_overlapping_exceptions': partial, 'overbroad_domains': overbroad,
        'redundant_descendants': len(retained)-len(minimal), 'candidate_domains': len(minimal),
        'candidate_bytes': len(body), 'signing_domain_limit': qualify.MAX_DOMAINS,
    }
    if unsupported or partial or overbroad or not minimal or len(minimal) > qualify.MAX_DOMAINS or len(body) > qualify.MAX_BYTES:
        report['conversion_compatible'] = False
        return report, None
    # Hosts names are exact mappings; the signed format blocks entire subtrees.
    # A theoretical size check is not authorization to broaden the source.
    if source_format == 'hosts':
        report['conversion_compatible'] = False
        report['refusal_reason'] = 'exact_hosts_to_suffix_not_equivalent'
        return report, None
    report['conversion_compatible'] = True
    report['candidate_sha256'] = hashlib.sha256(body).hexdigest()
    return report, body


def prepare_exact_hosts(source, psl, psl_sha256):
    """Explicit candidate grammar; never pass to legacy signing or suffix conversion."""
    rules = suffixes.load(psl, psl_sha256)
    digest, deny, allow, unsupported, local_rows = parse(source, 'hosts')
    overbroad = sum(suffixes.blocked(d.decode('ascii'), rules) for d in deny)
    body = b'pepouz:ads:scope:v1\n' + b''.join(b'e:' + d + b'\n' for d in sorted(deny))
    compatible = not (unsupported or allow or overbroad or not deny or len(deny) > qualify.MAX_DOMAINS or len(body) > qualify.MAX_BYTES)
    report = {'approval': 'not_assessed', 'format': 'pepouz:ads:scope:v1',
              'source_sha256': digest, 'suffix_reference_sha256': psl_sha256,
              'local_hosts_rows_ignored': local_rows, 'unsupported_rows': unsupported,
              'overbroad_domains': overbroad, 'candidate_domains': len(deny),
              'candidate_bytes': len(body), 'conversion_compatible': compatible}
    if compatible:
        report['candidate_sha256'] = hashlib.sha256(body).hexdigest()
    return report, body if compatible else None


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('source', type=Path)
    p.add_argument('--source-format', choices=('dns', 'hosts'), default='dns')
    p.add_argument('--baseline', type=Path, help='Optional built-in advertising list; never security')
    p.add_argument('--psl', required=True, type=Path)
    p.add_argument('--psl-sha256', required=True)
    p.add_argument('--output', type=Path, help='New unsigned candidate, only if compatible; never overwrite')
    p.add_argument('--exact-hosts-candidate', action='store_true', help='Experimental explicit scope format; not signable')
    a = p.parse_args()
    if a.exact_hosts_candidate and (a.source_format != 'hosts' or a.baseline is not None):
        p.error('Exact Hosts candidate requires hosts format without baseline')
    try:
        report, body = (prepare_exact_hosts(a.source, a.psl, a.psl_sha256) if a.exact_hosts_candidate
                        else prepare(a.source, a.psl, a.psl_sha256, a.baseline, a.source_format))
        if body is not None and a.output is not None:
            with a.output.open('xb') as f:
                f.write(body)
    except (ValueError, OSError):
        p.exit(2, 'Source or reference rejected, or output unavailable; no approval granted.\n')
    print(json.dumps(report, sort_keys=True))
    return 0 if body is not None else 1


if __name__ == '__main__':
    raise SystemExit(main())
