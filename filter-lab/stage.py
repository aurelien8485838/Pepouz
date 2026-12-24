#!/usr/bin/env python3
"""Offline candidate staging only. No signing, network or approval authority."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile

ROOT = Path(__file__).resolve().parents[1]

def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

review = load('review-filter-candidate')
FIELDS = {'source_id', 'family', 'origin', 'license', 'evidence_ref', 'sha256', 'semantics'}

def stage(metadata, candidate, psl, psl_hash):
    if not isinstance(metadata, dict) or set(metadata) != FIELDS:
        raise ValueError('invalid metadata schema')
    if any(not isinstance(v, str) or not v.strip() or len(v) > 2048 for v in metadata.values()):
        raise ValueError('invalid metadata value')
    if metadata['family'] not in ('advertising', 'security'):
        raise ValueError('invalid family')
    if metadata['semantics'] != 'deny-suffix' and not (metadata['semantics']=='deny-exact' and metadata['family']=='advertising'):
        raise ValueError('unqualified semantics; no implicit conversion')
    # Snapshot exact bytes once so the reviewed bytes match the declared digest.
    with Path(candidate).open('rb') as f:
        data = f.read(review.qualify.MAX_BYTES + 1)
    if len(data) > review.qualify.MAX_BYTES or hashlib.sha256(data).hexdigest() != metadata['sha256']:
        raise ValueError('candidate digest or size mismatch')
    if metadata['semantics']=='deny-exact':
        result, typed = review.qualify.parse_feed(data, metadata['family'])
        if any(scope!=b'e' for scope,_ in typed):
            raise ValueError('exact-only candidate required')
        rules=review.suffixes.load(psl,psl_hash)
        overbroad=sum(review.suffixes.blocked(d.decode('ascii'),rules) for _,d in typed)
        result.update(signing_size_gate=True,suffix_gate=overbroad==0,
                      overbroad_domains=overbroad,suffix_reference_sha256=psl_hash,
                      signing_domain_limit=review.qualify.limit_for_family(metadata['family']))
    else:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'candidate'
            path.write_bytes(data)
            result = review.review(path, psl, psl_hash, family=metadata['family'])
    return {'schema': 'pepouz.filterlab.stage.v1', 'source_id': metadata['source_id'],
            'family': metadata['family'], 'metadata_sha256': hashlib.sha256(json.dumps(metadata, sort_keys=True, ensure_ascii=True, separators=(',', ':')).encode()).hexdigest(),
            'technical_gate': bool(result['signing_size_gate'] and result['suffix_gate']),
            'review': result, 'rights': 'not_verified', 'semantics': 'declared_not_verified',
            'approval': 'not_granted', 'publication': 'forbidden'}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('metadata', type=Path)
    p.add_argument('candidate', type=Path)
    p.add_argument('--psl', required=True, type=Path)
    p.add_argument('--psl-sha256', required=True)
    a = p.parse_args()
    try:
        with a.metadata.open('rb') as f:
            raw = f.read(16385)
        if len(raw) > 16384:
            raise ValueError('metadata too large')
        def unique(pairs):
            obj = {}
            for k, v in pairs:
                if k in obj:
                    raise ValueError('duplicate metadata field')
                obj[k] = v
            return obj
        r = stage(json.loads(raw, object_pairs_hook=unique), a.candidate, a.psl, a.psl_sha256)
    except (ValueError, OSError):
        p.exit(2, 'Candidate rejected; no approval granted.\n')
    print(json.dumps(r, sort_keys=True))
    return 0 if r['technical_gate'] else 1

if __name__ == '__main__':
    raise SystemExit(main())
