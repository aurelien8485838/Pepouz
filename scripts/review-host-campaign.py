#!/usr/bin/env python3
"""Verify a host-only campaign ZIP against an explicit candidate and local validator.
Integrity review only: never establishes authenticity, source qualification or J2 closure.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import zipfile

spec = importlib.util.spec_from_file_location('validator', Path(__file__).with_name('validate-j1.py'))
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
EXPECTED = set(v.HOST_SCRIPTS) | {'filter-lab', 'jvm', 'experimental-feed', 'validation-tool', 'historical-acquisition-tool'}
SKIPPED = {'historical-production-privacy': 'not_applicable', 'network': 'not_requested'}
MAX_LOG = 32 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024


def unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError('duplicate JSON key')
        out[key] = value
    return out


def review(path, candidate):
    if not re.fullmatch(r'21f[0-9]+', candidate):
        raise ValueError('invalid candidate')
    with zipfile.ZipFile(path) as z:
        entries = z.infolist()
        names = {i.filename for i in entries}
        allowed = {'report.json'} | {n + '.log' for n in EXPECTED}
        if len(entries) != len(names) or names != allowed:
            raise ValueError('unexpected, missing or duplicate archive member')
        if sum(i.file_size for i in entries) > MAX_TOTAL or any(i.file_size > MAX_LOG or i.flag_bits & 1 for i in entries):
            raise ValueError('archive bounds exceeded or encrypted')
        if z.getinfo('report.json').file_size > 256 * 1024:
            raise ValueError('report too large')
        report = json.loads(z.read('report.json'), object_pairs_hook=unique)
        if not isinstance(report, dict) or report.get('candidate') != candidate or report.get('mode') != 'full' or report.get('validator_sha256') != v.digest(Path(v.__file__)) or report.get('admission') is not False or report.get('closure') is not False:
            raise ValueError('report identity or scope mismatch')
        rows = report.get('results')
        if not isinstance(rows, list) or len(rows) != len(EXPECTED) + len(SKIPPED):
            raise ValueError('incomplete campaign')
        seen = set()
        failures = []
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get('name'), str):
                raise ValueError('invalid result')
            name = row['name']
            if name in seen or name not in EXPECTED | set(SKIPPED):
                raise ValueError('unexpected or duplicate result')
            seen.add(name)
            if name in SKIPPED:
                if row.get('status') != SKIPPED[name] or any(k in row for k in ('exit', 'log', 'log_bytes', 'log_sha256')):
                    raise ValueError('invalid skipped result')
                continue
            log = name + '.log'
            if row.get('log') != log or type(row.get('log_bytes')) is not int or row['log_bytes'] != z.getinfo(log).file_size:
                raise ValueError('log identity or size mismatch')
            with z.open(log) as f:
                h = hashlib.file_digest(f, 'sha256').hexdigest()
            if row.get('log_sha256') != h:
                raise ValueError('log hash mismatch')
            status, code = row.get('status'), row.get('exit')
            if status == 'executed_ok' and type(code) is int and code == 0 and 'error' not in row:
                continue
            if status != 'failed' or not ((type(code) is int and code != 0) or (code is None and isinstance(row.get('error'), str))):
                raise ValueError('inconsistent exit status')
            failures.append(name)
        return {'candidate': candidate, 'integrity_verified': True, 'logs_verified': len(EXPECTED), 'host_success': not failures, 'failures': failures, 'admission': False, 'closure': False, 'limitations': 'Integrity only; no independent authenticity, full source identity, external qualification or Android build.'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('archive', type=Path)
    p.add_argument('--candidate', default=v.candidate_id())
    a = p.parse_args()
    try:
        result = review(a.archive, a.candidate)
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, NotImplementedError):
        p.exit(2, 'Campaign rejected: invalid identity, structure or integrity.\n')
    print(json.dumps(result, indent=2))
    return int(not result['host_success'])

if __name__ == '__main__':
    raise SystemExit(main())
