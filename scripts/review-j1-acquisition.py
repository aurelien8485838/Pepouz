#!/usr/bin/env python3
"""Verify historical acquisition ZIPs and review actual inputs offline; no admission."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import tempfile
import zipfile
import importlib.util
import datetime as dt

LIMIT = 16 * 1024 * 1024
EXPECTED = {
    'cert-polska-conditions.html': 'https://cert.pl/en/warning-list/',
    'cert-polska-domains.txt': 'https://hole.cert.pl/domains/v2/domains.txt',
    'hagezi-light-adblock.txt': 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt',
    'hagezi-license.txt': 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/LICENSE',
    'adaway-hosts.txt': 'https://raw.githubusercontent.com/AdAway/adaway.github.io/master/hosts.txt',
    'adguard-dns-adblock.txt': 'https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt',
    'adguard-dns-configuration.json': 'https://raw.githubusercontent.com/AdguardTeam/AdGuardSDNSFilter/master/configuration.json',
    'adguard-dns-license.txt': 'https://raw.githubusercontent.com/AdguardTeam/AdGuardSDNSFilter/master/LICENSE',
    'public-suffix-list.dat': 'https://publicsuffix.org/list/public_suffix_list.dat',
}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def file_sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def load_archive(path):
    with zipfile.ZipFile(path) as z:
        members = {}
        total = 0
        for i in z.infolist():
            if i.is_dir():
                continue
            name = PurePosixPath(i.filename.replace('\\', '/')).name
            if name in members or len(members) >= 32 or i.file_size > LIMIT:
                raise ValueError('duplicate or oversized archive member')
            total += i.file_size
            if total > 64 * 1024 * 1024:
                raise ValueError('archive limit')
            members[name] = i
        if 'acquisition.json' not in members:
            raise ValueError('acquisition manifest missing')
        rows = json.loads(z.read(members['acquisition.json']).decode('utf-8-sig'), object_pairs_hook=unique_object)
        if not isinstance(rows, list) or not rows or len(rows) > len(EXPECTED):
            raise ValueError('invalid acquisition manifest')
        verified = {}
        for row in rows:
            if not isinstance(row, dict) or not all(isinstance(row.get(k), str) for k in ('name', 'url', 'status', 'utc', 'sha256')) or type(row.get('bytes')) is not int:
                raise ValueError('invalid acquisition entry types')
            name = row['name']
            if name not in members:
                raise ValueError('acquisition member missing')
            if name in verified or name not in EXPECTED or row['url'] != EXPECTED[name] or row['status'] != 'candidate_only':
                raise ValueError('invalid acquisition entry')
            stamp = dt.datetime.fromisoformat(row['utc'].replace('Z', '+00:00'))
            if stamp.utcoffset() != dt.timedelta(0):
                raise ValueError('timestamp must be UTC')
            raw = z.read(members[name])
            if not raw or len(raw) != row['bytes'] or sha(raw) != row['sha256']:
                raise ValueError('acquisition integrity mismatch')
            verified[name] = (row, raw)
        if 'public-suffix-list.dat' not in verified:
            raise ValueError('PSL missing')
        return verified


def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name+'.py'))
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def review_archives(paths):
    review = module('review-filter-candidate')
    convert = module('prepare-advertising-candidate')
    reports = []
    for path in paths:
        verified = load_archive(path)
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            for name, (_, raw) in verified.items():
                (folder/name).write_bytes(raw)
            psl = folder/'public-suffix-list.dat'
            psl_sha = verified[psl.name][0]['sha256']
            report = dict(archive=Path(path).name, archive_sha256=file_sha(path), acquisitions=[row for row, _ in verified.values()], technical={})
            for name, fmt in [('adaway-hosts.txt','hosts'), ('hagezi-light-adblock.txt','dns'), ('adguard-dns-adblock.txt','dns')]:
                if name in verified:
                    try:
                        result, _ = convert.prepare(folder/name, psl, psl_sha, source_format=fmt)
                    except ValueError as exc:
                        result = {'error': str(exc)}
                    report['technical'][name] = result
                    if fmt == 'hosts':
                        try:
                            scoped, _ = convert.prepare_exact_hosts(folder/name, psl, psl_sha)
                        except ValueError as exc:
                            scoped = {'error': str(exc)}
                        result['scoped_exact_candidate'] = scoped
            name = 'cert-polska-domains.txt'
            if name in verified:
                try:
                    result = review.review(folder/name, psl, psl_sha)
                except ValueError as exc:
                    result = {'error': str(exc)}
                report['technical'][name] = result
            reports.append(report)
    return dict(admission=False, closure=False, provenance='historical_manifest_not_independently_authenticated', freshness='not_revalidated', archives=reports)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archives', nargs='+', type=Path)
    args = parser.parse_args()
    print(json.dumps(review_archives(args.archives), indent=2, sort_keys=True))

if __name__ == '__main__':
    main()
