#!/usr/bin/env python3
"""Audit selected Maven coordinates against OSV. CI only; standard library only.
Fails on a finding or incomplete audit. Does not scan the SDK, shaded code, Gradle
itself, or unrepresented tools/configurations. No app data is transmitted.
"""
import datetime
import hashlib
import http.client
import json
import pathlib
import re
import sys
import urllib.error
import urllib.request

ENDPOINT = 'https://api.osv.dev/v1/querybatch'
MAX_RESPONSE = 4 * 1024 * 1024
BATCH = 50
MAX_PAGES = 10
MAX_MODULES = 1000
SCOPES = {'rootBuildscript', 'appBuildscript', 'debugRuntime', 'releaseRuntime'}
PART = re.compile(r'[A-Za-z0-9_.-]{1,200}')
VERSION = re.compile(r'[A-Za-z0-9_.+-]{1,200}')
ADVISORY = re.compile(r'[A-Za-z0-9_.-]{1,128}')


def strict_json(raw):
    # Ambiguous JSON must never silently overwrite an earlier advisory or scope.
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('Duplicate JSON member')
            result[key] = value
        return result
    def invalid_constant(_):
        raise ValueError('Invalid JSON constant')
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant)


def inventory(data, *, private_production=False):
    if not isinstance(data, dict) or set(data) != {'schema', 'scopes'} or type(data.get('schema')) is not int or data['schema'] != 1:
        raise ValueError('Unknown inventory schema')
    scopes = data.get('scopes')
    if not isinstance(scopes, dict) or set(scopes) != (SCOPES - {'debugRuntime'} if private_production else SCOPES):
        raise ValueError('Missing or unexpected inventory scope')
    modules = {}
    for scope, rows in scopes.items():
        if not isinstance(rows, list) or len(rows) > MAX_MODULES:
            raise ValueError('Invalid inventory list')
        seen = set()
        names = set()
        for row in rows:
            if not isinstance(row, dict) or set(row) != {'group', 'name', 'version'}:
                raise ValueError('Invalid Maven coordinate')
            g, n, v = (row[k] for k in ('group', 'name', 'version'))
            if not all(isinstance(s, str) for s in (g, n, v)) or not PART.fullmatch(g) or not PART.fullmatch(n) or not VERSION.fullmatch(v):
                raise ValueError('Invalid coordinate component')
            key = (g + ':' + n, v)
            if key in seen:
                raise ValueError('Duplicate coordinate within scope')
            if key[0] in names:
                raise ValueError('Conflicting selected versions in one scope')
            names.add(key[0])
            seen.add(key)
            modules.setdefault(key, set()).add(scope)
        if scope in {'debugRuntime', 'releaseRuntime'} and seen:
            raise ValueError('Unexpected external application runtime module')
    agp = {(v, scope) for (name, v), scopes_ in modules.items() if name == 'com.android.tools.build:gradle' for scope in scopes_}
    if ('8.13.2', 'rootBuildscript') not in agp or any(v != '8.13.2' for v, _ in agp):
        raise ValueError('Unexpected selected AGP version')
    protobuf = [v for (name, v) in modules if name == 'com.google.protobuf:protobuf-java']
    # Expected maintenance line for AGP 8.13.2. Fail if the known vulnerable 3.22.3
    # (or another unreviewed line) survives. OSV checks other advisories separately.
    if not protobuf or any(not re.fullmatch(r'3\.25\.[0-9]{1,4}', v) or int(v.split('.')[-1]) < 5 for v in protobuf):
        raise ValueError('Expected patched protobuf-java 3.25.5+ on the 3.25 line')
    if len(modules) > MAX_MODULES:
        raise ValueError('Too many Maven coordinates')
    return {key: sorted(scopes_) for key, scopes_ in sorted(modules.items())}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def query_batch(queries):
    req = urllib.request.Request(ENDPOINT, data=json.dumps({'queries': queries}).encode('utf-8'), headers={'Content-Type': 'application/json', 'Accept': 'application/json', 'User-Agent': 'Pepouze-CI-Maven-Audit/1'}, method='POST')
    opener = urllib.request.build_opener(NoRedirect())
    with opener.open(req, timeout=30) as response:
        if response.status != 200 or response.headers.get_content_type() != 'application/json':
            raise ValueError('Unexpected OSV HTTP response')
        raw = response.read(MAX_RESPONSE + 1)
    if len(raw) > MAX_RESPONSE:
        raise ValueError('OSV response exceeds limit')
    return strict_json(raw)


def audit(modules, query=query_batch):
    findings = {key: set() for key in modules}
    keys = list(modules)
    for offset in range(0, len(keys), BATCH):
        pending = [(key, None) for key in keys[offset:offset + BATCH]]
        seen_tokens = set()
        for _ in range(MAX_PAGES):
            queries = []
            for (name, version), token in pending:
                item = {'package': {'ecosystem': 'Maven', 'name': name}, 'version': version}
                if token is not None:
                    item['page_token'] = token
                queries.append(item)
            payload = query(queries)
            results = payload.get('results') if isinstance(payload, dict) and set(payload) == {'results'} else None
            if not isinstance(results, list) or len(results) != len(pending):
                raise ValueError('Incomplete OSV batch')
            next_pending = []
            for (key, _token), result in zip(pending, results):
                if not isinstance(result, dict) or set(result) - {'vulns', 'next_page_token'}:
                    raise ValueError('Malformed OSV result')
                entries = result.get('vulns', [])
                if not isinstance(entries, list):
                    raise ValueError('Malformed OSV advisories')
                for entry in entries:
                    if not isinstance(entry, dict) or not isinstance(entry.get('id'), str) or not ADVISORY.fullmatch(entry['id']):
                        raise ValueError('Malformed OSV advisory ID')
                    findings[key].add(entry['id'])
                token = result.get('next_page_token', '')
                if not isinstance(token, str) or len(token) > 4096:
                    raise ValueError('Malformed OSV page token')
                if token:
                    if (key, token) in seen_tokens:
                        raise ValueError('Repeated OSV page token')
                    seen_tokens.add((key, token))
                    next_pending.append((key, token))
            pending = next_pending
            if not pending:
                break
        else:
            raise ValueError('OSV pagination limit reached; audit incomplete')
    return [{'package': name, 'version': version, 'scopes': modules[(name, version)], 'advisories': sorted(findings[(name, version)])} for name, version in keys]


def run(source, destination, query=query_batch):
    report = {'schema': 1, 'source': ENDPOINT, 'status': 'incomplete', 'checked_at': datetime.datetime.now(datetime.timezone.utc).isoformat()}
    try:
        with pathlib.Path(source).open('rb') as f:
            raw = f.read(MAX_RESPONSE + 1)
        if len(raw) > MAX_RESPONSE:
            raise ValueError('Inventory too large')
        report['inventory_sha256'] = hashlib.sha256(raw).hexdigest()
        modules = inventory(strict_json(raw))
        rows = audit(modules, query)
        report['packages'] = rows
        report['package_count'] = len(rows)
        report['affected_package_count'] = sum(bool(x['advisories']) for x in rows)
        report['status'] = 'findings' if report['affected_package_count'] else 'clear'
    except (ValueError, TypeError, OSError, http.client.HTTPException) as exc:
        # Do not export arbitrary remote content/HTTP headers. Report a failure, never a pass.
        report['error_type'] = type(exc).__name__
        if type(exc) is ValueError:
            report['error'] = str(exc)
    pathlib.Path(destination).write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print('Maven audit:', report['status'], 'packages:', report.get('package_count', 'unknown'), 'affected:', report.get('affected_package_count', 'unknown'))
    for row in report.get('packages', []):
        if row['advisories']:
            print(row['package'], row['version'], ', '.join(row['advisories']))
    return {'clear': 0, 'findings': 1, 'incomplete': 2}[report['status']]


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('Usage: audit-maven.py INVENTORY.json REPORT.json')
    raise SystemExit(run(sys.argv[1], sys.argv[2]))
