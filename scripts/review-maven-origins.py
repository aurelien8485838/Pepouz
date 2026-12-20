#!/usr/bin/env python3
"""Compare candidate bytes with fixed HTTPS repositories; never approve metadata."""
import argparse
import concurrent.futures
import hashlib
import importlib.util
import json
import pathlib
import re
import urllib.error
import urllib.request
import http.client
import datetime
import time
import threading
import xml.etree.ElementTree as ET

spec = importlib.util.spec_from_file_location('checks', pathlib.Path(__file__).with_name('check-maven-checksums.py'))
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)
REPOSITORIES = ('https://dl.google.com/dl/android/maven2/', 'https://repo1.maven.org/maven2/', 'https://plugins.gradle.org/m2/')
MAX_BYTES = 128 * 1024 * 1024
MAX_ARTIFACTS = 2000
PART = re.compile(r'[A-Za-z0-9_+-][A-Za-z0-9_.+-]{0,199}')

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def candidate(path):
    with pathlib.Path(path).open('rb') as f:
        raw = f.read(checks.MAX_METADATA_BYTES + 1)
    root, _, count = checks._validated_bytes(raw)
    if count > MAX_ARTIFACTS:
        raise ValueError('Too many artifacts')
    rows = []
    for c in root.find(checks.NS+'components'):
        group, name, version = (c.get(k) for k in ('group','name','version'))
        parts = group.split('.') + [name, version]
        if not all(PART.fullmatch(p) for p in parts):
            raise ValueError('Unsafe coordinate')
        for a in c:
            filename = a.get('name')
            if not PART.fullmatch(filename):
                raise ValueError('Unsafe artifact filename')
            rows.append(('/'.join(parts + [filename]), a[0].get('value')))
    if len({p for p, _ in rows}) != len(rows):
        raise ValueError('Ambiguous repository paths')
    return hashlib.sha256(raw).hexdigest(), sorted(rows)

def digest_url(url):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request(url, headers={'Accept-Encoding':'identity','User-Agent':'Pepouze-Maven-review/1'})
    with opener.open(request, timeout=15) as response:
        if response.status != 200 or response.geturl() != url or response.headers.get('Content-Encoding','identity').lower() != 'identity':
            raise ValueError('Unexpected HTTP response')
        lengths = response.headers.get_all('Content-Length', [])
        if len(lengths)>1 or (lengths and not re.fullmatch(r'[0-9]{1,12}',lengths[0])):
            raise ValueError('Invalid content length')
        expected = int(lengths[0]) if lengths else None
        if expected is not None and expected > MAX_BYTES:
            raise ValueError('Oversized artifact')
        h = hashlib.sha256(); size = 0
        while True:
            data = response.read(min(65536, MAX_BYTES-size+1))
            if not data: break
            size += len(data)
            if size > MAX_BYTES: raise ValueError('Oversized artifact')
            h.update(data)
        if not size or (expected is not None and expected != size):
            raise ValueError('Incomplete artifact')
        return h.hexdigest(), size

class PoliteFetcher:
    """One bounded request at a time; stop contacting an origin on HTTP 429."""
    def __init__(self, fetch=digest_url, sleep=time.sleep):
        self.fetch = fetch
        self.sleep = sleep
        self.lock = threading.Lock()
        self.blocked = set()

    def __call__(self, url):
        origin = next((base for base in REPOSITORIES if url.startswith(base)), None)
        if origin is None:
            raise ValueError('Unapproved origin')
        with self.lock:
            if origin in self.blocked:
                raise OSError('Rate limited origin; no further requests')
            try:
                return self.fetch(url)
            except urllib.error.HTTPError as exc:
                if exc.code == 429:
                    self.blocked.add(origin)
                raise
            finally:
                self.sleep(0.35)

def review(row, fetch=digest_url):
    path, expected = row
    attempts = []
    for repo in REPOSITORIES:
        url = repo+path
        try:
            actual, size = fetch(url)
            attempts.append({'url':url,'sha256':actual,'bytes':size,'status':'match' if actual==expected else 'mismatch'})
            # Never hide a mismatch by finding matching bytes elsewhere.
            return {'path':path,'expected':expected,'status':attempts[-1]['status'],'attempts':attempts}
        except urllib.error.HTTPError as exc:
            attempts.append({'url':url,'status':'http_error','code':exc.code})
            exc.close()
            if exc.code not in (404,410):
                return {'path':path,'expected':expected,'status':'incomplete','attempts':attempts}
        except (OSError,ValueError,http.client.HTTPException) as exc:
            attempts.append({'url':url,'status':'error','type':type(exc).__name__})
            return {'path':path,'expected':expected,'status':'incomplete','attempts':attempts}
    return {'path':path,'expected':expected,'status':'incomplete','attempts':attempts}

def run(metadata, destination, workers=4, fetch=digest_url):
    fingerprint, rows = candidate(metadata)
    with pathlib.Path(destination).open('x',encoding='utf-8') as output:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(lambda row: review(row,fetch),rows))
        counts = {s:sum(r['status']==s for r in results) for s in ('match','mismatch','incomplete')}
        status = 'mismatch' if counts['mismatch'] else 'incomplete' if counts['incomplete'] else 'matched'
        json.dump({'schema':1,'status':status,'approval':'UNREVIEWED','metadata_sha256':fingerprint,'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'counts':counts,'artifacts':results},output,indent=2)
        output.write('\n')
    print(status, counts)
    return {'matched':0,'mismatch':1,'incomplete':2}[status]

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('metadata');parser.add_argument('report');parser.add_argument('--workers',type=int,choices=range(1,9),default=4)
    args=parser.parse_args()
    try: raise SystemExit(run(args.metadata,args.report,args.workers,PoliteFetcher()))
    except (ValueError,OSError,ET.ParseError) as exc: parser.exit(2,f'Review incomplete: {type(exc).__name__}\n')
