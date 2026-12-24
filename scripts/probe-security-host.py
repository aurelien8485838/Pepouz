#!/usr/bin/env python3
"""Opt-in read-only HTTPS hosting qualification; never publishes or downloads listed domains."""
import argparse
import http.client
import importlib.util
import pathlib
import re
import ssl
import tempfile
import time
from urllib.parse import urlsplit

spec = importlib.util.spec_from_file_location('verifier', pathlib.Path(__file__).with_name('verify-security-distribution.py'))
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


def endpoint(url):
    p = urlsplit(url)
    if (p.scheme != 'https' or not p.hostname or p.username is not None or p.password is not None
            or p.port not in (None, 443) or '?' in url or '#' in url
            or not p.path or not p.path.startswith('/') or any(c.isspace() or ord(c) < 32 for c in url)
            or not re.fullmatch(r'[A-Za-z0-9.-]+(?::443)?', p.netloc)
            or len(p.hostname) > 253 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in p.hostname.split('.'))
            or not re.fullmatch(r'/[A-Za-z0-9._/-]+', p.path)
            or '//' in p.path or p.path.endswith('/')
            or any(x in ('.', '..') for x in p.path.split('/'))):
        raise ValueError('invalid HTTPS endpoint')
    return p.hostname, p.path


def cache_policy(cache, allow_short_cache=False):
    if cache is None:
        raise ValueError('missing cache policy')
    directives = [x.strip().lower() for x in cache.split(',')]
    if len(set(directives)) != len(directives):
        raise ValueError('duplicate cache directive')
    if 'no-store' in directives:
        return
    if not allow_short_cache:
        raise ValueError('no-store required for hosting qualification')
    # Candidate only: limited freshness, never permission to use a cached
    # positive-Age response. Disallow shared-cache overrides and stale serving.
    ages = [x for x in directives if x.startswith('max-age=')]
    if len(ages) != 1 or not re.fullmatch(r'max-age=[0-9]{1,3}', ages[0]) or int(ages[0][8:]) > 300:
        raise ValueError('candidate cache exceeds 300 seconds')
    if any(x not in ('public', 'private', 'no-cache', 'must-revalidate', ages[0]) for x in directives):
        raise ValueError('unsupported cache directive')
    if 'public' in directives and 'private' in directives:
        raise ValueError('conflicting cache policy')


def fetch(url, limit, connect=http.client.HTTPSConnection, *, allow_short_cache=False, require_nosniff=False):
    host, path = endpoint(url)
    c = connect(host, 443, timeout=7, context=ssl.create_default_context())
    try:
        c.request('GET', path, headers={'Accept-Encoding':'identity', 'Cache-Control':'no-cache, no-store', 'User-Agent':'Pepouz-host-check'})
        r = c.getresponse()
        if r.status != 200:
            raise ValueError('HTTP status rejected')
        headers = r.getheaders()
        def single(name):
            values = [v for k,v in headers if k.lower() == name]
            if len(values) > 1:
                raise ValueError('duplicate header')
            return values[0] if values else None
        age = single('age')
        encoding = single('content-encoding')
        length = single('content-length')
        cache = single('cache-control')
        if require_nosniff and (single('x-content-type-options') or '').lower() != 'nosniff':
            raise ValueError('missing or invalid nosniff header')
        if age is not None and not re.fullmatch('0+', age):
            raise ValueError('stale or invalid age')
        if encoding not in (None, 'identity'):
            raise ValueError('encoded response')
        cache_policy(cache, allow_short_cache)
        if length is not None and (not re.fullmatch('[0-9]{1,10}', length) or not 0 < int(length) <= limit):
            raise ValueError('invalid length')
        deadline = time.monotonic() + 30
        data = bytearray()
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError('body budget exceeded')
            part = r.read1(min(8192, limit + 1 - len(data)))
            if not part:
                break
            data.extend(part)
            if len(data) > limit:
                raise ValueError('body too large')
        if not data or (length is not None and len(data) != int(length)):
            raise ValueError('body length mismatch')
        return bytes(data)
    finally:
        c.close()


def qualify(manifest_url, feed_url, public_key, source, floor, digest, fetcher=fetch, *, family='security'):
    if family not in ('security', 'advertising'):
        raise ValueError('invalid locally selected family')
    a,b = endpoint(manifest_url),endpoint(feed_url)
    if a == b:
        raise ValueError('distinct endpoints required')
    with tempfile.TemporaryDirectory() as d:
        p = pathlib.Path(d)
        (p/'manifest').write_bytes(fetcher(manifest_url,2048))
        (p/'feed').write_bytes(fetcher(feed_url,4194304))
        return verifier.verify(p/'manifest',p/'feed',public_key,source,floor,time.time_ns()//1000000,digest,family)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ('manifest-url','feed-url','public-key','source','public-key-sha256'):
        p.add_argument('--'+arg,required=True)
    p.add_argument('--floor',required=True,type=int)
    p.add_argument('--family',choices=('security','advertising'),default='security')
    p.add_argument('--allow-network',action='store_true',required=True)
    a = p.parse_args()
    try:
        result = qualify(a.manifest_url,a.feed_url,a.public_key,a.source,a.floor,a.public_key_sha256,family=a.family)
        print('Hosting pair verified: sequence=%d, expires_ms=%d, bytes=%d' % result)
    except (ValueError,OSError,http.client.HTTPException,verifier.subprocess.SubprocessError):
        p.exit(1,'Hosting qualification failed; do not approve endpoint.\n')

if __name__ == '__main__': main()
