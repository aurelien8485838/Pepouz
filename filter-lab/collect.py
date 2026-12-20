#!/usr/bin/env python3
"""Explicitly authorized HTTPS acquisition, never admission or publication."""
import argparse
import http.client
import ipaddress
import json
from pathlib import Path
import socket
import ssl
import tempfile
import time
from urllib.parse import urlsplit
import registry as r

MAX_BYTES = r.stage.review.qualify.MAX_BYTES
ADGUARD_RAW_LIMIT = 16 * 1024 * 1024
CERT_HISTORY_URL = "https://hole.cert.pl/domains/v2/domains.csv"
CERT_HISTORY_LIMIT = 32 * 1024 * 1024
ADGUARD_REVIEW_URLS = frozenset({
    'https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt',
    'https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_11_Mobile/filter.txt',
})


def endpoint(url):
    p = urlsplit(url)
    if (p.scheme != 'https' or not p.hostname or p.username is not None or p.password is not None
        or p.port not in (None, 443) or p.query or p.fragment or any(ord(c) <= 32 or ord(c) >= 127 for c in url)
        or '\\' in url or '%' in p.netloc or p.hostname.endswith('.') or not p.path.startswith('/')):
        raise ValueError('unsupported HTTPS endpoint')
    return p


def addresses(host):
    result = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    if not result:
        raise ValueError('empty DNS answer')
    for af, _, _, _, addr in result:
        ip = ipaddress.ip_address(addr[0])
        if not ip.is_global or ip.is_multicast or ip.is_reserved or getattr(ip, 'ipv4_mapped', None) is not None:
            raise ValueError('nonpublic DNS answer')
    return result


class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, deadline):
        super().__init__(host, timeout=10, context=ssl.create_default_context())
        self.deadline = deadline
        self.transport = None

    def remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('collection deadline')
        return min(10, remaining)

    def connect(self):
        # Resolve once; connect to a vetted address, while TLS verifies the original hostname.
        af, typ, proto, _, addr = addresses(self.host)[0]
        raw = socket.socket(af, typ, proto)
        try:
            raw.settimeout(self.remaining())
            raw.connect(addr)
            raw.settimeout(self.remaining())
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
            self.transport = self.sock
        except BaseException:
            raw.close()
            raise


def download(url, max_bytes=MAX_BYTES, seconds=30):
    limit = (CERT_HISTORY_LIMIT if url == CERT_HISTORY_URL else
             ADGUARD_RAW_LIMIT if url in ADGUARD_REVIEW_URLS else MAX_BYTES)
    if type(max_bytes) is not int or not 1 <= max_bytes <= limit or type(seconds) is not int or not 1 <= seconds <= 60:
        raise ValueError('invalid acquisition bounds')
    p = endpoint(url)
    conn = PinnedHTTPS(p.hostname, time.monotonic()+seconds)
    try:
        conn.request('GET', p.path, headers={'Accept-Encoding':'identity','User-Agent':'Pepouz-Filter-Lab/1.0','Connection':'close'})
        conn.transport.settimeout(conn.remaining())
        with conn.getresponse() as response:
            if response.status != 200:
                raise ValueError('HTTP status refused; no redirection')
            lengths = response.headers.get_all('Content-Length', [])
            encodings = response.headers.get_all('Content-Encoding', [])
            if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit() or len(lengths[0]) > 10 or response.headers.get_all('Transfer-Encoding') or encodings not in ([], ['identity']):
                raise ValueError('ambiguous or unsupported body framing')
            length = int(lengths[0])
            if not 0 < length <= max_bytes:
                raise ValueError('body size refused')
            data = bytearray()
            while len(data) < length:
                conn.transport.settimeout(conn.remaining())
                part = response.read1(min(65536, length-len(data)))
                if not part:
                    raise ValueError('truncated body')
                data.extend(part)
            conn.remaining()
            return bytes(data)
    finally:
        conn.close()


def preflight(db, source_id, at):
    """Check local eligibility before transport; collect repeats this at use."""
    row = db.execute('SELECT * FROM sources WHERE id=?', (source_id,)).fetchone()
    if row is None or not row['enabled']:
        raise ValueError('source unavailable')
    config = json.loads(row['config']); r.validate(config)
    if r.digest(r.canonical(config).encode()) != row['config_hash']:
        raise ValueError('configuration integrity failure')
    rights = config['rights']
    if rights['status'] != 'declared_compatible' or not r.stamp(rights['reviewed_at']) <= r.stamp(at) < r.stamp(rights['expires_at']):
        raise ValueError('rights not eligible')
    latest = db.execute('SELECT MAX(at) FROM events WHERE source_id=?', (source_id,)).fetchone()[0]
    if latest and r.stamp(latest) > r.stamp(at):
        raise ValueError('clock rollback')
    endpoint(config['origin'])
    return row, config


def collect(db, source_id, destination, psl, psl_hash, *, authorized=False, downloader=None):
    if authorized is not True:
        raise ValueError('explicit network authorization required')
    start = r.now_stamp()
    row, config = preflight(db, source_id, start)
    token=r.begin_acquisition(db,source_id,row['config_hash'],start)
    try:
        return collect_started(db,source_id,destination,psl,psl_hash,row,config,start,token,downloader)
    except (ValueError,OSError,http.client.HTTPException):
        # If this worker is interrupted, its durable start still protects the gate.
        # A newer worker is not invalidated by an older failure.
        r.fail_acquisition(db,source_id,token,r.now_stamp())
        raise


def collect_started(db,source_id,destination,psl,psl_hash,row,config,start,token,downloader):
    data = (download if downloader is None else downloader)(config['origin']); end = r.now_stamp()
    if r.stamp(end) < r.stamp(start):
        raise ValueError('clock rollback')
    if type(data) is not bytes or not 0 < len(data) <= MAX_BYTES:
        raise ValueError('invalid downloaded body')
    raw_digest = r.digest(data)
    # Unique directory, no overwrite of previous evidence. No untrusted path component.
    folder = Path(tempfile.mkdtemp(prefix='collection-', dir=destination))
    path = folder / 'candidate.txt'
    raw_path = None
    if config.get('source_format') == 'hosts':
        raw_path = folder / 'source.hosts'
        raw_path.write_bytes(data)
        report, data = r.stage.load('prepare-advertising-candidate').prepare_exact_hosts(raw_path, psl, psl_hash)
        (folder / 'conversion.json').write_text(r.canonical(report), encoding='utf-8')
        if data is None or report['source_sha256'] != raw_digest:
            raise ValueError('Hosts conversion refused')
    path.write_bytes(data)
    digest = r.digest(data)
    result = r.observe(db, source_id, path, digest, psl, psl_hash, start, end, expected_config_hash=row['config_hash'], raw_source=raw_path, raw_sha256=raw_digest if raw_path else None, acquisition=token)
    return {'observation':result,'candidate':str(path),'sha256':digest,'bytes':len(data),'raw_sha256':raw_digest,'raw_source':str(raw_path) if raw_path else None,'publication':'forbidden'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--db', required=True, type=Path); p.add_argument('source_id')
    p.add_argument('--destination', required=True, type=Path); p.add_argument('--psl', required=True,type=Path)
    p.add_argument('--psl-sha256', required=True); p.add_argument('--authorize-network',action='store_true')
    p.add_argument('--quota-db', required=True, type=Path)
    p.add_argument('--daily-bytes', required=True, type=int)
    p.add_argument('--daily-attempts', required=True, type=int)
    a = p.parse_args()
    if not a.authorize_network:
        p.error('explicit network authorization required')
    try:
        from batch_collect import Budget
        from quota import DailyQuota, require_distinct
        require_distinct(a.db, a.quota_db)
        budget = Budget(MAX_BYTES, 30, 1, daily_quota=DailyQuota(a.quota_db,a.daily_bytes,a.daily_attempts))
        db = r.connect(a.db)
        try:
            result = collect(db,a.source_id,a.destination,a.psl,a.psl_sha256,authorized=True,downloader=budget.download)
            print(r.canonical(result)); return int(result['observation']['state'] != 'prequalified')
        finally:
            db.close()
    except (ValueError,OSError,http.client.HTTPException,r.sqlite3.Error):
        p.exit(2,'Collection refused; no approval granted.\n')

if __name__ == '__main__':
    raise SystemExit(main())
