"""Opt-in read-only observation of the delegated static hosting layout.

No credentials, uploads or redirects. Match independently verified exact pins;
the server response can never establish a new trusted checkpoint.
"""
import http.client
import re
import ssl
import time

import renewal_cycle as host
import trust_policy as trust

HOST='pepouze-filters.pages.dev'
# Legacy public Ads notices are required by the existing Pages layout.
PUBLIC_LIMITS={**host.LIMITS,'ATTRIBUTION.txt':65536,'PEPOUZE-CHANGES.txt':65536,
               'signed-advertising-mandate.txt':2049}


def fetch(name,limit,connect=http.client.HTTPSConnection):
    if name not in PUBLIC_LIMITS or name=='_headers' or limit!=PUBLIC_LIMITS[name]:
        raise ValueError('unknown static endpoint')
    conn=connect(HOST,443,timeout=7,context=ssl.create_default_context())
    try:
        conn.request('GET','/'+name,headers={'Accept-Encoding':'identity','Cache-Control':'no-cache, no-store',
                                            'User-Agent':'Pepouz-delegated-readback'})
        response=conn.getresponse()
        if response.status not in (200,404):raise ValueError('static HTTP status refused')
        def one(name):
            values=[v for k,v in response.getheaders() if k.lower()==name]
            if len(values)>1:raise ValueError('duplicate host header')
            return values[0] if values else None
        age,encoding,length=one('age'),one('content-encoding'),one('content-length')
        cache=one('cache-control')
        if (age is not None and not re.fullmatch('0+',age) or encoding not in (None,'identity') or
            not cache or 'no-store' not in [x.strip().lower() for x in cache.split(',')] or
            one('x-content-type-options')!='nosniff'):
            raise ValueError('unsafe hosted response headers')
        # A stale cached 404 is not proof of withdrawal. Require the same
        # cache/transport header controls before accepting absence.
        if response.status==404:return None
        if length is not None and (not re.fullmatch('[0-9]{1,10}',length) or not 0<int(length)<=limit):
            raise ValueError('invalid hosted response length')
        deadline=time.monotonic()+30;data=bytearray()
        while True:
            if time.monotonic()>deadline:raise TimeoutError('host body time budget')
            part=response.read1(min(8192,limit+1-len(data)))
            if not part:break
            data.extend(part)
            if len(data)>limit:raise ValueError('host body size budget')
        if not data or length is not None and len(data)!=int(length):
            raise ValueError('host body length mismatch')
        return bytes(data)
    finally:conn.close()


def validate_pins(pins):
    if (type(pins) is not dict or set(pins) not in (host.ADS_ONLY,set(host.LIMITS)) or
        any(not trust.hexhash(v) for v in pins.values()) or pins['_headers']!=trust.digest(host.HEADERS)):
        raise ValueError('invalid independent static pins')


def observe(pins,*,allow_network=False,fetcher=None):
    """Match every known public endpoint; re-read both manifest states.

    The _headers file is not public; effective headers are checked by fetch().
    This does not claim enumeration of other unrelated server paths.
    """
    validate_pins(pins)
    transport='https' if fetcher is None else 'injected'
    if fetcher is None:
        if allow_network is not True:raise ValueError('explicit network consent required')
        fetcher=fetch
    observed={}
    def read(name):
        data=fetcher(name,host.LIMITS[name])
        if name not in pins:
            if data is not None:raise ValueError('unexpected hosted family asset')
            return None
        if type(data) is not bytes or not 0<len(data)<=host.LIMITS[name] or trust.digest(data)!=pins[name]:
            raise ValueError('host differs from independent static pins')
        return data
    for name in sorted(set(host.LIMITS)-{'_headers'}):
        observed[name]=read(name)
    for name,data in observed.items():
        if (name.endswith('-manifest.txt') or data is None) and read(name)!=data:
            raise ValueError('manifest or absent endpoint changed during readback')
    return {'schema':'pepouz.filterlab.host-readback.v1','snapshot_sha256':host._identity(pins),
            'public_files_sha256':{n:pins[n] for n,v in observed.items() if v is not None},
            'headers_file_publicly_verified':False,'known_endpoints_verified':True,'transport':transport,
            'publication_authorized':False,'operational_approval':False}
