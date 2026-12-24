#!/usr/bin/env python3
"""Read-only HTTPS distribution smoke check against independently verified local bytes."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import ssl
import urllib.request

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('redirect forbidden')

def check(directory, opener):
    spec=importlib.util.spec_from_file_location('prepare',Path(__file__).with_name('prepare-ads-distribution.py'))
    prepare=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(prepare)
    profile=json.loads((directory/'android-profile-candidate.json').read_text(encoding='utf-8'))
    ads=profile['advertising']
    report=json.loads((directory/'verification.json').read_text(encoding='utf-8'))['families']['advertising']
    if profile['operational_approval'] is not False or profile['security'] is not None:
        raise ValueError('unexpected candidate profile')
    if hashlib.sha256((directory/'signed-advertising-public.der').read_bytes()).hexdigest()!=ads['publicKeySha256'] or ads['publicKeySha256']!=report['der_sha256']:
        raise ValueError('pin mismatch')
    if ads['body']==ads['manifest']:
        raise ValueError('identical routes')
    results={}
    for field,name,limit in [('body','signed-advertising-domains.txt',4194304),('manifest','signed-advertising-manifest.txt',2048)]:
        url=prepare.route(ads[field])
        with (directory/name).open('rb') as f:
            expected=f.read(limit+1)
        if not expected or len(expected)>limit:
            raise ValueError('invalid local size')
        if field=='body' and hashlib.sha256(expected).hexdigest()!=report['body_sha256']:
            raise ValueError('local body mismatch')
        req=urllib.request.Request(url,headers={'Accept-Encoding':'identity','User-Agent':'Pepouz-distribution-check/1'})
        with opener.open(req,timeout=20) as response:
            if response.status!=200 or response.geturl()!=url or response.headers.get('Content-Encoding','identity').lower()!='identity':
                raise ValueError('unexpected HTTP response')
            actual=response.read(len(expected)+1)
        if actual!=expected:
            raise ValueError('remote bytes differ')
        results[field]={'bytes':len(actual),'sha256':hashlib.sha256(actual).hexdigest()}
    return results

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('directory',type=Path)
    a=p.parse_args()
    try:
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
        print(json.dumps({'https_byte_match':check(a.directory,opener),'operational_approval':False},sort_keys=True))
    except (OSError,ValueError,KeyError,TypeError):
        p.exit(1,'HTTPS distribution check failed; do not activate.\n')

if __name__=='__main__':
    main()
