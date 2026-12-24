#!/usr/bin/env python3
"""Measure a real public GitHub raw HTTPS route; report cache compatibility, not admission."""
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import urllib.request

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise ValueError('redirect rejected')

def main():
    root=Path(__file__).resolve().parent.parent
    path='tests/fixtures/j3-https-control.txt'
    expected=(root/path).read_bytes()
    commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip()
    if not re.fullmatch('[0-9a-f]{40}',commit):
        raise ValueError('invalid revision')
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    repository=os.environ.get('GITHUB_REPOSITORY','')
    if not re.fullmatch('aurelien8485838/Pepouz[A-Za-z-]*',repository):raise ValueError('unexpected repository')
    results=[]
    # Immutable commit and mutable branch: the latter is essential for future renewal.
    for ref in (commit,'codex/jalon-2-recette'):
        url='https://raw.githubusercontent.com/'+repository+'/'+ref+'/'+path
        for attempt in range(2):
            req=urllib.request.Request(url,headers={'Accept-Encoding':'identity','Cache-Control':'no-cache, no-store','User-Agent':'Pepouz-J3-recipe/1'})
            with opener.open(req,timeout=20) as r:
                if r.status!=200 or r.geturl()!=url or r.headers.get('Content-Encoding','identity').lower()!='identity':
                    raise ValueError('unexpected HTTPS response')
                data=r.read(len(expected)+1)
                if data!=expected: raise ValueError('remote content mismatch')
                age=r.headers.get('Age')
                results.append({'ref':ref,'attempt':attempt+1,'sha256':hashlib.sha256(data).hexdigest(),'bytes':len(data),'age':age,'android_current_age_policy_compatible':age is None or re.fullmatch('0+',age) is not None,'cache_control':r.headers.get('Cache-Control')})
    print(json.dumps({'transport_probe':'passed','operational_approval':False,'observations':results},sort_keys=True))

if __name__=='__main__': main()
