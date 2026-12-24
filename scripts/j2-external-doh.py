#!/usr/bin/env python3
"""Independent J2 network evidence collector; no changes to DNS or app settings."""
import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import pathlib
import time
import urllib.parse
import urllib.request
import unittest
from unittest.mock import patch

ENDPOINTS = {'security': 'https://security.cloudflare-dns.com/dns-query',
             'reference': 'https://cloudflare-dns.com/dns-query'}
CASES = ('malware.testcategory.com', 'example.com', 'www.iana.org')
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def classify(obj, name):
    if type(obj.get('Status')) is not int or obj['Status'] != 0 or obj.get('TC') is not False:
        return 'inconclusive'
    questions = obj.get('Question')
    if not isinstance(questions, list) or len(questions) != 1 or questions[0].get('name','').rstrip('.').lower() != name or questions[0].get('type') != 1:
        return 'inconclusive'
    # Accept only a bounded, unambiguous CNAME chain from the exact question.
    answers = obj.get('Answer', [])
    if not isinstance(answers, list) or len(answers) > 128:
        return 'inconclusive'
    aliases = {}
    addresses = {}
    for ans in answers:
        owner = ans.get('name', '').rstrip('.').lower()
        if not owner:
            return 'inconclusive'
        if ans.get('type') == 5:
            target = ans['data'].rstrip('.').lower()
            if not target or (owner in aliases and aliases[owner] != target):
                return 'inconclusive'
            aliases[owner] = target
        elif ans.get('type') == 1:
            addresses.setdefault(owner, []).append(ipaddress.IPv4Address(ans['data']))
    current = name
    seen = set()
    while current in aliases:
        if current in seen or current in addresses or len(seen) >= 16:
            return 'inconclusive'
        seen.add(current)
        current = aliases[current]
    if set(aliases) != seen or set(addresses) != {current}:
        return 'inconclusive'
    values = addresses[current]
    if not values:
        return 'inconclusive'
    if all(int(v) == 0 for v in values):
        return 'blocked'
    if all(v.is_global for v in values):
        return 'resolved'
    return 'inconclusive'

def query(profile, name):
    url = ENDPOINTS[profile] + '?' + urllib.parse.urlencode({'name':name,'type':'A'})
    request = urllib.request.Request(url, headers={'Accept':'application/dns-json','User-Agent':'Pepouz-J2-probe/1.0'})
    start = time.monotonic()
    row = {'profile':profile,'domain':name,'qtype':'A'}
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open(request,timeout=8) as resp:
            if resp.status != 200 or resp.headers.get_content_type() != 'application/dns-json':
                raise ValueError('unexpected HTTP status or content type')
            raw = resp.read(65537)
        if len(raw)>65536: raise ValueError('oversized response')
        obj=json.loads(raw)
        row.update(sha256=hashlib.sha256(raw).hexdigest(),response_utf8=raw.decode('utf-8'),result=classify(obj,name))
    except (OSError,ValueError,TypeError,KeyError,AttributeError) as exc:
        row.update(result='error',error=type(exc).__name__, detail=str(exc)[:300])
    row['elapsed_ms']=round((time.monotonic()-start)*1000)
    return row

def verdict(rows):
    expected={(p,n): ('blocked' if p=='security' and n==CASES[0] else 'resolved') for p in ENDPOINTS for n in CASES}
    actual={(r['profile'],r['domain']):r['result'] for r in rows}
    return len(rows)==len(expected) and actual==expected

class Tests(unittest.TestCase):
    def obj(self,ip='0.0.0.0',**kwargs):
        return dict(Status=0,TC=False,Question=[{'name':CASES[0]+'.','type':1}],Answer=[{'name':CASES[0]+'.','type':1,'data':ip}]) | kwargs
    def test_block(self): self.assertEqual(classify(self.obj(),CASES[0]),'blocked')
    def test_resolve(self): self.assertEqual(classify(self.obj('1.1.1.1'),CASES[0]),'resolved')
    def test_nxdomain(self): self.assertEqual(classify(self.obj(Status=3),CASES[0]),'inconclusive')
    def test_truncated(self): self.assertEqual(classify(self.obj(TC=True),CASES[0]),'inconclusive')
    def test_wrong_question(self): self.assertEqual(classify(self.obj(Question=[]),CASES[0]),'inconclusive')
    def test_no_answer(self): self.assertEqual(classify(self.obj(Answer=[]),CASES[0]),'inconclusive')
    def test_private(self): self.assertEqual(classify(self.obj('192.168.1.1'),CASES[0]),'inconclusive')
    def test_wrong_owner(self): self.assertEqual(classify(self.obj(Answer=[{'type':1,'name':'other.example','data':'0.0.0.0'}]),CASES[0]),'inconclusive')
    def alias_obj(self, records):
        return self.obj(Answer=records)
    def test_valid_alias(self):
        n=CASES[0]
        self.assertEqual(classify(self.alias_obj([{'name':'alias.example','type':1,'data':'1.1.1.1'},{'name':n,'type':5,'data':'alias.example.'}]),n),'resolved')
    def test_alias_cycle(self):
        n=CASES[0]
        self.assertEqual(classify(self.alias_obj([{'name':n,'type':5,'data':'alias.example'},{'name':'alias.example','type':5,'data':n}]),n),'inconclusive')
    def test_alias_unrelated_address(self):
        n=CASES[0]
        self.assertEqual(classify(self.alias_obj([{'name':n,'type':5,'data':'alias.example'},{'name':'other.example','type':1,'data':'0.0.0.0'}]),n),'inconclusive')
    def test_alias_conflict(self):
        n=CASES[0]
        self.assertEqual(classify(self.alias_obj([{'name':n,'type':5,'data':'alias.example'},{'name':n,'type':5,'data':'other.example'},{'name':'alias.example','type':1,'data':'1.1.1.1'}]),n),'inconclusive')
    def test_alias_mixed_owner(self):
        n=CASES[0]
        self.assertEqual(classify(self.alias_obj([{'name':n,'type':5,'data':'alias.example'},{'name':n,'type':1,'data':'0.0.0.0'},{'name':'alias.example','type':1,'data':'1.1.1.1'}]),n),'inconclusive')
    def test_verdict(self):
        rows=[dict(profile=p,domain=n,result='blocked' if p=='security' and n==CASES[0] else 'resolved') for p in ENDPOINTS for n in CASES]
        self.assertTrue(verdict(rows)); self.assertFalse(verdict(rows[:-1])); rows[0]['result']='error'; self.assertFalse(verdict(rows))
    def test_network_failure(self):
        with patch('urllib.request.build_opener',side_effect=OSError): self.assertEqual(query('security',CASES[0])['result'],'error')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--self-test',action='store_true'); p.add_argument('--authorize-network',action='store_true'); p.add_argument('--output',type=pathlib.Path)
    a=p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if not a.authorize_network or not a.output: p.error('explicit network consent and new output path required')
    with a.output.open('x',encoding='utf-8') as f:
        started=dt.datetime.now(dt.timezone.utc).isoformat()
        rows=[query(profile,name) for profile in ENDPOINTS for name in CASES]
        ok=verdict(rows)
        json.dump({'schema':'pepouz.j2.external-doh-smoke.v1','started_utc':started,'endpoints':ENDPOINTS,'results':rows,'smoke_pass':ok,'limitations':'Host-only IPv4 JSON DoH smoke test, not Android TUN, wire DoH, IPv6 or efficacy qualification.'},f,indent=2)
        f.write('\n')
    for row in rows:
        print(json.dumps(row, ensure_ascii=True, sort_keys=True))
    for row in rows:
        print(json.dumps(row, ensure_ascii=True, sort_keys=True))
    print('PASS' if ok else 'NOT QUALIFIED',a.output)
    return 0 if ok else 1
if __name__=='__main__': raise SystemExit(main())
