import importlib.util
import pathlib
import unittest
import io
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('probe',pathlib.Path(__file__).with_name('probe-security-host.py'))
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)

class Response:
    def __init__(self,status,headers,data): self.status=status;self.headers=headers;self.data=io.BytesIO(data)
    def getheaders(self): return self.headers
    def read1(self,n): return self.data.read(n)

class Connection:
    def __init__(self,r): self.r=r;self.closed=False
    def request(self,*a,**kw): self.requested=(a,kw)
    def getresponse(self): return self.r
    def close(self): self.closed=True

class ProbeTest(unittest.TestCase):
    def check(self,status=200,headers=None,data=b'abc',limit=3,short=False,nosniff=False):
        c=Connection(Response(status,headers if headers is not None else [('Cache-Control','no-store')],data))
        try: return p.fetch('https://example.test/feed',limit,lambda *a,**kw:c,allow_short_cache=short,require_nosniff=nosniff)
        finally: self.assertTrue(c.closed)
    def test_valid(self): self.assertEqual(self.check(),b'abc')
    def test_zero_age(self): self.assertEqual(self.check(headers=[('Cache-Control','no-store'),('Age','00'),('Content-Length','3')]),b'abc')
    def test_required_nosniff(self):
        headers=[('Cache-Control','no-store'),('X-Content-Type-Options','nosniff')]
        self.assertEqual(self.check(headers=headers,nosniff=True),b'abc')
        for bad in (headers[:1],headers[:1]+[('X-Content-Type-Options','wrong')],
                    headers+[('x-content-type-options','nosniff')]):
            with self.assertRaises(ValueError): self.check(headers=bad,nosniff=True)
    def test_redirect(self):
        with self.assertRaises(ValueError): self.check(status=302)
    def test_stale(self):
        with self.assertRaises(ValueError): self.check(headers=[('Cache-Control','no-store'),('Age','1')])
    def test_duplicate(self):
        with self.assertRaises(ValueError): self.check(headers=[('Cache-Control','no-store'),('Age','0'),('Age','1')])
    def test_encoding(self):
        with self.assertRaises(ValueError): self.check(headers=[('Cache-Control','no-store'),('Content-Encoding','gzip')])
    def test_cache(self):
        with self.assertRaises(ValueError): self.check(headers=[])
    def test_short_cache_explicit_only(self):
        headers=[('Cache-Control','max-age=300'),('Age','0')]
        self.assertEqual(self.check(headers=headers,short=True),b'abc')
        with self.assertRaises(ValueError): self.check(headers=headers)
    def test_short_cache_stale_rejected(self):
        with self.assertRaises(ValueError):
            self.check(headers=[('Cache-Control','max-age=300'),('Age','1')],short=True)
    def test_short_cache_unsafe_directives(self):
        for policy in ('max-age=301','max-age=0, stale-if-error=3600','max-age=300, s-maxage=500','max-age=300, max-age=1','max-age=300, public, private','max-age=-1'):
            with self.subTest(policy=policy),self.assertRaises(ValueError):
                self.check(headers=[('Cache-Control',policy)],short=True)
    def test_oversize(self):
        with self.assertRaises(ValueError): self.check(data=b'abcd')
    def test_truncated(self):
        with self.assertRaises(ValueError): self.check(headers=[('Cache-Control','no-store'),('Content-Length','3')],data=b'ab')
    def test_endpoints(self):
        for url in ('http://example.test/x','https://user@example.test/x','https://example.test:444/x','https://example.test/x?q','https://example.test/x#','https://example.test/a/../b','https://example.test','https://example.test/a%2Fb','https://example.test/a//b','https://example.test/a/','https://example.test/a;v=1','https://example.test/a\\b','https://example.test/a/./b','https://example.test./a','https://example..test/a','https://-example.test/a'):
            with self.subTest(url=url),self.assertRaises(ValueError): p.endpoint(url)
    def test_pair(self):
        with patch.object(p.verifier,'verify',return_value=(2,3,4)) as v:
            calls=[]
            def fetch(url,limit): calls.append(limit);return b'test'
            self.assertEqual(p.qualify('https://example.test/m','https://example.test/f','pub','source',1,'hash',fetch),(2,3,4))
            self.assertEqual(calls,[2048,4194304]);self.assertEqual(v.call_count,1)
    def test_families_are_locally_selected(self):
        for family in ('security','advertising'):
            with self.subTest(family=family),patch.object(p.verifier,'verify',return_value=(2,3,4)) as v:
                self.assertEqual(p.qualify('https://example.test/m','https://example.test/f','pub','source',1,'hash',lambda *args:b'test',family=family),(2,3,4))
                self.assertEqual(v.call_args.args[-1],family)
        with self.assertRaises(ValueError):
            p.qualify('https://example.test/m','https://example.test/f','pub','source',1,'hash',lambda *args:self.fail('unexpected network'),family='unknown')
    def test_same_endpoint(self):
        with self.assertRaises(ValueError): p.qualify('https://example.test/m','https://example.test/m','pub','source',1,'hash')

if __name__=='__main__': unittest.main()
