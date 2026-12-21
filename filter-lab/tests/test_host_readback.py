import io
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import host_readback as m
import renewal_cycle as host
import trust_policy as trust

class HostReadbackTest(unittest.TestCase):
    def setUp(self):
        self.files={n:(host.HEADERS if n=='_headers' else (n+'\n').encode()) for n in host.ADS_ONLY}
        self.pins={n:trust.digest(b) for n,b in self.files.items()}

    def test_known_paths_match_and_absent_security_must_stay_absent(self):
        result=m.observe(self.pins,fetcher=lambda n,k:self.files.get(n))
        self.assertTrue(result['known_endpoints_verified'])
        self.assertFalse(result['headers_file_publicly_verified'])
        def unexpected(n,k):
            return b'extra' if n.startswith('signed-security-') else self.files.get(n)
        with self.assertRaisesRegex(ValueError,'unexpected hosted'):m.observe(self.pins,fetcher=unexpected)
        with self.assertRaises(ValueError):m.observe(self.pins)

    def test_second_manifest_read_must_match(self):
        calls={}
        def changing(n,k):
            calls[n]=calls.get(n,0)+1
            if calls[n]>1 and n.startswith('signed-advertising-'):return b'changed'
            return self.files.get(n)
        with self.assertRaises(ValueError):m.observe(self.pins,fetcher=changing)

    def test_absence_rechecked_for_every_security_file(self):
        for target in ('signed-security-domains.txt','signed-security-ATTRIBUTION.txt'):
            calls={}
            def changing(n,k):
                calls[n]=calls.get(n,0)+1
                return b'appeared' if n==target and calls[n]>1 else self.files.get(n)
            with self.subTest(target=target),self.assertRaisesRegex(ValueError,'unexpected hosted'):
                m.observe(self.pins,fetcher=changing)

    def test_transport_bound_headers_no_redirect(self):
        body=b'fixture\n'
        headers=[('Cache-Control','no-store'),('X-Content-Type-Options','nosniff'),
                 ('Content-Length',str(len(body))),('Age','0')]
        name='signed-advertising-manifest.txt'
        class Response:
            def __init__(self,status,hs):self.status=status;self.hs=hs;self.source=io.BytesIO(body)
            def getheaders(self):return self.hs
            def read1(self,n):return self.source.read(n)
        def connection(status,hs):
            class Fake:
                def __init__(self,hostname,port,**kw):
                    if (hostname,port)!=(m.HOST,443):raise AssertionError('unexpected host')
                def request(self,method,path,headers):
                    if (method,path)!=('GET','/'+name):raise AssertionError('unexpected operation')
                def getresponse(self):return Response(status,hs)
                def close(self):pass
            return Fake
        self.assertEqual(m.fetch(name,host.LIMITS[name],connection(200,headers)),body)
        self.assertIsNone(m.fetch(name,host.LIMITS[name],connection(404,headers)))
        for name in ('ATTRIBUTION.txt','PEPOUZE-CHANGES.txt'):
            self.assertEqual(m.fetch(name,65536,connection(200,headers)),body)
            with self.assertRaises(ValueError):m.fetch(name,65537,connection(200,headers))
        with self.assertRaises(ValueError):m.fetch('private.pem',65536,connection(200,headers))
        name='signed-advertising-manifest.txt'

        for status,hs in [(404,[]),(404,[x for x in headers if x[0]!='Age']+[('Age','60')]),(404,[('Cache-Control','max-age=600'),('X-Content-Type-Options','nosniff')]),(302,headers),(200,headers+[('Age','0')]),(200,[x for x in headers if x[0]!='X-Content-Type-Options']),
                          (200,headers+[('Content-Encoding','gzip')]),(200,[('Cache-Control','max-age=60')])]:
            with self.subTest(status=status,hs=hs),self.assertRaises(ValueError):
                m.fetch(name,host.LIMITS[name],connection(status,hs))
