import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location('httpscheck',Path(__file__).with_name('check-ads-https.py'))
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

def sha(b): return hashlib.sha256(b).hexdigest()

class Response(io.BytesIO):
    def __init__(self,url,data,status=200,encoding='identity'):
        super().__init__(data)
        self.url=url
        self.status=status
        self.headers={'Content-Encoding':encoding}
    def geturl(self): return self.url

class HTTPSCheckTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.p=Path(self.tmp.name)
        self.body=b'pepouz:ads:scope:v1\ne:ads.example.com\n'
        self.manifest=b'synthetic transport control\n'
        self.der=b'synthetic DER transport control'
        self.urls={'body':'https://feeds.example.org/ads.txt','manifest':'https://feeds.example.org/ads.manifest'}
        self.profile={'operational_approval':False,'security':None,'advertising':dict(self.urls,source='synthetic',publicKeySha256=sha(self.der))}
        self.report={'families':{'advertising':{'der_sha256':sha(self.der),'body_sha256':sha(self.body)}}}
        for name,data in [('domains.txt',self.body),('manifest.txt',self.manifest),('public.der',self.der)]:
            (self.p/('signed-advertising-'+name)).write_bytes(data)
        self.save()
        self.requests=[]
        self.remote={self.urls['body']:self.body,self.urls['manifest']:self.manifest}
        self.change={}
    def save(self):
        (self.p/'android-profile-candidate.json').write_text(json.dumps(self.profile))
        (self.p/'verification.json').write_text(json.dumps(self.report))
    def open(self,req,timeout):
        self.requests.append(req.full_url)
        self.assertEqual(req.get_header('Accept-encoding'),'identity')
        self.assertEqual(timeout,20)
        options=self.change.get(req.full_url,{})
        return Response(options.get('url',req.full_url),self.remote[req.full_url],options.get('status',200),options.get('encoding','identity'))
    def test_exact_bytes(self):
        result=m.check(self.p,self)
        self.assertEqual(result['body']['sha256'],sha(self.body))
        self.assertEqual(result['manifest']['sha256'],sha(self.manifest))
        self.assertEqual(self.requests,list(self.urls.values()))
    def test_remote_mismatch(self):
        for data in (b'',self.body+b'x',b'x'+self.body[1:]):
            with self.subTest(data=data),self.assertRaises(ValueError):
                self.remote[self.urls['body']]=data
                m.check(self.p,self)
    def test_http_policy(self):
        for options in ({'url':'https://other.example.org/ads.txt'},{'status':206},{'encoding':'gzip'}):
            with self.subTest(options=options),self.assertRaises(ValueError):
                self.change[self.urls['body']]=options
                m.check(self.p,self)
    def test_pin_mismatch(self):
        self.profile['advertising']['publicKeySha256']='0'*64
        self.save()
        with self.assertRaises(ValueError): m.check(self.p,self)
        self.assertEqual(self.requests,[])
    def test_local_body_mismatch(self):
        (self.p/'signed-advertising-domains.txt').write_bytes(b'tampered')
        with self.assertRaises(ValueError): m.check(self.p,self)
        self.assertEqual(self.requests,[])
    def test_redirect_handler(self):
        with self.assertRaises(ValueError):
            m.NoRedirect().redirect_request(None,None,302,'Found',{},'https://other.example.org/')
    def test_identical_routes(self):
        self.profile['advertising']['manifest']=self.urls['body']
        self.save()
        with self.assertRaises(ValueError): m.check(self.p,self)

if __name__=='__main__': unittest.main()
