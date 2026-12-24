import importlib.util
import pathlib
import tempfile
import unittest
import json
import hashlib
import urllib.error
import io
from email.message import Message
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('review',pathlib.Path(__file__).with_name('review-maven-origins.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Review(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.p=pathlib.Path(self.tmp.name)
        self.digest='a'*64
        self.row=('com/example/a/1/a-1.jar',self.digest)
    def metadata(self, group='com.example', name='a', version='1', artifact='a-1.jar'):
        p=self.p/'candidate.xml';p.write_text(f'<verification-metadata xmlns="https://schema.gradle.org/dependency-verification"><configuration><verify-metadata>true</verify-metadata><verify-signatures>false</verify-signatures></configuration><components><component group="{group}" name="{name}" version="{version}"><artifact name="{artifact}"><sha256 value="{self.digest}"/></artifact></component></components></verification-metadata>');return p
    def test_candidate(self):
        p=self.metadata();self.assertEqual(m.candidate(p),(hashlib.sha256(p.read_bytes()).hexdigest(),[self.row]))
    def test_unsafe(self):
        for kw in [{'group':'com..example'},{'name':'..'},{'version':'%2f'},{'artifact':'../x'},{'artifact':'x?y'}]:
            with self.subTest(kw=kw),self.assertRaises(ValueError):m.candidate(self.metadata(**kw))
    def test_match(self):
        self.assertEqual(m.review(self.row,lambda u:(self.digest,10))['status'],'match')
    def test_mismatch_no_fallback(self):
        calls=[]
        def fetch(u): calls.append(u);return 'b'*64,10
        self.assertEqual(m.review(self.row,fetch)['status'],'mismatch');self.assertEqual(len(calls),1)
    def test_missing_fallback(self):
        calls=[]
        def fetch(u):
            calls.append(u)
            if len(calls)==1:raise urllib.error.HTTPError(u,404,'missing',{},None)
            return self.digest,10
        self.assertEqual(m.review(self.row,fetch)['status'],'match');self.assertEqual(len(calls),2)
    def test_redirect_incomplete(self):
        def fetch(u):raise urllib.error.HTTPError(u,302,'redirect',{},None)
        self.assertEqual(m.review(self.row,fetch)['status'],'incomplete')
    def test_network_failure(self):
        def fetch(u):raise OSError('network')
        self.assertEqual(m.review(self.row,fetch)['status'],'incomplete')
    def test_rate_limit_stops_origin_without_fallback(self):
        calls=[]
        def fetch(url):
            calls.append(url)
            if url.startswith(m.REPOSITORIES[0]):
                raise urllib.error.HTTPError(url,429,'rate limited',{},None)
            return self.digest,10
        polite=m.PoliteFetcher(fetch,lambda _:None)
        self.assertEqual(m.review(self.row,polite)['status'],'incomplete')
        self.assertEqual(m.review(self.row,polite)['status'],'incomplete')
        self.assertEqual(len(calls),1)
        self.assertEqual(polite(m.REPOSITORIES[1]+self.row[0]),(self.digest,10))
        self.assertEqual(len(calls),2)
    def test_report_and_exclusive_output(self):
        p=self.metadata();out=self.p/'report.json';self.assertEqual(m.run(p,out,1,lambda u:(self.digest,10)),0)
        data=json.loads(out.read_text());self.assertEqual(data['approval'],'UNREVIEWED');self.assertEqual(data['metadata_sha256'],hashlib.sha256(p.read_bytes()).hexdigest())
        with self.assertRaises(FileExistsError):m.run(p,out,1,lambda u:(self.digest,10))
    def test_stream_hash_and_bounds(self):
        url=m.REPOSITORIES[0]+self.row[0]
        class Response(io.BytesIO):
            status=200
            def geturl(self):return url
        def response(data,length=None,encoding=None):
            r=Response(data);r.headers=Message()
            if length is not None:r.headers['Content-Length']=str(length)
            if encoding:r.headers['Content-Encoding']=encoding
            return r
        for data,length,encoding,valid in [(b'abc',3,None,True),(b'abc',4,None,False),(b'abc',3,'gzip',False),(b'',0,None,False),(b'abcde',None,None,False),(b'x',5,None,False)]:
            with self.subTest(data=data,length=length,encoding=encoding),patch.object(m,'MAX_BYTES',4),patch.object(m.urllib.request,'build_opener') as opener:
                opener.return_value.open.return_value=response(data,length,encoding)
                if valid:self.assertEqual(m.digest_url(url),(hashlib.sha256(data).hexdigest(),len(data)))
                else:
                    with self.assertRaises(ValueError):m.digest_url(url)
    def test_nonzero_report_status(self):
        p=self.metadata()
        for expected,fetch in [(1,lambda u:('b'*64,10)),(2,lambda u:(_ for _ in ()).throw(OSError('network')))]:
            self.assertEqual(m.run(p,self.p/str(expected),1,fetch),expected)
if __name__=='__main__':unittest.main(verbosity=2)
