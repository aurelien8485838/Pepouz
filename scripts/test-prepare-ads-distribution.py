import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

SCRIPT = Path(__file__).with_name('prepare-ads-distribution.py')

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

class PrepareAdsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        cls.psl = cls.root/'psl'
        cls.psl.write_text('// ===BEGIN ICANN DOMAINS===\ncom\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.net\n// ===END PRIVATE DOMAINS===\n')
        cls.feed = cls.root/'feed'
        cls.feed.write_bytes(b'pepouz:ads:scope:v1\ne:ads.example.com\n')
        for n in ('official','other'):
            subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(cls.root/(n+'.private'))],check=True,capture_output=True)
            subprocess.run(['openssl','pkey','-in',str(cls.root/(n+'.private')),'-pubout','-out',str(cls.root/(n+'.pem'))],check=True,capture_output=True)
    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()
    def invoke(self,name,**changes):
        args={'feed':self.feed,'private-key':self.root/'official.private','public-key':self.root/'official.pem',
              'psl':self.psl,'output':self.root/name,'source':'synthetic','body-sha256':sha(self.feed),
              'public-key-sha256':sha(self.root/'official.pem'),'psl-sha256':sha(self.psl),
              'sequence':2,'floor':1,'expires-ms':time.time_ns()//1000000+86400000}
        args.update(changes)
        result=subprocess.run([sys.executable,str(SCRIPT)]+[v for k,x in args.items() for v in ('--'+k,str(x))],capture_output=True,timeout=90)
        return result,args['output']
    def test_complete_package(self):
        r,p=self.invoke('valid')
        self.assertEqual(r.returncode,0,r.stderr.decode())
        self.assertEqual({x.name for x in p.iterdir()},{'signed-advertising-domains.txt','signed-advertising-manifest.txt','signed-advertising-public.der','verification.json'})
        report=json.loads((p/'verification.json').read_text())
        self.assertFalse(report['operational_approval'])
        self.assertEqual(report['families']['advertising']['der_sha256'],sha(p/'signed-advertising-public.der'))
        self.assertEqual(sha(p/'signed-advertising-domains.txt'),sha(self.feed))
        self.assertEqual(report['families']['advertising']['sequence'],2)
        original={x.name:sha(x) for x in p.iterdir()}
        r,_=self.invoke('valid')
        self.assertNotEqual(r.returncode,0)
        self.assertEqual(original,{x.name:sha(x) for x in p.iterdir()})
    def test_android_profile_candidate(self):
        r,p=self.invoke('profile',**{'body-url':'https://feeds.example.org/ads.txt','manifest-url':'https://feeds.example.org/ads.manifest'})
        self.assertEqual(r.returncode,0,r.stderr.decode())
        profile=json.loads((p/'android-profile-candidate.json').read_text())
        self.assertFalse(profile['operational_approval'])
        self.assertIsNone(profile['security'])
        self.assertEqual(profile['advertising']['publicKeySha256'],sha(p/'signed-advertising-public.der'))
        self.assertEqual(profile['advertising']['body'],'https://feeds.example.org/ads.txt')
    def test_invalid_routes(self):
        good='https://feeds.example.org/ads.manifest'
        for i,bad in enumerate(('http://feeds.example.org/ads.txt','https://user@feeds.example.org/ads.txt',
                 'https://feeds.example.org:443/ads.txt','https://feeds.example.org/../ads.txt',
                 'https://feeds.example.org/ads.txt?x=1','https://127.0.0.1/ads.txt',
                 ' https://feeds.example.org/ads.txt','https://feeds.example.org/ads\t.txt',
                 'https://feeds.example.org/ads\n.txt','https://feeds.example.org/ads\r.txt',
                 '\x01https://feeds.example.org/ads.txt',good)):
            with self.subTest(route=bad):
                r,p=self.invoke('route-'+str(i),**{'body-url':bad,'manifest-url':good})
                self.assertNotEqual(r.returncode,0)
                self.assertFalse(p.exists())
        r,p=self.invoke('partial-route',**{'body-url':good})
        self.assertNotEqual(r.returncode,0)
        self.assertFalse(p.exists())
    def test_rejections_leave_no_package(self):
        for name, changes in [
            ('wrong-key',{'private-key':self.root/'other.private'}),
            ('wrong-pin',{'public-key-sha256':'0'*64}),
            ('wrong-body',{'body-sha256':'0'*64}),
            ('wrong-psl',{'psl-sha256':'0'*64}),
            ('rollback',{'sequence':1}),
            ('expired',{'expires-ms':1}),
        ]:
            with self.subTest(name=name):
                r,p=self.invoke(name,**changes)
                self.assertNotEqual(r.returncode,0)
                self.assertFalse(p.exists())

if __name__=='__main__':
    unittest.main()
