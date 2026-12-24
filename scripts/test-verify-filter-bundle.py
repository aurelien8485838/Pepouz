import hashlib
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

spec=importlib.util.spec_from_file_location('bundle',Path(__file__).with_name('verify-filter-bundle.py'))
b=importlib.util.module_from_spec(spec); spec.loader.exec_module(b)

def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()

class BundleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(); cls.p=Path(cls.tmp.name)
        cls.psl=cls.p/'psl'; cls.psl.write_text('// ===BEGIN ICANN DOMAINS===\ncom\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.net\n// ===END PRIVATE DOMAINS===\n')
        for name in ('security','advertising'):
            key=cls.p/(name+'.private'); pub=cls.p/(name+'.pem')
            subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(key)],check=True,stderr=subprocess.DEVNULL)
            subprocess.run(['openssl','pkey','-in',str(key),'-pubout','-out',str(pub)],check=True)
    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()
    def pair(self,family,keyname=None,body=b'bad.example.com\n'):
        keyname=keyname or family; key=self.p/(keyname+'.private'); pub=self.p/(keyname+'.pem')
        feed=self.p/(family+'.body'); feed.write_bytes(body)
        manifest=self.p/(family+'.manifest')
        canonical=f'pepouze.{family}-feed.v1\nsynthetic\n2\n200\n{len(body)}\n{sha(feed)}\n'.encode()
        sig=subprocess.run(['openssl','dgst','-sha256','-sign',str(key)],input=canonical,capture_output=True,check=True).stdout
        manifest.write_bytes(canonical+sig.hex().encode()+b'\n')
        return (manifest,feed,pub,'synthetic',1,sha(pub),sha(feed))
    def check(self,s,a): return b.verify_bundle(s,a,self.psl,sha(self.psl),100)
    def test_prepare_android_seed(self):
        import json
        spec=importlib.util.spec_from_file_location('prepare',Path(__file__).with_name('prepare-ads-android.py'))
        module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        a=self.pair('advertising')
        with tempfile.TemporaryDirectory() as d:
            output=Path(d)/'seed'
            result=module.prepare(a,self.psl,sha(self.psl),100,output)
            self.assertEqual(set(x.name for x in output.iterdir()),{
                'signed-advertising-public.der','signed-advertising-manifest.txt',
                'signed-advertising-domains.txt','review.json'})
            self.assertEqual(sha(output/'signed-advertising-public.der'),result['der_sha256'])
            self.assertEqual((output/'signed-advertising-domains.txt').read_bytes(),a[1].read_bytes())
            self.assertFalse(json.loads((output/'review.json').read_text())['operational_approval'])
            with self.assertRaises(ValueError): module.prepare(a,self.psl,sha(self.psl),100,output)
            rejected=Path(d)/'rejected'
            with self.assertRaises(ValueError): module.prepare(a,self.psl,sha(self.psl),200,rejected)
            self.assertFalse(rejected.exists())
    def test_ads_only(self):
        a=self.pair('advertising')
        result=b.verify_ads_only(a,self.psl,sha(self.psl),100)
        self.assertEqual(set(result),{'advertising'})
        self.assertEqual(result['advertising']['sequence'],2)
        self.assertEqual(result['advertising']['der_sha256'],b.key_identity(a[2],a[5])[1])
    def test_ads_only_rejects_invalid(self):
        for kind in ('wrong-pin','wrong-review','expired','rollback','wrong-family','overbroad','wrong-psl','tampered'):
            with self.subTest(kind=kind), self.assertRaises((ValueError,subprocess.CalledProcessError)):
                a=self.pair('security' if kind=='wrong-family' else 'advertising',
                            body=b'google.com\n' if kind=='overbroad' else b'bad.example.com\n')
                now=200 if kind=='expired' else 100
                if kind=='wrong-pin': a=(*a[:5],'0'*64,a[6])
                if kind=='wrong-review': a=(*a[:6],'0'*64)
                if kind=='rollback': a=(*a[:4],2,*a[5:])
                if kind=='tampered': a[1].write_bytes(b'changed.example.com\n')
                b.verify_ads_only(a,self.psl,'0'*64 if kind=='wrong-psl' else sha(self.psl),now)
    def test_ads_only_does_not_allow_standalone_security(self):
        with self.assertRaises(ValueError):
            b.verify_family('security',self.pair('security'),None,None,self.psl,sha(self.psl),100)
    def test_valid(self):
        result=self.check(self.pair('security'),self.pair('advertising'))
        self.assertNotEqual(result['security']['der_sha256'],result['advertising']['der_sha256'])
        self.assertEqual(result['security']['domains'],1)
    def test_shared_key(self):
        with self.assertRaisesRegex(ValueError,'modulus'): self.check(self.pair('security'),self.pair('advertising','security'))
    def test_review_mismatch(self):
        a=self.pair('advertising')
        with self.assertRaisesRegex(ValueError,'review'): self.check(self.pair('security'),a[:-1]+('0'*64,))
    def test_protected_suffix(self):
        with self.assertRaisesRegex(ValueError,'overbroad'): self.check(self.pair('security',body=b'google.com\n'),self.pair('advertising'))
    def test_family_swap(self):
        s,a=self.pair('security'),self.pair('advertising')
        with self.assertRaisesRegex(ValueError,'envelope'): self.check(a,s)
    def test_expired(self):
        with self.assertRaises(ValueError): b.verify_bundle(self.pair('security'),self.pair('advertising'),self.psl,sha(self.psl),200)
    def test_signed_over_limit(self):
        # Construct valid RSA signatures outside the signing tool; verifier must still reject.
        for family, cap in [('security',150000),('advertising',100000)]:
            body=b''.join(f'd{i}.test\n'.encode() for i in range(cap+1))
            with self.subTest(family=family), self.assertRaisesRegex(ValueError,'domain limit'):
                self.check(self.pair('security',body=body if family=='security' else b'bad.example.com\n'),
                           self.pair('advertising',body=body if family=='advertising' else b'bad.example.com\n'))
    def test_invalid_psl_digest(self):
        with self.assertRaises(ValueError): b.verify_bundle(self.pair('security'),self.pair('advertising'),self.psl,'0'*64,100)

if __name__=='__main__': unittest.main()
