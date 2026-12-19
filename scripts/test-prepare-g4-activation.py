import importlib.util
import pathlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("activation",pathlib.Path(__file__).with_name("prepare-g4-activation.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class ActivationTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=pathlib.Path(tmp.name)
        self.key=self.root/"test-private"; self.pub=self.root/"test-public"
        subprocess.run(["openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",str(self.key)],check=True,capture_output=True,timeout=60)
        subprocess.run(["openssl","pkey","-in",str(self.key),"-pubout","-out",str(self.pub)],check=True,capture_output=True,timeout=15)
        self.psl=self.root/"psl"
        self.psl.write_bytes(b"// ===BEGIN ICANN DOMAINS===\ncom\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.com\n// ===END PRIVATE DOMAINS===\n")
        self.body=b"ads.example.test\n"; self.attr=b"test attribution\n"
        self.now=m.host.G3_EXPIRY-m.DAY
        self.old=self.wire(3,m.host.G3_EXPIRY);self.new=self.wire(4,m.host.G3_EXPIRY+10*m.DAY)
        notice=m.exporter.transformation_notice("adaway",3,m.digest(self.body))
        self.files={m.MANIFEST:self.old,m.BODY:self.body,m.ATTR:self.attr,m.NOTICE:notice}
        for target,values in ((m.host,dict(KEY=m.digest(self.pub.read_bytes()),BODY=m.digest(self.body),
                 MANIFESTS={3:m.digest(self.old)},G3_NOTICES={m.ATTR:m.digest(self.attr),m.NOTICE:m.digest(notice)})),
                (m.ref,dict(PSL=m.digest(self.psl.read_bytes()))),(m,dict(EXPECTED_DOMAINS=1))):
            p=patch.multiple(target,**values);p.start();self.addCleanup(p.stop)
    def wire(self,seq,expiry):
        canonical=f"pepouze.advertising-feed.v1\nadaway\n{seq}\n{expiry}\n{len(self.body)}\n{m.digest(self.body)}\n".encode()
        sig=subprocess.run(["openssl","dgst","-sha256","-sign",str(self.key)],input=canonical,capture_output=True,check=True,timeout=15).stdout
        return canonical+sig.hex().encode()+b"\n"
    def fetch(self,url,limit):
        self.assertTrue(url.startswith(m.host.BASE))
        return self.files[url.removeprefix(m.host.BASE)]
    def check(self,wire=None,pin=None,now=None,fetch=None):
        wire=self.new if wire is None else wire
        return m.inspect(wire,m.digest(wire) if pin is None else pin,self.psl,self.pub,
                         self.now if now is None else now,self.fetch if fetch is None else fetch)
    def test_verified_stage_and_retry(self):
        files,r=self.check()
        self.assertEqual(r["status"],"READY_FOR_SEPARATE_REVIEW")
        self.assertFalse(r["publication_authorized"])
        self.assertFalse(r["private_key_accessed"])
        self.assertEqual(files[m.BODY],self.body);self.assertEqual(files[m.ATTR],self.attr)
        dst=self.root/"out";m.stage(dst,files,r)
        self.assertEqual({x.name for x in (dst/"public").iterdir()},set(files))
        with self.assertRaises(ValueError):m.stage(dst,files,r)
        self.files={n:files[n] for n in m.LIMITS}
        again,r2=self.check(now=m.host.G3_EXPIRY+1)
        self.assertEqual(again,files)
        self.assertEqual(r2["status"],"ALREADY_PRESENT")
    def test_reject_pin_signature_sequence_expiry(self):
        with self.assertRaises(ValueError):self.check(pin="0"*64)
        damaged=self.new[:-2]+(b"0" if self.new[-2:-1]!=b"0" else b"1")+b"\n"
        for wire in (damaged,self.old,self.wire(5,m.host.G3_EXPIRY+10*m.DAY),
                self.wire(4,m.host.G3_EXPIRY+6*m.DAY),self.wire(4,m.host.G3_EXPIRY+14*m.DAY)):
            with self.subTest(wire=wire[:100]),self.assertRaises((ValueError,subprocess.CalledProcessError)):
                self.check(wire=wire)
        for now in (m.host.G3_EXPIRY-7*m.DAY-1,m.host.G3_EXPIRY):
            with self.assertRaises(ValueError):self.check(now=now)
    def test_reject_corrupt_or_concurrent_host(self):
        for name in self.files:
            original=self.files[name];self.files[name]=b"changed"
            try:
                with self.assertRaises(ValueError):self.check()
            finally:self.files[name]=original
        calls=0
        def race(url,limit):
            nonlocal calls
            if url==m.host.BASE+m.MANIFEST:
                calls+=1
                if calls==2:return self.new
            return self.fetch(url,limit)
        with self.assertRaisesRegex(ValueError,"changed during"):self.check(fetch=race)
        with self.assertRaises(OSError):self.check(fetch=lambda *a:(_ for _ in ()).throw(OSError("offline")))
    def test_reject_public_key_psl_and_domain_count(self):
        with patch.object(m.host,"KEY","0"*64),self.assertRaises(ValueError):
            self.check()
        with patch.object(m.ref,"PSL","0"*64),self.assertRaises(ValueError):
            self.check()
        with patch.object(m,"EXPECTED_DOMAINS",2),self.assertRaises(ValueError):
            self.check()

    def test_reject_staged_tamper(self):
        files,r=self.check()
        files[m.ATTR]=b"tamper"
        with self.assertRaises(ValueError):m.stage(self.root/"out",files,r)
        self.assertFalse((self.root/"out").exists())

if __name__=="__main__":unittest.main(verbosity=2)
