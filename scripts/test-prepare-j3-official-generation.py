#!/usr/bin/env python3
"""Exercise the initial operator CLI using synthetic inputs and real RSA signing."""
import hashlib
import importlib.util
import json
import os
from types import SimpleNamespace
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("official", Path(__file__).with_name("prepare-j3-official-generation.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

class OfficialTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.psl = self.root/"psl"
        self.psl.write_text("// ===BEGIN ICANN DOMAINS===\ncom\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.net\n// ===END PRIVATE DOMAINS===\n")
        (self.root/"Prive").mkdir()
        (self.root/"Public").mkdir()
        private = self.root/"Prive"/"ads-private.pem"
        self.public = self.root/"Public"/"ads-public.pem"
        subprocess.run(["openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",str(private)],check=True,capture_output=True)
        subprocess.run(["openssl","pkey","-in",str(private),"-pubout","-out",str(self.public)],check=True)
        der = subprocess.check_output(["openssl","pkey","-pubin","-in",str(self.public),"-outform","DER"])
        acquisition = m.load("acquire-j3-adaway")
        # Use 6538 invented domains to exercise the exact production count gate.
        raw = b"# AdAway\n# https://creativecommons.org/licenses/by/3.0/\n" + b"".join(
            ("127.0.0.1 ads%d.example.com\n" % i).encode() for i in range(6538))
        report = acquisition.acquire(self.psl,sha(self.psl),self.root/"Candidate-1",fetch=lambda url:raw)
        self.pins = {k:report[k] for k in m.PINS}
        for name,value in (("PINS",self.pins),("PSL",sha(self.psl)),("KEY",sha(self.public)),("DER",hashlib.sha256(der).hexdigest())):
            patcher=patch.object(m,name,value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def cli(self, phase, *flags):
        with patch.object(sys,"argv",["prepare",phase,"--root",str(self.root),"--psl",str(self.psl),*flags]):
            m.main()

    def test_signed_and_exported(self):
        self.cli("check")
        self.cli("sign","--rights-reviewed")
        public = self.root/"Hosting-1"/"public"
        self.assertEqual({p.name for p in public.iterdir()},
            {"signed-advertising-domains.txt","signed-advertising-manifest.txt","ATTRIBUTION.txt","PEPOUZE-CHANGES.txt","_headers"})
        notice = public/"PEPOUZE-CHANGES.txt"
        self.assertIn(b"CC BY 3.0",notice.read_bytes())
        self.assertIn(self.pins["candidate_sha256"].encode(),notice.read_bytes())
        self.assertIn(b"generation 1",notice.read_bytes())
        self.assertEqual(sha(notice),json.loads((self.root/"Hosting-1"/"export-review.json").read_text())["files_sha256"][notice.name])
        manifest = (public/"signed-advertising-manifest.txt").read_text().splitlines()
        self.assertEqual(manifest[1:3],["adaway","1"])
        self.assertEqual(sha(public/"signed-advertising-domains.txt"),self.pins["candidate_sha256"])
        report=json.loads((self.root/"Hosting-1"/"export-review.json").read_text())
        self.assertFalse(report["publication_authorized"])
        self.assertFalse(report["operational_approval"])
        self.assertFalse(any("private" in p.name for p in (self.root/"Delivery-1").rglob("*")))

    def test_refusals(self):
        for flags in ((),("--rights-reviewed","--allow-network")):
            with self.assertRaises(SystemExit):
                self.cli("sign",*flags)
        with self.assertRaises(SystemExit):
            self.cli("acquire")
        original=self.public.read_bytes()
        self.public.write_bytes(original+b"changed")
        with self.assertRaises(ValueError):
            self.cli("sign","--rights-reviewed")
        self.public.write_bytes(original)
        body=self.root/"Candidate-1"/"candidate.txt"
        body.write_bytes(body.read_bytes()+b"changed")
        with self.assertRaises(ValueError):
            self.cli("sign","--rights-reviewed")
        self.assertFalse((self.root/"Delivery-1").exists())
        self.assertFalse((self.root/"Hosting-1").exists())

class OfficialPhoneTest(unittest.TestCase):
    def setUp(self):
        self.phone = m.load("prepare-j3-official-phone-test")
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.raw = {
            "signed-advertising-manifest.txt": b"manifest",
            "signed-advertising-domains.txt": b"body",
            "ATTRIBUTION.txt": b"notice",
            "PEPOUZE-CHANGES.txt": b"changes",
        }
        def digest(name):
            return hashlib.sha256(self.raw[name]).hexdigest()
        self.pins = {"body_sha256":digest("signed-advertising-domains.txt"),
                     "attribution_sha256":digest("ATTRIBUTION.txt")}
        self.generations = {3:(digest("signed-advertising-manifest.txt"),digest("PEPOUZE-CHANGES.txt")), 2:("0"*64,"1"*64)}

    def test_pinned_download(self):
        calls = []
        def fetch(url, limit):
            self.assertTrue(url.startswith(self.phone.HOST))
            name = url.removeprefix(self.phone.HOST)
            calls.append(name)
            self.assertGreaterEqual(limit,len(self.raw[name]))
            return self.raw[name]
        self.phone.pinned_inputs(self.work,self.pins,self.generations,fetch)
        self.assertEqual(calls,list(self.raw))
        for name,value in self.raw.items():
            self.assertEqual((self.work/name).read_bytes(),value)

    def test_modified_input_refused(self):
        calls = []
        def fetch(url, limit):
            calls.append(url)
            return b"tampered"
        with self.assertRaises(ValueError):
            self.phone.pinned_inputs(self.work,self.pins,self.generations,fetch)
        self.assertEqual(len(calls),1)
        self.assertFalse(any(self.work.iterdir()))

    def test_explicit_old_generation_and_unknown_refused(self):
        def fetch(url, limit):
            return self.raw[url.removeprefix(self.phone.HOST)]
        for seq in (2,4):
            with self.assertRaises(ValueError):
                self.phone.pinned_inputs(self.work,self.pins,self.generations,fetch,seq)
            self.assertFalse(any(self.work.iterdir()))

    def test_requires_local_consent_and_key(self):
        key = self.work/"key.p12"
        args = SimpleNamespace(rights_reviewed=False,allow_network=True,
            qualification_keystore=key,qualification_cert_sha256="a"*64,
            output=self.work/"out",psl=self.work/"psl",sdk=self.work,gradle="gradle")
        with patch.dict(os.environ,{},clear=True):
            with self.assertRaises(ValueError):
                self.phone.prepare(args)
            args.rights_reviewed=True
            with self.assertRaises(ValueError):
                self.phone.prepare(args)
            key.write_bytes(b"test placeholder")
            with self.assertRaises(ValueError):
                self.phone.prepare(args)
            self.assertFalse(args.output.exists())

class ResignPayloadTest(unittest.TestCase):
    def test_only_signatures_may_change(self):
        signer = m.load("resign-j3-official-phone-apk")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def apk(name, code=b"code", signature=b"sig"):
                path = root/name
                with zipfile.ZipFile(path,"w") as z:
                    z.writestr("classes.dex",code)
                    z.writestr("assets/signed-advertising-domains.txt",b"rules")
                    z.writestr("META-INF/NOTICE",b"rights")
                    z.writestr("META-INF/CERT.RSA",signature)
                    z.writestr("META-INF/CERT.SF",signature)
                    z.writestr("META-INF/MANIFEST.MF",signature)
                return path
            one=apk("one.apk")
            two=apk("two.apk",signature=b"new signature")
            three=apk("three.apk",code=b"modified code")
            self.assertEqual(signer.payload(one),signer.payload(two))
            self.assertNotEqual(signer.payload(one),signer.payload(three))
            self.assertIn("META-INF/NOTICE",signer.payload(one))

if __name__=="__main__":
    unittest.main(verbosity=2)
