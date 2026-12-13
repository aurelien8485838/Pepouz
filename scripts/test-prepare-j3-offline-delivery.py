#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
import json
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("delivery",Path(__file__).with_name("prepare-j3-offline-delivery.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class DeliveryTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        psl=root/"psl"
        psl.write_text("// ===BEGIN ICANN DOMAINS===\ncom\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.net\n// ===END PRIVATE DOMAINS===\n")
        feed=root/"body"
        feed.write_bytes(b"pepouz:ads:scope:v1\ne:ads.example.com\n")
        private=root/"private.pem"
        public=root/"public.pem"
        subprocess.run(["openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",str(private)],check=True,capture_output=True)
        subprocess.run(["openssl","pkey","-in",str(private),"-pubout","-out",str(public)],check=True,capture_output=True)
        self.a=SimpleNamespace(feed=feed,private_key=private,public_key=public,psl=psl,output=root/"delivery",
          source="synthetic",body_sha256=m.sha(feed),public_key_sha256=m.sha(public),psl_sha256=m.sha(psl),
          body_url="https://feeds.example.org/body",manifest_url="https://feeds.example.org/manifest",sequence=2,floor=1,valid_days=3)
    def test_valid(self):
        r=m.prepare(self.a)
        self.assertFalse(r["operational_approval"])
        self.assertFalse(r["publication_authorized"])
        self.assertEqual(len(r["assets_sha256"]),3)
        self.assertEqual(r["reviewed_body_sha256"],self.a.body_sha256)
        self.assertEqual(r["reviewed_key_sha256"],self.a.public_key_sha256)
        self.assertEqual(r["reviewed_psl_sha256"],self.a.psl_sha256)
        self.assertEqual(r["manifest_url"],self.a.manifest_url)
        self.assertEqual(r["body_url"],self.a.body_url)
        self.assertEqual(r["bootstrap_review_sha256"],m.sha(self.a.output/"android-review"/"bootstrap-review.txt"))
        overlay=json.loads((self.a.output/"android-review"/"overlay-review.json").read_text())
        self.assertEqual(r["expires_ms"],overlay["verification"]["expires_ms"])
        self.assertEqual(r["sequence"],overlay["verification"]["sequence"])
        for n,d in r["assets_sha256"].items():
            self.assertEqual(m.sha(self.a.output/"distribution"/n),d)
            self.assertEqual(m.sha(self.a.output/"android-review"/"assets"/n),d)
        self.assertFalse(any("private" in p.name for p in self.a.output.rglob("*")))
        self.assertEqual(json.loads((self.a.output/"delivery-review.json").read_text()),r)
        with self.assertRaises(ValueError): m.prepare(self.a)
    def test_encrypted_key_end_to_end(self):
        keygen=m.load("create-ads-signing-key")
        password="ephemeral-test-passphrase-only"
        root=self.a.output.parent
        keygen.generate(root/"encrypted-private",root/"public-review",password)
        self.a.private_key=root/"encrypted-private"/"ads-private.pem"
        self.a.public_key=root/"public-review"/"ads-public.pem"
        self.a.public_key_sha256=m.sha(self.a.public_key)
        signer=m.load("sign-security-feed")
        # Exercise the actual CLI preparation in-process, with only the
        # operator's interactive password prompt substituted by a test fixture.
        import sys
        original_run=subprocess.run
        prepare=m.load("prepare-ads-distribution")
        original_load=prepare.load
        def choose(name):
            return signer if name=="sign-security-feed" else original_load(name)
        original_sign_bytes=signer.sign_bytes
        def sign_with_fixture(key,message):
            return original_sign_bytes(key,message,passphrase_reader=lambda prompt: password)
        def run(args,*pos,**kw):
            if len(args)>1 and args[0]==sys.executable and Path(args[1]).name=="prepare-ads-distribution.py":
                with patch.object(sys,"argv",args[1:]),patch.object(prepare,"load",side_effect=choose),patch.object(signer,"sign_bytes",side_effect=sign_with_fixture):
                    prepare.main()
                return subprocess.CompletedProcess(args,0)
            return original_run(args,*pos,**kw)
        with patch.object(subprocess,"run",side_effect=run):
            report=m.prepare(self.a)
        self.assertFalse(report["operational_approval"])
        self.assertEqual(len(report["assets_sha256"]),3)
        for name,digest in report["assets_sha256"].items():
            self.assertEqual(m.sha(self.a.output/"android-review"/"assets"/name),digest)
        self.assertFalse(any("private" in p.name for p in self.a.output.rglob("*")))
        with self.assertRaises(subprocess.CalledProcessError):
            original_sign_bytes(self.a.private_key,b"test",passphrase_reader=lambda prompt:"incorrect")
    def test_local_preview(self):
        self.a.source="j3-phone-preview"
        self.a.sequence=1
        self.a.floor=0
        self.a.valid_days=14
        m.prepare(self.a)
        root=self.a.output.parent
        notice=root/"attribution.txt"
        notice.write_text("Synthetic test fixture; no third-party content.\n",encoding="utf-8")
        dist=self.a.output/"distribution"
        preview=m.load("stage-j3-phone-preview")
        a=SimpleNamespace(manifest=dist/"signed-advertising-manifest.txt",
            body=dist/"signed-advertising-domains.txt",key=self.a.public_key,
            psl=self.a.psl,attribution=notice,output=root/"preview",
            key_sha256=self.a.public_key_sha256,body_sha256=self.a.body_sha256,
            psl_sha256=self.a.psl_sha256,attribution_sha256=m.sha(notice),
            rights_reviewed=True)
        for field,bad in (("rights_reviewed",False),("attribution_sha256","0"*64),
                          ("body_sha256","0"*64),("key_sha256","0"*64)):
            old=getattr(a,field)
            setattr(a,field,bad)
            with self.assertRaises((ValueError,subprocess.CalledProcessError)):
                preview.stage(a)
            self.assertFalse(a.output.exists())
            setattr(a,field,old)
        report=preview.stage(a)
        self.assertFalse(report["operational_approval"])
        self.assertFalse(report["publication_authorized"])
        self.assertEqual(len(report["assets_sha256"]),6)
        assets=a.output/"assets"
        self.assertEqual((assets/"recipe-ads-phone-preview.txt").read_text(),"j3-phone-preview")
        self.assertEqual((assets/"recipe-ads-pin.txt").read_text(),report["verification"]["der_sha256"])
        self.assertEqual((assets/"ADS-ATTRIBUTION.txt").read_bytes(),notice.read_bytes())
        for name,digest in report["assets_sha256"].items():
            self.assertEqual(m.sha(assets/name),digest)
        self.assertFalse(any("private" in p.name for p in a.output.rglob("*")))
        with self.assertRaises(ValueError): preview.stage(a)
        # Verify the exact staged bytes using a synthetic APK-shaped ZIP.
        # This is not an Android build or APK signature test.
        import zipfile
        verifier=m.load("verify-j3-phone-preview-apk")
        apk=root/"preview-fixture.apk"
        review=a.output/"preview-review.json"
        def pack(change=None,extra=None):
            with zipfile.ZipFile(apk,"w") as z:
                for p in assets.iterdir():
                    z.writestr("assets/"+p.name,b"tampered" if p.name==change else p.read_bytes())
                if extra:
                    z.writestr("assets/"+extra,b"fixture")
        pack()
        verified=verifier.verify(apk,review)
        self.assertTrue(verified["asset_identity_verified"])
        self.assertFalse(verified["apk_signature_verified"])
        self.assertFalse(verified["android_execution_verified"])
        self.assertFalse(verified["publication_authorized"])
        self.assertEqual(verified["apk_sha256"],m.sha(apk))
        for name in report["assets_sha256"]:
            pack(change=name)
            with self.assertRaises(ValueError): verifier.verify(apk,review)
        for extra in ("recipe-ads-revision.txt","recipe-ads-next-body.txt",
                      "recipe-ads-next-manifest.txt","unexpected.pem"):
            pack(extra=extra)
            with self.assertRaises(ValueError): verifier.verify(apk,review)
    def test_bad_floor(self):
        self.a.floor=2
        with self.assertRaises(ValueError): m.prepare(self.a)
        self.assertFalse(self.a.output.exists())
    def test_bad_pin(self):
        self.a.body_sha256="0"*64
        with self.assertRaises(subprocess.CalledProcessError): m.prepare(self.a)
        self.assertFalse(self.a.output.exists())
    def test_ads_thirty_days(self):
        self.a.valid_days=30
        self.assertEqual(m.prepare(self.a)['sequence'],2)
    def test_bad_expiry(self):
        self.a.valid_days=31
        with self.assertRaises(ValueError): m.prepare(self.a)
        self.assertFalse(self.a.output.exists())
if __name__=="__main__": unittest.main(verbosity=2)
