#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("keygen",Path(__file__).with_name("create-ads-signing-key.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class KeyTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.private=self.root/"private"
        self.public=self.root/"public"
        self.password="ephemeral-test-passphrase-only"
    def test_encrypted_pair(self):
        r=m.generate(self.private,self.public,self.password)
        self.assertFalse(r["operational_approval"])
        self.assertEqual({p.name for p in self.public.iterdir()},{"ads-public.pem","ads-public.der","anchor-review.json"})
        key=self.private/"ads-private.pem"
        self.assertTrue(key.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))
        self.assertEqual(r["pem_sha256"],m.sha(self.public/"ads-public.pem"))
        self.assertEqual(r["der_sha256"],m.sha(self.public/"ads-public.der"))
        msg=b"ephemeral test"
        sig=subprocess.check_output(["openssl","dgst","-sha256","-sign",str(key),"-passin","pass:"+self.password],input=msg)
        s=self.root/"signature";s.write_bytes(sig)
        subprocess.run(["openssl","dgst","-sha256","-verify",str(self.public/"ads-public.pem"),"-signature",str(s)],input=msg,check=True,capture_output=True)
        with self.assertRaises(ValueError): m.generate(self.private,self.public,self.password)
    def test_short_passphrase(self):
        with self.assertRaises(ValueError): m.generate(self.private,self.public,"short")
        self.assertFalse(self.private.exists())
    def test_checkout_refused(self):
        with self.assertRaises(ValueError): m.generate(m.CHECKOUT/"never-create-key",self.public,self.password)
    def test_same_directory(self):
        with self.assertRaises(ValueError): m.generate(self.private,self.private,self.password)
if __name__=="__main__": unittest.main(verbosity=2)
