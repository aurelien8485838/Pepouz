#!/usr/bin/env python3
import importlib.util
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

spec=importlib.util.spec_from_file_location("overlay",Path(__file__).with_name("stage-j3-android-overlay.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class OverlayTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.psl=self.root/"psl"
        self.psl.write_text("// ===BEGIN ICANN DOMAINS===\ncom\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.net\n// ===END PRIVATE DOMAINS===\n")
        self.body=self.root/"body"
        self.body.write_bytes(b"pepouz:ads:scope:v1\ne:ads.example.com\n")
        self.key=self.root/"pub.pem"
        private=self.root/"private.pem"
        subprocess.run(["openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",str(private)],check=True,capture_output=True)
        subprocess.run(["openssl","pkey","-in",str(private),"-pubout","-out",str(self.key)],check=True,capture_output=True)
        self.now=time.time_ns()//1000000
        self.manifest=self.root/"manifest"
        msg=f"pepouze.advertising-feed.v1\nsynthetic\n2\n{self.now+3600000}\n{self.body.stat().st_size}\n{m.sha(self.body.read_bytes())}\n".encode()
        sig=subprocess.check_output(["openssl","dgst","-sha256","-sign",str(private)],input=msg)
        self.manifest.write_bytes(msg+sig.hex().encode()+b"\n")
        self.args=(self.manifest,self.body,self.key,"synthetic",1,m.sha(self.key.read_bytes()),m.sha(self.body.read_bytes()))
        self.out=self.root/"overlay"
    def stage(self,args=None,route="https://feeds.example.org/manifest",output=None):
        return m.stage(args or self.args,self.psl,m.sha(self.psl.read_bytes()),route,"https://feeds.example.org/body",output or self.out,self.now)
    def test_valid(self):
        r=self.stage()
        self.assertFalse(r["operational_approval"])
        self.assertEqual(len(r["assets_sha256"]),3)
        for n,d in r["assets_sha256"].items():
            self.assertEqual(m.sha((self.out/"assets"/n).read_bytes()),d)
        self.assertIn(r["verification"]["der_sha256"],(self.out/"bootstrap-review.txt").read_text())
        self.assertFalse(any("private" in p.name for p in self.out.rglob("*")))
        with self.assertRaises(ValueError): self.stage()
    def test_bad_route(self):
        with self.assertRaises(ValueError): self.stage(route="https://feeds.example.org/body")
        self.assertFalse(self.out.exists())
    def test_rollback(self):
        a=list(self.args);a[4]=2
        with self.assertRaises(ValueError): self.stage(tuple(a))
        self.assertFalse(self.out.exists())
    def test_checkout_refused(self):
        with self.assertRaises(ValueError): self.stage(output=Path(m.__file__).parent/"never-create-overlay")
if __name__=="__main__": unittest.main(verbosity=2)
