#!/usr/bin/env python3
import importlib.util, io, unittest, zipfile
from pathlib import Path
spec=importlib.util.spec_from_file_location('final',Path(__file__).with_name('verify-final-apk.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
CERT='a'*64
BADGING="package: name='fr.bloquepub.app' versionCode='36' versionName='2.0.0' platformBuildVersionName='15'"
TREE='    A: android:allowBackup(0x01010280)=(type 0x12)0x0\n    A: android:usesCleartextTraffic(0x010104ec)=(type 0x12)0x0\n'
SIG='Verified using v2 scheme (APK Signature Scheme v2): true\nSigner #1 certificate SHA-256 digest: '+CERT+'\n'
class FinalBinary(unittest.TestCase):
    def test_identity(self):m.identity(BADGING,TREE,SIG,'2.0.0',36,CERT)
    def test_identity_rejects(self):
        for b,t,s in ((BADGING.replace("fr.bloquepub.app'","fr.bloquepub.app.experimental'"),TREE,SIG),(BADGING+'\napplication-debuggable',TREE,SIG),(BADGING,TREE+'    E: TestCenterActivity\n',SIG),(BADGING,TREE.replace('0x0\n','0xffffffff\n',1),SIG),(BADGING,TREE.splitlines()[0],SIG),(BADGING,TREE+'    A: android:testOnly(0x01010272)=(type 0x12)0xffffffff\n',SIG),(BADGING,TREE,SIG.replace(CERT,'b'*64)),(BADGING,TREE,SIG.replace('true','false'))):
            with self.subTest(b=b,t=t,s=s), self.assertRaises(ValueError):m.identity(b,t,s,'2.0.0',36,CERT)
    def test_contents(self):
        files={name:('synthetic '+name).encode() for name in m.G3};pins={n:m.digest(b) for n,b in files.items()}
        def check(extra=None,change=None):
            blob=io.BytesIO()
            with zipfile.ZipFile(blob,'w') as z:
                for n,b in files.items():z.writestr('assets/'+n,b if n!=change else b'tampered')
                z.writestr('assets/RUST-NOTICES.txt','fixture');z.writestr('classes.dex',b'code')
                if extra:z.writestr(*extra)
            with zipfile.ZipFile(blob) as z:return m.contents(z,pins)
        self.assertEqual(check(),files)
        for name in files:
            with self.assertRaises(ValueError):check(change=name)
        for extra in ('assets/experimental-public.der','assets/recipe-ads-pin.txt','assets/key.pem','assets/signed-advertising-unknown.txt','assets/signed-security-public.der'):
            with self.assertRaises(ValueError):check((extra,b'fixture'))
        with self.assertRaises(ValueError):check(('classes2.dex',m.MARKERS[0]))
if __name__=='__main__':unittest.main(verbosity=2)
