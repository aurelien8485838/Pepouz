#!/usr/bin/env python3
import importlib.util, tempfile, unittest, zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('preview',ROOT/'scripts/verify-j3-phone-preview-apk.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
PIN=b'416af051202d96d7da8be16de5dd25597696297ebfd20a0d0640aa5fedef7c10'
spec_final=importlib.util.spec_from_file_location('final_fixtures',ROOT/'scripts/test-verify-final-apk.py')
fixtures=importlib.util.module_from_spec(spec_final);spec_final.loader.exec_module(fixtures)
BADGING=fixtures.BADGING.replace("name='fr.bloquepub.app'","name='fr.bloquepub.app.experimental.lean'")
TREE=fixtures.TREE.replace('fr.bloquepub.app.apk','fr.bloquepub.app.experimental.lean.apk')
class Lean(unittest.TestCase):
    def test_isolation(self):
        gradle=(ROOT/'app/build.gradle').read_text()
        self.assertIn("if (leanQualification && localPreview == null) throw",gradle)
        self.assertIn("applicationIdSuffix '.lean'",gradle)
        self.assertIn('debuggable false',gradle)
        self.assertIn('initWith release',gradle)
        self.assertIn("'LEAN_QUALIFICATION', 'true'",gradle)
        self.assertEqual(gradle.count("'LEAN_QUALIFICATION', 'false'"),2)
        self.assertIn('Local preview assets are forbidden in release tasks',gradle)
        host=(ROOT/'scripts/test-experimental-feed.sh').read_text()
        self.assertIn('static final boolean LEAN_QUALIFICATION = false;',host)
        self.assertNotIn('static final boolean LEAN_QUALIFICATION = true;',host)
        rules=(ROOT/'app/src/main/java/fr/bloquepub/app/Rules.java').read_text()
        self.assertIn('BuildConfig.LEAN_QUALIFICATION && !previewMarker',rules)
        self.assertIn('BuildConfig.LEAN_QUALIFICATION)throw new IOException("Invalid lean qualification anchor")',rules)
    def test_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk=Path(tmp)/'lean.apk'
            def write(pin=PIN,dex=b'fixture'):
                with zipfile.ZipFile(apk,'w') as z:
                    z.writestr('assets/recipe-ads-pin.txt',pin);z.writestr('classes.dex',dex)
            write();m.verify_lean(apk,BADGING,TREE)
            for b,t in ((BADGING.replace('.lean',''),TREE),(BADGING+'\napplication-debuggable',TREE),(BADGING,TREE+'TestCenterActivity'),(BADGING,TREE.replace('0x0\n','0xffffffff\n',1)),(BADGING,'')):
                with self.assertRaises(ValueError):m.verify_lean(apk,b,t)
            write(pin=b'bad')
            with self.assertRaises(ValueError):m.verify_lean(apk,BADGING,TREE)
            write(dex=b'endurance-report.txt')
            with self.assertRaises(ValueError):m.verify_lean(apk,BADGING,TREE)
if __name__=='__main__':unittest.main(verbosity=2)
