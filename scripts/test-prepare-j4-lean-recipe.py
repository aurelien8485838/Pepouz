#!/usr/bin/env python3
import hashlib,importlib.util,json,tempfile,unittest,zipfile
from pathlib import Path
spec=importlib.util.spec_from_file_location('lean_recipe',Path(__file__).with_name('prepare-j4-lean-recipe.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Recipe(unittest.TestCase):
    def test_exact_package_and_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);apk=root/'test.apk';apk.write_bytes(b'fixture only');pin=hashlib.sha256(apk.read_bytes()).hexdigest()
            report=root/'verification.json';r={'schema':'pepouz-j3-preview-apk-verification-v1','package':m.PACKAGE,'lean_qualification':True,'publication_authorized':False,'asset_identity_verified':True,'apk_signature_verified':True,'apk_alignment_verified':True,'checkout_commit':'a'*40,'apk_sha256':pin}
            report.write_text(json.dumps(r));out=root/'pack.zip';self.assertEqual(m.create(apk,report,out),pin)
            with zipfile.ZipFile(out) as z:
                self.assertIsNone(z.testzip());src=z.read('Pepouz-Performances/mesurer.py').decode();compile(src,'fixture','exec');self.assertIn(pin,src);self.assertIn(m.PACKAGE,src);self.assertIn('"--package",PACKAGE',src);self.assertFalse(any(n.endswith('.apk') for n in z.namelist()))
            for k,bad in [('package','fr.bloquepub.app'),('lean_qualification',False),('publication_authorized',True),('apk_sha256','0'*64),('apk_signature_verified',False)]:
                report.write_text(json.dumps(dict(r,**{k:bad})))
                with self.assertRaises(ValueError):m.verify(apk,report)
            report.write_text(json.dumps(r));apk.write_bytes(b'changed')
            with self.assertRaises(ValueError):m.verify(apk,report)
if __name__=='__main__':unittest.main(verbosity=2)
