#!/usr/bin/env python3
"""Offline review of candidate isolation, source transformation and failure paths."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
def load(name):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/f'{name}.py')
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
m=load('prepare-private-production')
signer=load('sign-private-production')
class Candidate(unittest.TestCase):
    def copy(self,root):
        for name in ('AGENTS.md','app/build.gradle',str(m.JAVA/'SignedFeedBootstrap.java'),
                     str(m.JAVA/'H4Admission.java'),'app/src/main/res/values/strings.xml'):
            p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes((ROOT/name).read_bytes())
        for name in ('domains.txt','RUST-NOTICES.txt','experimental-domains.txt','experimental-manifest.txt','experimental-public.der'):
            p=root/m.ASSETS/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b'fixture')
        for abi in m.NATIVE:
            p=root/'app/src/main/jniLibs'/abi/'libbloquepub_tcp_spike.so';p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b'fixture')
        (root/'.github').mkdir()
    def test_isolated_stage(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);self.copy(root);fake={n:b'synthetic' for n in m.load('verify-final-apk').G3}
            with patch.object(m,'g3_inputs',return_value=(fake,{'sequence':3})):
                r=m.stage(root,Path('psl'),allow_network=True)
            self.assertFalse(r['publication_authorized']);self.assertFalse(r['operational_approval'])
            self.assertFalse((root/'.github').exists())
            self.assertEqual(set(p.name for p in (root/m.ASSETS).iterdir()),set(fake)|{'domains.txt','RUST-NOTICES.txt'})
            gradle=(root/'app/build.gradle').read_text()
            self.assertIn("applicationId 'fr.bloquepub.app'",gradle)
            self.assertIn("versionCode 38",gradle)
            self.assertIn("versionName '0.9.1'",gradle)
            self.assertIn("minifyEnabled true",gradle)
            self.assertIn("shrinkResources true",gradle)
            self.assertIn("'VPN_RECIPE_ROUTE', 'false'",gradle)
            self.assertNotIn('signingConfig',gradle)
            strings=(root/'app/src/main/res/values/strings.xml').read_text()
            self.assertIn('Les vérifications sont programmées automatiquement.',strings)
            self.assertIn('Les listes signées sont vérifiées automatiquement.',strings)
            self.assertNotIn('le renouvellement des filtres n’est pas encore opérationnel',strings)
            self.assertNotIn('experimental.lean',gradle)
            self.assertIn('PRIVATE_CANDIDATE_REVIEWED = true',(root/m.JAVA/'H4Admission.java').read_text())
            self.assertIn('RELEASE_REVIEWED = false',(root/m.JAVA/'H4Admission.java').read_text())
            self.assertIn('APPROVED = new Configuration(null,',(root/m.JAVA/'SignedFeedBootstrap.java').read_text())
            self.assertIn('APPROVED = null;',(ROOT/m.JAVA/'SignedFeedBootstrap.java').read_text())
            self.assertNotIn('PRIVATE_CANDIDATE_REVIEWED',(ROOT/m.JAVA/'H4Admission.java').read_text())
    def test_next_candidate_version_isolated(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);self.copy(root);fake={n:b'synthetic' for n in m.load('verify-final-apk').G3}
            with patch.object(m,'g3_inputs',return_value=(fake,{'sequence':3})):
                with self.assertRaises(ValueError):
                    m.stage(root,Path('psl'),allow_network=True,candidate_version='1.0.0')
                r=m.stage(root,Path('psl'),allow_network=True,candidate_version='0.9.2')
            self.assertEqual((r['version'],r['version_code']),('0.9.2',39))
            gradle=(root/'app/build.gradle').read_text()
            self.assertIn("versionCode 39",gradle)
            self.assertIn("versionName '0.9.2'",gradle)
            self.assertNotIn('signingConfig',gradle)
            self.assertIn("versionCode 38",(ROOT/'app/build.gradle').read_text())
    def test_consolidated_candidate_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);self.copy(root);fake={n:b'synthetic' for n in m.load('verify-final-apk').G3}
            self.assertEqual(m.CANDIDATES,signer.CANDIDATES)
            with patch.object(m,'g3_inputs',return_value=(fake,{'sequence':3})):
                r=m.stage(root,Path('psl'),allow_network=True,candidate_version='0.9.3')
            self.assertEqual((r['version'],r['version_code']),('0.9.3',40))
            self.assertFalse(r['publication_authorized']);self.assertFalse(r['operational_approval'])
            gradle=(root/'app/build.gradle').read_text()
            self.assertIn("versionCode 40",gradle)
            self.assertIn("versionName '0.9.3'",gradle)
            self.assertNotIn('signingConfig',gradle)
            self.assertIn("versionCode 38",(ROOT/'app/build.gradle').read_text())
    def test_unreviewed_maintenance_copy_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);self.copy(root)
            p=root/'app/src/main/res/values/strings.xml'
            p.write_text(p.read_text().replace('Les vérifications sont programmées automatiquement.', 'Tout est toujours à jour.'),encoding='utf-8')
            with self.assertRaisesRegex(ValueError,'reviewed source decision has changed'):
                m.source_overlay(root)
            self.assertTrue((root/'.github').is_dir())
            self.assertIn("applicationId 'fr.bloquepub.app.experimental'",(root/'app/build.gradle').read_text())
    def test_refusals(self):
        with self.assertRaises(ValueError):m.stage(ROOT,Path('psl'),allow_network=True)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);self.copy(root)
            with self.assertRaises(ValueError):m.stage(root,Path('psl'))
            (root/'.git').mkdir()
            with self.assertRaises(ValueError):m.stage(root,Path('psl'),allow_network=True)
            (root/'.git').rmdir()
            with patch.dict(os.environ,{'BP_KEYSTORE':'refused'}):
                with self.assertRaises(ValueError):m.stage(root,Path('psl'),allow_network=True)
            p=root/m.JAVA/'SignedFeedBootstrap.java'
            p.write_text(p.read_text().replace('APPROVED = null;','APPROVED = changed;'))
            with self.assertRaises(ValueError):m.stage(root,Path('psl'),allow_network=True)
            self.assertTrue((root/'.github').is_dir())
            self.assertTrue((root/m.ASSETS/'experimental-public.der').is_file())
    def test_signing_ci_refused(self):
        with patch.dict(os.environ,{'CI':'true'}):
            with self.assertRaisesRegex(ValueError,'local operator'):signer.sign(None)
if __name__=='__main__':unittest.main(verbosity=2)
