#!/usr/bin/env python3
"""Offline review of candidate isolation, source transformation and failure paths."""
import hashlib
import importlib.util
import os
import subprocess
import time
import io
import zipfile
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
        for name in ('domains.txt','RUST-NOTICES.txt','never-blocked.txt','reinforced.txt','experimental-domains.txt','experimental-manifest.txt','experimental-public.der'):
            p=root/m.ASSETS/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b'fixture')
        for abi in m.NATIVE:
            p=root/'app/src/main/jniLibs'/abi/'libpepouz_tcp.so';p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b'fixture')
        (root/'.github').mkdir()
    def test_isolated_stage(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);self.copy(root);fake={n:b'synthetic' for n in m.load('verify-final-apk').G3}
            with patch.object(m,'g3_inputs',return_value=(fake,{'sequence':3})):
                r=m.stage(root,Path('psl'),allow_network=True)
            self.assertFalse(r['publication_authorized']);self.assertFalse(r['operational_approval'])
            self.assertFalse((root/'.github').exists())
            self.assertEqual(set(p.name for p in (root/m.ASSETS).iterdir()),set(fake)|{'domains.txt','RUST-NOTICES.txt','never-blocked.txt','reinforced.txt'})
            gradle=(root/'app/build.gradle').read_text()
            self.assertIn("applicationId 'fr.pepouz.app'",gradle)
            self.assertIn("versionCode 39",gradle)
            self.assertIn("versionName '0.8.98'",gradle)
            self.assertIn("minifyEnabled true",gradle)
            self.assertIn("shrinkResources true",gradle)
            self.assertIn("'VPN_RECIPE_ROUTE', 'false'",gradle)
            self.assertNotIn('signingConfig',gradle)
            strings=(root/'app/src/main/res/values/strings.xml').read_text()
            self.assertIn('Les filtres n’ont pas été mis à jour.',strings)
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
                r=m.stage(root,Path('psl'),allow_network=True,candidate_version='0.8.98')
            self.assertEqual((r['version'],r['version_code']),('0.8.98',39))
            gradle=(root/'app/build.gradle').read_text()
            self.assertIn("versionCode 39",gradle)
            self.assertIn("versionName '0.8.98'",gradle)
            self.assertNotIn('signingConfig',gradle)
            self.assertIn("versionCode 38",(ROOT/'app/build.gradle').read_text())
    def test_consolidated_candidate_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);self.copy(root);fake={n:b'synthetic' for n in m.load('verify-final-apk').G3}
            self.assertEqual(m.CANDIDATES,signer.CANDIDATES)
            with patch.object(m,'g3_inputs',return_value=(fake,{'sequence':3})):
                r=m.stage(root,Path('psl'),allow_network=True,candidate_version='0.8.99')
            self.assertEqual((r['version'],r['version_code']),('0.8.99',40))
            self.assertFalse(r['publication_authorized']);self.assertFalse(r['operational_approval'])
            gradle=(root/'app/build.gradle').read_text()
            self.assertIn("versionCode 40",gradle)
            self.assertIn("versionName '0.8.99'",gradle)
            self.assertNotIn('signingConfig',gradle)
            self.assertIn("versionCode 38",(ROOT/'app/build.gradle').read_text())
    def test_unreviewed_maintenance_copy_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);self.copy(root)
            p=root/'app/src/main/res/values/strings.xml'
            p.write_text(p.read_text().replace('Les filtres n’ont pas été mis à jour.', 'Tout est toujours à jour.'),encoding='utf-8')
            with self.assertRaisesRegex(ValueError,'reviewed source decision has changed'):
                m.source_overlay(root)
            self.assertTrue((root/'.github').is_dir())
            self.assertIn("applicationId 'fr.pepouz.app.experimental'",(root/'app/build.gradle').read_text())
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
class ScopedCandidate(Candidate):
    # Reuse the copy helper, not the inherited test cases.
    @classmethod
    def setUpClass(cls):
        cls.dir=tempfile.TemporaryDirectory()
        cls.work=Path(cls.dir.name);cls.v=load('scoped-ads-handoff')
        cls.final=load('verify-final-apk')
        cls.now=time.time_ns()//1000000
        cls.psl=cls.work/'psl'
        cls.psl.write_text('// ===BEGIN ICANN DOMAINS===\ncom\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.net\n// ===END PRIVATE DOMAINS===\n')
        cls.psl_pin=cls.v.sha(cls.psl.read_bytes())
        cls.keys={}
        for name in ('root','delegate'):
            key=cls.work/(name+'.key')
            subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(key)],check=True,capture_output=True)
            cls.keys[name]=key
        v=cls.v
        der=lambda name:v.openssl('pkey','-in',cls.keys[name],'-pubout','-outform','DER')
        cls.files={v.ROOT_KEY:der('root'),v.DELEGATE:der('delegate'),
            v.DIRECT:v.openssl('pkey','-pubin','-in',ROOT/'docs/codex/anchors/ads-public.pem','-outform','DER'),
            v.BODY:b'bad.example.com\n',v.ATTR:b'Attribution fixture\n'}
        cls.original=b'Attribution fixture\n'
        cls.notice=load('export-j3-static-hosting').transformation_notice('adaway',4,v.sha(cls.files[v.BODY]))
        cls.files[v.ATTR]=cls.original+b'\n'+cls.notice
        cls.expiry=cls.now+7*v.DAY
        cls.files[v.SCOPE]=(f'pepouze.feed-delegation.v2\npepouze.advertising-feed.v1\nadaway\n1\n3\n{cls.now-1000}\n{cls.now+40*v.DAY}\n'
            f'{v.sha(cls.files[v.DELEGATE])}\n{v.sha(cls.files[v.BODY])}\n4\n7\n').encode()
        cls.files[v.SIGNATURE]=v.openssl('dgst','-sha256','-sign',cls.keys['root'],data=cls.files[v.SCOPE])
        msg=f'pepouze.advertising-feed.v1\nadaway\n4\n{cls.expiry}\n{len(cls.files[v.BODY])}\n{v.sha(cls.files[v.BODY])}\n'.encode()
        cls.files[v.MANIFEST]=msg+v.openssl('dgst','-sha256','-sign',cls.keys['delegate'],data=msg).hex().encode()+b'\n'
    @classmethod
    def tearDownClass(cls):cls.dir.cleanup()
    def report_for(self,files):
        v=self.v;pins={n:v.sha(b) for n,b in files.items()}
        return dict(schema="pepouz.initial-ads-transition-handoff.v1",request_sha256="1"*64,
            checkpoint_sha256="2"*64,assets_sha256=pins,hosting_sha256={
                "_headers":"3"*64,v.MANIFEST:pins[v.MANIFEST],v.BODY:pins[v.BODY],
                "ATTRIBUTION.txt":v.sha(self.original),"PEPOUZE-CHANGES.txt":v.sha(self.notice)},
            sequence=4,expires_ms=self.expiry,local_seed_verified=True,host_readback_verified=False,
            publication_authorized=False,operational_approval=False,**{k:pins[n] for k,n in v.PINS.items()})
    def review(self,files=None):
        v=self.v;files=self.files if files is None else files
        raw=v.canonical(self.report_for(files));r=v.report(raw,v.sha(raw))
        return v.review(files,r,self.psl,self.psl_pin,self.now)
    def test_scoped_crypto(self):
        self.assertEqual(self.review()['sequence'],4)
        v=self.v
        for n in (v.SIGNATURE,v.MANIFEST,v.BODY,v.SCOPE,v.DIRECT,v.ATTR):
            bad=dict(self.files);bad[n]=bad[n][:-1]+(b'0' if bad[n][-1:]!=b'0' else b'1')
            with self.subTest(asset=n),self.assertRaises((ValueError,subprocess.CalledProcessError)):
                self.review(bad)
        raw=v.canonical(self.report_for(self.files));r=v.report(raw,v.sha(raw))
        with self.assertRaises(ValueError):v.report(raw,'0'*64)
        with self.assertRaises(ValueError):v.review(self.files,r,self.psl,self.psl_pin,self.expiry)
        with self.assertRaises(ValueError):v.review(self.files,r,self.psl,'0'*64,self.now)
    def test_scoped_build_and_apk_inventory(self):
        v=self.v;r=self.report_for(self.files);raw=v.canonical(r);pin=v.sha(raw)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'source';root.mkdir();self.copy(root)
            handoff=Path(tmp)/'handoff';(handoff/'android').mkdir(parents=True)
            (handoff/'handoff.json').write_bytes(raw)
            for n,b in self.files.items():(handoff/'android'/n).write_bytes(b)
            with self.assertRaises(ValueError):m.stage(root,self.psl,allow_network=True,candidate_version='0.9.4')
            original=m.load
            def load_patched(name):
                return type('Final',(),{'PSL':self.psl_pin}) if name=='verify-final-apk' else original(name)
            with patch.object(m,'load',side_effect=load_patched),patch.object(m,'THREATS',Path(tmp)/'no-key-yet'):
                result=m.stage(root,self.psl,candidate_version='0.9.4',scoped_dir=handoff,scoped_pin=pin)
            self.assertEqual((result['version'],result['version_code']),('0.9.4',53))
            self.assertEqual(result['scoped_handoff_sha256'],pin)
            self.assertIn(v.declaration(r),(root/m.JAVA/'SignedFeedBootstrap.java').read_text())
            self.assertEqual({p.name for p in (root/m.ASSETS).iterdir()},set(v.LIMITS)|{'domains.txt','RUST-NOTICES.txt','never-blocked.txt','reinforced.txt'})
            # With the owner's public key in place, the same preparation adds the threat list, and only then.
            anchor=ROOT/'tests/fixtures/threats/public.der';root2=Path(tmp)/'source2';root2.mkdir();self.copy(root2)
            final=original('verify-final-apk')
            def with_key(name):
                return type('Final',(),{'PSL':self.psl_pin,'threats_anchor':staticmethod(anchor.read_bytes)}) if name=='verify-final-apk' else original(name)
            with patch.object(m,'load',side_effect=with_key),patch.object(m,'THREATS',anchor):
                m.stage(root2,self.psl,candidate_version='0.9.4',scoped_dir=handoff,scoped_pin=pin)
            boot=(root2/m.JAVA/'SignedFeedBootstrap.java').read_text()
            self.assertIn('.withThreats(new Profile("pepouz-menaces",',boot);self.assertIn('.withAutomaticAdvertising("https://pepouz-listes.pages.dev/pubs.txt"',boot);self.assertIn(hashlib.sha256(anchor.read_bytes()).hexdigest(),boot)
            self.assertEqual((root2/m.ASSETS/m.THREATS_ASSET).read_bytes(),anchor.read_bytes())
            self.assertNotIn('withThreats(new',(root/m.JAVA/'SignedFeedBootstrap.java').read_text())
            self.assertEqual(self.final.scoped_report('0.9.4',53,(handoff/'handoff.json',pin)),r)
            self.assertEqual(self.final.scoped_report('0.9.5',54,(handoff/'handoff.json',pin)),r)
            self.assertEqual(self.final.scoped_report('0.9.6',43,(handoff/'handoff.json',pin)),r)
            self.assertEqual(self.final.scoped_report('0.9.7',44,(handoff/'handoff.json',pin)),r)
            self.assertEqual(self.final.scoped_report('0.9.8',45,(handoff/'handoff.json',pin)),r)
            self.assertEqual(self.final.scoped_report('0.9.9',46,(handoff/'handoff.json',pin)),r)
            self.assertEqual(self.final.scoped_report('0.9.10',47,(handoff/'handoff.json',pin)),r)
            self.assertEqual(self.final.scoped_report('0.9.11',48,(handoff/'handoff.json',pin)),r)
            self.assertEqual(self.final.scoped_report('0.9.0',49,(handoff/'handoff.json',pin)),r)
            self.assertEqual(self.final.scoped_report('0.9.1',50,(handoff/'handoff.json',pin)),r)
            self.assertEqual(self.final.scoped_report('0.9.2',51,(handoff/'handoff.json',pin)),r)
            self.assertEqual(self.final.scoped_report('0.9.3',52,(handoff/'handoff.json',pin)),r)
            for version,code,scoped in [('0.9.3',52,None),('0.9.3',40,(handoff/'handoff.json',pin)),('0.9.2',51,None),('0.9.2',39,(handoff/'handoff.json',pin)),('0.9.1',50,None),('0.9.1',38,(handoff/'handoff.json',pin)),('0.9.0',49,None),('0.9.0',37,(handoff/'handoff.json',pin)),('0.9.11',48,None),('0.9.11',47,(handoff/'handoff.json',pin)),('0.9.10',47,None),('0.9.10',46,(handoff/'handoff.json',pin)),('0.9.9',46,None),('0.9.9',45,(handoff/'handoff.json',pin)),('0.9.8',45,None),('0.9.8',44,(handoff/'handoff.json',pin)),('0.9.4',53,None),('0.9.4',41,(handoff/'handoff.json',pin)),('0.9.5',54,None),('0.9.6',43,None),('0.9.7',44,None),('0.9.7',43,(handoff/'handoff.json',pin)),('0.9.6',42,(handoff/'handoff.json',pin)),('0.9.5',42,(handoff/'handoff.json',pin)),('0.9.4',42,(handoff/'handoff.json',pin)),('0.8.99',40,(handoff/'handoff.json',pin))]:
                with self.assertRaises(ValueError):self.final.scoped_report(version,code,scoped)
        def binary(pins=True,extra=False):
            blob=io.BytesIO()
            with zipfile.ZipFile(blob,'w') as z:
                for n,b in self.files.items():z.writestr('assets/'+n,b)
                z.writestr('assets/RUST-NOTICES.txt','fixture')
                z.writestr('classes.dex',b' '.join(r[k].encode() for k in v.PINS) if pins else b'wrong')
                if extra:z.writestr('assets/signed-root-extra.der',b'bad')
            with zipfile.ZipFile(blob) as z:return self.final.contents(z,r['assets_sha256'])
        self.assertEqual(binary(),self.files)
        for kwargs in ({'pins':False},{'extra':True}):
            with self.assertRaises(ValueError):binary(**kwargs)

for name in Candidate.__dict__:
    if name.startswith('test_'):setattr(ScopedCandidate,name,None)

if __name__=='__main__':unittest.main(verbosity=2)
