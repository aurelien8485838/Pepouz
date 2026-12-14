import importlib.util
import pathlib
import subprocess
import tempfile
import unittest
import hashlib
import zipfile
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('sign', pathlib.Path(__file__).with_name('sign-security-feed.py'))
signer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(signer)

def reference(p):
    path = p/'psl.zip'
    with zipfile.ZipFile(path, 'w') as z:
        z.writestr('test', b'\x00test\n\x00co.test\n\x01host.test\n\x01*.shared.test\n\x01!safe.shared.test\n')
    return path, hashlib.sha256(path.read_bytes()).hexdigest()

class SigningTest(unittest.TestCase):
    def test_interop(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            psl, digest = reference(p)
            key = p/'key.pem'; pub = p/'pub.pem'; feed = p/'feed'
            feed.write_bytes(b'example.test\n')
            subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(key)],check=True,stderr=subprocess.DEVNULL)
            subprocess.run(['openssl','pkey','-in',str(key),'-pubout','-out',str(pub)],check=True)
            approved = hashlib.sha256(feed.read_bytes()).hexdigest()
            wire = signer.sign(feed,key,'synthetic',2,200,100,approved,psl,digest)
            lines = wire.splitlines(keepends=True)
            canonical = b''.join(lines[:6]); sig = p/'sig'; sig.write_bytes(bytes.fromhex(lines[6].decode()))
            self.assertEqual(canonical, b'pepouze.security-feed.v1\nsynthetic\n2\n200\n13\n'+hashlib.sha256(feed.read_bytes()).hexdigest().encode()+b'\n')
            subprocess.run(['openssl','dgst','-sha256','-verify',str(pub),'-signature',str(sig)],input=canonical,check=True,stdout=subprocess.DEVNULL)
            # Verify the exact same fixture against the actual Android-independent Java code.
            root = pathlib.Path(__file__).resolve().parents[1]
            src = root/'app/src/main/java/fr/bloquepub/app'
            classes = p/'classes'; classes.mkdir()
            der = p/'pub.der'; manifest = p/'manifest'; manifest.write_bytes(wire)
            subprocess.run(['openssl','pkey','-pubin','-in',str(pub),'-outform','DER','-out',str(der)],check=True)
            names = ('RuleParser', 'FilterIndex', 'SecurityDomainFeed', 'SecurityFeedManifest', 'SecurityManifestWire')
            subprocess.run(['javac','--release','17','-encoding','UTF-8','-d',str(classes),
                            *(str(src/(n+'.java')) for n in names),str(root/'tests/SecuritySigningInterop.java')],check=True,timeout=60)
            subprocess.run(['java','-cp',str(classes),'fr.bloquepub.app.SecuritySigningInterop',
                            str(der),str(manifest),str(feed)],check=True,timeout=60)
            advertising = signer.sign(feed,key,'synthetic',2,200,100,approved,psl,digest,'advertising')
            self.assertTrue(advertising.startswith(b'pepouze.advertising-feed.v1\n'))
            self.assertNotEqual(wire,advertising)
            manifest.write_bytes(advertising)
            subprocess.run(['java','-cp',str(classes),'fr.bloquepub.app.SecuritySigningInterop',
                            str(der),str(manifest),str(feed),'ADVERTISING'],check=True,timeout=60)
            with self.assertRaises(ValueError):
                signer.sign(feed,key,'synthetic',2,200,100,approved,psl,digest,'unknown')
            for source,seq,expiry in [('bad source',2,200),('synthetic',0,200),('synthetic',2,100),('synthetic',2,604800101),('synthetic',2**63,200)]:
                with self.assertRaises(ValueError): signer.sign(feed,key,source,seq,expiry,100,approved,psl,digest)
            feed.write_bytes(b'*\n')
            with self.assertRaises(ValueError): signer.sign(feed,key,'synthetic',2,200,100,approved,psl,digest)

    def test_delegation_interop(self):
        import sys
        root=pathlib.Path(__file__).resolve().parents[1]
        sys.path.insert(0,str(root/'filter-lab'))
        try:
            import trust_policy as trust
        finally:
            sys.path.pop(0)
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)
            psl,psl_hash=reference(p)
            keys={}
            for name in ('root','security','advertising'):
                key=p/(name+'.pem'); pub=p/(name+'.pub'); der=p/(name+'.der')
                subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(key)],check=True,capture_output=True,timeout=60)
                subprocess.run(['openssl','pkey','-in',str(key),'-pubout','-out',str(pub)],check=True,timeout=15)
                subprocess.run(['openssl','pkey','-pubin','-in',str(pub),'-outform','DER','-out',str(der)],check=True,timeout=15)
                keys[name]=pub.read_bytes()
            policy=dict(schema='pepouz.filterlab.trust.rehearsal.v1',epoch=1,issued_ms=100,expires_ms=300,
                        previous_sha256=None,families={},revoked=[])
            family_keys={f:keys[f] for f in ('security','advertising')}
            for family,pub in family_keys.items():
                pin=trust.digest(pub)
                policy['families'][family]=dict(key_sha256=pin,modulus_id=trust.identity(pub,pin)[0],floor=1,source='synthetic')
            document=trust.canonical(policy)
            sig=signer.sign_bytes(p/'root.pem',document)
            checkpoint=(1,trust.digest(document))
            src=root/'app/src/main/java/fr/bloquepub/app'
            classes=p/'classes'; classes.mkdir()
            names=('RuleParser','FilterIndex','SecurityDomainFeed','SecurityFeedManifest','SecurityManifestWire','DelegatedFeedTrust')
            subprocess.run(['javac','--release','17','-encoding','UTF-8','-d',str(classes),
                            *(str(src/(n+'.java')) for n in names),str(root/'tests/DelegationSigningInterop.java')],check=True,timeout=60)
            feed=p/'body'; feed.write_bytes(b'example.test\n')
            detached, pins = {}, {}
            for family in family_keys:
                message=trust.android_delegation_message(document,sig,keys['root'],trust.digest(keys['root']),checkpoint,family_keys,100,family)
                delegation=p/'delegation'; delegation.write_bytes(message)
                signature=p/'delegation.sig'; signature.write_bytes(signer.sign_bytes(p/'root.pem',message))
                detached[family]=signature.read_bytes(); pins[family]=trust.digest(message)
                manifest=p/'manifest'; manifest.write_bytes(signer.sign(feed,p/(family+'.pem'),'synthetic',2,200,100,trust.digest(feed.read_bytes()),psl,psl_hash,family))
                subprocess.run(['java','-cp',str(classes),'fr.bloquepub.app.DelegationSigningInterop',
                    str(p/'root.der'),str(p/(family+'.der')),str(delegation),str(signature),str(manifest),str(feed),family.upper()],check=True,timeout=60)
            for family in family_keys:
                options=dict(family=family,body=feed.read_bytes(),reviewed_body_sha256=trust.digest(feed.read_bytes()),
                             sequence=2,expires_ms=200,external_floor=1,private_key=p/(family+'.pem'),
                             psl=psl,psl_hash=psl_hash)
                signed, reviewed=trust.sign_reviewed_family(document,sig,keys['root'],trust.digest(keys['root']),
                    checkpoint,family_keys,100,**options)
                self.assertEqual(signed,signer.sign(feed,p/(family+'.pem'),'synthetic',2,200,100,
                    options['reviewed_body_sha256'],psl,psl_hash,family))
                self.assertEqual(reviewed['manifest_sha256'],trust.digest(signed))
                self.assertFalse(reviewed['publication_authorized'])
                for changes in ({'sequence':1},{'expires_ms':301},{'external_floor':2},
                                {'reviewed_body_sha256':'0'*64},{'private_key':p/'root.pem'}):
                    with self.assertRaises((ValueError,subprocess.CalledProcessError)):
                        trust.sign_reviewed_family(document,sig,keys['root'],trust.digest(keys['root']),
                            checkpoint,family_keys,100,**{**options,**changes})
            notice=b'Synthetic test fixture; not a distributable source.\n'
            candidates={f:dict(body=feed.read_bytes(),reviewed_body_sha256=trust.digest(feed.read_bytes()),
                sequence=2,expires_ms=200,external_floor=1,private_key=p/(f+'.pem'),
                attribution=notice,attribution_sha256=trust.digest(notice)) for f in family_keys}
            apk, hosting, handoff=trust.prepare_reviewed_distribution(document,sig,keys['root'],
                trust.digest(keys['root']),checkpoint,family_keys,100,detached,pins,
                candidates,psl,psl_hash,rights_reviewed=True)
            self.assertEqual(len(apk),11)
            self.assertEqual(len(hosting),7)
            self.assertFalse(handoff['publication_authorized'])
            self.assertFalse(handoff['independent_manifest_review'])
            self.assertEqual(handoff['hosting_files_sha256'],{n:trust.digest(v) for n,v in hosting.items()})
            for f in family_keys:
                prefix='signed-'+f
                self.assertEqual(apk[prefix+'-manifest.txt'],hosting[prefix+'-manifest.txt'])
                self.assertEqual(apk[prefix+'-domains.txt'],hosting[prefix+'-domains.txt'])
            self.assertNotIn('signed-root-public.der',hosting)
            with self.assertRaises(ValueError):
                trust.prepare_reviewed_distribution(document,sig,keys['root'],trust.digest(keys['root']),
                    checkpoint,family_keys,100,detached,pins,candidates,psl,psl_hash,rights_reviewed=False)
            bad={**candidates,'security':{**candidates['security'],'attribution_sha256':'0'*64}}
            with self.assertRaises(ValueError):
                trust.prepare_reviewed_distribution(document,sig,keys['root'],trust.digest(keys['root']),
                    checkpoint,family_keys,100,detached,pins,bad,psl,psl_hash,rights_reviewed=True)
            output=p/'handoff'
            exported=trust.export_reviewed_distribution(output,document,sig,keys['root'],
                trust.digest(keys['root']),checkpoint,family_keys,100,detached,pins,
                candidates,psl,psl_hash,rights_reviewed=True)
            report_pin=trust.digest((output/'distribution-review.json').read_bytes())
            expected_apk=handoff['apk_assets_sha256']; expected_hosting=handoff['hosting_files_sha256']
            self.assertEqual(exported,handoff)
            self.assertEqual(trust.verify_reviewed_handoff(output,expected_apk,expected_hosting,report_pin)['technical_checks'],'passed')
            with self.assertRaises(ValueError):
                trust.export_reviewed_distribution(output,document,sig,keys['root'],
                    trust.digest(keys['root']),checkpoint,family_keys,100,detached,pins,
                    candidates,psl,psl_hash,rights_reviewed=True)
            for folder,files in [('apk-assets',apk),('public',hosting)]:
                for name,original in files.items():
                    path=output/folder/name
                    path.write_bytes(original+b'X')
                    with self.assertRaises(ValueError):
                        trust.verify_reviewed_handoff(output,expected_apk,expected_hosting,report_pin)
                    path.write_bytes(original)
            extra=output/'public'/'unexpected.pem'
            extra.write_bytes(b'not a key')
            with self.assertRaises(ValueError):
                trust.verify_reviewed_handoff(output,expected_apk,expected_hosting,report_pin)
            extra.unlink()
            with self.assertRaises(ValueError):
                trust.verify_reviewed_handoff(output,expected_apk,expected_hosting,'0'*64)
            self.assertEqual(trust.verify_reviewed_handoff(output,expected_apk,expected_hosting,report_pin)['technical_checks'],'passed')
            assets, report=trust.android_public_assets(document,sig,keys['root'],trust.digest(keys['root']),
                checkpoint,family_keys,100,detached,pins)
            self.assertEqual(len(assets),7)
            self.assertEqual(report['root_der_sha256'],trust.digest((p/'root.der').read_bytes()))
            self.assertFalse(report['operational_approval'])
            self.assertFalse(report['publication_authorized'])
            for family in family_keys:
                self.assertEqual(assets['signed-'+family+'-public.der'],(p/(family+'.der')).read_bytes())
                self.assertEqual(assets['signed-'+family+'-delegation.sig'],detached[family])
                self.assertEqual(trust.digest(assets['signed-'+family+'-delegation.txt']),pins[family])
            for bad_sigs,bad_pins in [({**detached,'advertising':detached['security']},pins),
                (detached,{**pins,'advertising':'0'*64}),({},pins)]:
                with self.assertRaises(ValueError):
                    trust.android_public_assets(document,sig,keys['root'],trust.digest(keys['root']),
                        checkpoint,family_keys,100,bad_sigs,bad_pins)
            with self.assertRaises(ValueError):
                trust.android_delegation_message(document,b'bad',keys['root'],trust.digest(keys['root']),checkpoint,family_keys,100,'advertising')

    def test_review_gate_before_key_access(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d); feed = p/'feed'; key = p/'absent.pem'
            psl, digest = reference(p)
            feed.write_bytes(b'example.test\n')
            approved = hashlib.sha256(feed.read_bytes()).hexdigest()
            with patch.object(signer.subprocess, 'run') as openssl:
                for invalid in (None, '', '0'*64, approved.upper(), approved[:-1], 123):
                    with self.subTest(digest=invalid), self.assertRaises(ValueError):
                        signer.sign(feed,key,'synthetic',2,200,100,invalid,psl,digest)
                feed.write_bytes(b'other.test\n')
                with self.assertRaises(ValueError):
                    signer.sign(feed,key,'synthetic',2,200,100,approved,psl,digest)
                openssl.assert_not_called()
            # CLI requires the independent review digest before touching a key or output.
            output = p/'manifest'
            r = subprocess.run(['python3',str(pathlib.Path(signer.__file__)), '--feed',str(feed), '--psl',str(psl),'--psl-sha256',digest, '--key',str(key), '--source','synthetic','--sequence','2','--expires-ms','200','--output',str(output)],capture_output=True)
            self.assertEqual(r.returncode,2)
            self.assertFalse(output.exists())

    def test_family_size_gate_before_key_access(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d); feed=p/'feed'; psl,digest=reference(p)
            with patch.object(signer.subprocess,'run') as openssl:
                for family,cap in [('security',150000),('advertising',100000)]:
                    feed.write_bytes(b''.join(f'd{i}.test\n'.encode() for i in range(cap+1)))
                    with self.subTest(family=family), self.assertRaisesRegex(ValueError,'domain limit'):
                        signer.sign(feed,p/'absent','synthetic',2,200,100,hashlib.sha256(feed.read_bytes()).hexdigest(),psl,digest,family)
                openssl.assert_not_called()

    def test_suffix_gate(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d); feed = p/'feed'; key = p/'absent.pem'
            psl, digest = reference(p)
            with patch.object(signer.subprocess, 'run') as openssl:
                for domain in ('co.test', 'host.test', 'tenant.shared.test', 'google.com', 'GOOGLE.COM', 'storage.googleapis.com'):
                    feed.write_bytes((domain+'\n').encode())
                    with self.subTest(domain=domain), self.assertRaises(ValueError):
                        signer.sign(feed,key,'synthetic',2,200,100,hashlib.sha256(feed.read_bytes()).hexdigest(),psl,digest)
                feed.write_bytes(b'bad.example\n')
                approved = hashlib.sha256(feed.read_bytes()).hexdigest()
                for invalid in ('0'*64, None, ''):
                    with self.assertRaises(ValueError):
                        signer.sign(feed,key,'synthetic',2,200,100,approved,psl,invalid)
                openssl.assert_not_called()
            rules = signer.suffixes.load(psl,digest)
            for domain in ('safe.shared.test', 'sub.tenant.shared.test', 'bad.example', 'notgoogle.com'):
                self.assertFalse(signer.suffixes.blocked(domain,rules))
            psl.write_bytes(b'not a zip')
            with self.assertRaises(ValueError):
                signer.suffixes.load(psl,hashlib.sha256(psl.read_bytes()).hexdigest())

    def test_official_text_and_ancestors(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)/'psl.txt'
            raw = b'// ===BEGIN ICANN DOMAINS===\ntest\nco.test\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nmy.canva.site\n*.shared.example.test\n!safe.shared.example.test\n// ===END PRIVATE DOMAINS===\n'
            p.write_bytes(raw)
            rules = signer.suffixes.load(p, hashlib.sha256(raw).hexdigest())
            for domain in ('my.canva.site', 'canva.site', 'shared.example.test', 'example.test', 'tenant.shared.example.test'):
                self.assertTrue(signer.suffixes.blocked(domain, rules), domain)
            for domain in ('tenant.my.canva.site', 'safe.shared.example.test', 'sub.tenant.shared.example.test'):
                self.assertFalse(signer.suffixes.blocked(domain, rules), domain)
            for bad in (raw[:-35], raw.replace(b'// ===BEGIN PRIVATE DOMAINS===', b''), raw+b'bad.test\n'):
                p.write_bytes(bad)
                with self.assertRaises(ValueError):
                    signer.suffixes.load(p, hashlib.sha256(bad).hexdigest())

if __name__ == '__main__': unittest.main()
