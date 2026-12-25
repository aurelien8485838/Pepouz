#!/usr/bin/env python3
import importlib.util, hashlib, json, pathlib, tempfile, types, unittest
from unittest.mock import patch
s=importlib.util.spec_from_file_location('recipe',pathlib.Path(__file__).with_name('qualify-private-candidate.py'));m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
PIN='a'*64
class Tests(unittest.TestCase):
    def test_local_binary_review_and_cross_binding(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);u=root/'u.apk';a=root/'s.apk';r=root/'verification.json';u.write_bytes(b'unsigned');a.write_bytes(b'signed')
            up=hashlib.sha256(u.read_bytes()).hexdigest();sp=hashlib.sha256(a.read_bytes()).hexdigest();ads={'sequence':3,'domains':6538}
            final=dict(schema='pepouz-final-apk-binary-review-v1',apk_sha256=sp,version=m.VERSION,version_code=m.CODE,package=m.PKG,signer_sha256=m.CERT,binary_checks='passed',runtime_qualification=False,publication_authorized=False,signed_ads=ads,apk_bytes=6)
            review=dict(final,source_unsigned_sha256=up,payload_unchanged=True,private_candidate=True,operational_approval=False);r.write_text(json.dumps(review))
            args=types.SimpleNamespace(unsigned_apk=u,signed_apk=a,verification=r,expected_unsigned_sha256=up,sdk=root,psl=root)
            verifier=types.SimpleNamespace(inspect_unsigned=lambda *x:{'signed_ads':ads},verify=lambda *x:final)
            self.assertTrue(m.verify_local(args,verifier,lambda p:{'same':'hash'})['local_binary_reverified'])
            for k,v in [('source_unsigned_sha256','0'*64),('signer_sha256','0'*64),('version_code',37),('version','0.9.0'),('version_code',36),('publication_authorized',True),('payload_unchanged',False),('apk_bytes',True),('signed_ads',{'sequence':2})]:
                r.write_text(json.dumps(dict(review,**{k:v})))
                with self.subTest(k=k),self.assertRaises(m.Refused):m.verify_local(args,verifier,lambda p:{'same':'hash'})
            # The next candidate requires an independent version selection;
            # a valid old signed report must never satisfy code 40.
            args.candidate_version='0.8.99'
            r.write_text(json.dumps(review))
            with self.assertRaises(m.Refused):m.verify_local(args,verifier,lambda p:{'same':'hash'})
            args.candidate_version='0.8.98'
            final.update(version='0.8.98',version_code=39)
            r.write_text(json.dumps(dict(review,version='0.8.98',version_code=39)))
            self.assertEqual(m.verify_local(args,verifier,lambda p:{'same':'hash'})['version_code'],39)
            args.candidate_version='0.8.99'
            with self.assertRaises(m.Refused):m.verify_local(args,verifier,lambda p:{'same':'hash'})
            final.update(version='0.8.99',version_code=40)
            r.write_text(json.dumps(dict(review,version='0.8.99',version_code=40)))
            self.assertEqual(m.verify_local(args,verifier,lambda p:{'same':'hash'})['version_code'],40)
            args.candidate_version='0.9.4'
            with self.assertRaisesRegex(m.Refused,'SCOPED_HANDOFF'):m.verify_local(args,verifier,lambda p:{'same':'hash'})
            args.scoped_handoff=root/'handoff.json';args.scoped_handoff_sha256=PIN
            final.update(version='0.9.4',version_code=53,scoped_handoff_sha256=PIN)
            r.write_text(json.dumps(dict(review,version='0.9.4',version_code=53,scoped_handoff_sha256=PIN)))
            def scoped_check(*a,**kw):
                self.assertEqual(kw,{'scoped':(args.scoped_handoff,PIN)})
                return final
            scoped_verifier=types.SimpleNamespace(inspect_unsigned=scoped_check,verify=scoped_check)
            self.assertEqual(m.verify_local(args,scoped_verifier,lambda p:{'same':'hash'})['scoped_handoff_sha256'],PIN)
            r.write_text(json.dumps(dict(review,version='0.9.4',version_code=53,scoped_handoff_sha256='0'*64)))
            with self.assertRaisesRegex(m.Refused,'SCOPED_HANDOFF'):m.verify_local(args,scoped_verifier,lambda p:{'same':'hash'})
            del final['scoped_handoff_sha256'];del args.scoped_handoff;del args.scoped_handoff_sha256
            args.candidate_version='0.8.99'
            # Neither a different version/code pair nor a locally altered candidate is accepted.
            r.write_text(json.dumps(dict(review,version='0.8.99',version_code=39)))
            with self.assertRaises(m.Refused):m.verify_local(args,verifier,lambda p:{'same':'hash'})
            args.candidate_version='0.8.98'
            final.update(version='0.8.98',version_code=39)
            r.write_text(json.dumps(review));
            with self.assertRaisesRegex(m.Refused,'PAYLOAD_CHANGED'):m.verify_local(args,verifier,lambda p:{'different':p.name})
            r.write_text('{"schema":"a","schema":"b"}')
            with self.assertRaisesRegex(m.Refused,'DUPLICATE'):m.verify_local(args,verifier,lambda p:{})
    def test_probe_parser_refuses_duplicate_wrong_nonce_and_failure(self):
        n='1'*32;prefix=f'I/PepouzVpnProbe( 123): H4 {n} h4-protected '
        lines=[prefix+f'PASS {s} {t} {q} 1000' for s,t,q in sorted(m.EXPECTED)]+[prefix+'COMPLETE']
        self.assertEqual(len(m.verdict('\n'.join(lines),n)),12)
        for bad in (lines[:-1],lines+[lines[0]],lines[:1]+lines[:1]+lines[2:],lines[:-1]+[prefix+'FAIL'],[x.replace(n,'2'*32) for x in lines]):
            self.assertIsNone(m.verdict('\n'.join(bad),n))
    def test_bind_device_keeps_serial_private_and_uses_explicit_transport(self):
        seen=[]
        def raw(*a):
            seen.append(a)
            return 'private-serial' if a==('get-serialno',) else '0'
        d=types.SimpleNamespace(adb=raw,require_physical=lambda:None)
        self.assertEqual(m.bind_device(d),'0');d.adb('get-state')
        self.assertEqual(seen,[('get-serialno',),('-s','private-serial','shell','am','get-current-user'),('-s','private-serial','get-state')])
    def test_refused_consent_no_device_call(self):
        r=m.recipe(None,None,{'apk_sha256':PIN},lambda _:'NON')
        self.assertEqual(r['failure_stage'],'CONSENT');self.assertFalse(r['operational_approval']);self.assertEqual(r['dns'],[])
    def test_owner_unavailable_blocks_probe(self):
        d=types.SimpleNamespace(adb=lambda *a:'0');o=types.SimpleNamespace(sample=lambda *a:{'vpn_owner_observation':None})
        with self.assertRaisesRegex(m.Refused,'VPN_OWNER_NOT_VERIFIED'):m.snapshot(d,o,PIN,'0')
        row={}
        with self.assertRaises(m.Refused):m.smoke(None,lambda:(_ for _ in ()).throw(m.Refused('VPN_OWNER_NOT_VERIFIED')),row)
        self.assertNotIn('nonce',row)
    def test_probe_hash_before_command(self):
        d=types.SimpleNamespace(installed_apk_hash=lambda _: '0'*64,adb=lambda *a:self.fail('unexpected ADB mutation'))
        with self.assertRaisesRegex(m.Refused,'PROBE_MISSING_OR_DIFFERENT'):m.smoke(d,lambda:{}, {})
    def test_recipe_aggregate_pass_not_release_approval(self):
        d=types.SimpleNamespace(adb=lambda *a:'1' if a[-1]=='sys.boot_completed' else '',collect=lambda *a:{'version_code':39,'apk_sha256':PIN,'pss_kib':[40000]*5,'extended':{'process_continuity_at_samples':True}})
        values=iter([1000,1001,1002,1003,1004,1005,1006,1007,1008,1009,60,61,62,63])
        def snap(*a):return {'uptime_seconds':next(values),'vpn_owner_observation':True,'always_on_matches_candidate':True}
        counter=iter(['1'*32,'2'*32,'3'*32])
        def smoke(dev,obs,row):
            row.update(status='PASS',nonce=next(counter),before=obs(),after=obs(),records=[dict(server=s,transport=t,name=n,latency_us=1000) for s,t,n in sorted(m.EXPECTED)])
        with patch.object(m,'bind_device',return_value='0'),patch.object(m,'snapshot',side_effect=snap),patch.object(m,'smoke',side_effect=smoke):
            r=m.recipe(d,None,{'apk_sha256':PIN},lambda _:'OUI')
        self.assertEqual(r['status'],'REPORTED_SHORT_RECIPE_PASS');self.assertFalse(r['publication_authorized']);self.assertFalse(r['operational_approval']);self.assertEqual(len(r['memory']),2)
        import copy
        for change in (lambda x:x['visual'].update(onboarding=False),lambda x:x['memory'][0]['observations'].update(pss_kib=[200000]*5),lambda x:x['dns'][0]['records'].__setitem__(0,x['dns'][0]['records'][1]),lambda x:x['reboot']['after'].update(vpn_owner_observation=None),lambda x:x['dns'][1].update(nonce=x['dns'][0]['nonce'])):
            mutated=copy.deepcopy(r);change(mutated);self.assertEqual(m.report_status(mutated),'INCOMPLETE_OR_FAIL')
    def test_report_status_incomplete(self):
        self.assertEqual(m.report_status({'dns':[],'memory':[],'visual':{}}),'INCOMPLETE_OR_FAIL')


class AdsRenewalEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.renew=m.load('qualify-ads-renewal-device')

    def test_ui_only_exact_package_and_single_sequence(self):
        import xml.sax.saxutils as xml
        v=self.renew
        label="Filtre publicitaire vérifié (génération 5), valable jusqu’au 20 janvier 2027."
        text=label+"\nDernière vérification publicitaire réussie : 13 janv. 2027."
        def node(package,value):
            return '<node package='+xml.quoteattr(package)+' text='+xml.quoteattr(value)+'/>'
        def tree(*nodes):
            return '<?xml version="1.0"?><hierarchy>'+''.join(nodes)+'</hierarchy>UI hierarchy dumped to: /dev/tty'
        self.assertEqual(v.parse_ui(tree(node(m.PKG,text))),{"sequence":5,"successful_check_shown":True})
        self.assertEqual(v.parse_ui(tree(node(m.PKG,label)))["successful_check_shown"],False)
        for raw in (tree(node('other.app',text)),tree(node(m.PKG,text),node(m.PKG,text)),
                    '<!DOCTYPE hierarchy>'+tree(node(m.PKG,text)),tree(node(m.PKG,'Filtre publicitaire indisponible')),
                    'garbage',tree(node(m.PKG,text))+tree(node(m.PKG,text))):
            with self.assertRaises((ValueError,v.ET.ParseError)):v.parse_ui(raw)

    def test_collection_exact_ui_and_vpn_no_mutating_commands(self):
        v=self.renew
        commands=[]
        def adb(*args):
            commands.append(args)
            if args==('get-serialno',):return 'private-serial'
            if args==('shell','uiautomator','dump','/dev/tty'):
                return '<hierarchy><node package="fr.pepouz.app" text="Filtre publicitaire vérifié (génération 5), valable jusqu’au 20 janvier 2027. Dernière vérification publicitaire réussie : oui"/></hierarchy>'
            raise AssertionError(args)
        dev=types.SimpleNamespace(adb=adb)
        samples=iter([{'boot_id':'boot','uptime_seconds':10,'vpn_owner_observation':True},
                      {'boot_id':'boot','uptime_seconds':11,'vpn_owner_observation':True}])
        with patch.object(v.recipe,'bind_device',return_value='0'), \
             patch.object(v.recipe,'snapshot',side_effect=lambda *a:next(samples)):
            row=v.collect(dev,None,{'apk_sha256':PIN},'1'*32,5,after=True)
        self.assertEqual(commands,[('get-serialno',),('shell','uiautomator','dump','/dev/tty')])
        self.assertEqual(row['sequence'],5)
        self.assertNotIn('private-serial',json.dumps(row))

    def test_baseline_requires_independent_pin_and_same_interval(self):
        v=self.renew
        identity={'apk_sha256':PIN,'version':'0.9.4','scoped_handoff_sha256':'b'*64}
        o={'sequence':4,'device_binding':'c'*64,'boot_id':'boot','uptime_before':10,
           'uptime_after':11,'vpn_owner_before':True,'vpn_owner_after':True,'successful_check_shown':False}
        baseline=dict(schema='pepouz.ads-renewal-device.v1',status='BASELINE_OBSERVED',
                      identity=identity,seed_sequence=4,nonce='1'*32,observed_ms=100,observation=o)
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'before.json';raw=v.canonical(baseline);p.write_bytes(raw)
            self.assertEqual(v.baseline_read(p,hashlib.sha256(raw).hexdigest(),identity,4),baseline)
            with self.assertRaises(ValueError):v.baseline_read(p,'0'*64,identity,4)
        after=dict(o,sequence=5,uptime_before=20,uptime_after=21,successful_check_shown=True)
        v.compare(baseline,after,200)
        for change in (dict(sequence=4),dict(sequence=6),dict(boot_id='changed'),dict(device_binding='d'*64),
                       dict(uptime_before=10),dict(successful_check_shown=False)):
            with self.assertRaises(ValueError):v.compare(baseline,dict(after,**change),200)

    def test_real_signed_successor_scope_and_expiry(self):
        v=self.renew
        fixture=m.load('test-private-production').ScopedCandidate
        fixture.setUpClass()
        self.addCleanup(fixture.tearDownClass)
        f=fixture();s=f.v;files=f.files
        raw=s.canonical(f.report_for(files));pin=s.sha(raw)
        handoff=f.work/'hand';(handoff/'android').mkdir(parents=True)
        report=handoff/'handoff.json';report.write_bytes(raw)
        for n,b in files.items():(handoff/'android'/n).write_bytes(b)
        manifest=f.work/'next-manifest'
        def wire(seq,expiry,key):
            text=(f'pepouze.advertising-feed.v1\nadaway\n{seq}\n{expiry}\n{len(files[s.BODY])}\n'
                  f'{s.sha(files[s.BODY])}\n').encode()
            return text+s.openssl('dgst','-sha256','-sign',f.keys[key],data=text).hex().encode()+b'\n'
        original=v.load
        def loader(name):
            return types.SimpleNamespace(PSL=f.psl_pin) if name=='verify-final-apk' else original(name)
        with patch.object(v,'load',side_effect=loader):
            good=wire(5,f.now+20*s.DAY,'delegate');manifest.write_bytes(good)
            self.assertEqual(v.verify_successor(report,pin,manifest,s.sha(good),f.psl,f.now)['sequence'],5)
            with self.assertRaises(ValueError):v.verify_successor(report,pin,manifest,'0'*64,f.psl,f.now)
            for bad in (wire(4,f.now+20*s.DAY,'delegate'),wire(6,f.now+20*s.DAY,'delegate'),
                        wire(5,f.expiry,'delegate'),wire(5,f.now+20*s.DAY,'root')):
                manifest.write_bytes(bad)
                with self.assertRaises((ValueError,v.subprocess.CalledProcessError)):
                    v.verify_successor(report,pin,manifest,s.sha(bad),f.psl,f.now)

if __name__=='__main__':unittest.main(verbosity=2)
