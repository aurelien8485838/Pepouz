"""Actual RSA review delegation; all keys/corpora are synthetic and disposable."""
import io
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import candidate_authorization as m
import registry as r
import trust_policy as trust
import test_production as fixtures
import test_end_to_end as full
import production
import renewal_authorization as renewal
import candidate_cycle as cc
import candidate_package as package
import host_readback
import renewal_cycle as hc
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

NOW=fixtures.NOW
MS=m.milliseconds(NOW)
DAY=86400000


class CandidateAuthorizationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp=tempfile.TemporaryDirectory();cls.addClassCleanup(temp.cleanup)
        cls.root=Path(temp.name);cls.private={};cls.public={}
        for name in ('root','reviewer','advertising','security'):
            key=cls.root/(name+'.key');pub=cls.root/(name+'.pub')
            subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(key)],
                           check=True,capture_output=True,timeout=60)
            key.chmod(0o600)
            subprocess.run(['openssl','pkey','-in',str(key),'-pubout','-out',str(pub)],check=True,capture_output=True,timeout=15)
            cls.private[name]=key;cls.public[name]=pub.read_bytes()

    def sign(self, document, name):
        return subprocess.run(['openssl','dgst','-sha256','-sign',str(self.private[name])],
                   input=document,check=True,capture_output=True,timeout=15).stdout

    def setUp(self):
        self.family='advertising'
        self.db=sqlite3.connect(':memory:',isolation_level=None);self.addCleanup(self.db.close)
        # Real statistical gates, including an independently sized synthetic corpus.
        names=[f'ads{i}.test' for i in range(300)]
        f=fixtures.ProductionTest();f.setUp();self.addCleanup(f.doCleanups);self.registry=f.f
        f.val=fixtures.corpus([(n,'positive') for n in names]+[(f'good{i}.test','negative') for i in range(3000)])
        for k in (1,2):
            f.f.record(f.f.source(k,family='advertising',category='sdk',
                       body=('\n'.join(names+[f'extra{k}.test'])+'\n').encode()),names)
        report,self.bundle=f.run_production(('domain,category\n'+''.join(n+',sdk\n' for n in names)).encode())
        self.assertTrue(report['candidate_ready'])
        with zipfile.ZipFile(io.BytesIO(self.bundle)) as z:self.body=z.read('candidate.txt')
        self.notice=b'Synthetic attribution, not production rights\n'
        self.policy={'schema':'pepouz.filterlab.trust.rehearsal.v1','epoch':1,
                     'issued_ms':MS-DAY,'expires_ms':MS+30*DAY,'previous_sha256':None,
                     'families':{},'revoked':[]}
        for family in trust.FAMILIES:
            pin=trust.digest(self.public[family])
            self.policy['families'][family]={'source':'rehearsal-'+family,'key_sha256':pin,
                'modulus_id':trust.identity(self.public[family],pin)[0],'floor':9}
        self.doc=trust.canonical(self.policy);self.checkpoint=(1,trust.digest(self.doc))

    def inputs(self, grant_changes=None, review_changes=None, reviewer='reviewer'):
        grant={'schema':'pepouz.filterlab.candidate-review.grant.v1','policy_sha256':self.checkpoint[1],
               'reviewer_key_sha256':trust.digest(self.public[reviewer]),'families':['advertising','security'],
               'issued_ms':MS-DAY,'expires_ms':MS+7*DAY,'maximum_sequence':20}
        grant.update(grant_changes or {});g=trust.canonical(grant)
        review={'schema':'pepouz.filterlab.candidate-review.approval.v1','grant_sha256':trust.digest(g),
               'family':self.family,'source':'rehearsal-'+self.family,'bundle_sha256':trust.digest(self.bundle),
               'body_sha256':trust.digest(self.body),'attribution_sha256':trust.digest(self.notice),
               'psl_sha256':self.registry.ph,'accepted_sequence':10,'maximum_sequence':11,
               'issued_ms':MS,'expires_ms':MS+DAY,'rights_reviewed':True,'corpus_reviewed':True}
        review.update(review_changes or {});a=trust.canonical(review)
        return dict(policy_document=self.doc,policy_signature=self.sign(self.doc,'root'),root_key=self.public['root'],
                    root_pin=trust.digest(self.public['root']),checkpoint=self.checkpoint,
                    family_keys={f:self.public[f] for f in trust.FAMILIES},grant=g,grant_signature=self.sign(g,'root'),
                    grant_pin=trust.digest(g),reviewer_key=self.public[reviewer],review=a,review_signature=self.sign(a,reviewer),
                    bundle=self.bundle,attribution=self.notice,psl=self.registry.psl,psl_hash=self.registry.ph,
                    accepted_sequence=10,now_ms=MS,registry_db=self.registry.db)

    def renewal_inputs(self, *, seq=10, body=b'old.test\n', predecessor=None, now=MS):
        expires=MS+DAY
        if predecessor is None:
            canonical=(f'pepouze.advertising-feed.v1\nrehearsal-advertising\n{seq}\n{expires}\n'
                       f'{len(body)}\n{trust.digest(body)}\n').encode()
            predecessor=canonical+self.sign(canonical,'advertising').hex().encode()+b'\n'
        authorization={'schema':'pepouz.filterlab.unchanged-renewal.authorization.v1','family':'advertising',
                       'policy_sha256':self.checkpoint[1],'source':'rehearsal-advertising',
                       'key_sha256':trust.digest(self.public['advertising']),'body_sha256':trust.digest(body),
                       'attribution_sha256':trust.digest(self.notice),'psl_sha256':self.registry.ph,
                       'issued_ms':MS-DAY,'expires_ms':MS+30*DAY,'minimum_sequence':10,
                       'maximum_sequence':20,'rights_reviewed':True}
        doc=trust.canonical(authorization)
        return dict(policy_document=self.doc,policy_signature=self.sign(self.doc,'root'),root_key=self.public['root'],
                    root_pin=trust.digest(self.public['root']),checkpoint=self.checkpoint,
                    family_keys={f:self.public[f] for f in trust.FAMILIES},authorization=doc,
                    authorization_signature=self.sign(doc,'root'),authorization_pin=trust.digest(doc),
                    predecessor=predecessor,predecessor_pin=trust.digest(predecessor),accepted_sequence=seq,
                    body=body,attribution=self.notice,psl=self.registry.psl,psl_hash=self.registry.ph,now_ms=now)

    def draft_inputs(self):
        args=self.inputs()
        args.pop('review');args.pop('review_signature')
        args.update(family=self.family,bundle_pin=trust.digest(self.bundle),
                    attribution_pin=trust.digest(self.notice),maximum_sequence=11,
                    maximum_expiry_ms=MS+DAY)
        return args

    def test_unsigned_draft_requires_independent_attestation_and_uses_no_journal(self):
        args=self.draft_inputs()
        before=self.registry.db.total_changes
        result=m.draft_review(**args)
        draft=result['draft']
        self.assertFalse(draft['rights_reviewed'])
        self.assertFalse(draft['corpus_reviewed'])
        self.assertFalse(result['sequence_consumed'])
        self.assertFalse(result['publication_authorized'])
        self.assertEqual(self.registry.db.total_changes,before)
        self.assertEqual(self.db.execute("SELECT count(*) FROM sqlite_master WHERE type='table'").fetchone()[0],0)
        inputs=self.inputs()
        def install_review(doc):
            inputs['review']=trust.canonical(doc)
            inputs['review_signature']=self.sign(inputs['review'],'reviewer')
        install_review(draft)
        with self.assertRaises(ValueError):m.reserve(self.db,**inputs)
        # Synthetic independent reviewer explicitly attests only in this test.
        install_review(dict(draft,rights_reviewed=True,corpus_reviewed=True))
        plan=m.reserve(self.db,**inputs)
        self.assertEqual(plan['sequence'],11)
        self.assertLessEqual(m.milliseconds(plan['expires_at']),result['safe_expiry_ms'])
        self.assertEqual(plan['signature'],'forbidden')

    def test_draft_refuses_changed_pins_invalid_grant_and_stale_evidence(self):
        args=self.draft_inputs()
        for changed in ({'bundle_pin':'0'*64},{'attribution_pin':'0'*64},
                        {'maximum_sequence':21},{'maximum_expiry_ms':MS+8*DAY},
                        {'grant_signature':b'x'*256},{'reviewer_key':self.public['advertising']}):
            with self.subTest(changed=list(changed)):
                with self.assertRaises(ValueError):m.draft_review(**dict(args,**changed))
        row=self.registry.db.execute("SELECT config_hash FROM sources WHERE id='s1'").fetchone()
        r.begin_acquisition(self.registry.db,'s1',row['config_hash'],NOW)
        with self.assertRaisesRegex(ValueError,'current evidence'):
            m.draft_review(**args)

    def test_draft_input_directory_and_cli(self):
        import prepare_candidate_review as draft_cli
        import contextlib
        import json
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); folder=root/'input';folder.mkdir()
            args=self.draft_inputs()
            files={'policy.json':args['policy_document'],'policy.sig':args['policy_signature'],
                   'root-public.pem':args['root_key'],'grant.json':args['grant'],
                   'grant.sig':args['grant_signature'],'reviewer-public.pem':args['reviewer_key'],
                   'candidate.zip':args['bundle'],'ATTRIBUTION.txt':args['attribution'],
                   'public_suffix_list.dat':self.registry.psl.read_bytes(),
                   **{f+'-public.pem':args['family_keys'][f] for f in trust.FAMILIES}}
            for n,data in files.items():(folder/n).write_bytes(data)
            pins={'schema':'pepouz.filterlab.review-draft-input.v1','root_sha256':args['root_pin'],
                  'policy_epoch':self.checkpoint[0],'policy_sha256':self.checkpoint[1],
                  'grant_sha256':args['grant_pin'],'bundle_sha256':args['bundle_pin'],
                  'attribution_sha256':args['attribution_pin'],'psl_sha256':args['psl_hash'],
                  **{k:args[k] for k in ('family','accepted_sequence','maximum_sequence','maximum_expiry_ms')}}
            raw=trust.canonical(pins);pin=root/'pins.json';pin.write_bytes(raw)
            registry=root/'registry.sqlite'
            with contextlib.closing(sqlite3.connect(registry)) as db:self.registry.db.backup(db)
            output=root/'draft.json'
            cli=['--input-dir',str(folder),'--pins',str(pin),'--pins-sha256',trust.digest(raw),
                 '--registry',str(registry),'--output',str(output)]
            with patch.object(draft_cli.time,'time_ns',return_value=MS*1000000),contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(draft_cli.main(cli),0)
            report=json.loads(out.getvalue());result=json.loads(output.read_bytes())
            self.assertEqual(report['draft_sha256'],trust.digest(output.read_bytes()))
            self.assertFalse(result['draft']['rights_reviewed'])
            (folder/'candidate.zip').write_bytes(b'tampered')
            with self.assertRaises(ValueError):draft_cli.prepare(folder,pin,trust.digest(raw),self.registry.db,MS)

    def test_cycle_to_draft_uses_latest_bundle_without_manual_export(self):
        import prepare_candidate_review as draft_cli
        import cycle
        import json
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); folder=root/'input';folder.mkdir()
            args=self.draft_inputs()
            files={'policy.json':args['policy_document'],'policy.sig':args['policy_signature'],
                   'root-public.pem':args['root_key'],'grant.json':args['grant'],
                   'grant.sig':args['grant_signature'],'reviewer-public.pem':args['reviewer_key'],
                   'ATTRIBUTION.txt':args['attribution'],'public_suffix_list.dat':self.registry.psl.read_bytes(),
                   **{f+'-public.pem':args['family_keys'][f] for f in trust.FAMILIES}}
            for n,data in files.items():(folder/n).write_bytes(data)
            config='a'*64
            pins={'schema':'pepouz.filterlab.review-cycle-input.v1','root_sha256':args['root_pin'],
                  'policy_epoch':self.checkpoint[0],'policy_sha256':self.checkpoint[1],
                  'grant_sha256':args['grant_pin'],'cycle_config_sha256':config,
                  'attribution_sha256':args['attribution_pin'],'psl_sha256':args['psl_hash'],
                  **{k:args[k] for k in ('family','accepted_sequence','maximum_sequence','maximum_expiry_ms')}}
            raw=trust.canonical(pins);pin=root/'pins.json';pin.write_bytes(raw)
            cycles=cycle.connect(':memory:');self.addCleanup(cycles.close)
            with zipfile.ZipFile(io.BytesIO(self.bundle)) as z:
                manifest=json.loads(z.read('manifest.json'))
            cycle.run(cycles,self.family,NOW,lambda *_:(manifest,self.bundle),config)
            before=cycles.total_changes
            result=draft_cli.prepare(folder,pin,trust.digest(raw),self.registry.db,MS,cycle_db=cycles)
            self.assertFalse(result['bundle_independently_pinned'])
            self.assertEqual(result['cycle_identity']['bundle_sha256'],trust.digest(self.bundle))
            self.assertFalse(result['draft']['corpus_reviewed'])
            self.assertEqual(before,cycles.total_changes)
            # A failed newer attempt holds the previously prepared candidate.
            later='2026-12-07T12:01:00Z'
            cycle.run(cycles,self.family,later,
                      lambda f,a:(dict(manifest,as_of=a,candidate_ready=False),self.bundle),
                      config,urgent='new-refusal')
            with self.assertRaises(ValueError):
                draft_cli.prepare(folder,pin,trust.digest(raw),self.registry.db,MS+60000,cycle_db=cycles)

    def test_two_routes_compete_and_acknowledgement_unblocks(self):
        args=self.inputs(); old=self.renewal_inputs()
        p=m.reserve(self.db,**args)
        with self.assertRaisesRegex(ValueError,'competing automatic'):renewal.reserve(self.db,**old)
        self.assertEqual(self.db.execute('SELECT sequence FROM rehearsal_sequences').fetchone()[0],11)
        wire,_=m.sign_reserved(self.db,p,lambda *_:self.private['advertising'],clock_ms=lambda:MS,**args)
        new=self.renewal_inputs(seq=11,body=self.body,predecessor=wire)
        q=renewal.reserve(self.db,**new)
        self.assertEqual(q['sequence'],12)
        self.assertEqual(renewal.reserve(self.db,**new),q)
        with self.assertRaises(ValueError):m.preflight(self.db,p,**args)
        self.assertEqual(self.db.execute('SELECT sequence FROM rehearsal_sequences').fetchone()[0],12)
        self.assertEqual(self.db.execute('SELECT count(*) FROM automatic_signing_plans').fetchone()[0],0)

    def test_renewal_first_blocks_candidate_and_old_journal_migrates(self):
        old=self.renewal_inputs(); p=renewal.reserve(self.db,**old)
        # Reconstruct the legacy single-table layout; reopening preserves its reservation.
        self.db.execute('DROP TABLE automatic_signing_plans')
        self.db.execute('DROP TABLE rehearsal_sequences')
        self.assertEqual(renewal.reserve(self.db,**old),p)
        self.assertEqual(self.db.execute('SELECT sequence FROM rehearsal_sequences').fetchone()[0],11)
        with self.assertRaisesRegex(ValueError,'competing renewal'):m.reserve(self.db,**self.inputs())
        args=self.inputs(review_changes={'accepted_sequence':11,'maximum_sequence':12})
        args['accepted_sequence']=11
        next_plan=m.reserve(self.db,**args)
        self.assertEqual(next_plan['sequence'],12)
        with self.assertRaises(ValueError):renewal.reserve(self.db,**old)
        self.assertEqual(self.db.execute('SELECT count(*) FROM unchanged_renewal').fetchone()[0],0)

    def test_expired_candidate_does_not_reuse_its_sequence(self):
        args=self.inputs(review_changes={'expires_ms':MS+60000})
        p=m.reserve(self.db,**args)
        q=renewal.reserve(self.db,**self.renewal_inputs(now=MS+60000))
        self.assertEqual((p['sequence'],q['sequence']),(11,12))
        self.assertEqual(self.db.execute('SELECT sequence FROM rehearsal_sequences').fetchone()[0],12)

    def test_concurrent_routes_use_one_private_journal(self):
        args=self.inputs(); old=self.renewal_inputs()
        with tempfile.TemporaryDirectory() as tmp:
            journal=Path(tmp)/'journal.sqlite'; registry=Path(tmp)/'registry.sqlite'
            connection=sqlite3.connect(registry);self.registry.db.backup(connection);connection.close()
            barrier=Barrier(2)
            def run(route):
                db=sqlite3.connect(journal,isolation_level=None,timeout=15)
                current=sqlite3.connect(registry,isolation_level=None)
                try:
                    barrier.wait(timeout=10)
                    try:
                        if route=='candidate':
                            return m.reserve(db,**dict(args,registry_db=current))
                        return renewal.reserve(db,**old)
                    except ValueError as exc:
                        self.assertIn('competing',str(exc))
                        return None
                finally:current.close();db.close()
            with ThreadPoolExecutor(max_workers=2) as pool:
                tasks=[pool.submit(run,route) for route in ('candidate','renewal')]
                results=[task.result(timeout=30) for task in tasks]
            self.assertEqual(sum(p is not None for p in results),1)
            db=sqlite3.connect(journal)
            try:
                self.assertEqual(db.execute('SELECT sequence FROM rehearsal_sequences').fetchone()[0],11)
                self.assertEqual(sum(db.execute('SELECT count(*) FROM '+n).fetchone()[0]
                                     for n in ('automatic_signing_plans','unchanged_renewal')),1)
            finally:db.close()

    def test_new_candidate_atomic_snapshot_and_recovery(self):
        old=self.renewal_inputs()
        previous={'_headers':hc.HEADERS,'signed-advertising-manifest.txt':old['predecessor'],
                  'signed-advertising-domains.txt':old['body'],'signed-advertising-ATTRIBUTION.txt':self.notice,
                  'signed-security-manifest.txt':b'peer-manifest','signed-security-domains.txt':b'peer.test\n',
                  'signed-security-ATTRIBUTION.txt':b'peer notice'}
        pins={n:trust.digest(b) for n,b in previous.items()}
        host=hc.connect(':memory:');self.addCleanup(host.close);hc.initialize(host,previous,pins)
        args=self.inputs()
        def unavailable(*_):raise OSError('fixture signing unavailable')
        with self.assertRaises(OSError):cc.tick(host,self.db,pins,unavailable,clock_ms=lambda:MS,**args)
        self.assertEqual(hc.observe(host,pins),previous)
        plan=m.reserve(self.db,**args)
        result=cc.tick(host,self.db,pins,lambda *_:self.private['advertising'],clock_ms=lambda:MS,**args)
        self.assertTrue(result['local_atomic_activation'])
        self.assertFalse(result['publication_authorized'])
        updated=hc.observe(host,result['files_sha256'])
        self.assertEqual(updated['signed-advertising-domains.txt'],self.body)
        self.assertTrue(all(updated[n]==previous[n] for n in previous if n.startswith('signed-security-')))
        self.assertEqual(cc.recover_activated(host,self.db,previous,pins,plan,**args),result)
        with self.assertRaises(ValueError):cc.tick(host,self.db,pins,lambda *_:self.fail('stale host used key'),clock_ms=lambda:MS,**args)

    def test_private_package_export_readback_and_recovery(self):
        old=self.renewal_inputs()
        previous={'_headers':hc.HEADERS,'signed-advertising-manifest.txt':old['predecessor'],
                  'signed-advertising-domains.txt':old['body'],'signed-advertising-ATTRIBUTION.txt':self.notice}
        pins={n:trust.digest(b) for n,b in previous.items()}
        args=self.inputs();args['clock_ms']=lambda:MS
        def forbidden(*_):self.fail('key requested for reopening or readback')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);private=root/'private.zip';public=root/'public.zip'
            with patch.object(package.os,'link',side_effect=OSError('disk interrupted')):
                with self.assertRaises(OSError):
                    package.stage(self.db,private,previous,pins,lambda *_:self.private['advertising'],**args)
            self.assertFalse(private.exists())
            plan=m.reserve(self.db,**{k:v for k,v in args.items() if k!='clock_ms'})
            report=package.stage(self.db,private,previous,pins,lambda *_:self.private['advertising'],**args)
            self.assertEqual(report['plan'],plan)
            self.assertEqual(package.stage(self.db,private,previous,pins,forbidden,**args),report)
            data,_=package.check(self.db,private,previous,pins,**args)
            exported=package.export(self.db,private,public,previous,pins,**args)
            self.assertEqual(package.export(self.db,private,public,previous,pins,**args),exported)
            with zipfile.ZipFile(public) as z:
                self.assertEqual(set(z.namelist()),set(previous))
                self.assertNotIn(package.RECEIPT,z.namelist())
                self.assertEqual(z.read('signed-advertising-domains.txt'),self.body)
            preflight=package.preflight_host(self.db,private,previous,pins,fetcher=lambda n,k:previous.get(n),**args)
            self.assertEqual(preflight['status'],'PREDECESSOR_MATCHED_QUALIFICATION_ONLY')
            self.assertEqual(preflight['target_snapshot_sha256'],exported['snapshot_sha256'])
            with self.assertRaises(ValueError):
                package.preflight_host(self.db,private,previous,pins,fetcher=lambda n,k:data.get(n),**args)
            verified=package.readback(self.db,private,previous,pins,fetcher=lambda n,k:data.get(n),**args)
            self.assertTrue(verified['known_endpoints_verified'])
            self.assertFalse(verified['publication_authorized'])
            self.assertEqual(verified['snapshot_sha256'],exported['snapshot_sha256'])
            def mixed(name,limit):
                return previous.get(name) if name.endswith('-manifest.txt') else data.get(name)
            with self.assertRaises(ValueError):
                package.readback(self.db,private,previous,pins,fetcher=mixed,**args)
            with self.assertRaises(ValueError):package.readback(self.db,private,previous,pins,**args)
            # Archive receipt is not a trusted authority; reject extra files and changed bytes.
            bad=root/'bad.zip'
            with zipfile.ZipFile(private) as source,zipfile.ZipFile(bad,'w') as target:
                for name in source.namelist():
                    target.writestr(name,b'tampered' if name.endswith('-domains.txt') else source.read(name))
            with self.assertRaises(ValueError):package.stage(self.db,bad,previous,pins,forbidden,**args)
            self.assertEqual(self.db.execute('SELECT sequence FROM rehearsal_sequences').fetchone()[0],11)
            r.disable(self.registry.db,'s2',NOW)
            with self.assertRaises(ValueError):package.export(self.db,private,root/'revoked.zip',previous,pins,**args)
            self.assertFalse((root/'revoked.zip').exists())

    def test_candidate_request_strict_public_inventory(self):
        args=self.inputs();old=self.renewal_inputs()
        previous={'_headers':hc.HEADERS,'signed-advertising-manifest.txt':old['predecessor'],
                  'signed-advertising-domains.txt':old['body'],'signed-advertising-ATTRIBUTION.txt':self.notice}
        pins={n:trust.digest(b) for n,b in previous.items()}
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);review=root/'review';snapshot=root/'snapshot';review.mkdir();snapshot.mkdir()
            members={'policy.json':args['policy_document'],'policy.sig':args['policy_signature'],
                     'root-public.pem':args['root_key'],'grant.json':args['grant'],'grant.sig':args['grant_signature'],
                     'reviewer-public.pem':args['reviewer_key'],'review.json':args['review'],'review.sig':args['review_signature'],
                     'candidate.zip':args['bundle'],'ATTRIBUTION.txt':args['attribution'],
                     'public_suffix_list.dat':args['psl'].read_bytes(),
                     **{f+'-public.pem':k for f,k in args['family_keys'].items()}}
            for n,b in members.items():(review/n).write_bytes(b)
            for n,b in previous.items():(snapshot/n).write_bytes(b)
            record={'schema':'pepouz.filterlab.candidate-input.v1','root_sha256':args['root_pin'],
                    'policy_epoch':1,'policy_sha256':args['checkpoint'][1],'grant_sha256':args['grant_pin'],
                    'review_sha256':trust.digest(args['review']),'psl_sha256':args['psl_hash'],
                    'family':'advertising','accepted_sequence':10,'snapshot_sha256':pins,'bootstrap_security':False}
            path=root/'pins.json';raw=trust.canonical(record);path.write_bytes(raw)
            files,observed,bootstrap,loaded=package.load_request(review,snapshot,path,trust.digest(raw))
            self.assertEqual((files,observed,bootstrap),(previous,pins,False))
            self.assertEqual(loaded['bundle'],self.bundle)
            (review/'private.key').write_bytes(b'never include')
            with self.assertRaisesRegex(ValueError,'inventory'):package.load_request(review,snapshot,path,trust.digest(raw))

    def test_real_review_to_delegated_signing_and_retry(self):
        args=self.inputs(); plan=m.reserve(self.db,**args)
        self.assertEqual(plan['sequence'],11)
        self.assertEqual(m.reserve(self.db,**dict(args,now_ms=MS+1000)),plan)
        calls=[]
        def key(f,pin):
            calls.append((f,pin));self.assertEqual(f,'advertising')
            self.assertEqual(pin,trust.identity(self.public[f],trust.digest(self.public[f]))[1])
            return self.private[f]
        first,receipt=m.sign_reserved(self.db,plan,key,clock_ms=lambda:MS,**args)
        self.assertEqual(receipt['verified']['sequence'],11)
        self.assertEqual(receipt['hosting_files_sha256']['signed-advertising-domains.txt'],trust.digest(self.body))
        self.assertFalse(receipt['publication_authorized'])
        second,_=m.sign_reserved(self.db,plan,key,clock_ms=lambda:MS+1000,**args)
        self.assertEqual(first,second);self.assertEqual(len(calls),2)
        ticks=iter([MS]*4+[m.milliseconds(plan['expires_at'])])
        with self.assertRaisesRegex(ValueError,'deadline passed'):
            m.sign_reserved(self.db,plan,key,clock_ms=lambda:next(ticks),**args)
        bad=first[:-2]+(b'0' if first[-2:-1]!=b'0' else b'1')+b'\n'
        with self.assertRaises((ValueError,subprocess.SubprocessError)): m.review_signed(self.db,plan,bad,**args)

    def test_security_real_automatic_selection_and_delegated_signature(self):
        self.family='security'
        f=fixtures.ProductionTest();f.setUp();self.addCleanup(f.doCleanups);self.registry=f.f
        names=[f'phishing{i}.test' for i in range(3000)]
        negatives=[f'legitimate{i}.test' for i in range(30000)]
        for k in (1,2):
            f.f.record(f.f.source(k,body=('\n'.join(names+[f'extra{k}.test'])+'\n').encode()),names)
        report,self.bundle=production.produce(f.f.db,'security',None,
            full.corpus(names,negatives,'phishing'),full.corpus([],['dev.test'],'phishing'),
            f.policy,f.f.psl,f.f.ph,NOW)
        self.assertTrue(report['candidate_ready'])
        with zipfile.ZipFile(io.BytesIO(self.bundle)) as z:self.body=z.read('candidate.txt')
        import cycle
        cycles=cycle.connect(':memory:');self.addCleanup(cycles.close)
        config='c'*64
        cycle.run(cycles,'security',NOW,lambda *_:(report,self.bundle),config)
        selected,identity=cycle.latest_for_review(cycles,'security',config,NOW)
        draft=m.draft_review(**dict(self.draft_inputs(),bundle=selected,bundle_pin=identity['bundle_sha256']))
        self.assertFalse(draft['draft']['rights_reviewed'])
        # Only the synthetic independent reviewer attests and signs the draft.
        approved=trust.canonical(dict(draft['draft'],rights_reviewed=True,corpus_reviewed=True))
        args=self.inputs()
        args.update(review=approved,review_signature=self.sign(approved,'reviewer'))
        # Security may renew byte-identical content, but only through this
        # fresh independent review and current registry proof.
        expiry=MS+60000
        canonical=(f'pepouze.security-feed.v1\nrehearsal-security\n10\n{expiry}\n'
                   f'{len(self.body)}\n{trust.digest(self.body)}\n').encode()
        predecessor=canonical+self.sign(canonical,'security').hex().encode()+b'\n'
        old=self.renewal_inputs()
        previous={'_headers':hc.HEADERS,
                  'signed-advertising-manifest.txt':old['predecessor'],
                  'signed-advertising-domains.txt':old['body'],
                  'signed-advertising-ATTRIBUTION.txt':old['attribution'],
                  'signed-security-manifest.txt':predecessor,
                  'signed-security-domains.txt':self.body,
                  'signed-security-ATTRIBUTION.txt':self.notice}
        pins=hc._inventory(previous)
        host=hc.connect(':memory:');self.addCleanup(host.close);hc.initialize(host,previous,pins)
        calls=[]
        def key(family,pin):
            self.assertEqual(family,'security');calls.append(family)
            return self.private[family]
        result=cc.tick(host,self.db,pins,key,clock_ms=lambda:MS,**args)
        self.assertEqual(result['sequence'],11)
        image=hc.observe(host,result['files_sha256'])
        wire=image['signed-security-manifest.txt']
        self.assertTrue(wire.startswith(b'pepouze.security-feed.v1\n'))
        self.assertGreater(int(wire.split(b'\n')[3]),expiry)
        self.assertLess(int(wire.split(b'\n')[3]),MS+DAY)
        self.assertEqual([n for n in image if image[n]!=previous[n]],['signed-security-manifest.txt'])
        self.assertFalse(result['publication_authorized'])
        row=self.registry.db.execute("SELECT config_hash FROM sources WHERE id='s1'").fetchone()
        r.begin_acquisition(self.registry.db,'s1',row['config_hash'],NOW)
        later=self.inputs(review_changes={'accepted_sequence':11,'maximum_sequence':12})
        later['accepted_sequence']=11
        with self.assertRaisesRegex(ValueError,'current evidence'):
            cc.tick(host,self.db,result['files_sha256'],lambda *_:self.fail('stale proof reached signer'),
                    clock_ms=lambda:MS,**later)
        self.assertEqual(hc.observe(host,result['files_sha256']),image)
        self.assertEqual(calls,['security'])

    def test_reject_unauthorized_requests_without_reserving(self):
        cases=[self.inputs(reviewer='advertising'),self.inputs(reviewer='root'),
               self.inputs(grant_changes={'families':['security']}),self.inputs(review_changes={'corpus_reviewed':False}),
               self.inputs(review_changes={'rights_reviewed':False}),self.inputs(review_changes={'expires_ms':MS}),
               self.inputs(review_changes={'maximum_sequence':21}),self.inputs(review_changes={'accepted_sequence':9}),
               self.inputs(review_changes={'body_sha256':'0'*64}),
               self.inputs(review_changes={'issued_ms':MS-1000})]
        args=self.inputs()
        cases.extend([dict(args,review_signature=b'x'*256),dict(args,grant_pin='0'*64),
                      dict(args,attribution=b'tampered'),dict(args,psl_hash='0'*64),dict(args,accepted_sequence=11)])
        for case in cases:
            with self.subTest(case=cases.index(case)),self.assertRaises(ValueError):m.reserve(self.db,**case)
        self.assertEqual(self.db.execute("SELECT count(*) FROM sqlite_master WHERE type='table'").fetchone()[0],0)

    def test_revocation_missing_plan_wrong_key_and_slow_supplier(self):
        args=self.inputs();plan=m.reserve(self.db,**args)
        def forbidden(*_):self.fail('key accessed before authorization')
        with self.assertRaises(ValueError):m.sign_reserved(self.db,dict(plan,sequence=12),forbidden,clock_ms=lambda:MS,**args)
        with self.assertRaises(ValueError):m.sign_reserved(self.db,plan,lambda *_:self.private['security'],clock_ms=lambda:MS,**args)
        time=iter([MS,MS+DAY])
        with patch.object(trust,'sign_reviewed_family',side_effect=AssertionError('expired signing')):
            with self.assertRaises(ValueError):m.sign_reserved(self.db,plan,lambda *_:self.private['advertising'],clock_ms=lambda:next(time),**args)
        r.disable(self.registry.db,'s2',NOW)
        with self.assertRaises(ValueError):m.sign_reserved(self.db,plan,forbidden,clock_ms=lambda:MS,**args)

    def test_sequence_ceiling_is_atomic(self):
        args=self.inputs(); self.db.execute('CREATE TABLE rehearsal_sequences(family TEXT PRIMARY KEY,sequence INTEGER NOT NULL)')
        self.db.execute("INSERT INTO rehearsal_sequences VALUES ('advertising',11)")
        with self.assertRaisesRegex(ValueError,'sequence authorization exhausted'):m.reserve(self.db,**args)
        self.assertEqual(self.db.execute('SELECT sequence FROM rehearsal_sequences').fetchone()[0],11)
        self.assertIsNone(self.db.execute("SELECT 1 FROM sqlite_master WHERE name='automatic_signing_plans'").fetchone())

