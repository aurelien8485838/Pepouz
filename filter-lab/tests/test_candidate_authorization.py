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
                'modulus_id':trust.identity(self.public[family],pin)[0],'floor':10}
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
        args=self.inputs(); plan=m.reserve(self.db,**args)
        self.assertLess(m.milliseconds(plan['expires_at']),MS+DAY)
        def key(family,pin):
            self.assertEqual(family,'security')
            return self.private[family]
        wire,receipt=m.sign_reserved(self.db,plan,key,clock_ms=lambda:MS,**args)
        self.assertTrue(wire.startswith(b'pepouze.security-feed.v1\n'))
        self.assertEqual(receipt['verified']['sequence'],11)
        self.assertFalse(receipt['publication_authorized'])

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

