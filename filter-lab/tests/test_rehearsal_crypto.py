import sqlite3
import unittest
from unittest.mock import patch
import subprocess
import test_production as fixtures
import registry as r
import signing_plan as s
import rehearsal_crypto as crypto

class CryptoRehearsalTest(unittest.TestCase):
    def setUp(self):
        self.inputs={}
        self.fixtures={}
        for family,cat in [('advertising','sdk'),('security','phishing')]:
            f=fixtures.ProductionTest(); f.setUp(); self.addCleanup(f.doCleanups); self.fixtures[family]=f.f
            for n in (1,2): f.f.record(f.f.source(n,family=family,category=cat))
            with patch.object(fixtures.p.q,'evaluate',return_value={'quality_candidate':True,'validation_freshness':{cat:{'count':1,'stale':0,'unknown_interval':0,'review_hours':720 if family=='advertising' else 24,'oldest':fixtures.NOW,'newest':fixtures.NOW}},'family':family,'as_of':fixtures.NOW,'candidate':{'sha256':r.digest(b'bad.test\n')}}):
                _,bundle=fixtures.p.produce(f.f.db,family,f'domain,category\nbad.test,{cat}\n'.encode(),f.val,f.dev,f.policy,f.f.psl,f.f.ph,fixtures.NOW)
            db=sqlite3.connect(':memory:',isolation_level=None); self.addCleanup(db.close)
            plan=s.reserve(db,bundle,r.digest(bundle),family,'rehearsal-only',10,fixtures.NOW,'2026-12-07T18:00:00Z',registry_db=f.f.db)
            self.inputs[family]=(bundle,plan,f.f.db,10)
        self.psl=f.f.psl; self.ph=f.f.ph
    def run_pair(self): return crypto.rehearse(self.inputs,self.psl,self.ph,fixtures.NOW)
    def mutate(self,family,**changes):
        b,p,d,f=self.inputs[family]; self.inputs[family]=(b,dict(p,**changes),d,f)
    def test_roundtrip(self):
        result=self.run_pair(); self.assertFalse(result['operational_approval']); self.assertEqual(result['publication'],'forbidden')
        self.assertNotEqual(result['families']['security']['der_sha256'],result['families']['advertising']['der_sha256'])
        self.assertEqual(result['families']['security']['sequence'],11)
    def test_scoped_exact_roundtrip(self):
        f=fixtures.ProductionTest(); f.setUp(); self.addCleanup(f.doCleanups); f.qualify()
        body=b'pepouz:ads:scope:v1\ne:bad.test\n'
        with patch.object(fixtures.p.q,'evaluate',return_value={'quality_candidate':True,'validation_freshness':{'sdk':{'count':1,'stale':0,'unknown_interval':0,'review_hours':720,'oldest':fixtures.NOW,'newest':fixtures.NOW}},'family':'advertising','as_of':fixtures.NOW,'candidate':{'sha256':r.digest(body)}}):
            m,bundle=f.run_production(b'domain,category,scope\nbad.test,sdk,exact\n')
        self.assertTrue(m['candidate_ready'])
        db=sqlite3.connect(':memory:',isolation_level=None); self.addCleanup(db.close)
        plan=s.reserve(db,bundle,r.digest(bundle),'advertising','rehearsal-only',10,fixtures.NOW,'2026-12-07T18:00:00Z',registry_db=f.f.db)
        self.inputs['advertising']=(bundle,plan,f.f.db,10)
        result=self.run_pair()
        self.assertEqual(result['families']['advertising']['body_sha256'],r.digest(body))
        self.assertFalse(result['operational_approval'])
        self.assertFalse(fixtures.p.q.matcher(fixtures.p.q.parse_candidate('advertising',body)[1])(b'child.bad.test'))
    def test_reject_scoped_suffix_selection(self):
        f=fixtures.ProductionTest(); f.setUp(); self.addCleanup(f.doCleanups)
        with self.assertRaises(ValueError): f.run_production(b'domain,category,scope\nbad.test,sdk,suffix\n')
    def test_tampered_plan(self):
        self.mutate('security',sequence=12)
        with self.assertRaisesRegex(ValueError,'canonical'): self.run_pair()
    def test_revocation(self):
        r.disable(self.fixtures['security'].db,'s2',fixtures.NOW)
        with self.assertRaisesRegex(ValueError,'current evidence'): self.run_pair()
    def test_rollback(self):
        b,p,d,_=self.inputs['security']; self.inputs['security']=(b,p,d,11)
        with self.assertRaisesRegex(ValueError,'floor'): self.run_pair()
    def test_official_flag(self):
        self.mutate('security',admissible=True)
        with self.assertRaisesRegex(ValueError,'rehearsal'): self.run_pair()
    def test_corrupted_signature(self):
        original=crypto.signer.sign
        def corrupt(*a,**kw):
            wire=original(*a,**kw); return wire[:-2]+(b'0' if wire[-2:-1]!=b'0' else b'1')+b'\n'
        with patch.object(crypto.signer,'sign',side_effect=corrupt), self.assertRaises(subprocess.CalledProcessError): self.run_pair()
    def test_missing_family(self):
        del self.inputs['security']
        with self.assertRaisesRegex(ValueError,'both families'): self.run_pair()
