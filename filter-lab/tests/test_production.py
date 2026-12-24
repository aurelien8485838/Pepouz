import io
import json
import unittest
import zipfile
from unittest.mock import patch
import test_confidence as fixture_module
from test_confidence import NOW
from test_quality import corpus
import production as p

class ProductionTest(unittest.TestCase):
    def setUp(self):
        fixture=fixture_module.ConfidenceTest(); fixture.setUp(); self.addCleanup(fixture.doCleanups); self.f=fixture
        self.policy=dict(protected=[],shared=[],exceptions={'advertising':[],'security':[]},independence_attested=True,representativeness_attested=True,initial_candidate=True,review_reference='synthetic only')
        self.val=corpus([('bad.test','positive'),('good.test','negative')]); self.dev=corpus([('dev.test','negative')])
    def run_production(self,selection=b'domain,category\nbad.test,sdk\n'):
        return p.produce(self.f.db,'advertising',selection,self.val,self.dev,self.policy,self.f.psl,self.f.ph,NOW)
    def qualify(self):
        for n in (1,2): self.f.record(self.f.source(n,family='advertising',category='sdk'))
    def test_real_quality_refusal(self):
        self.qualify(); m,b=self.run_production(); self.assertFalse(m['candidate_ready']); self.assertEqual(m['rejected'],[])
        with zipfile.ZipFile(io.BytesIO(b)) as z: self.assertNotIn('candidate.txt',z.namelist())
    def test_c0_refused_even_when_quality_passes(self):
        with patch.object(p.q,'evaluate',return_value={'quality_candidate':True}):
            m,b=self.run_production(); self.assertFalse(m['candidate_ready']); self.assertEqual(m['rejected'][0]['level'],'C0')
    def test_success_and_determinism(self):
        self.qualify()
        with patch.object(p.q,'evaluate',return_value={'quality_candidate':True}):
            m,b=self.run_production(); m2,b2=self.run_production(b'domain,category\nBAD.TEST,sdk\nbad.test,sdk\n')
        self.assertEqual(b,b2); self.assertTrue(m['candidate_ready']); self.assertFalse(m['admissible']); self.assertEqual(m['signature'],'forbidden')
        with zipfile.ZipFile(io.BytesIO(b)) as z:
            self.assertEqual(z.read('candidate.txt'),b'bad.test\n'); self.assertEqual(p.r.digest(z.read('candidate.txt')),m['body_sha256']); self.assertEqual(p.r.digest(z.read('evidence.json')),m['evidence_sha256'])
    def test_exact_sources_through_real_quality_and_signing_plan(self):
        import sqlite3
        import signing_plan as sign
        names=[f'ads{i}.test' for i in range(300)]
        self.val=corpus([(n,'positive') for n in names]+[(f'good{i}.test','negative') for i in range(3000)])
        for n in (1,2):
            body=p.q.SCOPED_HEADER+b''.join(b'e:'+d.encode()+b'\n' for d in names+[f'extra{n}.test'])
            self.f.record(self.f.source(n,family='advertising',category='sdk',body=body,semantics='deny-exact'),names)
        selection=('domain,category,scope\n'+''.join(n+',sdk,exact\n' for n in names)).encode()
        m,b=self.run_production(selection)
        self.assertTrue(m['candidate_ready'])
        self.assertFalse(m['admissible'])
        with zipfile.ZipFile(io.BytesIO(b)) as z:
            self.assertEqual(len(p.q.parse_candidate('advertising',z.read('candidate.txt'))[1]),300)
            self.assertEqual(json.loads(z.read('quality.json'))['confusion'],dict(tp=300,fp=0,tn=3000,fn=0))
        db=sqlite3.connect(':memory:',isolation_level=None); self.addCleanup(db.close)
        plan=sign.reserve(db,b,p.r.digest(b),'advertising','test-only',0,NOW,'2026-12-07T18:00:00Z',registry_db=self.f.db)
        self.assertEqual(plan['signature'],'forbidden')
        suffix=('domain,category\n'+''.join(n+',sdk\n' for n in names)).encode()
        m,_=self.run_production(suffix)
        self.assertFalse(m['candidate_ready'])
        self.assertEqual(len(m['rejected']),300)

    def test_invalid_category(self):
        with self.assertRaises(ValueError): self.run_production(b'domain,category\nbad.test,phishing\n')
    def test_empty(self):
        with self.assertRaises(ValueError): self.run_production(b'domain,category\n')
    def test_invalid_domain(self):
        with self.assertRaises(ValueError): self.run_production(b'domain,category\n*.bad.test,sdk\n')
    def test_capacity(self):
        with patch.object(p.q.Q,'limit_for_family',return_value=1):
            with self.assertRaises(ValueError): self.run_production(b'domain,category\nbad.test,sdk\nother.test,sdk\n')
    def test_disabled_source(self):
        self.qualify(); p.r.disable(self.f.db,'s2',NOW)
        with patch.object(p.q,'evaluate',return_value={'quality_candidate':True}):
            m,_=self.run_production(); self.assertEqual(m['rejected'][0]['level'],'C2')
    def test_no_silent_removal(self):
        self.qualify()
        with patch.object(p.q,'evaluate',return_value={'quality_candidate':True}):
            m,b=self.run_production(b'domain,category\nbad.test,sdk\nother.test,sdk\n'); self.assertEqual(m['domains'],2); self.assertFalse(m['candidate_ready'])

    def test_v12_single_source_real_pipeline(self):
        body=p.q.SCOPED_HEADER+b'e:bad.test\n'
        self.f.record(self.f.source(1,family='advertising',category='sdk',body=body,semantics='deny-exact'))
        selection=b'domain,category,scope\nbad.test,sdk,exact\n'
        args=(self.f.db,'advertising',selection,self.val,self.dev,self.policy,self.f.psl,self.f.ph,NOW)
        m,b=p.produce(*args,operational=True)
        self.assertTrue(m['operational_recipe_ready'])
        self.assertFalse(m['candidate_ready'])
        self.assertFalse(m['admissible'])
        with zipfile.ZipFile(io.BytesIO(b)) as z:
            self.assertEqual(z.read('operational-recipe.txt'),body)
            self.assertNotIn('candidate.txt',z.namelist())
        self.policy['exceptions']['advertising']=['bad.test']
        m,b=p.produce(*args,operational=True)
        self.assertFalse(m['operational_recipe_ready'])
        with zipfile.ZipFile(io.BytesIO(b)) as z:
            self.assertNotIn('operational-recipe.txt',z.namelist())

    def auto_security(self,at=NOW,previous=None):
        return p.produce(self.f.db,'security',None,self.val,self.dev,self.policy,self.f.psl,self.f.ph,at,previous)

    def test_auto_security_excludes_unqualified_and_refuses_empty(self):
        self.f.record(self.f.source(1,body=b'bad.test\nsingle.test\nextra1.test\n'),['bad.test','single.test'])
        self.f.record(self.f.source(2))
        self.f.record(self.f.source(3,family='advertising',category='sdk'))
        self.f.record(self.f.source(4,family='advertising',category='sdk'))
        with patch.object(p.q,'evaluate',return_value={'quality_candidate':True,'confusion':{'fp':0}}):
            m,b=self.auto_security()
        self.assertTrue(m['candidate_ready'])
        self.assertEqual(m['selection_review']['levels'],{'C0':0,'C1':0,'C2':1,'C3':1,'R':0})
        with zipfile.ZipFile(io.BytesIO(b)) as z:
            self.assertEqual(z.read('candidate.txt'),b'bad.test\n')
            self.assertNotIn(b'single.test',z.read('evidence.json'))
        # One conflicting child prevents automatic retention of its parent.
        self.f.contradiction('child.bad.test')
        m,b=self.auto_security(previous=b'bad.test\n')
        self.assertFalse(m['candidate_ready'])
        self.assertEqual(m['selection_review']['previous_removed'],1)
        self.assertEqual(m['selection_review']['levels']['R'],1)
        with zipfile.ZipFile(io.BytesIO(b)) as z:self.assertNotIn('candidate.txt',z.namelist())

    def test_pending_acquisition_removes_c3_from_automatic_candidate(self):
        self.f.record(self.f.source(1));self.f.record(self.f.source(2))
        with patch.object(p.q,'evaluate',return_value={'quality_candidate':True,'confusion':{'fp':0}}):
            self.assertTrue(self.auto_security()[0]['candidate_ready'])
            row=self.f.db.execute("SELECT config_hash FROM sources WHERE id='s1'").fetchone()
            p.r.begin_acquisition(self.f.db,'s1',row['config_hash'],NOW)
            m,b=self.auto_security(previous=b'bad.test\n')
            self.assertFalse(m['candidate_ready'])
            self.assertEqual(m['selection_review']['previous_removed'],1)
            with zipfile.ZipFile(io.BytesIO(b)) as z:self.assertNotIn('candidate.txt',z.namelist())

    def test_auto_security_expired_disabled_and_capacity(self):
        self.f.record(self.f.source(1));self.f.record(self.f.source(2))
        m,b=self.auto_security(at='2026-12-08T11:00:00Z')
        self.assertFalse(m['candidate_ready'])
        self.assertEqual(m['selection_review']['levels']['C1'],1)
        p.r.disable(self.f.db,'s2',NOW)
        m,b=self.auto_security()
        self.assertEqual(m['selection_review']['levels']['C2'],1)
        self.assertFalse(m['candidate_ready'])
        self.f.record(self.f.source(3,body=b'bad.test\nother.test\nextra3.test\n'),['bad.test','other.test'])
        with patch.object(p.q.Q,'limit_for_family',return_value=1):
            with self.assertRaisesRegex(ValueError,'capacity'):self.auto_security()

    def test_auto_security_quality_and_false_positive_gate(self):
        self.f.record(self.f.source(1));self.f.record(self.f.source(2))
        for quality,fp in ((False,0),(True,1)):
            with patch.object(p.q,'evaluate',return_value={'quality_candidate':quality,'confusion':{'fp':fp}}):
                m,b=self.auto_security()
            self.assertFalse(m['candidate_ready'])
            with zipfile.ZipFile(io.BytesIO(b)) as z:self.assertNotIn('candidate.txt',z.namelist())
        with self.assertRaises(ValueError):self.run_production(None)
