"""Local source revision and invalidation; no network or publication."""
import copy
import json
import unittest
import registry as r
import confidence as c
import test_confidence as fixture

NOW='2026-12-07T12:15:00Z'
LATER='2026-12-07T12:16:00Z'

class RevisionTest(unittest.TestCase):
    def setUp(self):
        f=fixture.ConfidenceTest(); f.setUp(); self.addCleanup(f.doCleanups); self.f=f
        self.src=f.source(1); f.record(self.src); f.record(f.source(2))
        self.db=f.db
        row=self.db.execute("SELECT * FROM sources WHERE id='s1'").fetchone()
        self.old=json.loads(row['config']); self.hash=row['config_hash']; self.cfg=copy.deepcopy(self.old)
        self.proof=f.root/'new-rights'; self.proof.write_text('Synthetic revised rights')
        self.cfg['rights'].update(reviewed_at=NOW,evidence_sha256=r.digest(self.proof.read_bytes()))
    def revise(self, **kw):
        args=dict(config=self.cfg,evidence=self.proof,expected_hash=self.hash,reviewer='operator',reference='synthetic revision',at=NOW);args.update(kw)
        return r.revise(self.db,**args)
    def observe(self, collected=NOW):
        return r.observe(self.db,'s1',self.src[1],r.digest(self.src[1].read_bytes()),self.f.psl,self.f.ph,collected,LATER)
    def test_revision_invalidates_previous_c3(self):
        self.assertEqual(self.f.assess()['level'],'C3'); result=self.revise(); self.assertEqual(result['approval'],'not_granted')
        self.assertEqual(self.f.assess(at=LATER)['level'],'C2')
        self.assertFalse(self.f.assess(at=LATER)['evidence'][0]['valid_source'])
        with self.assertRaises(ValueError): self.f.record(self.src,at=LATER)
    def test_fresh_collection_required(self):
        self.revise(); report=self.observe(fixture.COL); self.assertIn('collection_predates_revision',report['reasons'])
        self.assertEqual(self.observe()['state'],'prequalified'); self.assertEqual(self.f.assess(at=LATER)['level'],'C2')
    def test_new_review_can_restore_candidate(self):
        self.revise(); self.observe(); seq=self.db.execute('SELECT MAX(seq) FROM observations').fetchone()[0]
        proof=self.f.root/'new-rule-review'; proof.write_text('Synthetic new rule review'); review=dict(self.src[3],sha256=r.digest(proof.read_bytes()))
        self.f.record((seq,self.src[1],self.src[2],review,proof),at=LATER)
        self.assertEqual(self.f.assess(at=LATER)['level'],'C3')
    def test_disabled_stays_disabled(self):
        r.disable(self.db,'s1',NOW); self.assertFalse(self.revise()['enabled']); self.assertIn('source_disabled',self.observe()['reasons'])
    def test_explicit_reactivation(self):
        r.disable(self.db,'s1',NOW); self.assertTrue(self.revise(reactivate=True)['enabled']); self.assertEqual(self.f.assess(at=LATER)['level'],'C2')
    def test_reactivation_requires_compatible_rights(self):
        r.disable(self.db,'s1',NOW); self.cfg['rights']['status']='unreviewed'
        with self.assertRaises(ValueError): self.revise(reactivate=True)
    def test_identity_change_refused(self):
        for key,value in [('origin','https://other.invalid/list'),('provider','other'),('independence_group','other')]:
            with self.subTest(key=key):
                cfg=dict(self.cfg,**{key:value})
                with self.assertRaises(ValueError): self.revise(config=cfg)
    def test_stale_compare_and_swap(self):
        self.revise(); before=r.export(self.db)
        with self.assertRaises(ValueError): self.revise()
        self.assertEqual(before,r.export(self.db)); self.assertFalse(self.db.in_transaction)
    def test_bad_evidence(self):
        self.proof.write_text('changed')
        with self.assertRaises(ValueError): self.revise()
    def test_clock_rollback(self):
        r.disable(self.db,'s1',LATER)
        with self.assertRaises(ValueError): self.revise()
    def test_baseline_not_reset(self):
        self.revise(); self.src[1].write_bytes(b'new.test\n'); self.assertIn('changed_from_prequalification_baseline',self.observe()['reasons'])
    def test_historical_config_corruption_refused(self):
        self.revise(); self.db.execute("UPDATE events SET details='{}' WHERE source_id='s1' AND kind='register'")
        with self.assertRaises(ValueError): self.f.assess(at=LATER)
    def test_new_review_date_required(self):
        self.cfg['rights']['reviewed_at']=self.old['rights']['reviewed_at']
        with self.assertRaises(ValueError): self.revise()

if __name__=='__main__': unittest.main()
