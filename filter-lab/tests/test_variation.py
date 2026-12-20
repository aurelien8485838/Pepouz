"""An explicit reviewed baseline can advance; neither rights nor old rule evidence can."""
import copy
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import registry as r
import confidence as c
import test_registry as fixture

NOW=fixture.NOW
LATER='2026-12-07T12:15:00Z'


class VariationTest(unittest.TestCase):
    def setUp(self):
        self.setup_variation()
    def setup_variation(self, *, seconds=None):
        f=fixture.RegistryTest(); f.setUp(); self.addCleanup(f.doCleanups); self.f=f
        if seconds is not None: f.config['max_age_seconds']=seconds
        collected=NOW if seconds is not None else fixture.COLLECTED
        f.register(); f.observe(collected); self.old=r.digest(f.c.read_bytes())
        f.c.write_bytes(b'new.test\n'); self.new=r.digest(f.c.read_bytes())
        self.observed=f.observe(collected); self.assertEqual(self.observed['state'],'quarantine')
        self.seq=f.db.execute('SELECT MAX(seq) FROM observations').fetchone()[0]
        self.doc=f.root/'review'; self.doc.write_text('Synthetic review of a changed list; not a real licence or approval.')
        self.review=dict(source_id=f.config['source_id'],observation=self.seq,old_sha256=self.old,new_sha256=self.new,
                         psl_sha256=f.ph,reviewer='test operator',reference='synthetic only',proof_sha256=r.digest(self.doc.read_bytes()),
                         variation_checked=True,scope_checked=True,rights_checked=True)
    def review_now(self,**changes):
        f=self.f; return r.review_variation(f.db,f.config['source_id'],self.seq,f.c,f.psl,f.ph,dict(self.review,**changes),self.doc,LATER)
    def test_baseline_advances_without_refreshing_collection(self):
        report=self.review_now(); self.assertEqual(report['state'],'prequalified'); self.assertEqual(report['collected_at_declared'],self.observed['collected_at_declared']); self.assertEqual(report['approval'],'not_granted')
        self.assertEqual(r.baseline(self.f.db,self.f.config['source_id']),self.new)
        self.assertEqual(self.f.observe(now=LATER)['state'],'prequalified')
        rows=r.export(self.f.db)['observations']; self.assertEqual(rows[1]['state'],'quarantine'); self.assertEqual(rows[2]['variation_review']['observation'],self.seq)
    def test_old_baseline_requires_review_after_transition(self):
        self.review_now(); self.f.c.write_bytes(b'ads.test\n'); self.assertEqual(self.f.observe(now=LATER)['state'],'quarantine')
    def test_review_bound_to_observation(self):
        with self.assertRaises(ValueError): self.review_now(observation=self.seq+1)
    def test_review_bound_to_baseline(self):
        with self.assertRaises(ValueError): self.review_now(old_sha256='0'*64)
    def test_review_bound_to_psl(self):
        with self.assertRaises(ValueError): self.review_now(psl_sha256='0'*64)
    def test_review_flags_required(self):
        with self.assertRaises(ValueError): self.review_now(scope_checked=False)
    def test_pending_acquisition_blocks_old_variation_review(self):
        f=self.f
        cfg=f.db.execute('SELECT config_hash FROM sources WHERE id=?',(f.config['source_id'],)).fetchone()
        r.begin_acquisition(f.db,f.config['source_id'],cfg['config_hash'],LATER)
        with self.assertRaisesRegex(ValueError,'latest quarantined'):
            self.review_now()

    def test_wrong_document(self):
        self.doc.write_text('changed')
        with self.assertRaises(ValueError): self.review_now()
    def test_wrong_candidate(self):
        self.f.c.write_bytes(b'other.test\n')
        with self.assertRaises(ValueError): self.review_now()
    def test_disabled_source(self):
        r.disable(self.f.db,self.f.config['source_id'],LATER)
        with self.assertRaises(ValueError): self.review_now()
    def test_newer_observation(self):
        self.f.observe(now=LATER)
        with self.assertRaises(ValueError): self.review_now()
    def test_does_not_clear_other_reasons(self):
        self.f.c.write_bytes(b'host.test\n'); self.f.observe(now=LATER)
        self.seq=self.f.db.execute('SELECT MAX(seq) FROM observations').fetchone()[0]
        with self.assertRaises(ValueError): self.review_now(observation=self.seq,new_sha256=r.digest(self.f.c.read_bytes()))
    def test_replay_review_rejected(self):
        self.review_now()
        with self.assertRaises(ValueError): self.review_now()
    def test_expired_collection(self):
        f=self.f
        with self.assertRaises(ValueError): r.review_variation(f.db,f.config['source_id'],self.seq,f.c,f.psl,f.ph,self.review,self.doc,'2026-12-08T11:00:01Z')
    def test_variation_cannot_refresh_an_expired_seconds_cap(self):
        self.setup_variation(seconds=300)
        f=self.f
        args=(f.db,f.config['source_id'],self.seq,f.c,f.psl,f.ph,self.review,self.doc)
        with self.assertRaisesRegex(ValueError,'no longer fresh'):
            r.review_variation(*args,'2026-12-07T12:05:00Z')
        result=r.review_variation(*args,'2026-12-07T12:04:59Z')
        self.assertEqual(result['collected_at_declared'],NOW)
        self.assertEqual(result['state'],'prequalified')

    def test_no_old_rule_evidence_revived(self):
        f=self.f; c.init(f.db)
        first=f.db.execute('SELECT MIN(seq) FROM observations').fetchone()[0]
        # The old observation is already obsolete due to the quarantine; review
        # does not make it the latest or a valid source of newly recorded proof.
        report=self.review_now(); row,cfg,obs=c.observation(f.db,first)
        self.assertFalse(c.eligible(f.db,row,cfg,obs,LATER))
        row,cfg,obs=c.observation(f.db,report['seq']); self.assertTrue(c.eligible(f.db,row,cfg,obs,LATER))
    def test_reused_document_new_variation(self):
        self.review_now(); self.f.c.write_bytes(b'third.test\n'); self.f.observe(now=LATER)
        self.seq=self.f.db.execute('SELECT MAX(seq) FROM observations').fetchone()[0]
        with self.assertRaises(ValueError): self.review_now(observation=self.seq,old_sha256=self.new,new_sha256=r.digest(self.f.c.read_bytes()))


if __name__=='__main__': unittest.main()
