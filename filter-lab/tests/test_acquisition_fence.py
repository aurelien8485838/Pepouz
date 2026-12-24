"""No stale evidence can survive a started, failed or superseded acquisition."""
from contextlib import closing
from unittest.mock import patch
import unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

import collect
import confidence as c
import registry as r
import test_confidence as fixtures
import test_signing_plan as signing_fixture

NOW=fixtures.NOW
LATER='2026-12-07T12:01:00Z'


class AcquisitionFenceTest(unittest.TestCase):
    def setUp(self):
        f=fixtures.ConfidenceTest()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f=f
        for n in (1,2):
            f.record(f.source(n))
        f.record(f.source(3,family='advertising',category='sdk'))
        f.record(f.source(4,family='advertising',category='sdk'))

    def start(self,sid='s1',at=NOW):
        row=self.f.db.execute('SELECT config_hash FROM sources WHERE id=?',(sid,)).fetchone()
        return r.begin_acquisition(self.f.db,sid,row['config_hash'],at)

    def complete(self,token,body=b'bad.test\nextra1.test\n',started=NOW,at=NOW):
        f=self.f
        path=f.root/'downloaded'
        path.write_bytes(body)
        return r.observe(f.db,'s1',path,r.digest(body),f.psl,f.ph,started,at,acquisition=token)

    def test_durable_start_blocks_before_network_or_after_crash(self):
        self.assertEqual(self.f.assess()['level'],'C3')
        self.start()
        self.assertEqual(self.f.assess()['level'],'C2')
        self.assertEqual(self.f.assess(family='advertising',category='sdk')['level'],'C3')
        with closing(r.connect(self.f.root/'db')) as reopened:
            self.assertEqual(c.assess(reopened,'bad.test','security','phishing',NOW)['level'],'C2')

    def test_failed_transport_never_reuses_previous_evidence(self):
        f=self.f
        with patch.object(r,'now_stamp',return_value=NOW):
            def refuse(_):
                self.assertEqual(f.assess()['level'],'C2')
                raise TimeoutError('private.example')
            with self.assertRaises(TimeoutError):
                collect.collect(f.db,'s1',f.root,f.psl,f.ph,authorized=True,downloader=refuse)
        last=r.acquisition_event(f.db,'s1')
        self.assertEqual(last['kind'],'collection_failed')
        self.assertNotIn('private.example',last['details'])
        self.assertEqual(f.assess()['level'],'C2')
        self.assertEqual(f.assess(family='advertising',category='sdk')['level'],'C3')
        with self.assertRaisesRegex(ValueError,'fenced acquisition'):
            self.complete(None)
        # Reacquisition can proceed even without operator cleanup. Old proof must
        # not regain C3 just because the bytes are identical.
        self.assertEqual(self.complete(self.start())['state'],'prequalified')
        self.assertEqual(f.assess()['level'],'C2')
        old=f.root/'proof1'
        old_review=dict(reviewer='test operator',reference='synthetic',sha256=r.digest(old.read_bytes()),
                        rights_checked=True,scope_checked=True,lineage_checked=True,lineage_group='l1')
        seq=f.db.execute('SELECT MAX(seq) FROM observations WHERE source_id=?',('s1',)).fetchone()[0]
        with self.assertRaisesRegex(ValueError,'already used'):
            c.record(f.db,seq,f.root/'downloaded','phishing',['bad.test'],old_review,old,NOW)
        new=f.root/'proof1-new'; new.write_text('independent renewed synthetic review')
        new_review=dict(old_review,sha256=r.digest(new.read_bytes()))
        c.record(f.db,seq,f.root/'downloaded','phishing',['bad.test'],new_review,new,NOW)
        self.assertEqual(f.assess()['level'],'C3')

    def test_old_worker_cannot_override_newer_worker_even_same_second(self):
        first=self.start()
        second=self.start()
        self.assertGreater(second,first)
        with self.assertRaisesRegex(ValueError,'superseded'):
            self.complete(first)
        self.assertFalse(r.fail_acquisition(self.f.db,'s1',first,NOW))
        self.assertEqual(self.complete(second)['state'],'prequalified')
        self.assertFalse(r.fail_acquisition(self.f.db,'s1',second,NOW))
        with self.assertRaises(ValueError): self.complete(second)

    def test_failed_token_cannot_be_replayed(self):
        token=self.start()
        self.assertTrue(r.fail_acquisition(self.f.db,'s1',token,NOW))
        self.assertFalse(r.fail_acquisition(self.f.db,'s1',token,NOW))
        with self.assertRaises(ValueError): self.complete(token)

    def test_changed_list_withdrawal_quarantines_previous_and_cannot_replay_observation(self):
        original=self.start()
        self.assertEqual(self.complete(original,body=b'extra1.test\n')['state'],'quarantine')
        self.assertEqual(self.f.assess()['level'],'C2')
        self.start(at=LATER)
        with self.assertRaises(ValueError): self.complete(original)
        self.assertEqual(self.f.assess(at=LATER)['level'],'C2')

    def test_unauthorized_attempt_does_not_change_live_evidence(self):
        f=self.f
        before=r.acquisition_event(f.db,'s1')['seq']
        with self.assertRaises(ValueError):
            collect.collect(f.db,'s1',f.root,f.psl,f.ph,authorized=False)
        self.assertEqual(r.acquisition_event(f.db,'s1')['seq'],before)
        self.assertEqual(f.assess()['level'],'C3')

    def test_clock_rollback_and_old_manual_body_refused(self):
        token=self.start(at=LATER)
        with self.assertRaisesRegex(ValueError,'clock rollback'): self.start()
        with self.assertRaises(ValueError): self.complete(token,started=LATER,at=NOW)
        self.assertEqual(self.complete(token,started=LATER,at=LATER)['state'],'prequalified')
        with self.assertRaisesRegex(ValueError,'predates'):
            self.complete(None,started=NOW,at=LATER)


# Standalone fixture adapters, not inherited tests.
class ReservedPlanFenceTest(unittest.TestCase):
    def test_started_acquisition_invalidates_reserved_plan_before_signing(self):
        t=signing_fixture.SigningPlanTest()
        t.setUp(); self.addCleanup(t.doCleanups)
        plan=t.automatic()
        row=t.registry.db.execute("SELECT config_hash FROM sources WHERE id='s1'").fetchone()
        r.begin_acquisition(t.registry.db,'s1',row['config_hash'],NOW)
        with self.assertRaisesRegex(ValueError,'current evidence'):
            t.automatic()
        self.assertEqual(t.db.execute('SELECT sequence FROM rehearsal_sequences').fetchone()[0],plan['sequence'])

