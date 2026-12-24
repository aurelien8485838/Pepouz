import unittest
from unittest.mock import Mock, patch
import test_registry as fixtures
import collect_cycle as cc
import cycle
import batch_collect as batch
from quota import DailyQuota

class CollectCycleTest(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.RegistryTest(); self.f.setUp(); self.addCleanup(self.f.doCleanups); self.f.register()
        self.db=cycle.connect(self.f.root/'cycles.db'); self.addCleanup(self.db.close)
        self.transport=Mock(return_value=b'ads.test\n')
        self.budget=batch.Budget(4*batch.c.MAX_BYTES,30,4,clock=lambda:0,transport=self.transport,daily_quota=DailyQuota(self.f.root/'quota.db',4*batch.c.MAX_BYTES,4,clock=lambda:0))
        self.producer=Mock(side_effect=lambda family,at:(dict(family=family,as_of=at,publication='forbidden',signature='forbidden',admissible=False,candidate_ready=True),b'fixture'))
    def invoke(self,ids=None,family='advertising',authorized=True,urgent=None,clock=lambda:fixtures.NOW):
        with patch.object(cc.r,'now_stamp',return_value=fixtures.NOW):
            return cc.run(self.db,self.f.db,family,fixtures.NOW,ids if ids is not None else [self.f.config['source_id']],self.f.root,self.f.psl,self.f.ph,self.budget,self.producer,'a'*64,authorized=authorized,urgent=urgent,clock=clock)
    def test_success_and_no_duplicate_collection(self):
        self.assertEqual(self.invoke()['state'],'ready'); self.assertEqual(self.invoke()['state'],'skipped'); self.transport.assert_called_once(); self.producer.assert_called_once()
    def test_authorization(self):
        with self.assertRaises(ValueError): self.invoke(authorized=False)
        self.transport.assert_not_called(); self.assertEqual(self.db.execute('SELECT count(*) FROM cycles').fetchone()[0],0)
    def test_missing_quota(self):
        self.budget.daily_quota=None
        with self.assertRaises(ValueError): self.invoke()
        self.transport.assert_not_called()
    def test_wrong_family(self):
        with self.assertRaises(ValueError): self.invoke(family='security')
        self.transport.assert_not_called(); self.producer.assert_not_called()
    def test_unknown_source_preflight(self):
        with self.assertRaises(ValueError): self.invoke(ids=[self.f.config['source_id'],'unknown'])
        self.transport.assert_not_called()
    def test_failed_collection_blocks_export(self):
        self.invoke(); self.transport.side_effect=ValueError('fixture')
        with self.assertRaises(ValueError): self.invoke(urgent='incident')
        self.assertEqual(self.producer.call_count,1)
        with self.assertRaises(ValueError): cycle.export(self.db,'advertising',self.f.root/'out')
    def test_quarantine_blocks_production(self):
        self.invoke(); self.transport.return_value=b'other.test\n'
        with self.assertRaises(ValueError): self.invoke(urgent='changed')
        self.assertEqual(self.producer.call_count,1)
    def test_completion_timestamp(self):
        later='2026-12-07T12:01:00Z'; self.invoke(clock=lambda:later); self.producer.assert_called_once_with('advertising',later)
    def test_clock_rollback(self):
        with self.assertRaises(ValueError): self.invoke(clock=lambda:fixtures.COLLECTED)
        self.producer.assert_not_called()

    def test_second_source_unreviewed_prevents_all_transport(self):
        import copy
        cfg=copy.deepcopy(self.f.config)
        cfg['source_id']='second-ads'
        cfg['rights']['status']='unreviewed'
        cc.r.register(self.f.db,cfg,self.f.evidence,fixtures.NOW)
        with self.assertRaisesRegex(ValueError,'rights not eligible'):
            self.invoke(ids=[self.f.config['source_id'],cfg['source_id']])
        self.transport.assert_not_called()
        self.producer.assert_not_called()
        self.assertEqual(self.budget.attempted,0)

    def test_second_source_invalid_endpoint_prevents_all_transport(self):
        import copy
        cfg=copy.deepcopy(self.f.config)
        cfg['source_id']='second-ads'
        cfg['origin']='https://example.invalid:8443/fixture'
        cc.r.register(self.f.db,cfg,self.f.evidence,fixtures.NOW)
        with self.assertRaisesRegex(ValueError,'unsupported HTTPS endpoint'):
            self.invoke(ids=[self.f.config['source_id'],cfg['source_id']])
        self.transport.assert_not_called()
        self.producer.assert_not_called()
        self.assertEqual(self.budget.attempted,0)
