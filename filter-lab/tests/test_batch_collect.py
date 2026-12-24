import subprocess
import unittest
from unittest.mock import patch, Mock
import batch_collect as b
import test_registry as fixtures

class BudgetTest(unittest.TestCase):
    def budget(self, transport, **kwargs):
        return b.Budget(kwargs.get('size',2*b.c.MAX_BYTES),30,kwargs.get('attempts',2),clock=lambda:0,sleeper=lambda _:None,transport=transport)
    def test_reserved_even_on_failure(self):
        t=Mock(side_effect=[b.TransientError(),b'abc']); budget=self.budget(t)
        self.assertEqual(budget.download('https://example.org/a'),b'abc')
        self.assertEqual(budget.reserved_bytes,2*b.c.MAX_BYTES); self.assertEqual(budget.attempted,2)
        with self.assertRaises(ValueError): budget.download('https://example.org/a')
    def test_no_retry_policy_refusal(self):
        t=Mock(side_effect=ValueError()); budget=self.budget(t)
        with self.assertRaises(ValueError): budget.download('https://example.org/a')
        t.assert_called_once()
    def test_attempt_limit(self):
        t=Mock(side_effect=b.TransientError()); budget=self.budget(t,attempts=1)
        with self.assertRaises(b.TransientError): budget.download('https://example.org/a')
        t.assert_called_once()
    def test_partial_budget(self):
        t=Mock(return_value=b'abc'); budget=self.budget(t,size=3)
        self.assertEqual(budget.download('https://example.org/a'),b'abc'); self.assertEqual(t.call_args.args[1],3)
    def test_oversize_response(self):
        with self.assertRaises(ValueError): self.budget(Mock(return_value=b'abcd'),size=3).download('https://example.org/a')
    def test_deadline_before_transport(self):
        clock=Mock(side_effect=[0,31]); t=Mock(); budget=b.Budget(10,30,1,clock=clock,transport=t)
        with self.assertRaises(ValueError): budget.download('https://example.org/a')
        t.assert_not_called()
    def test_late_response(self):
        clock=Mock(side_effect=[0,0,31]); budget=b.Budget(10,30,1,clock=clock,transport=Mock(return_value=b'a'))
        with self.assertRaises(ValueError): budget.download('https://example.org/a')
    def test_quota_wait_exhausts_deadline_before_transport(self):
        clock=Mock(side_effect=[0,0,31]); transport=Mock()
        quota=Mock(); quota.reserve.return_value=10
        budget=b.Budget(10,30,1,clock=clock,transport=transport,daily_quota=quota)
        with self.assertRaisesRegex(ValueError,'after quota reservation'):
            budget.download('https://example.org/a')
        transport.assert_not_called(); quota.reserve.assert_called_once_with(10)
        self.assertEqual((budget.reserved_bytes,budget.attempted),(10,1))
    def test_quota_wait_reduces_worker_deadline(self):
        clock=Mock(side_effect=[0,0,25,26]); transport=Mock(return_value=b'a')
        quota=Mock(); quota.reserve.return_value=10
        budget=b.Budget(10,30,1,clock=clock,transport=transport,daily_quota=quota)
        self.assertEqual(budget.download('https://example.org/a'),b'a')
        transport.assert_called_once_with('https://example.org/a',10,5)
    def test_worker_timeout(self):
        with patch.object(b.subprocess,'run',side_effect=subprocess.TimeoutExpired('worker',1)),self.assertRaises(b.TransientError): b.isolated_download('https://example.org/a',10,1)
    def test_worker_refusal(self):
        with patch.object(b.subprocess,'run',return_value=subprocess.CompletedProcess([],2,b'')),self.assertRaises(ValueError): b.isolated_download('https://example.org/a',10,1)
    def test_worker_success(self):
        with patch.object(b.subprocess,'run',return_value=subprocess.CompletedProcess([],0,b'abc')) as p:
            self.assertEqual(b.isolated_download('https://example.org/a',10,1),b'abc'); self.assertEqual(p.call_args.kwargs['timeout'],1)
    def test_invalid_budget(self):
        for args in [(0,1,1),(1,3601,1),(1,1,65),(True,1,1)]:
            with self.assertRaises(ValueError): b.Budget(*args)

class BatchTest(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.RegistryTest(); self.f.setUp(); self.addCleanup(self.f.doCleanups); self.f.register()
    def invoke(self, ids, authorized=True, size=4*b.c.MAX_BYTES):
        f=self.f; t=Mock(return_value=b'ads.test\n'); budget=b.Budget(size,30,4,clock=lambda:0,transport=t)
        with patch.object(b.r,'now_stamp',return_value=fixtures.NOW):
            result=b.run(f.db,ids,f.root,f.psl,f.ph,budget,authorized=authorized)
        return result,t
    def test_no_authorization(self):
        with self.assertRaises(ValueError): self.invoke([self.f.config['source_id']],False)
    def test_duplicate(self):
        with self.assertRaises(ValueError): self.invoke([self.f.config['source_id']]*2)
    def test_failure_isolation(self):
        result,t=self.invoke(['unknown',self.f.config['source_id']]); self.assertEqual([x['state'] for x in result['results']],['refused_or_failed','prequalified']); t.assert_called_once()
    def test_budget_skip(self):
        result,t=self.invoke([self.f.config['source_id'],'unknown'],size=b.c.MAX_BYTES); self.assertEqual(result['results'][1]['state'],'not_attempted_budget'); t.assert_called_once()
