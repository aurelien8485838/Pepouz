import tempfile
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock
from quota import DailyQuota
from batch_collect import Budget, TransientError

class QuotaTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'quota.sqlite'; self.now=86400
    def quota(self, size=10, attempts=3):
        return DailyQuota(self.path,size,attempts,clock=lambda:self.now)
    def test_persistence(self):
        self.assertEqual(self.quota().reserve(7),7)
        self.assertEqual(self.quota().reserve(7),3)
        with self.assertRaises(ValueError): self.quota().reserve(1)
    def test_day(self):
        self.quota().reserve(10); self.now+=86400
        self.assertEqual(self.quota().reserve(10),10)
    def test_rollback(self):
        self.quota().reserve(1); self.now-=86400
        with self.assertRaises(ValueError): self.quota().reserve(1)
    def test_policy_change(self):
        self.quota().reserve(1)
        with self.assertRaises(ValueError): self.quota(11).reserve(1)
    def test_attempts(self):
        q=self.quota(attempts=1); q.reserve(1)
        with self.assertRaises(ValueError): q.reserve(1)
    def test_concurrent(self):
        q=self.quota(size=10,attempts=20)
        def reserve(_):
            try: return q.reserve(3)
            except ValueError: return 0
        with ThreadPoolExecutor(max_workers=8) as ex: self.assertEqual(sum(ex.map(reserve,range(20))),10)
    def test_transport_failure_charged(self):
        t=Mock(side_effect=TransientError()); b=Budget(10,30,1,clock=lambda:0,transport=t,daily_quota=self.quota())
        with self.assertRaises(TransientError): b.download('https://example.org/a')
        with self.assertRaises(ValueError): self.quota().reserve(1)
    def test_no_transport_when_exhausted(self):
        q=self.quota(); q.reserve(10); t=Mock(); b=Budget(10,30,1,clock=lambda:0,transport=t,daily_quota=q)
        with self.assertRaises(ValueError): b.download('https://example.org/a')
        t.assert_not_called()
