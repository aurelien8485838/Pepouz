import sys
from pathlib import Path
import tempfile
import unittest
import sqlite3
from contextlib import closing
import subprocess
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import cycle
import monitor_cycle as m
from test_cycle import candidate, HASH

AT='2026-12-07T12:00:00Z'; LATER='2026-12-07T18:00:00Z'

class MonitorTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'cycles.db'; self.db=cycle.connect(self.path); self.addCleanup(self.db.close)
    def run_cycle(self,f='security',at=AT,producer=candidate,urgent=None):
        return cycle.run(self.db,f,at,producer,HASH,urgent)
    def report(self,at=LATER):
        result=m.inspect(self.db,at)
        self.assertEqual(result['qualification'],'not_assessed')
        self.assertEqual(result['publication'],'forbidden')
        return {x['family']:x for x in result['families']}
    def test_empty(self):
        for x in self.report().values():
            self.assertIn('previous_slot_missing',x['alerts']); self.assertIn('no_retained_candidate',x['alerts'])
    def test_period_boundary_and_independence(self):
        self.run_cycle(); self.run_cycle(at=LATER)
        x=self.report(); self.assertEqual(x['security']['alerts'],[])
        self.assertIn('previous_slot_missing',x['advertising']['alerts'])
    def test_age(self):
        self.run_cycle(); x=self.report()['security']
        self.assertEqual(x['candidate_age_seconds'],21600)
        self.assertIn('candidate_age_at_least_period',x['alerts'])
        self.assertNotIn('candidate_age_at_least_period',self.report('2026-12-07T17:59:59Z')['security']['alerts'])
    def test_urgent_not_substitute(self):
        self.run_cycle(urgent='incident'); x=self.report()['security']
        self.assertIn('previous_slot_missing',x['alerts'])
    def test_failed_current(self):
        self.run_cycle(); self.run_cycle(at=LATER,producer=lambda f,a:candidate(f,a,False))
        self.assertIn('current_slot_refused',self.report()['security']['alerts'])
    def test_corruption(self):
        self.run_cycle(); self.db.execute("UPDATE latest SET bundle=x'00'")
        self.assertIn('candidate_integrity',self.report()['security']['alerts'])
    def test_future(self):
        self.run_cycle(at=LATER); x=self.report(AT)['security']
        self.assertIn('clock_rollback',x['alerts']); self.assertIn('invalid_production_time',x['alerts'])
    def test_unresolved(self):
        def stop(*args): raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt): self.run_cycle(producer=stop)
        self.assertIn('unresolved_cycle',self.report()['security']['alerts'])
    def test_read_only(self):
        self.run_cycle(); before=self.path.read_bytes()
        with closing(sqlite3.connect(self.path.as_uri()+'?mode=ro',uri=True,isolation_level=None)) as ro:
            m.inspect(ro,LATER)
        with self.assertRaises(sqlite3.ProgrammingError):
            ro.execute('SELECT 1')
        self.assertEqual(self.path.read_bytes(),before)
    def test_missing_db_cli(self):
        path=self.path.parent/'absent.db'
        p=subprocess.run([sys.executable,m.__file__,'--db',str(path)],capture_output=True)
        self.assertEqual(p.returncode,2); self.assertFalse(path.exists())
