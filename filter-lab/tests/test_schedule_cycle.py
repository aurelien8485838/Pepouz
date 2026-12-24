from pathlib import Path
import tempfile
import unittest
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cycle
import schedule_cycle as s
from test_cycle import candidate, AT, LATER, NEXT, HASH


class ScheduleTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/'cycles.db'
        self.db = cycle.connect(self.path)
        self.addCleanup(lambda: self.db.close())
        self.config = {f: (lambda: candidate, HASH) for f in cycle.PERIOD}

    def tick(self, at=AT):
        return s.tick(self.db, self.config, lambda: at)

    def test_repeat_and_restart(self):
        self.assertEqual(s.exit_status(self.tick()), 0)
        self.db.close()
        self.db = cycle.connect(self.path)
        self.assertEqual([x['state'] for x in self.tick()['results']], ['skipped', 'skipped'])
        self.assertEqual(self.db.execute('SELECT count(*) FROM cycles').fetchone()[0], 2)

    def test_independent_cadences(self):
        self.tick()
        self.assertEqual([x['state'] for x in self.tick(LATER)['results']], ['ready', 'skipped'])
        self.assertEqual([x['state'] for x in self.tick(NEXT)['results']], ['ready', 'ready'])

    def test_fresh_clock_each_family(self):
        times = iter((AT, NEXT))
        report = s.tick(self.db, self.config, lambda: next(times))
        self.assertEqual(report['results'][1]['token'], cycle.cycle_token('advertising', NEXT))

    def test_config_error_isolated(self):
        def fail():
            raise ValueError('private path')
        self.config['security'] = (fail, HASH)
        report = self.tick()
        self.assertEqual([x['state'] for x in report['results']], ['error', 'ready'])
        self.assertNotIn('private path', str(report))
        self.assertEqual(s.exit_status(report), 1)

    def test_failed_producer_not_retried_same_slot(self):
        def fail(*args):
            raise OSError('fixture')
        self.config['security'] = (lambda: fail, HASH)
        self.assertEqual(s.exit_status(self.tick()), 1)
        self.config['security'] = (lambda: candidate, HASH)
        report = self.tick()
        self.assertEqual(report['results'][0]['prior_state'], 'failed')
        self.assertEqual(s.exit_status(report), 1)
        self.assertEqual(s.exit_status(self.tick(LATER)), 0)

    def test_interruption_requires_explicit_abandon(self):
        def interrupted(*args):
            raise KeyboardInterrupt()
        self.config['security'] = (lambda: interrupted, HASH)
        with self.assertRaises(KeyboardInterrupt):
            self.tick()
        self.config['security'] = (lambda: candidate, HASH)
        report = self.tick(LATER)
        self.assertEqual([x['state'] for x in report['results']], ['error', 'ready'])
        self.assertEqual(self.db.execute("SELECT state FROM cycles WHERE family='security'").fetchone()[0], 'running')
        cycle.abandon(self.db, 'security', cycle.cycle_token('security', AT))
        self.assertEqual(s.exit_status(self.tick(LATER)), 0)

    def test_no_backfill(self):
        self.tick(NEXT)
        self.assertEqual(self.db.execute('SELECT count(*) FROM cycles').fetchone()[0], 2)
        self.assertEqual(s.exit_status(self.tick(AT)), 1)

    def test_config_change_not_silently_accepted(self):
        self.tick()
        self.config['security'] = (lambda: candidate, 'b'*64)
        self.assertEqual(s.exit_status(self.tick()), 1)

    def test_refused_candidate_reported(self):
        self.config['security'] = (lambda: lambda f,a: candidate(f,a,False), HASH)
        report = self.tick()
        self.assertEqual(s.exit_status(report), 1)
        self.assertEqual(report['publication'], 'forbidden')
        self.assertEqual(report['qualification'], 'not_assessed')

    def test_missing_family_refused(self):
        del self.config['security']
        with self.assertRaises(ValueError):
            self.tick()
        self.assertEqual(self.db.execute('SELECT count(*) FROM cycles').fetchone()[0], 0)
