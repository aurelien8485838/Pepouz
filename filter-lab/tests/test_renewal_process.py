"""Process-level offline rehearsal; synthetic candidates and virtual UTC only."""
from contextlib import closing
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cycle
import monitor_cycle
import schedule_cycle
from test_cycle import candidate, HASH


class RenewalProcessTest(unittest.TestCase):
    def test_interrupted_worker_and_two_day_renewal(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'journal.db'
            start = '2026-12-07T00:00:00Z'
            configs = {f: (lambda: candidate, HASH) for f in cycle.PERIOD}

            def tick(at):
                with closing(cycle.connect(path)) as db:
                    report = schedule_cycle.tick(db, configs, lambda: at)
                    return {x['family']: x for x in report['results']}

            first = tick(start)
            self.assertTrue(all(x['state'] == 'ready' for x in first.values()))
            duplicate = tick(start)
            self.assertTrue(all(x['state'] == 'skipped' for x in duplicate.values()))
            interrupted = '2026-12-07T06:00:00Z'
            child = subprocess.run(
                [sys.executable, '-c',
                 "import os,sys,cycle; db=cycle.connect(sys.argv[1]); "
                 "cycle.run(db,'security',sys.argv[2],lambda *a:os._exit(73),'a'*64)",
                 str(path), interrupted],
                cwd=str(Path(cycle.__file__).parent), capture_output=True, timeout=30)
            self.assertEqual(child.returncode, 73, child.stderr.decode(errors='replace'))
            with closing(cycle.connect(path)) as db:
                self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], 'ok')
                self.assertEqual(db.execute("SELECT state FROM cycles WHERE family='security' AND token=?",
                    (cycle.cycle_token('security', interrupted),)).fetchone()[0], 'running')
                self.assertEqual(db.execute("SELECT token FROM latest WHERE family='security'").fetchone()[0],
                    cycle.cycle_token('security', start))
                alerts = {x['family']:x['alerts'] for x in monitor_cycle.inspect(db, interrupted)['families']}
                self.assertIn('unresolved_cycle', alerts['security'])
                with self.assertRaises(ValueError):
                    cycle.export(db, 'security', Path(tmp)/'blocked')
            self.assertFalse((Path(tmp)/'blocked').exists())
            blocked = tick(interrupted)
            self.assertEqual(blocked['security']['state'], 'error')
            self.assertEqual(blocked['advertising']['state'], 'skipped')
            with closing(cycle.connect(path)) as db:
                # The child has exited and its exit status was observed above.
                cycle.abandon(db, 'security', cycle.cycle_token('security', interrupted))
            for day, hour in [(7,12),(7,18),(8,0),(8,6),(8,12),(8,18),(9,0)]:
                at = f'2026-12-{day:02d}T{hour:02d}:00:00Z'
                result = tick(at)
                self.assertEqual(result['security']['state'], 'ready')
                self.assertEqual(result['advertising']['state'], 'ready' if hour == 0 else 'skipped')
            with closing(cycle.connect(path)) as db:
                self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0], 'ok')
                states = dict(((f,s),n) for f,s,n in db.execute(
                    'SELECT family,state,count(*) FROM cycles GROUP BY family,state'))
                self.assertEqual(states, {('security','ready'):8, ('security','abandoned'):1,
                                          ('advertising','ready'):3})
                final = monitor_cycle.inspect(db, '2026-12-09T00:00:00Z')
                self.assertTrue(all(not x['alerts'] for x in final['families']))
                self.assertEqual(final['publication'], 'forbidden')
                self.assertEqual(final['qualification'], 'not_assessed')
                for family in cycle.PERIOD:
                    out = Path(tmp)/family
                    report = cycle.export(db, family, out)
                    self.assertEqual(report['publication'], 'forbidden')
                    self.assertEqual(report['sha256'], cycle.r.digest(out.read_bytes()))
