from contextlib import closing
import json
import os
from unittest.mock import patch
from pathlib import Path
import tempfile
import unittest
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import cycle
import registry as r

AT='2026-12-07T12:00:00Z'; LATER='2026-12-07T18:00:00Z'; NEXT='2026-12-08T00:00:00Z'; HASH='a'*64

def candidate(f,at,ready=True):
    return dict(family=f,as_of=at,publication='forbidden',signature='forbidden',admissible=False,candidate_ready=ready), (f+at).encode()

class CycleTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup); self.root=Path(tmp.name)
        self.path=self.root/'cycles.db'; self.db=cycle.connect(self.path); self.addCleanup(lambda:self.db.close())
    def run_at(self,f='security',at=AT,producer=candidate,urgent=None):
        return cycle.run(self.db,f,at,producer,HASH,urgent)
    def test_read_latest_review_refuses_stale_changed_and_corrupt(self):
        self.run_at()
        before=self.db.total_changes
        body,identity=cycle.latest_for_review(self.db,'security',HASH,AT)
        self.assertEqual(identity['bundle_sha256'],r.digest(body))
        self.assertEqual(self.db.total_changes,before)
        for pin,at in (('b'*64,AT),(HASH,LATER),(HASH,'2026-12-07T11:00:00Z')):
            with self.assertRaises(ValueError):cycle.latest_for_review(self.db,'security',pin,at)
        self.db.execute("UPDATE latest SET bundle=x'00'")
        with self.assertRaises(ValueError):cycle.latest_for_review(self.db,'security',HASH,AT)

    def test_read_latest_review_refuses_superseding_cycle(self):
        self.run_at()
        cycle.run(self.db,'security','2026-12-07T13:00:00Z',
                  lambda f,a:candidate(f,a,False),HASH,urgent='refusal')
        with self.assertRaises(ValueError):
            cycle.latest_for_review(self.db,'security',HASH,'2026-12-07T13:00:00Z')
        self.run_at(at=LATER)
        self.assertEqual(cycle.latest_for_review(self.db,'security',HASH,LATER)[1]['as_of'],LATER)

    def test_utc_slots(self):
        self.assertNotEqual(cycle.cycle_token('security',AT),cycle.cycle_token('security',LATER))
        self.assertEqual(cycle.cycle_token('advertising',AT),cycle.cycle_token('advertising',LATER))
        self.assertNotEqual(cycle.cycle_token('advertising',AT),cycle.cycle_token('advertising',NEXT))
    def test_independent_and_persistent(self):
        self.assertEqual(self.run_at()['state'],'ready'); self.assertEqual(self.run_at('advertising')['state'],'ready')
        self.db.close(); self.db=cycle.connect(self.path)
        self.assertEqual(self.run_at(at=LATER)['state'],'ready'); self.assertEqual(self.run_at('advertising',LATER)['state'],'skipped')
        self.assertEqual(self.db.execute('SELECT count(*) FROM cycles').fetchone()[0],3)
    def test_dedup_never_calls_producer(self):
        self.run_at(); self.assertEqual(self.run_at(producer=lambda *a:self.fail('duplicate executed'))['state'],'skipped')
    def test_urgent_and_duplicate(self):
        self.run_at(); self.assertEqual(self.run_at(urgent='incident-1')['state'],'ready')
        self.assertEqual(self.run_at(urgent='incident-1')['state'],'skipped')
        with self.assertRaises(ValueError): self.run_at(urgent='../../bad')
    def test_clock_rollback(self):
        self.run_at(at=LATER)
        with self.assertRaises(ValueError): self.run_at()
    def test_failure_retains_but_blocks_export(self):
        self.run_at(); old=self.db.execute('SELECT * FROM latest').fetchone()
        def fail(*a): raise OSError('fixture')
        with self.assertRaises(OSError): self.run_at(at=LATER,producer=fail)
        self.assertEqual(self.db.execute('SELECT * FROM latest').fetchone(),old)
        self.assertEqual(self.db.execute('SELECT state FROM cycles ORDER BY started DESC LIMIT 1').fetchone()[0],'failed')
        with self.assertRaises(ValueError): cycle.export(self.db,'security',self.root/'out')
    def test_refusal_retains_but_blocks_export(self):
        self.run_at(); old=self.db.execute('SELECT * FROM latest').fetchone()
        self.assertEqual(self.run_at(at=LATER,producer=lambda f,a:candidate(f,a,False))['state'],'refused')
        self.assertEqual(self.db.execute('SELECT * FROM latest').fetchone(),old)
        with self.assertRaises(ValueError): cycle.export(self.db,'security',self.root/'out')
    def test_interruption_blocks_only_family(self):
        def interrupted(*a): raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt): self.run_at(producer=interrupted)
        with self.assertRaises(ValueError): self.run_at(at=LATER)
        self.assertEqual(self.run_at('advertising',LATER)['state'],'ready')
        cycle.abandon(self.db,'security',cycle.cycle_token('security',AT))
        self.assertEqual(self.run_at(at=LATER)['state'],'ready')
    def test_bad_output(self):
        def bad(f,a):
            m,b=candidate(f,a); m['admissible']=True; return m,b
        with self.assertRaises(ValueError): self.run_at(producer=bad)
        self.assertIsNone(self.db.execute('SELECT * FROM latest').fetchone())
    def test_export_digest_and_no_overwrite(self):
        self.run_at(); out=self.root/'out'; report=cycle.export(self.db,'security',out)
        self.assertEqual(r.digest(out.read_bytes()),report['sha256'])
        with self.assertRaises(FileExistsError): cycle.export(self.db,'security',out)
        self.db.execute("UPDATE latest SET bundle=x'00'")
        with self.assertRaises(ValueError): cycle.export(self.db,'security',self.root/'bad')
    def test_config_pinned_and_registry_separate(self):
        path=self.root/'config.json'; path.write_text(json.dumps(dict(registry='cycles.db',selection={},validation={},development={},policy={},psl={})))
        digest=r.digest(path.read_bytes())
        with self.assertRaises(ValueError): cycle.config_producer(path,'0'*64)
        with self.assertRaises(ValueError): cycle.config_producer(path,digest,self.path)
        self.assertTrue(callable(cycle.config_producer(path,digest)))
    def test_bad_config_digest(self):
        with self.assertRaises(ValueError): cycle.run(self.db,'security',AT,candidate,'invalid')
        self.assertEqual(self.db.execute('SELECT count(*) FROM cycles').fetchone()[0],0)

    def test_same_token_different_configuration_refused(self):
        self.run_at()
        with self.assertRaises(ValueError):
            cycle.run(self.db,'security',AT,lambda *a:self.fail('unexpected producer'),'b'*64)
        self.assertEqual(self.db.execute('SELECT count(*) FROM cycles').fetchone()[0],1)
    def test_export_rejects_inconsistent_cycle_digest(self):
        self.run_at(); self.db.execute("UPDATE cycles SET artifact_sha256=?",('b'*64,))
        with self.assertRaises(ValueError): cycle.export(self.db,'security',self.root/'out')
        self.assertFalse((self.root/'out').exists())
    def test_failed_export_leaves_no_partial_file(self):
        self.run_at(); out=self.root/'out'
        with patch.object(cycle.os,'fsync',side_effect=OSError('disk')):
            with self.assertRaises(OSError): cycle.export(self.db,'security',out)
        self.assertFalse(out.exists()); self.assertEqual(list(self.root.glob('.filter-lab-*')),[])
        cycle.export(self.db,'security',out)
    def test_export_serializes_cycle_reservation(self):
        self.run_at(); real_link=os.link
        def attempt(src,dst):
            other=cycle.connect(self.path)
            try:
                other.execute('PRAGMA busy_timeout=1')
                with self.assertRaises(cycle.sqlite3.OperationalError):
                    cycle.run(other,'security',LATER,candidate,HASH)
            finally: other.close()
            real_link(src,dst)
        with patch.object(cycle.os,'link',side_effect=attempt):
            cycle.export(self.db,'security',self.root/'out')
        self.assertEqual(self.run_at(at=LATER)['state'],'ready')
    def test_config_rejects_physical_alias(self):
        alias=self.root/'alias.db'; os.link(self.path,alias)
        path=self.root/'config.json'; path.write_text(json.dumps(dict(registry='alias.db',selection={},validation={},development={},policy={},psl={})))
        with self.assertRaises(ValueError): cycle.config_producer(path,r.digest(path.read_bytes()),self.path)

    def test_completion_floor_persists(self):
        for ready in (True, False):
            family = 'security' if ready else 'advertising'
            cycle.run(self.db,family,AT,lambda f,a:candidate(f,LATER,ready),HASH,allow_later_production=True)
            self.db.close(); self.db=cycle.connect(self.path)
            with self.assertRaisesRegex(ValueError,'clock rollback'):
                self.run_at(family,'2026-12-07T13:00:00Z',urgent='early')
            self.assertEqual(self.run_at(family,LATER,urgent='valid')['state'],'ready')

    def test_legacy_journal_not_silently_trusted(self):
        self.db.close()
        self.path.unlink()
        with closing(cycle.sqlite3.connect(self.path)) as old:
            old.executescript(cycle.SCHEMA)
            old.execute("INSERT INTO cycles VALUES (?,?,?,'ready',?,?)",('security','legacy',AT,HASH,HASH))
            old.commit()
        self.db=cycle.connect(self.path)
        with self.assertRaisesRegex(ValueError,'legacy journal'):
            self.run_at(at=LATER)
        self.assertEqual(self.run_at('advertising',LATER)['state'],'ready')

    def test_refused_or_failed_skip_is_not_success(self):
        for state in ('refused','failed','abandoned'):
            self.assertEqual(cycle.exit_status({'state':'skipped','prior_state':state}),1)
        self.assertEqual(cycle.exit_status({'state':'skipped','prior_state':'ready'}),0)
