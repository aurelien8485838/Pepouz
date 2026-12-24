import io, sqlite3, tempfile, unittest, zipfile
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch
import test_production as fixtures
import signing_plan as s
import registry as r
class SigningPlanTest(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(':memory:',isolation_level=None); self.addCleanup(self.db.close)
        self.make_bundle()
    def make_bundle(self, oldest=fixtures.NOW, **source_options):
        f=fixtures.ProductionTest(); f.setUp(); self.addCleanup(f.doCleanups); self.registry=f.f
        for n in (1,2): f.f.record(f.f.source(n,family='advertising',category='sdk',**source_options))
        with patch.object(fixtures.p.q,'evaluate',return_value={'quality_candidate':True,'validation_freshness':{'sdk':{'count':1,'stale':0,'unknown_interval':0,'review_hours':720,'oldest':oldest,'newest':fixtures.NOW}},'family':'advertising','as_of':fixtures.NOW,'candidate':{'sha256':r.digest(b'bad.test\n')}}):
            _,self.bundle=f.run_production()
    def reserve(self,**kwargs):
        args=dict(registry_db=self.registry.db,bundle=self.bundle,digest=r.digest(self.bundle),family='advertising',source='test-only',floor=10,now=fixtures.NOW,expires='2026-12-08T12:00:00Z'); args.update(kwargs)
        return s.reserve(self.db,**args)
    def test_monotonic(self):
        a=self.reserve(); b=self.reserve(floor=0); c=self.reserve(floor=40)
        self.assertEqual([a['sequence'],b['sequence'],c['sequence']],[11,12,41]); self.assertFalse(a['admissible']); self.assertEqual(a['signature'],'forbidden')
    def test_invalid_inputs(self):
        for args in [dict(digest='0'*64),dict(family='security'),dict(expires=fixtures.NOW),dict(expires='2027-01-08T12:00:00Z'),dict(source='bad\nsource'),dict(now='2026-12-06T12:00:00Z'),dict(floor=-1)]:
            with self.subTest(args=args), self.assertRaises(ValueError): self.reserve(**args)
    def test_ads_valid_beyond_seven_days(self):
        self.assertEqual(self.reserve(expires='2026-12-15T12:00:00Z')['sequence'],11)
    def test_substitution(self):
        buf=io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(self.bundle)) as src,zipfile.ZipFile(buf,'w') as dst:
            for name in src.namelist(): dst.writestr(name,b'other.test\n' if name=='candidate.txt' else src.read(name))
        data=buf.getvalue()
        with self.assertRaises(ValueError): self.reserve(bundle=data,digest=r.digest(data))
    def test_extra_member(self):
        buf=io.BytesIO(self.bundle)
        with zipfile.ZipFile(buf,'a') as z: z.writestr('extra',b'x')
        data=buf.getvalue()
        with self.assertRaises(ValueError): self.reserve(bundle=data,digest=r.digest(data))

    def test_disabled_since_production(self):
        r.disable(self.registry.db,'s2',fixtures.NOW)
        with self.assertRaises(ValueError): self.reserve()
        self.assertIsNone(self.db.execute("SELECT 1 FROM sqlite_master WHERE name='rehearsal_sequences'").fetchone())
    def test_conflict_since_production(self):
        self.registry.contradiction(family='advertising')
        with self.assertRaises(ValueError): self.reserve()
    def test_rights_expire_before_manifest(self):
        self.make_bundle(rights_expiry='2026-12-08T00:00:00Z')
        with self.assertRaisesRegex(ValueError,'current evidence'): self.reserve()
    def test_wrong_registry(self):
        empty=sqlite3.connect(':memory:'); self.addCleanup(empty.close)
        with self.assertRaises(sqlite3.Error): self.reserve(registry_db=empty)
    def test_source_age_before_category_expiry(self):
        self.make_bundle(max_age_hours=12)
        with self.assertRaisesRegex(ValueError,'current evidence'): self.reserve()

    def test_validation_expiry_boundary(self):
        self.make_bundle(oldest='2026-11-08T12:00:00Z')
        with self.assertRaisesRegex(ValueError,'validation label expiry'): self.reserve()
        self.assertIsNone(self.db.execute("SELECT 1 FROM sqlite_master WHERE name='rehearsal_sequences'").fetchone())
        self.assertEqual(self.reserve(expires='2026-12-08T11:59:59Z')['sequence'],11)

    def automatic(self, **changes):
        args=dict(registry_db=self.registry.db,bundle=self.bundle,digest=r.digest(self.bundle),
                  family='advertising',source='test-only',floor=10,now=fixtures.NOW,
                  maximum_expiry='2027-01-30T12:00:00Z')
        args.update(changes)
        return s.reserve_auto(self.db,**args)

    def test_auto_expiry_respects_source_age_rights_validation_and_cap(self):
        self.make_bundle(max_age_hours=12)
        plan=self.automatic()
        self.assertEqual(plan['expires_at'],'2026-12-07T22:59:59Z')
        self.assertEqual(self.automatic(floor=plan['sequence'],maximum_expiry='2026-12-07T12:15:00Z')['expires_at'],'2026-12-07T12:15:00Z')
        self.make_bundle(rights_expiry='2026-12-07T15:00:00Z')
        self.assertEqual(self.automatic(floor=12)['expires_at'],'2026-12-07T14:59:59Z')
        self.make_bundle(oldest='2026-11-08T12:00:00Z')
        self.assertEqual(self.automatic(floor=13)['expires_at'],'2026-12-08T11:59:59Z')

    def test_seconds_cap_applies_to_explicit_and_automatic_signature(self):
        self.make_bundle(col='2026-12-07T11:59:00Z',max_age_seconds=300)
        with self.assertRaisesRegex(ValueError,'current evidence'):
            self.reserve(expires='2026-12-07T12:04:00Z')
        plan=self.automatic()
        self.assertEqual(plan['sequence'],11)
        self.assertEqual(plan['expires_at'],'2026-12-07T12:03:59Z')
        self.assertEqual(self.automatic(now='2026-12-07T12:01:00Z'),plan)
        with self.assertRaises(ValueError): self.automatic(now='2026-12-07T12:04:00Z')

    def test_stable_restart_and_exclusion(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'journal.sqlite'
            self.db=sqlite3.connect(path,isolation_level=None)
            original=self.automatic()
            self.db.close()
            self.db=sqlite3.connect(path,isolation_level=None)
            try:
                self.assertEqual(self.automatic(now='2026-12-07T12:01:00Z'),original)
                for change in (dict(floor=9),dict(source='different'),dict(maximum_expiry='2026-12-08T00:00:00Z')):
                    with self.subTest(change=change),self.assertRaises(ValueError): self.automatic(**change)
                with self.assertRaisesRegex(ValueError,'unacknowledged'): self.reserve()
                self.assertEqual(self.db.execute('SELECT sequence FROM rehearsal_sequences').fetchone()[0],11)
                # Independent acceptance is the only way to replace a live plan.
                next_plan=self.automatic(floor=11,maximum_expiry='2026-12-08T00:00:00Z')
                self.assertEqual(next_plan['sequence'],12)
                with self.assertRaisesRegex(ValueError,'rollback'): self.automatic(floor=10)
                self.assertEqual(self.automatic(floor=11,maximum_expiry='2026-12-08T00:00:00Z'),next_plan)
            finally: self.db.close()

    def test_concurrent_process_connections_reserve_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            journal=Path(tmp)/'journal.sqlite'
            registry=Path(tmp)/'registry.sqlite'
            target=sqlite3.connect(registry)
            self.registry.db.backup(target)
            target.close()
            barrier=Barrier(2)
            def run():
                db=sqlite3.connect(journal,isolation_level=None)
                current=sqlite3.connect(registry,isolation_level=None)
                try:
                    barrier.wait(timeout=5)
                    return s.reserve_auto(db,self.bundle,r.digest(self.bundle),'advertising',
                                          'test-only',10,fixtures.NOW,'2026-12-07T18:00:00Z',
                                          registry_db=current)
                finally:
                    db.close(); current.close()
            with ThreadPoolExecutor(max_workers=2) as pool:
                tasks=[pool.submit(run) for _ in range(2)]
                first,second=[task.result(timeout=15) for task in tasks]
            self.assertEqual(first,second)
            self.assertEqual(first['sequence'],11)
            db=sqlite3.connect(journal)
            try:
                self.assertEqual(db.execute('SELECT sequence FROM rehearsal_sequences').fetchall(),[(11,)])
                self.assertEqual(db.execute('SELECT count(*) FROM automatic_signing_plans').fetchone()[0],1)
            finally: db.close()

    def test_automatic_expired_reservation_can_be_superseded(self):
        first=self.automatic(maximum_expiry='2026-12-07T12:01:00Z')
        with self.assertRaisesRegex(ValueError,'competing'): self.automatic()
        second=self.automatic(now=first['expires_at'])
        self.assertEqual(second['sequence'],first['sequence']+1)
        self.assertEqual(self.automatic(now=first['expires_at']),second)

    def test_automatic_rechecks_revoked_evidence_even_on_retry(self):
        self.automatic()
        r.disable(self.registry.db,'s2',fixtures.NOW)
        with self.assertRaises(ValueError): self.automatic()
        self.assertEqual(self.db.execute('SELECT sequence FROM rehearsal_sequences').fetchone()[0],11)

    def test_corrupt_pending_plan_fails_closed(self):
        self.automatic()
        self.db.execute('UPDATE rehearsal_sequences SET sequence=12')
        with self.assertRaisesRegex(ValueError,'invalid persisted automatic plan'): self.automatic()
        self.assertEqual(self.db.execute('SELECT sequence FROM rehearsal_sequences').fetchone()[0],12)

    def test_key_free_handoff_requires_exact_live_reservation(self):
        plan=self.automatic()
        def verify(**changes):
            args=dict(registry_db=self.registry.db,bundle=self.bundle,digest=r.digest(self.bundle),
                      family='advertising',source='test-only',floor=10,now=fixtures.NOW,
                      maximum_expiry='2027-01-30T12:00:00Z',plan=plan)
            args.update(changes)
            return s.verify_reserved(self.db,**args)
        self.assertEqual(verify(),plan)
        for changes in (dict(plan=dict(plan,sequence=12)),dict(now=plan['expires_at']),
                        dict(floor=11),dict(maximum_expiry='2026-12-08T00:00:00Z')):
            with self.subTest(changes=changes),self.assertRaises(ValueError): verify(**changes)
        self.assertEqual(self.db.execute('SELECT sequence FROM rehearsal_sequences').fetchone()[0],11)
        r.disable(self.registry.db,'s2',fixtures.NOW)
        with self.assertRaises(ValueError): verify()
        self.assertEqual(self.db.execute('SELECT sequence FROM rehearsal_sequences').fetchone()[0],11)

    def test_handoff_does_not_allocate_if_pending_disappears_during_recheck(self):
        plan=self.automatic()
        actual=s.recheck
        def competing_writer(*args):
            result=actual(*args)
            self.db.execute('DELETE FROM automatic_signing_plans')
            self.db.execute('UPDATE rehearsal_sequences SET sequence=12')
            return result
        with patch.object(s,'recheck',side_effect=competing_writer),self.assertRaisesRegex(ValueError,'reservation changed'):
            s.verify_reserved(self.db,plan,self.bundle,r.digest(self.bundle),'advertising','test-only',
                              10,fixtures.NOW,'2027-01-30T12:00:00Z',registry_db=self.registry.db)
        self.assertEqual(self.db.execute('SELECT sequence FROM rehearsal_sequences').fetchone()[0],12)
        self.assertEqual(self.db.execute('SELECT count(*) FROM automatic_signing_plans').fetchone()[0],0)

    def test_auto_expiry_no_sequence_on_revocation_or_exhaustion(self):
        args=dict(registry_db=self.registry.db,bundle=self.bundle,digest=r.digest(self.bundle),
                  family='advertising',source='test-only',floor=10,now=fixtures.NOW,
                  maximum_expiry='2026-12-07T14:00:00Z')
        with self.assertRaises(ValueError):
            s.reserve_auto(self.db,**dict(args,maximum_expiry=fixtures.NOW))
        r.disable(self.registry.db,'s2',fixtures.NOW)
        with self.assertRaises(ValueError):s.reserve_auto(self.db,**args)
        self.assertIsNone(self.db.execute("SELECT 1 FROM sqlite_master WHERE name='rehearsal_sequences'").fetchone())

    def test_refuse_unrelated_database_and_corrupt_sequence(self):
        self.db.execute("CREATE TABLE private_state (id INTEGER)")
        with self.assertRaisesRegex(ValueError,'dedicated sequence journal'):self.reserve()
        self.assertEqual(self.db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall(),[('private_state',)])
        self.db.execute("DROP TABLE private_state")
        self.reserve()
        self.db.execute("UPDATE rehearsal_sequences SET sequence=-1")
        with self.assertRaisesRegex(ValueError,'invalid persisted sequence'):self.reserve()
