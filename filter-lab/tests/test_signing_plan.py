import io, sqlite3, unittest, zipfile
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

    def test_auto_expiry_respects_source_age_rights_validation_and_cap(self):
        def automatic(**changes):
            args=dict(registry_db=self.registry.db,bundle=self.bundle,digest=r.digest(self.bundle),
                      family='advertising',source='test-only',floor=10,now=fixtures.NOW,
                      maximum_expiry='2027-01-30T12:00:00Z')
            args.update(changes)
            return s.reserve_auto(self.db,**args)
        self.make_bundle(max_age_hours=12)
        plan=automatic()
        self.assertEqual(plan['expires_at'],'2026-12-07T22:59:59Z')
        self.assertEqual(automatic(maximum_expiry='2026-12-07T12:15:00Z')['expires_at'],'2026-12-07T12:15:00Z')
        self.make_bundle(rights_expiry='2026-12-07T15:00:00Z')
        self.assertEqual(automatic()['expires_at'],'2026-12-07T14:59:59Z')
        self.make_bundle(oldest='2026-11-08T12:00:00Z')
        self.assertEqual(automatic()['expires_at'],'2026-12-08T11:59:59Z')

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
