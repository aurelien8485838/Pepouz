import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import registry as r

NOW = '2026-12-07T12:00:00Z'
COLLECTED = '2026-12-07T11:00:00Z'

class RegistryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dbpath = self.root/'registry.sqlite'
        self.db = r.connect(self.dbpath)
        self.addCleanup(lambda: self.db.close())
        self.evidence = self.root/'rights.txt'
        self.evidence.write_text('Synthetic rights fixture, not a real licence', encoding='utf-8')
        self.config = dict(source_id='fixture-ads', family='advertising', provider='Synthetic fixture',
            origin='https://example.invalid/fixture', license='synthetic', categories=['ad-network'],
            independence_group='fixture-group', attribution='synthetic only', max_age_hours=24, semantics='deny-suffix',
            rights=dict(status='declared_compatible', modification=True, redistribution=True,
                evidence_ref='fixture rights', evidence_sha256=r.digest(self.evidence.read_bytes()),
                reviewed_at='2026-12-06T00:00:00Z', expires_at='2026-12-08T00:00:00Z'))
        self.psl = self.root/'psl.zip'
        with zipfile.ZipFile(self.psl, 'w') as z:
            z.writestr('test', b'\x00test\n\x00co.test\n\x01host.test\n\x01*.shared.test\n\x01!safe.shared.test\n')
        self.ph = r.digest(self.psl.read_bytes())
        self.c = self.root/'candidate.txt'
        self.c.write_bytes(b'ads.test\n')

    def register(self):
        r.register(self.db, self.config, self.evidence, NOW)

    def observe(self, collected=COLLECTED, now=NOW, expected=None):
        return r.observe(self.db, self.config['source_id'], self.c, expected or r.digest(self.c.read_bytes()), self.psl, self.ph, collected, now)

    def check_quarantine(self, report, reason):
        self.assertEqual(report['state'], 'quarantine')
        self.assertIn(reason, report['reasons'])
        self.assertEqual(report['approval'], 'not_granted')
        self.assertEqual(report['publication'], 'forbidden')

    def test_persistence_and_deterministic_export(self):
        self.register(); a = self.observe()
        self.assertEqual(a['state'], 'prequalified')
        self.assertEqual(a['confidence'], 'not_assessed')
        self.assertEqual(a['approval'], 'not_granted')
        self.assertEqual(a['technical']['semantics'], 'declared_not_verified')
        before = r.export(self.db)
        self.db.close(); self.db = r.connect(self.dbpath)
        self.assertEqual(before, r.export(self.db))
        self.assertEqual(len(before['events']), 2)
        self.assertEqual(len(before['observations']), 1)

    def test_duplicate_register_atomic(self):
        self.register()
        with self.assertRaises(sqlite3.IntegrityError): self.register()
        self.assertEqual(len(r.export(self.db)['events']), 1)
        self.assertFalse(self.db.in_transaction)

    def test_unknown_source(self):
        with self.assertRaises(ValueError): self.observe()
        self.assertFalse(self.db.in_transaction)

    def test_disabled(self):
        self.register(); r.disable(self.db, self.config['source_id'], NOW)
        self.check_quarantine(self.observe(), 'source_disabled')
        self.assertFalse(r.export(self.db)['sources'][0]['enabled'])

    def test_unreviewed(self):
        self.config['rights']['status'] = 'unreviewed'; self.register()
        self.check_quarantine(self.observe(), 'rights_not_declared_compatible')

    def test_incompatible(self):
        self.config['rights'].update(status='incompatible', redistribution=False); self.register()
        self.check_quarantine(self.observe(), 'rights_not_declared_compatible')

    def test_contradictory_rights(self):
        self.config['rights']['modification'] = False
        with self.assertRaises(ValueError): self.register()

    def test_evidence_tampered(self):
        self.evidence.write_bytes(b'changed')
        with self.assertRaises(ValueError): self.register()
        self.assertEqual(r.export(self.db)['sources'], [])

    def test_expired_rights(self):
        self.register()
        self.check_quarantine(self.observe('2026-12-08T00:00:00Z','2026-12-08T00:00:00Z'), 'rights_review_outside_validity')

    def test_stale_collection(self):
        self.register(); self.check_quarantine(self.observe('2026-12-06T11:59:59Z'), 'collection_outside_validity')

    def test_explicit_seconds_limit_strict_boundaries(self):
        self.config['max_age_seconds']=300
        self.register()
        self.assertEqual(self.observe('2026-12-07T11:55:01Z')['state'],'prequalified')
        self.check_quarantine(self.observe('2026-12-07T11:55:00Z'),'collection_outside_validity')
        self.check_quarantine(self.observe('2026-12-07T12:00:01Z'),'collection_outside_validity')
        self.assertEqual(self.observe(NOW)['state'],'prequalified')

    def test_second_limit_only_tightens_hour_ceiling(self):
        for invalid in (False,True,0,-1,1.5,'300',None,86401):
            with self.subTest(invalid=invalid),self.assertRaises(ValueError):
                r.validate(dict(self.config,max_age_seconds=invalid))
        r.validate(dict(self.config,max_age_seconds=86400))
        self.assertEqual(r.source_age_limit(self.config),86400)
        self.assertTrue(r.collection_fresh(self.config,r.stamp('2026-12-06T12:00:00Z'),r.stamp(NOW)))

    def test_future_collection(self):
        self.register(); self.check_quarantine(self.observe('2026-12-07T12:00:01Z'), 'collection_outside_validity')

    def test_future_rights(self):
        self.config['rights']['reviewed_at'] = '2026-12-07T12:00:01Z'
        with self.assertRaises(ValueError): self.register()

    def test_candidate_digest(self):
        self.register(); self.check_quarantine(self.observe(expected='0'*64), 'candidate_digest_mismatch')

    def test_bad_psl(self):
        self.register(); self.ph = '0'*64
        self.check_quarantine(self.observe(), 'candidate_or_reference_invalid')

    def test_overbroad(self):
        self.register(); self.c.write_bytes(b'host.test\n')
        self.check_quarantine(self.observe(), 'technical_gate_failed')

    def test_invalid_rule(self):
        self.register(); self.c.write_bytes(b'@@||ads.test^\n')
        self.check_quarantine(self.observe(), 'candidate_or_reference_invalid')

    def test_oversize(self):
        self.register(); self.c.write_bytes(b'x'*(4*1024*1024+1))
        self.check_quarantine(self.observe(), 'candidate_too_large')

    def test_change_quarantine_and_baseline_preserved(self):
        self.register(); self.assertEqual(self.observe()['state'], 'prequalified')
        self.c.write_bytes(b'new.test\n')
        self.check_quarantine(self.observe(), 'changed_from_prequalification_baseline')
        self.c.write_bytes(b'ads.test\n'); self.assertEqual(self.observe()['state'], 'prequalified')

    def test_family_separation(self):
        self.register(); self.observe()
        self.config.update(source_id='fixture-sec', family='security', categories=['phishing'])
        self.register(); self.c.write_bytes(b'new.test\n')
        self.assertEqual(self.observe()['state'], 'prequalified')
        self.assertEqual([x['family'] for x in r.export(self.db)['observations']], ['advertising','security'])

    def test_invalid_config(self):
        for k,v in [('origin','http://example.invalid'),('origin','https://user:pass@example.invalid'),('origin','https://example.invalid?a=secret'),('categories',['phishing']),('max_age_hours',True),('semantics','exact'),('source_id','../escape')]:
            with self.subTest(k=k,v=v):
                bad = dict(self.config, **{k:v})
                with self.assertRaises(ValueError): r.validate(bad)

    def test_bad_json(self):
        p = self.root/'config.json'; p.write_text('{"a":1,"a":2}')
        with self.assertRaises(ValueError): r.read_json(p)

    def test_config_integrity(self):
        self.register(); self.db.execute("UPDATE sources SET config_hash=?", ('0'*64,))
        with self.assertRaises(ValueError): self.observe()
        self.assertEqual(r.export(self.db)['observations'], [])

    def test_cli_round_trip(self):
        p = self.root/'config.json'; p.write_text(json.dumps(self.config))
        # Real-clock CLI test: registration with dates relative to clock, not a fixed test date.
        from datetime import datetime, timezone, timedelta
        now = datetime.now(timezone.utc)
        fmt = lambda d: d.strftime('%Y-%m-%dT%H:%M:%SZ')
        self.config['rights'].update(reviewed_at=fmt(now-timedelta(days=1)), expires_at=fmt(now+timedelta(days=1)))
        p.write_text(json.dumps(self.config))
        base = [sys.executable, str(ROOT/'registry.py'), '--db', str(self.dbpath)]
        def cli(*args): return subprocess.run(base+list(args), capture_output=True, text=True, timeout=15)
        self.assertEqual(cli('register',str(p),'--rights-evidence',str(self.evidence)).returncode,0)
        result=cli('observe',self.config['source_id'],str(self.c),'--candidate-sha256',r.digest(self.c.read_bytes()),'--psl',str(self.psl),'--psl-sha256',self.ph,'--collected-at',fmt(now-timedelta(minutes=1)))
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(json.loads(result.stdout)['publication'],'forbidden')
        self.assertEqual(len(json.loads(cli('export').stdout)['observations']),1)

if __name__ == '__main__': unittest.main()
