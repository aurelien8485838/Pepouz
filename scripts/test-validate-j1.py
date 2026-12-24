import importlib.util
import pathlib
import json
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('validation', pathlib.Path(__file__).with_name('validate-j1.py'))
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

class ValidationTest(unittest.TestCase):
    def test_failure_retained(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = v.run('fail', [v.sys.executable, '-c', 'raise SystemExit(7)'], pathlib.Path(tmp))
            self.assertEqual(result['exit'], 7)
            self.assertEqual(result['status'], 'failed')
            self.assertEqual(result['log_sha256'], v.digest(pathlib.Path(tmp) / 'fail.log'))
            self.assertEqual(result['log_bytes'], (pathlib.Path(tmp) / 'fail.log').stat().st_size)
    def test_no_network_by_default(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(v, 'run', return_value={'status':'executed_ok'}), patch.object(v, 'acquire') as acquire:
            result = v.campaign(pathlib.Path(tmp), False)
            acquire.assert_not_called()
            self.assertEqual(result[-1]['status'], 'not_requested')
            report = json.loads((pathlib.Path(tmp) / 'report.json').read_text(encoding='utf-8'))
            self.assertEqual(report['candidate'], v.candidate_id())
            self.assertFalse(report['admission'])
            self.assertFalse(report['closure'])
    def test_complete_host_campaign_and_failure_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            def fake_run(name, args, folder, timeout=600):
                return {'name': name, 'status': 'failed' if name == 'test-review-h4-probe.py' else 'executed_ok'}
            with patch.object(v, 'run', side_effect=fake_run), patch.object(v, 'acquire') as acquire:
                rows = v.campaign(pathlib.Path(tmp), False)
                acquire.assert_not_called()
            names = [row['name'] for row in rows]
            self.assertEqual(len(names), len(set(names)))
            self.assertEqual(set(names), set(v.HOST_SCRIPTS) | {'filter-lab', 'jvm', 'experimental-feed', 'validation-tool', 'historical-acquisition-tool', 'historical-production-privacy', 'network'})
            self.assertIn('test-review-h5-evaluation.py', names)
            self.assertNotIn('test-android-privacy.py', names)
            historical = next(row for row in rows if row['name'] == 'historical-production-privacy')
            self.assertEqual(historical['status'], 'not_applicable')
            self.assertIn('test-experimental-privacy.py', historical['reason'])
            self.assertIn('test-check-checksum-benchmark.py', names)
            self.assertTrue(any(row['status'] == 'failed' for row in rows))
            self.assertFalse(json.loads((pathlib.Path(tmp) / 'report.json').read_text())['closure'])

    def test_identity_change_detected(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(v, 'run', return_value={'status':'executed_ok'}), patch.object(v, 'candidate_id', side_effect=['21f145','21f146']):
            rows = v.campaign(pathlib.Path(tmp), False)
            self.assertEqual(rows[-1], {'name':'campaign-identity','status':'failed','error':'identity_changed'})
            report = json.loads((pathlib.Path(tmp) / 'report.json').read_text())
            self.assertEqual(report['candidate'], '21f145')
            self.assertFalse(report['closure'])

    def test_invalid_candidate_identity_refused(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(v, "ROOT", pathlib.Path(tmp)):
            (pathlib.Path(tmp) / "CANDIDATE-ID").write_text("unknown", encoding="ascii")
            with self.assertRaises(ValueError):
                v.candidate_id()

    def test_empty_download_refused(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(v, 'run', return_value={'status':'executed_ok'}):
            (pathlib.Path(tmp)/'download-file.log').write_bytes(b'200')
            self.assertEqual(v.acquire('file', 'https://example.org', pathlib.Path(tmp))['status'], 'failed')
    def test_candidate_not_admitted(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(v, 'run', return_value={'status':'executed_ok'}):
            folder = pathlib.Path(tmp)
            (folder/'file.part').write_bytes(b'example.org\n')
            (folder/'download-file.log').write_bytes(b'200')
            result = v.acquire('file','https://example.org',folder)
            self.assertEqual(result['status'], 'candidate_only')
            self.assertEqual(result['sha256'], v.digest(folder/'file'))

    def test_redirect_refused(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(v, 'run', return_value={'status':'executed_ok'}):
            folder = pathlib.Path(tmp)
            (folder/'file.part').write_bytes(b'redirect')
            (folder/'download-file.log').write_bytes(b'302')
            self.assertEqual(v.acquire('file','https://example.org',folder)['status'], 'failed')
            self.assertFalse((folder/'file.part').exists())

    def test_network_only_needs_consent(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(v, 'run') as run:
            with self.assertRaises(ValueError):
                v.campaign(pathlib.Path(tmp), False, True)
            run.assert_not_called()

    def test_network_only_archive_accepted_by_reviewer(self):
        import zipfile
        review_spec = importlib.util.spec_from_file_location('review', pathlib.Path(__file__).with_name('review-j1-acquisition.py'))
        review = importlib.util.module_from_spec(review_spec)
        review_spec.loader.exec_module(review)
        with tempfile.TemporaryDirectory() as tmp:
            folder = pathlib.Path(tmp) / 'data'
            folder.mkdir()
            def fake_acquire(name, url, target):
                if name == 'cert-polska-domains.txt':
                    return dict(name='download-'+name, artifact=name, url=url, status='failed')
                file = target / name
                file.write_bytes(b'example.org\n')
                return dict(name='download-'+name, artifact=name, url=url, acquired_at='2026-12-07T12:00:00+00:00',
                            bytes=file.stat().st_size, sha256=v.digest(file), status='candidate_only')
            with patch.object(v, 'acquire', side_effect=fake_acquire), patch.object(v, 'run', return_value={'status':'failed'}) as run:
                results = v.campaign(folder, True, True)
                self.assertEqual([x.args[0] for x in run.call_args_list], ['h4-compile'])
                self.assertTrue(any(r['status']=='failed' for r in results))
            report = json.loads((folder/'report.json').read_text(encoding='utf-8'))
            self.assertEqual(report['mode'], 'network_only')
            self.assertFalse(report['closure'])
            self.assertFalse(report['admission'])
            archive = pathlib.Path(tmp) / 'data.zip'
            with zipfile.ZipFile(archive, 'w') as z:
                for path in folder.iterdir(): z.write(path, path.name)
            verified = review.load_archive(archive)
            self.assertEqual(set(verified), set(v.SOURCES)-{'cert-polska-domains.txt'})
            self.assertEqual(verified['adaway-hosts.txt'][0]['utc'], '2026-12-07T12:00:00+00:00')

if __name__ == '__main__': unittest.main()
