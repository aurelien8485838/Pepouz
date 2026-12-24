import hashlib, importlib.util, json, tempfile, unittest, zipfile
from pathlib import Path
spec = importlib.util.spec_from_file_location('acquisition', Path(__file__).with_name('review-j1-acquisition.py'))
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
class HistoricalAcquisitionTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)/'archive.zip'
        self.raw = b'com\norg\n'; self.name = 'public-suffix-list.dat'
        self.row = dict(name=self.name, url=m.EXPECTED[self.name], utc='2026-12-07T08:46:11.4148583Z', bytes=len(self.raw), sha256=hashlib.sha256(self.raw).hexdigest(), status='candidate_only')
    def write(self, rows=None, raw=None, duplicate=False):
        with zipfile.ZipFile(self.path, 'w') as z:
            z.writestr('folder\\acquisition.json', json.dumps([self.row] if rows is None else rows))
            z.writestr('folder\\'+self.name, self.raw if raw is None else raw)
            if duplicate: z.writestr('other/'+self.name, self.raw)
    def test_duplicate_json_key(self):
        with zipfile.ZipFile(self.path, 'w') as z:
            z.writestr('acquisition.json', '[' + json.dumps(self.row)[:-1] + ', "status": "candidate_only"}]')
            z.writestr(self.name, self.raw)
        with self.assertRaises(ValueError): m.load_archive(self.path)
    def test_invalid_byte_count_type(self):
        self.row['bytes'] = float(len(self.raw)); self.write()
        with self.assertRaises(ValueError): m.load_archive(self.path)
    def test_missing_manifest(self):
        with zipfile.ZipFile(self.path, 'w') as z: z.writestr(self.name, self.raw)
        with self.assertRaises(ValueError): m.load_archive(self.path)
    def test_missing_member(self):
        with zipfile.ZipFile(self.path, 'w') as z: z.writestr('acquisition.json', json.dumps([self.row]))
        with self.assertRaises(ValueError): m.load_archive(self.path)
    def test_invalid_row_type(self):
        self.write(rows=[None])
        with self.assertRaises(ValueError): m.load_archive(self.path)
    def test_streaming_archive_hash(self):
        self.write()
        self.assertEqual(m.file_sha(self.path), hashlib.sha256(self.path.read_bytes()).hexdigest())
    def test_windows_paths(self):
        self.write(); self.assertEqual(m.load_archive(self.path)[self.name], (self.row, self.raw))
    def test_tampering(self):
        self.write(raw=b'net\norg\n')
        with self.assertRaises(ValueError): m.load_archive(self.path)
    def test_duplicate_basename(self):
        self.write(duplicate=True)
        with self.assertRaises(ValueError): m.load_archive(self.path)
    def test_unexpected_url(self):
        self.row['url'] = 'https://example.org/'; self.write()
        with self.assertRaises(ValueError): m.load_archive(self.path)
    def test_duplicate_manifest_entry(self):
        self.write(rows=[self.row, self.row])
        with self.assertRaises(ValueError): m.load_archive(self.path)
    def test_non_candidate_status(self):
        self.row['status'] = 'approved'; self.write()
        with self.assertRaises(ValueError): m.load_archive(self.path)
    def test_timestamp_not_utc(self):
        self.row['utc'] = '2026-12-07T09:46:11+01:00'; self.write()
        with self.assertRaises(ValueError): m.load_archive(self.path)
    def test_missing_psl_manifest(self):
        name = 'cert-polska-domains.txt'; row = dict(self.row, name=name, url=m.EXPECTED[name])
        with zipfile.ZipFile(self.path, 'w') as z:
            z.writestr('acquisition.json', json.dumps([row])); z.writestr(name, self.raw)
        with self.assertRaises(ValueError): m.load_archive(self.path)
    def test_no_admission_from_verified_archive(self):
        self.write(); report = m.review_archives([self.path]); self.assertFalse(report['admission']); self.assertFalse(report['closure']); self.assertEqual(report['freshness'], 'not_revalidated'); self.assertEqual(report['archives'][0]['acquisitions'][0]['utc'], self.row['utc'])
    def test_hosts_report_distinguishes_legacy_refusal_and_exact_candidate(self):
        self.raw = b'// ===BEGIN ICANN DOMAINS===\ncom\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\n*.shared.test\n// ===END PRIVATE DOMAINS===\n'
        self.row.update(bytes=len(self.raw), sha256=hashlib.sha256(self.raw).hexdigest())
        name = 'adaway-hosts.txt'; data = b'127.0.0.1 ads.example.com\n127.0.0.1 a.ads.example.com\n'
        row = dict(self.row, name=name, url=m.EXPECTED[name], bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        with zipfile.ZipFile(self.path, 'w') as z:
            z.writestr('acquisition.json', json.dumps([self.row, row])); z.writestr(self.name, self.raw); z.writestr(name, data)
        report = m.review_archives([self.path]); result = report['archives'][0]['technical'][name]
        self.assertFalse(result['conversion_compatible']); self.assertTrue(result['scoped_exact_candidate']['conversion_compatible'])
        self.assertEqual(result['scoped_exact_candidate']['candidate_domains'], 2); self.assertFalse(report['admission'])
if __name__ == '__main__': unittest.main()
