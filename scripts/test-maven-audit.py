import importlib.util
import json
import pathlib
import tempfile
import unittest
import urllib.error

spec = importlib.util.spec_from_file_location('audit', pathlib.Path(__file__).with_name('audit-maven.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def row(group, name, version):
    return dict(group=group, name=name, version=version)


def fixture():
    return {'schema': 1, 'scopes': {
        'rootBuildscript': [row('com.android.tools.build', 'gradle', '8.13.2'), row('com.google.protobuf', 'protobuf-java', '3.25.5')],
        'appBuildscript': [], 'debugRuntime': [], 'releaseRuntime': []}}


class MavenAudit(unittest.TestCase):
    def test_inventory_deduplicates_between_scopes(self):
        data = fixture()
        data['scopes']['appBuildscript'] = data['scopes']['rootBuildscript'][:]
        got = m.inventory(data)
        self.assertEqual(len(got), 2)
        self.assertEqual(got[('com.android.tools.build:gradle', '8.13.2')], ['appBuildscript', 'rootBuildscript'])
    def test_distinct_versions_retained(self):
        data = fixture()
        data['scopes']['appBuildscript'] = [row('com.google.protobuf', 'protobuf-java', '3.25.8')]
        self.assertEqual(len(m.inventory(data)), 3)
    def test_missing_scope(self):
        data = fixture(); del data['scopes']['releaseRuntime']
        with self.assertRaises(ValueError): m.inventory(data)
    def test_unknown_scope(self):
        data = fixture(); data['scopes']['extra'] = []
        with self.assertRaises(ValueError): m.inventory(data)
    def test_runtime_dependency(self):
        data = fixture(); data['scopes']['releaseRuntime'] = [row('test', 'dep', '1')]
        with self.assertRaises(ValueError): m.inventory(data)
    def test_wrong_agp(self):
        data = fixture(); data['scopes']['rootBuildscript'][0]['version'] = '8.7.3'
        with self.assertRaises(ValueError): m.inventory(data)
    def test_old_protobuf(self):
        for version in ('3.22.3', '3.25.4', '3.25.5-rc1'):
            data = fixture(); data['scopes']['rootBuildscript'][1]['version'] = version
            with self.subTest(version=version), self.assertRaises(ValueError): m.inventory(data)
    def test_missing_protobuf(self):
        data = fixture(); data['scopes']['rootBuildscript'].pop()
        with self.assertRaises(ValueError): m.inventory(data)
    def test_bad_coordinate(self):
        data = fixture(); data['scopes']['rootBuildscript'].append(row('a', 'b', '[1,2)'))
        with self.assertRaises(ValueError): m.inventory(data)
    def test_duplicate_within_scope(self):
        data = fixture(); data['scopes']['rootBuildscript'] += data['scopes']['rootBuildscript'][:1]
        with self.assertRaises(ValueError): m.inventory(data)
    def test_bad_schema(self):
        data = fixture(); data['schema'] = True
        with self.assertRaises(ValueError): m.inventory(data)
    def test_empty_batch_results(self):
        modules = m.inventory(fixture())
        def query(queries):
            self.assertEqual(queries[0]['package']['ecosystem'], 'Maven')
            self.assertEqual(len(queries), 2)
            return {'results': [{}, {'vulns': []}]}
        self.assertTrue(all(not r['advisories'] for r in m.audit(modules, query)))
    def test_findings_not_ignored(self):
        rows = m.audit(m.inventory(fixture()), lambda q: {'results': [{}, {'vulns': [{'id': 'GHSA-test-1234-abcd'}]}]})
        self.assertEqual(rows[1]['advisories'], ['GHSA-test-1234-abcd'])
    def test_pagination(self):
        calls = []
        def query(queries):
            calls.append(queries)
            if len(calls) == 1:
                return {'results': [{'vulns': [{'id': 'GHSA-first'}], 'next_page_token': 'token'}, {}]}
            self.assertEqual(len(queries), 1)
            self.assertEqual(queries[0]['page_token'], 'token')
            return {'results': [{'vulns': [{'id': 'GHSA-first'}, {'id': 'GHSA-second'}]}]}
        rows = m.audit(m.inventory(fixture()), query)
        self.assertEqual(rows[0]['advisories'], ['GHSA-first', 'GHSA-second'])
        self.assertEqual(len(calls), 2)
    def test_repeated_page_token(self):
        with self.assertRaisesRegex(ValueError, 'Repeated'):
            m.audit(m.inventory(fixture()), lambda q: {'results': [{'next_page_token': 'same'} for _ in q]})
    def test_bad_response(self):
        for results in ([], [None, {}], [{'vulns': None}, {}], [{'vulns': [{}]}, {}], [{'next_page_token': 1}, {}], [{'error': 'bad'}, {}]):
            with self.subTest(results=results), self.assertRaises(ValueError):
                m.audit(m.inventory(fixture()), lambda q: {'results': results})
    def test_chunking(self):
        modules = {(f'test:lib{i}', '1'): ['rootBuildscript'] for i in range(101)}
        sizes = []
        def query(q):
            sizes.append(len(q)); return {'results': [{} for _ in q]}
        self.assertEqual(len(m.audit(modules, query)), 101)
        self.assertEqual(sizes, [50, 50, 1])
    def test_report_and_exit_codes(self):
        def unavailable(_): raise urllib.error.URLError('offline')
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d); source = p/'in.json'; dest = p/'out.json'
            source.write_text(json.dumps(fixture()))
            for query, code, status in ((lambda q: {'results': [{} for _ in q]}, 0, 'clear'),
                  (lambda q: {'results': [{'vulns': [{'id': 'CVE-test'}]} for _ in q]}, 1, 'findings'),
                  (unavailable, 2, 'incomplete')):
                self.assertEqual(m.run(source, dest, query), code)
                report = json.loads(dest.read_text()); self.assertEqual(report['status'], status)
                self.assertEqual(len(report['inventory_sha256']), 64)
    def test_invalid_input_writes_incomplete_report(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d); source = p/'in.json'; dest = p/'out.json'; source.write_text('{')
            self.assertEqual(m.run(source, dest, lambda q: self.fail('invalid input queried')), 2)
            self.assertEqual(json.loads(dest.read_text())['status'], 'incomplete')
    def test_duplicate_json_members(self):
        for raw in ('{"results": [{"vulns":[{"id":"CVE-test"}],"vulns":[]}]}', '{"schema":1,"schema":1}', '{"x":{"y":1,"y":2}}'):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, 'Duplicate'):
                m.strict_json(raw)
    def test_nonstandard_json_constants(self):
        for value in ('NaN', 'Infinity', '-Infinity'):
            with self.assertRaises(ValueError): m.strict_json(value)
    def test_extra_inventory_field(self):
        data = fixture(); data['unreviewed'] = []
        with self.assertRaises(ValueError): m.inventory(data)
    def test_conflicting_versions_same_scope(self):
        data = fixture(); data['scopes']['rootBuildscript'].append(row('com.google.protobuf','protobuf-java','3.25.8'))
        with self.assertRaisesRegex(ValueError, 'Conflicting'): m.inventory(data)
    def test_ambiguous_batch(self):
        with self.assertRaisesRegex(ValueError, 'Incomplete'):
            m.audit(m.inventory(fixture()), lambda q: {'results':[{} for _ in q], 'error':'partial'})
    def test_duplicate_inventory_is_incomplete(self):
        with tempfile.TemporaryDirectory() as d:
            source=pathlib.Path(d)/'in.json'; dest=pathlib.Path(d)/'out.json'
            source.write_text(json.dumps(fixture()).replace('"schema": 1','"schema": 1, "schema": 1'))
            self.assertEqual(m.run(source,dest,lambda q:self.fail('ambiguous inventory queried')),2)
            self.assertEqual(json.loads(dest.read_text())['status'],'incomplete')
    def test_workflow_fails_closed_and_exports_diagnostics(self):
        text = (pathlib.Path(__file__).resolve().parents[1]/'.github/workflows/android.yml').read_text()
        scan = text.index('run: python3 scripts/audit-maven.py')
        # Recipe APK must only be exported after the blocking Maven scan.
        self.assertGreater(text.index('name: Pepouz-test-experimental-dns'), scan)
        self.assertGreater(text.index('name: Pepouz-Lint'), scan)
        self.assertIn('if: always()', text[scan: text.index('  release:', scan)])
        self.assertNotIn('continue-on-error', text)
        self.assertIn('if: ${{ false }}', text)


if __name__ == '__main__': unittest.main(verbosity=2)
