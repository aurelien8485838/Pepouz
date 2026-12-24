#!/usr/bin/env python3
import copy
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
import subprocess

spec = importlib.util.spec_from_file_location('collector', Path(__file__).with_name('collect-rust-licences.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Evidence(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cache = self.root / 'cache' / 'registry'
        self.cache.mkdir(parents=True)
        self.meta_dir = self.root / 'metadata'
        self.meta_dir.mkdir()
        self.local = (m.ROOT_NAME, '0.1.0')
        self.entries = {}
        for name in ('jni', 'smoltcp', 'inactive'):
            self.archive(name)
        self.meta = {
            'workspace_members': ['root'],
            'packages': [{'id': 'root', 'name': self.local[0], 'version': self.local[1], 'source': None}] +
                        [{'id': n, 'name': n, 'version': '1.0.0', 'source': m.REGISTRY} for n in ('jni', 'smoltcp', 'inactive')],
            'resolve': {'root': 'root', 'nodes': [{'id': 'root', 'dependencies': ['jni', 'smoltcp']},
                                               {'id': 'jni', 'dependencies': []}, {'id': 'smoltcp', 'dependencies': []},
                                               {'id': 'inactive', 'dependencies': []}]}}
        self.write_inputs()

    def archive(self, name, declaration='license = "MIT OR Apache-2.0"', files=None):
        version = '1.0.0'
        path = self.cache / f'{name}-{version}.crate'
        manifest = f'[package]\nname = "{name}"\nversion = "{version}"\n{declaration}\n'.encode()
        with tarfile.open(path, 'w:gz') as t:
            for k, v in [('Cargo.toml', manifest)] + (files if files is not None else [('LICENSE-MIT', b'Example MIT text')]):
                info = tarfile.TarInfo(f'{name}-{version}/{k}')
                info.size = len(v)
                t.addfile(info, io.BytesIO(v))
        self.entries[(name, version)] = m.digest(path.read_bytes())
        return path

    def write_inputs(self):
        self.lock = self.root / 'Cargo.lock'
        text = f'version = 4\n[[package]]\nname = "{self.local[0]}"\nversion = "{self.local[1]}"\n'
        for (n, v), sha in self.entries.items():
            text += f'[[package]]\nname = "{n}"\nversion = "{v}"\nsource = "{m.REGISTRY}"\nchecksum = "{sha}"\n'
        self.lock.write_text(text)
        for target in m.TARGETS:
            (self.meta_dir / (target + '.json')).write_text(json.dumps(self.meta))

    def collect(self):
        return m.collect(self.lock, self.meta_dir, self.cache.parent, self.root / 'out')

    def report(self):
        return json.loads((self.root / 'out' / 'inventory.json').read_text())

    def test_inventory_all_lock_entries_and_scope(self):
        self.assertTrue(self.collect())
        report = self.report()
        self.assertFalse(report['legal_approval'])
        self.assertEqual(len(report['packages']), 3)
        self.assertEqual(report['packages'][0]['resolved_targets'], [])
        self.assertEqual(report['packages'][1]['resolved_targets'], list(m.TARGETS))
        self.assertEqual(report['packages'][1]['license'], 'MIT OR Apache-2.0')
        self.assertEqual(report['packages'][1]['files'][0]['sha256'], m.digest(b'Example MIT text'))

    def test_checksum_mismatch(self):
        (self.cache / 'jni-1.0.0.crate').write_bytes(b'tampered')
        with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
            self.collect()

    def test_missing_reachable_archive_blocks(self):
        (self.cache / 'jni-1.0.0.crate').unlink()
        self.assertFalse(self.collect())
        self.assertEqual(self.report()['packages'][1]['evidence_status'], 'archive_unavailable')

    def test_missing_inactive_archive_reported(self):
        (self.cache / 'inactive-1.0.0.crate').unlink()
        self.assertTrue(self.collect())
        self.assertEqual(self.report()['packages'][0]['evidence_status'], 'archive_unavailable')

    def test_missing_licence_text_blocks(self):
        self.archive('jni', files=[])
        self.write_inputs()
        self.assertFalse(self.collect())

    def test_explicit_licence_file(self):
        self.archive('jni', declaration='license-file = "legal/terms.txt"', files=[('legal/terms.txt', b'Custom text')])
        self.write_inputs()
        self.assertTrue(self.collect())
        self.assertEqual(self.report()['packages'][1]['files'][0]['archive_path'], 'legal/terms.txt')

    def test_missing_explicit_file_rejected(self):
        self.archive('jni', declaration='license-file = "terms.txt"')
        self.write_inputs()
        with self.assertRaisesRegex(ValueError, 'absent'):
            self.collect()

    def test_traversal_rejected(self):
        self.archive('jni', files=[('../LICENSE', b'unsafe')])
        self.write_inputs()
        with self.assertRaisesRegex(ValueError, 'Unsafe archive path'):
            self.collect()

    def test_duplicate_archive_entry_rejected(self):
        self.archive('jni', files=[('LICENSE', b'a'), ('LICENSE', b'b')])
        self.write_inputs()
        with self.assertRaisesRegex(ValueError, 'Duplicate archive path'):
            self.collect()

    def test_duplicate_metadata_identity_rejected(self):
        dup = copy.deepcopy(self.meta['packages'][1])
        dup['id'] = 'another-id'
        self.meta['packages'].append(dup)
        self.write_inputs()
        with self.assertRaisesRegex(ValueError, 'Unknown or ambiguous'):
            self.collect()

    def test_missing_declaration_blocks(self):
        self.archive('jni', declaration='')
        self.write_inputs()
        self.assertFalse(self.collect())

    def test_workflow_independent_and_locked(self):
        text = (Path(__file__).resolve().parents[1] / '.github/workflows/android.yml').read_text()
        job = text.split('  license-evidence:\n', 1)[1].split('  host-test:\n', 1)[0]
        self.assertNotIn('needs:', job)
        self.assertIn('metadata --locked --offline', job)
        self.assertIn('if: always()', job)
        self.assertIn('test-rust-licences.py', job)
        self.assertIn('needs: [android-build, dependency-audit, license-evidence]', text)
        self.assertIn('if: ${{ false }}', text)

    def test_missing_graph_node_rejected(self):
        self.meta['resolve']['nodes'].pop(1)
        self.write_inputs()
        with self.assertRaisesRegex(ValueError, 'Missing graph node'):
            self.collect()

    def test_unknown_package_rejected(self):
        self.meta['packages'][1]['version'] = '9.9.9'
        self.write_inputs()
        with self.assertRaisesRegex(ValueError, 'Unknown or ambiguous'):
            self.collect()

    def test_missing_target_rejected(self):
        (self.meta_dir / (m.TARGETS[0] + '.json')).unlink()
        with self.assertRaises(FileNotFoundError):
            self.collect()

    def test_target_specific_reachability(self):
        meta = copy.deepcopy(self.meta)
        meta['resolve']['nodes'][1]['dependencies'] = ['inactive']
        (self.meta_dir / (m.TARGETS[0] + '.json')).write_text(json.dumps(meta))
        self.assertTrue(self.collect())
        self.assertEqual(self.report()['packages'][0]['resolved_targets'], [m.TARGETS[0]])

    def test_source_revision_and_readme_are_not_licence_text(self):
        raw = json.dumps({'git': {'sha1': 'a' * 40}, 'path_in_vcs': 'macros'}).encode()
        self.archive('jni', declaration='license = "MIT"\nreadme = "README.md"',
                     files=[('.cargo_vcs_info.json', raw), ('README.md', b'Example')])
        self.write_inputs()
        self.assertFalse(self.collect())
        rec = self.report()['packages'][1]
        self.assertEqual(rec['source_revision']['commit'], 'a' * 40)
        self.assertEqual(rec['source_metadata_sha256'], m.digest(raw))
        self.assertEqual(rec['readme_evidence']['sha256'], m.digest(b'Example'))
        self.assertEqual(rec['files'], [])

    def test_invalid_source_provenance(self):
        for git, path in [({'sha1': 'main'}, ''), ({'sha1': 'a'*40, 'dirty': True}, ''),
                          ({'sha1': 'a'*40}, '../unsafe'), ({'sha1': 'a'*40}, 'x\ny')]:
            with self.assertRaises(ValueError):
                m.provenance(json.dumps({'git': git, 'path_in_vcs': path}))

    def test_supplement_never_approves_and_binds_lock_identity(self):
        key, repo = next(iter(m.UPSTREAM_GAPS.items()))
        rec = dict(zip(('name', 'version', 'lock_sha256'), key))
        rec.update(repository=repo, source_revision={'commit': 'a'*40, 'path_in_vcs': ''},
                   evidence_status='missing_declaration_or_text')
        calls = []
        def fetch(*args):
            calls.append(args)
            return {'LICENSE-MIT': b'example'}
        bad = dict(rec, lock_sha256='0'*64)
        m.supplement(bad, self.root, fetch)
        m.supplement(dict(rec, repository='https://invalid.example'), self.root, fetch)
        self.assertEqual(calls, [])
        m.supplement(rec, self.root, fetch)
        self.assertEqual(calls, [(repo, 'a'*40, '')])
        self.assertEqual(rec['evidence_status'], 'missing_declaration_or_text')
        self.assertEqual(rec['upstream_evidence']['status'], 'human_review_required')
        self.assertEqual(rec['upstream_evidence']['files'][0]['sha256'], m.digest(b'example'))

    def test_supplement_failure_remains_blocking(self):
        key, repo = next(iter(m.UPSTREAM_GAPS.items()))
        rec = dict(zip(('name', 'version', 'lock_sha256'), key))
        rec.update(repository=repo, source_revision={'commit': 'a'*40, 'path_in_vcs': ''},
                   evidence_status='missing_declaration_or_text')
        def fail(*args):
            raise subprocess.TimeoutExpired('git', 60)
        m.supplement(rec, self.root, fail)
        self.assertEqual(rec['upstream_evidence']['status'], 'fetch_failed')
        self.assertEqual(rec['evidence_status'], 'missing_declaration_or_text')

    def test_exact_git_revision_read_without_checkout(self):
        repo = self.root / 'upstream-fixture'
        repo.mkdir()
        def git(*args):
            return subprocess.check_output(['git', '-C', str(repo), *args], stderr=subprocess.DEVNULL)
        git('init', '-q')
        (repo / 'LICENSE-MIT').write_bytes(b'old license')
        (repo / 'crate').mkdir()
        (repo / 'crate' / 'Cargo.toml').write_bytes(b'[package]')
        git('add', '.')
        git('-c', 'user.name=Test', '-c', 'user.email=test@local', 'commit', '-qm', 'first')
        sha = git('rev-parse', 'HEAD').decode().strip()
        (repo / 'LICENSE-MIT').write_bytes(b'new license')
        git('add', '.')
        git('-c', 'user.name=Test', '-c', 'user.email=test@local', 'commit', '-qm', 'second')
        self.assertEqual(m.git_evidence(repo.as_uri(), sha, 'crate'),
                         {'LICENSE-MIT': b'old license', 'crate/Cargo.toml': b'[package]'})

    def test_reviewed_exact_evidence_only(self):
        from unittest.mock import patch
        key, repo = next(iter(m.UPSTREAM_GAPS.items()))
        rec = dict(zip(('name', 'version', 'lock_sha256'), key))
        rec.update(repository=repo, source_revision={'commit': 'a'*40, 'path_in_vcs': 'crate'},
                   evidence_status='missing_declaration_or_text', manifest_sha256='b'*64,
                   license='MIT OR Apache-2.0')
        manifest = ('[package]\nname = "'+key[0]+'"\nversion = "'+key[1]+'"\nlicense = "'+rec['license']+'"\nrepository = "'+repo+'"\n').encode()
        blobs = {'LICENSE-MIT': b'mit', 'LICENSE-APACHE': b'apache', 'crate/Cargo.toml': manifest}
        reviewed = {f: rec[f] for f in ('repository', 'source_revision', 'manifest_sha256', 'license')}
        reviewed['files'] = {k: m.digest(v) for k,v in blobs.items()}
        with patch.object(m, 'REVIEWED_UPSTREAM', {key: reviewed}):
            self.assertTrue(m.reviewed_upstream(rec, blobs))
            for field, value in [('version','wrong'), ('lock_sha256','0'*64), ('manifest_sha256','0'*64), ('source_revision',{'commit':'c'*40,'path_in_vcs':'crate'}), ('license','MIT')]:
                self.assertFalse(m.reviewed_upstream(dict(rec, **{field:value}), blobs))
            for changed in [dict(blobs, **{'LICENSE-MIT':b'changed'}), {k:v for k,v in blobs.items() if k != 'LICENSE-APACHE'}, dict(blobs, NOTICE=b'extra')]:
                self.assertFalse(m.reviewed_upstream(rec, changed))
            m.supplement(rec, self.root, lambda *args: blobs)
            self.assertEqual(rec['evidence_status'], 'review_required')
            self.assertEqual(rec['upstream_evidence']['status'], 'documentary_match')



if __name__ == '__main__':
    unittest.main(verbosity=2)
