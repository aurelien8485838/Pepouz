import hashlib
import importlib.util
import pathlib
import subprocess
import tempfile
import unittest
import zipfile
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('prepare', pathlib.Path(__file__).with_name('prepare-advertising-candidate.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class PrepareTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = pathlib.Path(self.tmp.name)
        self.psl, self.source, self.base, self.out = root/'psl.zip', root/'source', root/'base', root/'out'
        with zipfile.ZipFile(self.psl, 'w') as z:
            z.writestr('test', b'\x00test\n\x00co.test\n\x01host.test\n\x01*.shared.test\n\x01!safe.shared.test\n')
        self.digest = hashlib.sha256(self.psl.read_bytes()).hexdigest()

    def prepare(self, data, baseline=None):
        self.source.write_bytes(data)
        if baseline is not None:
            self.base.write_bytes(baseline)
        return m.prepare(self.source, self.psl, self.digest, self.base if baseline is not None else None)

    def test_scoped_hosts_preserve_descendants(self):
        self.source.write_bytes(b'0.0.0.0 ads.test\n0.0.0.0 child.ads.test\n')
        r, body = m.prepare_exact_hosts(self.source, self.psl, self.digest)
        self.assertEqual(body, b'pepouz:ads:scope:v1\ne:ads.test\ne:child.ads.test\n')
        self.assertEqual(r['approval'], 'not_assessed')
        self.assertEqual(r['candidate_sha256'], hashlib.sha256(body).hexdigest())
        self.assertEqual(m.prepare_exact_hosts(self.source, self.psl, self.digest)[1], body)

    def test_scoped_hosts_reject_invalid(self):
        for data in (b'0.0.0.0 co.test\n', b'0.0.0.0 ads.test\ninvalid\n', b'127.0.0.1 localhost\n'):
            self.source.write_bytes(data)
            r, body = m.prepare_exact_hosts(self.source, self.psl, self.digest)
            self.assertFalse(r['conversion_compatible'])
            self.assertIsNone(body)
        self.source.write_bytes(b'0.0.0.0 a.test\n0.0.0.0 b.test\n')
        with patch.object(m.qualify, 'MAX_DOMAINS', 1):
            self.assertIsNone(m.prepare_exact_hosts(self.source, self.psl, self.digest)[1])

    def test_exact_cancellation_and_compression(self):
        r, body = self.prepare(b'! source\n||Ads.test^\r\n||sub.ads.test^\n||other.test^\n@@||other.test^\n||child.safe.test^\n@@||safe.test^\nnotads.test\n')
        self.assertEqual(body, b'ads.test\nnotads.test\n')
        self.assertEqual(r['fully_exempt_deny_domains'], 2)
        self.assertEqual(r['redundant_descendants'], 1)
        self.assertEqual(r['candidate_sha256'], hashlib.sha256(body).hexdigest())
        self.assertEqual(r['approval'], 'not_assessed')
        self.assertNotIn('ads.test', str(r))
        self.out.write_bytes(body)
        self.assertEqual(m.qualify.inspect(self.out, family='advertising')['unique_domains'], 2)

    def test_adblock_header_only_at_start(self):
        for prefix in (b'', b'\xef\xbb\xbf'):
            r, body = self.prepare(prefix + b'[Adblock Plus]\r\n||ads.test^\n')
            self.assertEqual(r['unsupported_rows'], 0)
            self.assertEqual(body, b'ads.test\n')
        for data in (b'||ads.test^\n[Adblock Plus]\n', b'[Unknown]\n||ads.test^\n'):
            r, body = self.prepare(data)
            self.assertEqual(r['unsupported_rows'], 1)
            self.assertIsNone(body)

    def test_narrow_exception_refuses_conversion(self):
        r, body = self.prepare(b'||ads.test^\n@@||safe.ads.test^\n||child.safe.ads.test^\n')
        self.assertEqual(r['partially_overlapping_exceptions'], 1)
        self.assertFalse(r['conversion_compatible'])
        self.assertIsNone(body)

    def test_baseline_exception_is_not_lost(self):
        r, body = self.prepare(b'||other.test^\n@@||base.test^\n', b'base.test\nkeep.test\n')
        self.assertEqual(body, b'keep.test\nother.test\n')
        r, body = self.prepare(b'@@||safe.base.test^\n||other.test^\n', b'base.test\n')
        self.assertIsNone(body)
        self.assertEqual(r['partially_overlapping_exceptions'], 1)

    def test_unsupported_is_not_silently_removed(self):
        for line in (b'||bad.test^$important', b'@@||bad.test^$dnsrewrite', b'0.0.0.0 bad.test', b'bad.test # comment', b'bad_.test', b'bad.test\x00', b'\xff.test'):
            with self.subTest(line=line):
                r, body = self.prepare(b'||valid.test^\n'+line+b'\n')
                self.assertEqual(r['unsupported_rows'], 1)
                self.assertIsNone(body)

    def test_suffix_and_signing_limit(self):
        r, body = self.prepare(b'||co.test^\n||tenant.shared.test^\n')
        self.assertEqual(r['overbroad_domains'], 2)
        self.assertIsNone(body)
        with patch.object(m.qualify, 'MAX_DOMAINS', 1):
            r, body = self.prepare(b'a.test\nb.test\n')
            self.assertIsNone(body)
        self.assertIsNone(self.prepare(b'||bad.test^\n@@||bad.test^\n')[1])

    def test_hosts_explicit_mode(self):
        self.source.write_bytes(b'127.0.0.1 localhost\n::1 localhost\n127.0.0.1 Ads.test # comment\n0.0.0.0 child.ads.test\n')
        r, body = m.prepare(self.source, self.psl, self.digest, source_format='hosts')
        self.assertIsNone(body)
        self.assertEqual(r['candidate_domains'], 1)
        self.assertEqual(r['source_deny_domains'], 2)
        self.assertFalse(r['conversion_compatible'])
        self.assertEqual(r['refusal_reason'], 'exact_hosts_to_suffix_not_equivalent')
        self.assertNotIn('candidate_sha256', r)
        self.assertEqual(r['local_hosts_rows_ignored'], 2)
        self.assertTrue(r['hosts_suffix_expansion_requires_review'])
        self.assertIsNone(m.prepare(self.source, self.psl, self.digest)[1])

    def test_hosts_cli_never_exports_broadened_rules(self):
        self.source.write_bytes(b'0.0.0.0 ads.test\n')
        cmd = ['python3', m.__file__, str(self.source), '--source-format', 'hosts',
               '--psl', str(self.psl), '--psl-sha256', self.digest, '--output', str(self.out)]
        result = subprocess.run(cmd, capture_output=True)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(self.out.exists())
        self.assertIn(b'exact_hosts_to_suffix_not_equivalent', result.stdout)

    def test_hosts_reject_ambiguous_mappings(self):
        for line in (b'1.2.3.4 ads.test', b'127.0.0.1 ads.test other.test', b'ads.test', b'127.0.0.1 co.test'):
            self.source.write_bytes(b'127.0.0.1 valid.test\n'+line+b'\n')
            self.assertIsNone(m.prepare(self.source, self.psl, self.digest, source_format='hosts')[1])

    def test_java_equivalence(self):
        r, body = self.prepare(
            b'! fixture\n||Ads.test^\n||child.ads.test^\n||other.test^\n@@||other.test^\n||child.safe.test^\n@@||safe.test^\n@@||base.test^\n@@||exempt.test^\n',
            b'base.test\nkeep.test\nnotads.test\nchild.exempt.test\n')
        self.assertTrue(r['conversion_compatible'])
        self.out.write_bytes(body)
        root = pathlib.Path(__file__).resolve().parents[1]
        src = root/'app/src/main/java/fr/pepouz/app'
        classes = self.out.parent/'classes'
        classes.mkdir()
        subprocess.run(['javac', '--release', '17', '-encoding', 'UTF-8', '-d', str(classes),
                        *(str(src/(n+'.java')) for n in ('RuleParser', 'FilterIndex', 'SecurityDomainFeed')),
                        str(root/'tests/AdvertisingCandidateInterop.java')], check=True, timeout=60)
        subprocess.run(['java', '-cp', str(classes), 'fr.pepouz.app.AdvertisingCandidateInterop',
                        str(self.source), str(self.base), str(self.out)], check=True, timeout=60)

    def test_cli_no_output_for_rejection_and_no_overwrite(self):
        self.source.write_bytes(b'||bad.test^\n@@||safe.bad.test^\n')
        cmd = ['python3', m.__file__, str(self.source), '--psl', str(self.psl), '--psl-sha256', self.digest, '--output', str(self.out)]
        self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 1)
        self.assertFalse(self.out.exists())
        self.source.write_bytes(b'||bad.test^\n')
        self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
        self.assertEqual(self.out.read_bytes(), b'bad.test\n')
        self.source.write_bytes(b'||other.test^\n')
        self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 2)
        self.assertEqual(self.out.read_bytes(), b'bad.test\n')


if __name__ == '__main__':
    unittest.main()
