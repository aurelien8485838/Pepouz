import hashlib
import importlib.util
import pathlib
import tempfile
import unittest
import zipfile
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('review', pathlib.Path(__file__).with_name('review-filter-candidate.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class ReviewTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = pathlib.Path(self.tmp.name)
        self.psl, self.candidate, self.old = root/'psl.zip', root/'candidate', root/'old'
        with zipfile.ZipFile(self.psl, 'w') as z:
            z.writestr('test', b'\x00test\n\x00co.test\n\x01host.test\n\x01*.shared.test\n\x01!safe.shared.test\n')
        self.digest = hashlib.sha256(self.psl.read_bytes()).hexdigest()

    def run_review(self, data, previous=None):
        self.candidate.write_bytes(data)
        if previous is not None:
            self.old.write_bytes(previous)
        return m.review(self.candidate, self.psl, self.digest, self.old if previous is not None else None)

    def test_comparison_boundaries(self):
        r = self.run_review(b'child.bad.test\nnotbad.test\nnew.test\n', b'bad.test\nold.test\n')
        self.assertEqual(r['comparison']['added_exact'], 3)
        self.assertEqual(r['comparison']['removed_exact'], 2)
        self.assertEqual(r['comparison']['added_not_covered_before'], 2)
        self.assertEqual(r['comparison']['removed_not_covered_after'], 2)
        self.assertEqual(r['approval'], 'not_assessed')
        self.assertNotIn('child.bad.test', str(r))

    def test_parent_replaces_child(self):
        r = self.run_review(b'bad.test\n', b'child.bad.test\n')
        self.assertEqual(r['comparison']['removed_not_covered_after'], 0)
        self.assertEqual(r['comparison']['added_not_covered_before'], 1)

    def test_redundant_descendants_only(self):
        r = self.run_review(b"bad.test\nchild.bad.test\nsub.child.bad.test\nnotbad.test\n")
        self.assertEqual(r["redundant_descendants"], 2)
        self.assertEqual(r["minimal_equivalent_deny_domains"], 2)
        self.assertEqual(r["unique_domains"], 4)

    def test_size_gate_diagnostic_only(self):
        data = b'a.test\nb.test\nc.test\n'
        with patch.object(m.qualify, 'SECURITY_MAX_DOMAINS', 2):
            r = self.run_review(data)
            self.assertFalse(r['signing_size_gate'])
        with patch.object(m, 'DIAGNOSTIC_LIMIT', 2), self.assertRaises(ValueError):
            self.run_review(data)
        # The security admission ceiling cannot be bypassed by diagnostics.
        data = b''.join(f'd{i}.test\n'.encode() for i in range(m.qualify.SECURITY_MAX_DOMAINS+1))
        r = self.run_review(data)
        self.assertFalse(r['signing_size_gate'])
        with self.assertRaises(ValueError):
            m.qualify.inspect(self.candidate)

    def test_suffix_gate_and_duplicates(self):
        r = self.run_review(b'host.test\nCO.TEST\nco.test\nfoo.shared.test\nsafe.shared.test\ngoogle.com\n')
        self.assertEqual(r['overbroad_domains'], 4)
        self.assertEqual(r['duplicate_rows'], 1)
        self.assertFalse(r['suffix_gate'])
        self.assertTrue(r['signing_size_gate'])

    def test_no_silent_conversion(self):
        for raw in (b'||bad.test^\n', b'@@||safe.test^\n', b'bad.test\n*.test\n', b'bad.test\r', b''):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.run_review(raw)

    def test_reference_mismatch(self):
        self.candidate.write_bytes(b'bad.test\n')
        with self.assertRaises(ValueError):
            m.review(self.candidate, self.psl, '0'*64)

    def test_invalid_previous_fails(self):
        with self.assertRaises(ValueError):
            self.run_review(b'bad.test\n', b'@@||bad.test^\n')


if __name__ == '__main__':
    unittest.main()
