import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
import zipfile

spec = importlib.util.spec_from_file_location('stage', Path(__file__).resolve().parents[1] / 'stage.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class StageTest(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        root = Path(t.name)
        self.psl = root / 'psl.zip'
        with zipfile.ZipFile(self.psl, 'w') as z:
            z.writestr('test', b'\x00test\n\x00co.test\n\x01host.test\n\x01*.shared.test\n\x01!safe.shared.test\n')
        self.ph = hashlib.sha256(self.psl.read_bytes()).hexdigest()
        self.c = root / 'candidate'
        self.meta = dict(source_id='fixture', family='advertising', origin='fixture', license='fixture', evidence_ref='fixture', semantics='deny-suffix', sha256='')
        self.data(b'ads.test\n')
    def data(self, data):
        self.c.write_bytes(data)
        self.meta['sha256'] = hashlib.sha256(data).hexdigest()
    def run_stage(self):
        return m.stage(self.meta, self.c, self.psl, self.ph)
    def test_pass_never_approves(self):
        r = self.run_stage()
        self.assertTrue(r['technical_gate'])
        self.assertEqual(r['approval'], 'not_granted')
        self.assertEqual(r['rights'], 'not_verified')
        self.assertEqual(r['publication'], 'forbidden')
        self.assertEqual(r, self.run_stage())
    def test_suffix(self):
        self.data(b'host.test\n')
        self.assertFalse(self.run_stage()['technical_gate'])
    def test_hash(self):
        self.c.write_bytes(b'changed.test\n')
        with self.assertRaises(ValueError): self.run_stage()
    def test_reference_hash(self):
        self.ph = '0'*64
        with self.assertRaises(ValueError): self.run_stage()
    def test_missing_evidence(self):
        del self.meta['evidence_ref']
        with self.assertRaises(ValueError): self.run_stage()
    def test_exact_semantics_rejected(self):
        self.meta['semantics'] = 'exact'
        with self.assertRaises(ValueError): self.run_stage()
    def test_declared_exact_scope(self):
        self.meta['semantics']='deny-exact'
        self.data(b'pepouz:ads:scope:v1\ne:ads.test\ne:child.ads.test\n')
        self.assertTrue(self.run_stage()['technical_gate'])
        self.assertEqual(self.run_stage()['review']['unique_domains'],2)
        for body in (b'ads.test\n',b'pepouz:ads:scope:v1\ns:ads.test\n',b'pepouz:ads:scope:v1\ne:ads.test\ns:child.ads.test\n'):
            self.data(body)
            with self.assertRaises(ValueError): self.run_stage()
        self.data(b'pepouz:ads:scope:v1\ne:host.test\n')
        self.assertFalse(self.run_stage()['technical_gate'])
        self.meta['family']='security'
        with self.assertRaises(ValueError): self.run_stage()

    def test_invalid_family(self):
        self.meta['family'] = 'mixed'
        with self.assertRaises(ValueError): self.run_stage()
    def test_invalid_rule(self):
        self.data(b'@@||ads.test^\n')
        with self.assertRaises(ValueError): self.run_stage()
    def test_security(self):
        self.meta['family'] = 'security'
        self.assertTrue(self.run_stage()['technical_gate'])
    def test_metadata_change_is_bound(self):
        a = self.run_stage()['metadata_sha256']
        self.meta['license'] = 'changed'
        self.assertNotEqual(a, self.run_stage()['metadata_sha256'])

if __name__ == '__main__': unittest.main()
