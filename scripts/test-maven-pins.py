import importlib.util
import pathlib
import unittest
import copy

ROOT = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('check', ROOT / 'check-maven-pins.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
PINS = m.audit.strict_json((ROOT / 'maven-build-pins.json').read_bytes())


def row(name, version):
    g, n = name.split(':')
    return dict(group=g, name=n, version=version)


def fixture():
    return {'schema': 1, 'scopes': {'rootBuildscript': [row('com.android.tools.build:gradle','8.13.2'),row('com.google.protobuf:protobuf-java','3.25.5')] + [row(n,v) for n,v in PINS.items()], 'appBuildscript':[], 'debugRuntime':[], 'releaseRuntime':[]}}


class Pins(unittest.TestCase):
    def test_exact(self):
        self.assertEqual(m.check(fixture(), PINS), len(PINS))
    def test_each_wrong_version(self):
        for i in range(len(PINS)):
            data = fixture(); data['scopes']['rootBuildscript'][i+2]['version']='0.1'
            with self.subTest(i=i), self.assertRaisesRegex(ValueError,'differs'): m.check(data,PINS)
    def test_missing(self):
        data=fixture(); data['scopes']['rootBuildscript'].pop()
        with self.assertRaisesRegex(ValueError,'missing'): m.check(data,PINS)
    def test_other_scope_old(self):
        data=fixture(); name=next(iter(PINS)); data['scopes']['appBuildscript']=[row(name,'0.1')]
        with self.assertRaisesRegex(ValueError,'differs'): m.check(data,PINS)
    def test_runtime_nonempty(self):
        data=fixture(); data['scopes']['releaseRuntime']=[row(next(iter(PINS)),next(iter(PINS.values())))]
        with self.assertRaises(ValueError): m.check(data,PINS)
    def test_empty_pins(self):
        with self.assertRaises(ValueError): m.check(fixture(),{})
    def test_invalid_pin(self):
        with self.assertRaises(ValueError): m.check(fixture(),{'bad':'1'})
    def test_workflow_guard(self):
        s=(ROOT.parent/'.github/workflows/android.yml').read_text()
        self.assertLess(s.index('run: python3 scripts/check-maven-pins.py'),s.index('run: python3 scripts/audit-maven.py'))
        self.assertIn('branches: [codex/experimental-dns-21f23, codex/jalon-1-21f119, codex/jalon-2-recette]',s)
        self.assertIn("if: github.ref == 'refs/heads/codex/experimental-dns-21f23' || github.ref == 'refs/heads/codex/jalon-1-21f119' || github.ref == 'refs/heads/codex/jalon-2-recette'",s)
        self.assertIn('if: ${{ false }}',s)
        self.assertNotIn('continue-on-error',s)

if __name__ == '__main__': unittest.main(verbosity=2)
