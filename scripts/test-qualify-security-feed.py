import importlib.util
import pathlib
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('qualify', pathlib.Path(__file__).with_name('qualify-security-feed.py'))
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)

class Preflight(unittest.TestCase):
    def inspect(self, data, family="security"):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / 'feed.txt'
            p.write_bytes(data)
            return q.inspect(p, family=family)

    def test_valid(self):
        r = self.inspect(b'# synthetic\r\nBAD.example\r\nbad.example\nother.example')
        self.assertEqual(r['unique_domains'], 2)
        self.assertEqual(r['duplicate_rows'], 1)
        self.assertEqual(r['approval'], 'not_assessed')
        self.assertNotIn('bad.example', str(r))

    def test_invalid(self):
        for data in (b'', b'# only', b'bad.example\r', b'https://bad.example', b'@@||bad.example^', b'bad..example', b'127.0.0.1', b'a_b.example', b'bad.example ', b'LOCALHOST.localdomain', b'x'*255, b'\xff'):
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.inspect(data)

    def test_limits(self):
        with self.assertRaises(ValueError):
            self.inspect(b'x'*(q.MAX_BYTES+1))
        with self.assertRaises(ValueError):
            self.inspect(b''.join(f'd{i}.example\n'.encode() for i in range(q.SECURITY_MAX_DOMAINS+1)))

    def test_family_boundaries(self):
        for family, cap in [('security',150000), ('advertising',100000)]:
            body = b''.join(f'd{i}.example\n'.encode() for i in range(cap))
            with self.subTest(family=family):
                self.assertEqual(self.inspect(body, family)['unique_domains'], cap)
                with self.assertRaises(ValueError):
                    self.inspect(body+b'overflow.example\n', family)
        with self.assertRaises(ValueError):
            self.inspect(b'bad.example\n', 'unknown')

if __name__ == '__main__':
    unittest.main()
