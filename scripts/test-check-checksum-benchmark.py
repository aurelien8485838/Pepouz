#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('check', Path(__file__).with_name('check-checksum-benchmark.py'))
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)
GOOD = '\n'.join(f'size={s} median_ns=10.00 checksum=123' for s in check.SIZES)

class ValidationTest(unittest.TestCase):
    def test_good(self):
        self.assertEqual(check.validate(GOOD), '\n'.join(f'{s} 123' for s in check.SIZES))
    def test_timing_independent(self):
        self.assertEqual(check.validate(GOOD), check.validate(GOOD.replace('10.00', '99.12')))
    def test_checksum_difference(self):
        self.assertNotEqual(check.validate(GOOD), check.validate(GOOD.replace('123', '124')))
    def test_bad_records(self):
        for bad in (GOOD + '\nextra', GOOD.rsplit('\n',1)[0], GOOD.replace('size=128','size=32'),
                    GOOD.replace('10.00','0.00'), GOOD.replace('10.00','NaN'),
                    GOOD.replace('123','13107000001'), GOOD.replace('123','-1')):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                check.validate(bad)

if __name__ == '__main__':
    unittest.main()
