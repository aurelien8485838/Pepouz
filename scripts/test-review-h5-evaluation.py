import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('review_h5', Path(__file__).with_name('review-h5-evaluation.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def report(values):
    rows = [values.get(i, (0, 0)) for i in range(32)]
    return ('mask\tbenign\tmalicious\n' + ''.join(f'{i}\t{b}\t{a}\n' for i, (b, a) in enumerate(rows)) + f'total\t{sum(b for b,a in rows)}\t{sum(a for b,a in rows)}\n').encode()


class ReviewTest(unittest.TestCase):
    def test_conjunction(self):
        r = m.review(report({0:(9,2),1:(1,3),3:(2,5)}), 3)
        self.assertEqual(r['counts'], dict(tp=5,fp=2,tn=10,fn=5))
        self.assertFalse(r['qualified'])
    def test_small_perfect(self):
        r = m.review(report({0:(1,0),1:(0,1)}), 1)
        self.assertFalse(r['numerical_thresholds_met'])
    def test_large_perfect(self):
        r = m.review(report({0:(40000,0),1:(0,4000)}), 1)
        self.assertTrue(r['numerical_thresholds_met'])
        self.assertFalse(r['qualified'])
    def test_no_predictions(self):
        r = m.review(report({0:(9,2)}), 1)
        self.assertIsNone(r['metrics']['precision']['bound95'])
    def test_invalid_mask(self):
        for mask in (0,32,-1,True):
            with self.assertRaises(ValueError): m.review(report({0:(1,1)}), mask)
    def test_invalid_aggregate(self):
        raw = report({0:(1,1)})
        for bad in (raw.replace(b'total\t1\t1',b'total\t2\t1'),raw.replace(b'1\t0\t0',b'0\t0\t0',1),raw+b'\n',raw.replace(b'0\t1\t1',b'0\t-1\t1'),report({0:(0,1)}),report({0:(200000,1)}),b'x'*8193):
            with self.assertRaises(ValueError): m.review(bad,1)

if __name__ == '__main__': unittest.main()
