import importlib.util
from pathlib import Path
import tempfile
import unittest
spec=importlib.util.spec_from_file_location('review',Path(__file__).with_name('review-h4-probe.py'))
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

class ReviewTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'report.tsv'
        self.rows=[list(k)+['RESPONSE','35','0','0','1','0','1','0','0','0','-'] for k in sorted(m.EXPECTED)]
    def run_review(self):
        self.path.write_text('\t'.join(m.HEADER)+'\n'+'\n'.join('\t'.join(r) for r in self.rows),encoding='utf-8-sig')
        return m.review(self.path)
    def test_baseline(self):
        r=self.run_review()['providers']; self.assertEqual(len(r),5)
        self.assertTrue(all(x['responses']==6 and x['legitimate_demo_resolves'] and not x['security_qualified'] for x in r.values()))
    def test_demo_not_admission(self):
        for row in self.rows:
            if row[:3]==['PROTECTIVE_CANDIDATE','primary','malware.testcategory.com']:
                row[9:11]=['1','0']
        r=self.run_review()['providers']; self.assertTrue(r['Cloudflare security']['cloudflare_demo_zero_address']); self.assertFalse(r['Cloudflare security']['security_qualified'])
    def test_missing(self):
        self.rows.pop()
        with self.assertRaises(ValueError): self.run_review()
    def test_duplicate(self):
        self.rows.append(self.rows[0])
        with self.assertRaises(ValueError): self.run_review()
    def test_invalid_counts(self):
        self.rows[0][10]='2'
        with self.assertRaises(ValueError): self.run_review()
    def test_error(self):
        self.rows[0][4]='ERROR_IOException'; self.rows[0][6:]=['-']*9
        self.assertEqual(sum(p['responses'] for p in self.run_review()['providers'].values()),29)
    def test_bad_rcode(self):
        self.rows[0][12]='3'
        with self.assertRaises(ValueError): self.run_review()

if __name__=='__main__': unittest.main()
