import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

spec = importlib.util.spec_from_file_location('review', Path(__file__).with_name('review-host-campaign.py'))
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)

class CampaignReviewTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'proof.zip'
        self.logs = {n+'.log': b'example' for n in r.EXPECTED}
        self.report = dict(candidate='21f146', mode='full', validator_sha256=r.v.digest(Path(r.v.__file__)), admission=False, closure=False, results=[dict(name=n,status='executed_ok',exit=0,log=n+'.log',log_bytes=7,log_sha256=hashlib.sha256(b'example').hexdigest()) for n in sorted(r.EXPECTED)] + [dict(name=n,status=s) for n,s in r.SKIPPED.items()])
    def write(self, raw=None):
        with zipfile.ZipFile(self.path,'w') as z:
            for k,v in self.logs.items(): z.writestr(k,v)
            z.writestr('report.json',json.dumps(self.report) if raw is None else raw)
    def reject(self):
        self.write()
        with self.assertRaises(ValueError): r.review(self.path,'21f146')
    def test_valid(self):
        self.write(); result=r.review(self.path,'21f146'); self.assertTrue(result['host_success']); self.assertFalse(result['closure']); self.assertEqual(result['logs_verified'],30)
    def test_wrong_candidate(self):
        self.write()
        with self.assertRaises(ValueError): r.review(self.path,'21f147')
    def test_changed_validator(self):
        self.report['validator_sha256']='0'*64; self.reject()
    def test_missing_log(self):
        self.logs.pop(next(iter(self.logs))); self.reject()
    def test_tamper(self):
        self.logs[next(iter(self.logs))]=b'changed'; self.reject()
    def test_extra_member(self):
        self.logs['../bad']=b'x'; self.reject()
    def test_duplicate_result(self):
        self.report['results'][1]=self.report['results'][0]; self.reject()
    def test_fake_success(self):
        self.report['results'][0]['exit']=False; self.reject()
    def test_failure_retained(self):
        self.report['results'][0].update(status='failed',exit=7); self.write(); result=r.review(self.path,'21f146'); self.assertFalse(result['host_success']); self.assertEqual(result['failures'],[self.report['results'][0]['name']])
    def test_duplicate_json(self):
        self.write('{"candidate":"21f146","candidate":"21f146"}')
        with self.assertRaises(ValueError): r.review(self.path,'21f146')
    def test_admission_refused(self):
        self.report['admission']=True; self.reject()

if __name__=='__main__': unittest.main()
