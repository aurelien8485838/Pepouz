import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import zipfile
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import phishdestroy_research as m

AT='2026-12-20T12:00:00Z'

class ResearchTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.psl=Path(tmp.name)/'psl.zip'
        with zipfile.ZipFile(self.psl,'w') as z:z.writestr('test',b'\x00test\n\x01host.test\n\x00*.ck\n')
        self.pin=hashlib.sha256(self.psl.read_bytes()).hexdigest()
        self.files={m.CONTENT:b'bad.test\nallow.test\nchild.safe.test\nparent.test\n',m.ALLOW:b'["allow.test",".safe.test","child.parent.test"]'}
        self.meta={'schema':1,'source_commit':'a'*40,'built_at':'2026-12-20T11:00:00+00:00',
                   'files':{n:{'size':len(b),'sha256':hashlib.sha256(b).hexdigest()} for n,b in self.files.items()}}
        self.files['meta.json']=json.dumps(self.meta).encode()
    def compare(self,fetch=None):
        return m.compare(fetch or self.files.__getitem__,{b'bad.test',b'allow.test'},self.psl,self.pin,AT)
    def test_exact_overlap_and_conservative_allowlist(self):
        r=self.compare()
        self.assertEqual(r['cert_exact_overlap'],2)
        self.assertEqual(r['cert_overlap_not_vetoed'],1)
        self.assertEqual(r['veto']['allowlist'],3)
        self.assertEqual(r['cert_overlap_registrable_groups'],1)
        self.assertEqual(r['c3_qualified'],0)
        self.assertFalse(r['rights_attested'])
        self.assertNotIn('bad.test',str(r))
    def test_tamper_and_race(self):
        prior=self.files[m.CONTENT];self.files[m.CONTENT]=b'changed.test\n'
        with self.assertRaises(ValueError):self.compare()
        self.files[m.CONTENT]=prior
        calls=[]
        def fetch(n):
            if n=='meta.json':
                calls.append(n)
                if len(calls)>1:return b'{}'
            return self.files[n]
        with self.assertRaisesRegex(ValueError,'generation changed'):self.compare(fetch)
    def test_stale_future_and_malformed_allowlist(self):
        for ts in ('2026-12-18T12:00:00Z','2026-12-21T12:00:00Z'):
            self.meta['built_at']=ts
            self.files['meta.json']=json.dumps(self.meta).encode()
            with self.assertRaises(ValueError):self.compare()
        with self.assertRaises(ValueError):m.allow_names(b'["https://example.test/"]')

if __name__=='__main__':unittest.main()
