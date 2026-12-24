#!/usr/bin/env python3
import importlib.util, pathlib, unittest, tempfile, json
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('restrict',pathlib.Path(__file__).with_name('restrict-maven-candidate.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Restriction(unittest.TestCase):
    def setUp(self):
        self.base=pathlib.Path(__file__).resolve().parents[1]/'docs/codex/maven-review'
        self.inv=self.base/'maven-inventory.json'
        self.meta=self.base/'verification-metadata.candidate.xml'
        self.report=self.base/'ci732-expanded-audit.json'
    def test_exact_restriction(self):
        raw,removed=m.restrict(self.inv,self.meta,self.report)
        self.assertEqual(len(removed),20)
        orig,_,_=m.checks._validated_metadata(self.meta)
        narrowed,_,count=m.checks._validated_bytes(raw)
        self.assertEqual(count,519)
        def entries(root): return {(c.get('group'),c.get('name'),c.get('version'),a.get('name'),a[0].get('value')) for c in root[1] for a in c}
        self.assertTrue(entries(narrowed)<entries(orig))
        self.assertTrue(all(x[3].endswith('.jar') for x in entries(orig)-entries(narrowed)))
        self.assertEqual(len(entries(orig)-entries(narrowed)),20)
    def test_report_tampering(self):
        data=json.loads(self.report.read_text())
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'r.json'
            for change in ('hash','selected','missing','scope'):
                r=json.loads(json.dumps(data))
                if change=='hash':r['metadata_sha256']='0'*64
                if change=='selected':
                    next(x for x in r['packages'] if 'rootBuildscript' in x['scopes'])['advisories']=['GHSA-test']
                    r['affected_package_count']+=1
                if change=='missing':r['packages'].pop()
                if change=='scope':r['packages'][0]['scopes']=['verificationMetadata']
                p.write_text(json.dumps(r))
                with self.subTest(change=change),self.assertRaises(ValueError):m.restrict(self.inv,self.meta,p)
if __name__=='__main__':unittest.main(verbosity=2)
