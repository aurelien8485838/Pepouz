import importlib.util
import pathlib
import tempfile
import unittest
import json
import hashlib
spec=importlib.util.spec_from_file_location('expanded',pathlib.Path(__file__).with_name('audit-maven-expanded.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Expanded(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=pathlib.Path(self.tmp.name)
        self.rows=[('com.android.tools.build','gradle','8.13.2'),('com.google.protobuf','protobuf-java','3.25.5'),('test','lint','2')]
        self.data={'schema':1,'scopes':{'rootBuildscript':[dict(zip(('group','name','version'),r)) for r in self.rows[:2]],'appBuildscript':[],'debugRuntime':[],'releaseRuntime':[]}}
    def metadata(self, rows):
        p=self.path/'metadata.xml';p.write_text('<verification-metadata xmlns="https://schema.gradle.org/dependency-verification"><configuration><verify-metadata>true</verify-metadata><verify-signatures>false</verify-signatures></configuration><components>'+''.join(f'<component group="{g}" name="{n}" version="{v}"><artifact name="a.jar"><sha256 value="'+('a'*64)+'"/></artifact></component>' for g,n,v in rows)+'</components></verification-metadata>');return p
    def test_expands(self):
        self.assertEqual(len(m.expanded(self.data,self.metadata(self.rows))),3)
    def test_missing(self):
        with self.assertRaises(ValueError): m.expanded(self.data,self.metadata(self.rows[1:]))
    def test_bad_coordinate(self):
        with self.assertRaises(ValueError): m.expanded(self.data,self.metadata(self.rows+[('bad/group','x','1')]))
    def test_results(self):
        p=self.path/'inventory.json';p.write_text(json.dumps(self.data));meta=self.metadata(self.rows)
        for status,query in [(0,lambda q:{'results':[{} for _ in q]}),(1,lambda q:{'results':[{'vulns':[{'id':'TEST-1'}]} for _ in q]}),(2,lambda q:{'results':[]})]:
            dest=self.path/str(status);self.assertEqual(m.run(p,meta,dest,query),status)
            self.assertTrue(dest.exists())
            self.assertEqual(json.loads(dest.read_text())["metadata_sha256"], hashlib.sha256(meta.read_bytes()).hexdigest())
if __name__=='__main__':unittest.main(verbosity=2)
