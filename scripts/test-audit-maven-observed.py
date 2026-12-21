import importlib.util, pathlib, unittest, tempfile, json
spec=importlib.util.spec_from_file_location('observed',pathlib.Path(__file__).with_name('audit-maven-observed.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
restrict=m.load('restrict-maven-candidate')
class Graphs(unittest.TestCase):
    def setUp(self):
        base=pathlib.Path(__file__).resolve().parents[1]/'docs/codex/maven-review'
        self.inventory=(base/'maven-inventory.json').read_bytes()
        self.metadata,_=restrict.restrict(base/'maven-inventory.json',base/'verification-metadata.candidate.xml',base/'ci732-expanded-audit.json')
        def item(key):
            g,n=key[0].split(':');return dict(group=g,name=n,version=key[1])
        self.rows=[dict(path=':classpath',unresolved=0,modules=[item(k) for k in m.osv.inventory(m.osv.strict_json(self.inventory))]),dict(path=':app:detachedConfiguration1',unresolved=0,modules=[item(k) for k in m.LINT_PINS.items()])]
    def raw(self):return ('\n'.join(json.dumps(x) for x in self.rows)+'\n').encode()
    def test_graph(self):
        modules,lint,count=m.evidence(self.raw(),self.inventory,self.metadata)
        self.assertEqual(len(modules),129);self.assertEqual(lint,[':app:detachedConfiguration1']);self.assertEqual(count,2)
    def test_fails_closed(self):
        for change in (lambda r:r.pop(),lambda r:r[0]['modules'].pop(),lambda r:r[1].update(unresolved=1),lambda r:r[1]['modules'][0].update(version='0.0'),lambda r:r[1]['modules'].append(r[1]['modules'][0])):
            with self.subTest(change=change):
                rows=json.loads(json.dumps(self.rows));change(rows)
                with self.assertRaises(ValueError):m.evidence(('\n'.join(json.dumps(x) for x in rows)).encode(),self.inventory,self.metadata)
    def test_private_production_graph(self):
        inv=json.loads(self.inventory);del inv['scopes']['debugRuntime']
        private=json.dumps(inv).encode()
        with self.assertRaises(ValueError):m.evidence(self.raw(),private,self.metadata)
        with self.assertRaises(ValueError):m.evidence(self.raw(),self.inventory,self.metadata,private_production=True)
        with self.assertRaises(ValueError):m.evidence(self.raw(),private,self.metadata,private_production=True)
        self.rows.append(dict(path=':app:releaseRuntimeClasspath',unresolved=0,modules=[]))
        self.assertEqual(len(m.evidence(self.raw(),private,self.metadata,private_production=True)[0]),129)
        self.rows.append(dict(path=':app:debugRuntimeClasspath',unresolved=0,modules=[]))
        with self.assertRaises(ValueError):m.evidence(self.raw(),private,self.metadata,private_production=True)
        del inv['scopes']['releaseRuntime']
        with self.assertRaises(ValueError):m.osv.inventory(inv,private_production=True)
    def test_osv_report(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)
            for name,data in [('graph',self.raw()),('inventory',self.inventory),('metadata',self.metadata)]: (p/name).write_bytes(data)
            for status,query in [(0,lambda q:{'results':[{} for _ in q]}),(1,lambda q:{'results':[{'vulns':[{'id':'GHSA-test'}]} for _ in q]}),(2,lambda q:{'results':[]})]:
                out=p/str(status);self.assertEqual(m.run(p/'graph',p/'inventory',p/'metadata',out,query),status)
                self.assertEqual(json.loads(out.read_text())['approval'],'UNREVIEWED')
if __name__=='__main__':unittest.main(verbosity=2)
