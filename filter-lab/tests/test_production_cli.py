import contextlib
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import test_confidence as fixture_module
import production as p
from test_confidence import NOW
from test_quality import corpus


class ProductionCliTest(unittest.TestCase):
    def setUp(self):
        f=fixture_module.ConfidenceTest()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f=f
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.db=self.root/'registry.sqlite'
        f.record(f.source(1))
        f.record(f.source(2))
        with contextlib.closing(sqlite3.connect(self.db)) as dest:
            f.db.backup(dest)
        self.output=self.root/'result.zip'
        self.policy=dict(protected=[],shared=[],exceptions={'advertising':[],'security':[]},
                         independence_attested=True,representativeness_attested=True,
                         initial_candidate=True,review_reference='synthetic only')
        self.val=corpus([('bad.test','positive'),('good.test','negative')]).replace(b',ad-network,',b',phishing,')
        self.dev=corpus([('dev.test','negative')])
        self.args=['security','--db',str(self.db),'--output',str(self.output),'--auto-security']
        for name,data in [('validation',self.val),('development',self.dev),
                          ('policy',json.dumps(self.policy).encode()),('psl',f.psl.read_bytes())]:
            self.args+=self.input(name,data)

    def input(self,name,data):
        path=self.root/name
        path.write_bytes(data)
        return ['--'+name,str(path),'--'+name+'-sha256',p.r.digest(data)]

    def run_cli(self,args=None):
        out=io.StringIO()
        with contextlib.redirect_stdout(out),contextlib.redirect_stderr(io.StringIO()),patch.object(p.r,'now_stamp',return_value=NOW):
            try: rc=p.main(self.args if args is None else args)
            except SystemExit as exc:rc=exc.code
        return rc,json.loads(out.getvalue()) if out.getvalue() else None

    def test_auto_real_gate_refuses_small_corpus_privately(self):
        rc,result=self.run_cli()
        self.assertEqual(rc,1)
        self.assertEqual(result['selection_review']['levels']['C3'],1)
        self.assertFalse(result['candidate_ready'])
        self.assertNotIn('bad.test',json.dumps(result))
        self.assertEqual(result['bundle_sha256'],p.r.digest(self.output.read_bytes()))
        with zipfile.ZipFile(self.output) as z:
            self.assertNotIn('candidate.txt',z.namelist())
            self.assertIn(b'bad.test',z.read('evidence.json'))
        if os.name!='nt':self.assertEqual(self.output.stat().st_mode & 0o777,0o600)
        prior=self.output.read_bytes()
        self.assertEqual(self.run_cli()[0],2)
        self.assertEqual(self.output.read_bytes(),prior)

    def test_auto_cli_produces_only_when_real_gate_passes(self):
        # Synthetic, sufficiently large independent validation corpus and
        # actual two-source C3 records; no mocked qualification or signature.
        names=[f'bad{i}.test' for i in range(3000)]
        for n in (3,4):
            self.f.record(self.f.source(n,body=('\n'.join(names+[f'extra{n}.test'])+'\n').encode()),names)
        with contextlib.closing(sqlite3.connect(self.db)) as dest:self.f.db.backup(dest)
        # The existing C3 bad.test does not appear in validation.
        self.val=corpus([(n,'positive') for n in names]+[(f'good{i}.test','negative') for i in range(30000)]).replace(b',ad-network,',b',phishing,')
        new=self.input('validation',self.val)
        i=self.args.index('--validation');self.args[i:i+4]=new
        rc,result=self.run_cli()
        self.assertEqual(rc,0)
        self.assertTrue(result['candidate_ready'])
        self.assertFalse(result['admissible'])
        self.assertEqual(result['signature'],'forbidden')
        with zipfile.ZipFile(self.output) as z:
            self.assertEqual(len(z.read('candidate.txt').splitlines()),3001)

    def test_invalid_combinations_refused_no_output(self):
        for args in ([*self.args,'--selection-sha256','a'*64],
                     ['advertising',*self.args[1:]], [*self.args,'--operational-recipe'],
                     [*self.args,*self.input('previous',b'bad.test\n')]):
            self.assertEqual(self.run_cli(args)[0],2)
            self.assertFalse(self.output.exists())

    def test_update_requires_predecessor_and_digest(self):
        self.policy['initial_candidate']=False
        new=self.input('policy',json.dumps(self.policy).encode())
        i=self.args.index('--policy');self.args[i:i+4]=new
        self.assertEqual(self.run_cli()[0],2)
        self.assertFalse(self.output.exists())
        args=self.args+self.input('previous',b'bad.test\n')
        rc,result=self.run_cli(args)
        self.assertEqual(rc,1)
        self.assertEqual(result['selection_review']['previous_removed'],0)

    def test_manual_mode_compatibility_and_privacy(self):
        args=[x for x in self.args if x!='--auto-security']
        args+=self.input('selection',b'domain,category\nbad.test,phishing\nunknown.test,phishing\n')
        rc,result=self.run_cli(args)
        self.assertEqual(rc,1)
        self.assertEqual(result['rejected_count'],1)
        self.assertNotIn('unknown.test',json.dumps(result))
        self.assertNotIn('selection_review',result)

    def test_atomic_output_failure_leaves_no_partial_file(self):
        with patch.object(p.os,'link',side_effect=OSError('simulated interruption')):
            self.assertEqual(self.run_cli()[0],2)
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob('.filterlab-*')))


if __name__=='__main__':unittest.main()
