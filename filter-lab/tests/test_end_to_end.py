"""Synthetic end-to-end gates with actual statistical evaluation and RSA verification.
No claim of real corpus independence/representativeness or operational approval.
"""
from contextlib import ExitStack
import csv
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import cycle
import quality as q
import registry as r
import signing_plan as s
import rehearsal_crypto as crypto
from test_confidence import NOW

# Alias via module instead of importing TestCase into discovery's globals.
import test_confidence as fixtures


def corpus(positive, negative, category):
    out=io.StringIO(); w=csv.writer(out); w.writerow(q.FIELDS)
    for i,(name,label) in enumerate([(x,'positive') for x in positive]+[(x,'negative') for x in negative]):
        w.writerow([name,label,'op-'+name.replace('.','-'),'source-'+name.replace('.','-'),category if label=='positive' else 'legitimate',NOW,'0'])
    return out.getvalue().encode()


class FullChainTest(unittest.TestCase):
    def test_actual_quality_to_rsa_both_families(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as cleanup:
            root=Path(tmp); inputs={}; counts={}; f=fixtures.ConfidenceTest(); f.setUp(); self.addCleanup(f.doCleanups)
            cycles=cycle.connect(root/'cycle.sqlite'); cleanup.callback(cycles.close)
            sequences=sqlite3.connect(root/'sequences.sqlite',isolation_level=None); cleanup.callback(sequences.close)
            for i,(family,category,npos,nneg) in enumerate((('advertising','sdk',300,3000),('security','phishing',3000,30000))):
                positives=[f'{family}-p{j}.test' for j in range(npos)]; negatives=[f'{family}-n{j}.test' for j in range(nneg)]
                for k in (1,2):
                    body=('\n'.join(positives+[f'extra-{family}-{k}.test'])+'\n').encode()
                    f.record(f.source(i*2+k,family=family,category=category,body=body),positives)
                policy=dict(protected=[],shared=[],exceptions={'advertising':[],'security':[]},independence_attested=True,representativeness_attested=True,initial_candidate=True,review_reference='synthetic only; actual independence and representativeness not established')
                data={'selection':('domain,category\n'+''.join(f'{name},{category}\n' for name in positives)).encode(),
                      'validation':corpus(positives,negatives,category),'development':corpus([], [f'dev-{family}.test'],category),'policy':json.dumps(policy).encode()}
                cfg={'registry':str(f.root/'db'),'psl':{'path':str(f.psl),'sha256':f.ph}}
                for name,blob in data.items():
                    path=root/(family+'-'+name); path.write_bytes(blob); cfg[name]={'path':path.name,'sha256':r.digest(blob)}
                if family=='security': cfg['selection']={'mode':'all-current-c3-security'}
                config=root/(family+'.json'); config.write_text(json.dumps(cfg)); pin=r.digest(config.read_bytes())
                result=cycle.run(cycles,family,NOW,cycle.config_producer(config,pin,root/'cycle.sqlite'),pin)
                self.assertEqual(result['state'],'ready')
                path=root/(family+'.zip'); cycle.export(cycles,family,path); bundle=path.read_bytes()
                import zipfile
                with zipfile.ZipFile(io.BytesIO(bundle)) as z:
                    manifest=json.loads(z.read('manifest.json'))
                    if family=='security':
                        self.assertEqual(manifest['selection_review']['levels']['C3'],npos)
                        self.assertEqual(manifest['selection_review']['selected_domain_count'],npos)
                    quality=json.loads(z.read('quality.json')); self.assertTrue(quality['quality_candidate']); self.assertFalse(quality['admissible'])
                    self.assertEqual(quality['confusion'],dict(tp=npos,fp=0,tn=nneg,fn=0)); self.assertTrue(all(x['passed'] for x in quality['metrics'].values()))
                    counts[family]=quality['confusion']
                cap='2026-12-07T18:00:00Z'
                plan=s.reserve_auto(sequences,bundle,r.digest(bundle),family,'rehearsal-only',10,NOW,cap,registry_db=f.db)
                self.assertEqual(plan['sequence'],11)
                checked=s.verify_reserved(sequences,plan,bundle,r.digest(bundle),family,'rehearsal-only',10,NOW,cap,registry_db=f.db)
                inputs[family]=(bundle,checked,f.db,10)
            result=crypto.rehearse(inputs,f.psl,f.ph,NOW)
            self.assertFalse(result['operational_approval']); self.assertEqual(result['publication'],'forbidden')
            self.assertNotEqual(result['families']['security']['der_sha256'],result['families']['advertising']['der_sha256'])
            # The next automatic Security cycle must refuse stale C3 evidence,
            # and may not export the preceding candidate as if it were current.
            later='2026-12-08T11:00:00Z'
            stale=cycle.run(cycles,'security',later,cycle.config_producer(config,pin,root/'cycle.sqlite'),pin)
            self.assertEqual(stale['state'],'refused')
            with self.assertRaises(ValueError):
                cycle.export(cycles,'security',root/'stale-security.zip')
            self.assertEqual(cycle.export(cycles,'advertising',root/'ads-still-independent.zip')['publication'],'forbidden')
            print('Synthetic full chain:',json.dumps(counts,sort_keys=True),'actual RSA verification passed; publication forbidden')
