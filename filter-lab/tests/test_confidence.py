from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import registry as r
import confidence as c

NOW='2026-12-07T12:00:00Z'
COL='2026-12-07T11:00:00Z'
class ConfidenceTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup); self.root=Path(tmp.name)
        self.db=r.connect(self.root/'db'); self.addCleanup(lambda: self.db.close()); c.init(self.db)
        self.psl=self.root/'psl.zip'
        with zipfile.ZipFile(self.psl,'w') as z: z.writestr('test',b'\x00test\n\x00co.test\n\x01host.test\n\x01*.shared.test\n')
        self.ph=r.digest(self.psl.read_bytes())
    def source(self,n,*,family='security',category='phishing',body=None,group=None,provider=None,host=None,lineage=None,reviewed=True,proof_text=None,at=NOW,col=COL,max_age_hours=720,max_age_seconds=None,rights_expiry='2027-02-01T00:00:00Z',semantics='deny-suffix'):
        rights=self.root/f'rights{n}'; rights.write_text(f'Synthetic rights {n}')
        body=body or f'bad.test\nextra{n}.test\n'.encode()
        candidate=self.root/f'candidate{n}'; candidate.write_bytes(body)
        cfg=dict(source_id=f's{n}',family=family,provider=provider or f'provider {n}',origin=f'https://{host or f"source{n}.invalid"}/list',license='synthetic',categories=[category],independence_group=group or f'g{n}',attribution='fixture',max_age_hours=max_age_hours,semantics=semantics,rights=dict(status='declared_compatible',modification=True,redistribution=True,evidence_ref='fixture',evidence_sha256=r.digest(rights.read_bytes()),reviewed_at='2026-12-01T00:00:00Z',expires_at=rights_expiry))
        if max_age_seconds is not None: cfg['max_age_seconds']=max_age_seconds
        r.register(self.db,cfg,rights,at)
        obs=r.observe(self.db,cfg['source_id'],candidate,r.digest(body),self.psl,self.ph,col,at)
        self.assertEqual(obs['state'],'prequalified',str(obs)); seq=self.db.execute('SELECT MAX(seq) FROM observations').fetchone()[0]
        proof=self.root/f'proof{n}'; proof.write_text(proof_text or f'synthetic review {n}')
        review=dict(reviewer='test operator',reference='synthetic',sha256=r.digest(proof.read_bytes()),rights_checked=reviewed,scope_checked=reviewed,lineage_checked=reviewed,lineage_group=lineage or f'l{n}')
        return seq,candidate,category,review,proof
    def record(self,src,names=None,at=NOW):
        seq,can,cat,rev,proof=src
        return c.record(self.db,seq,can,cat,names or ['bad.test'],rev,proof,at)
    def assess(self,domain='bad.test',family='security',category='phishing',at=NOW):
        result=c.assess(self.db,domain,family,category,at)
        self.assertFalse(result['admissible']); self.assertEqual(result['publication'],'forbidden'); return result
    def contradiction(self,name='bad.test',family='security'):
        p=self.root/'conflict'; p.write_text('synthetic contradictory evidence')
        c.conflict(self.db,name,family,'scope conflict',r.digest(p.read_bytes()),p,NOW)
    def test_levels(self):
        self.assertEqual(self.assess()['level'],'C0'); self.record(self.source(1,reviewed=False)); self.assertEqual(self.assess()['level'],'C1')
        self.record(self.source(2)); self.assertEqual(self.assess()['level'],'C2'); self.record(self.source(3)); self.assertEqual(self.assess()['level'],'C3'); self.contradiction(); self.assertEqual(self.assess()['level'],'R')
    def test_exact_evidence_never_widens_to_suffix(self):
        for n in (1,2):
            body=f'pepouz:ads:scope:v1\ne:bad.test\ne:extra{n}.test\n'.encode()
            self.record(self.source(n,family='advertising',category='sdk',body=body,semantics='deny-exact'))
        self.assertEqual(self.assess(family='advertising',category='sdk')['level'],'C0')
        exact=c.assess(self.db,'bad.test','advertising','sdk',NOW,scope='exact')
        self.assertEqual(exact['level'],'C3')
        self.assertEqual(exact['scope'],'exact')
        self.assertTrue(all(x['source_semantics']=='deny-exact' for x in exact['evidence']))
        self.assertEqual(c.assess(self.db,'child.bad.test','advertising','sdk',NOW,scope='exact')['level'],'C0')
        with self.assertRaises(ValueError): c.assess(self.db,'bad.test','security','phishing',NOW,scope='exact')

    def test_exact_and_suffix_evidence_can_only_support_exact_together(self):
        self.record(self.source(1,family='advertising',category='sdk',body=b'pepouz:ads:scope:v1\ne:bad.test\ne:extra1.test\n',semantics='deny-exact'))
        self.record(self.source(2,family='advertising',category='sdk'))
        self.assertEqual(self.assess(family='advertising',category='sdk')['level'],'C2')
        self.assertEqual(c.assess(self.db,'bad.test','advertising','sdk',NOW,scope='exact')['level'],'C3')

    def test_exact_membership_atomic(self):
        src=self.source(1)
        with self.assertRaises(ValueError): self.record(src,['bad.test','child.bad.test'])
        self.assertEqual(self.assess()['level'],'C0')
    def test_candidate_changed(self):
        src=self.source(1); src[1].write_bytes(b'bad.test\nnew.test\n')
        with self.assertRaises(ValueError): self.record(src)
    def test_review_changed(self):
        src=self.source(1); src[4].write_text('changed')
        with self.assertRaises(ValueError): self.record(src)
    def test_category_scope(self):
        src=list(self.source(1)); src[2]='botnet'
        with self.assertRaises(ValueError): self.record(src)
    def test_same_group(self):
        self.record(self.source(1,group='same')); self.record(self.source(2,group='same')); self.assertEqual(self.assess()['level'],'C2')
    def test_same_provider_case(self):
        self.record(self.source(1,provider='SAME')); self.record(self.source(2,provider='same')); self.assertEqual(self.assess()['level'],'C2')
    def test_same_host(self):
        self.record(self.source(1,host='same.invalid')); self.record(self.source(2,host='same.invalid')); self.assertEqual(self.assess()['level'],'C2')
    def test_same_lineage(self):
        self.record(self.source(1,lineage='same')); self.record(self.source(2,lineage='same')); self.assertEqual(self.assess()['level'],'C2')
    def test_same_candidate(self):
        self.record(self.source(1,body=b'bad.test\n')); self.record(self.source(2,body=b'bad.test\n')); self.assertEqual(self.assess()['level'],'C2')
    def test_reordered_copy(self):
        self.record(self.source(1,body=b'bad.test\nother.test\n')); self.record(self.source(2,body=b'OTHER.TEST\r\nbad.test\r\n#comment\n')); self.assertEqual(self.assess()['level'],'C2')
    def test_same_review_artifact(self):
        self.record(self.source(1,proof_text='same')); self.record(self.source(2,proof_text='same')); self.assertEqual(self.assess()['level'],'C2')
    def test_seconds_cap_expires_c3_and_refuses_new_proof(self):
        for n in (1,2):
            self.record(self.source(n,col='2026-12-07T11:59:00Z',max_age_seconds=300))
        self.assertEqual(self.assess(at='2026-12-07T12:03:59Z')['level'],'C3')
        self.assertEqual(self.assess(at='2026-12-07T12:04:00Z')['level'],'C0')
        third=self.source(3,col='2026-12-07T11:59:00Z',max_age_seconds=300)
        with self.assertRaises(ValueError): self.record(third,at='2026-12-07T12:04:00Z')

    def test_expiry_24h(self):
        self.record(self.source(1)); self.record(self.source(2)); self.assertEqual(self.assess(at='2026-12-08T10:59:59Z')['level'],'C3'); self.assertEqual(self.assess(at='2026-12-08T11:00:00Z')['level'],'C1')
    def test_expiry_48h(self):
        self.record(self.source(1,category='scam')); self.record(self.source(2,category='scam')); self.assertEqual(self.assess(category='scam',at='2026-12-09T10:59:59Z')['level'],'C3'); self.assertEqual(self.assess(category='scam',at='2026-12-09T11:00:00Z')['level'],'C1')
    def test_expiry_30d(self):
        self.record(self.source(1,family='advertising',category='sdk')); self.record(self.source(2,family='advertising',category='sdk')); self.assertEqual(self.assess(family='advertising',category='sdk',at='2027-01-06T10:59:59Z')['level'],'C3'); self.assertEqual(self.assess(family='advertising',category='sdk',at='2027-01-06T11:00:00Z')['level'],'C1')
    def test_unknown_policy(self):
        self.record(self.source(1,category='spyware')); self.record(self.source(2,category='spyware')); result=self.assess(category='spyware'); self.assertEqual(result['level'],'C1'); self.assertIsNone(result['category_review_hours'])
    def test_disable(self):
        self.record(self.source(1)); self.record(self.source(2)); r.disable(self.db,'s2',NOW); self.assertEqual(self.assess()['level'],'C2')
    def test_latest_quarantine_invalidates(self):
        src=self.source(1); self.record(src); self.record(self.source(2)); src[1].write_bytes(b'bad.test\nother.test\n'); r.observe(self.db,'s1',src[1],r.digest(src[1].read_bytes()),self.psl,self.ph,COL,NOW); self.assertEqual(self.assess()['level'],'C2')
    def test_rights_expiry(self):
        self.record(self.source(1)); self.assertEqual(self.assess(at='2027-02-01T00:00:00Z')['level'],'C0')
    def test_family_independent_conflict(self):
        self.record(self.source(1)); self.record(self.source(2)); self.contradiction(family='advertising'); self.assertEqual(self.assess()['level'],'C3'); self.assertEqual(self.assess(family='advertising',category='sdk')['level'],'R')
    def test_child_conflict(self):
        self.record(self.source(1)); self.record(self.source(2)); self.contradiction('child.bad.test'); self.assertEqual(self.assess()['level'],'R'); self.assertEqual(self.assess(domain='notbad.test')['level'],'C0')
    def test_parent_conflict(self):
        self.contradiction('bad.test'); self.assertEqual(self.assess(domain='child.bad.test')['level'],'R')
    def test_sticky_conflict(self):
        self.contradiction(); self.assertEqual(self.assess(at='2027-02-01T00:00:00Z')['level'],'R')
    def test_duplicate_batch_rollback(self):
        src=self.source(1); self.record(src)
        with self.assertRaises(sqlite3.IntegrityError): self.record(src,['bad.test','extra1.test'])
        self.assertEqual(self.assess(domain='extra1.test')['level'],'C0')
    def test_persistence(self):
        self.record(self.source(1)); self.record(self.source(2)); result=self.assess(); self.db.close(); self.db=r.connect(self.root/'db'); c.init(self.db); self.assertEqual(result,self.assess())
    def test_invalid_unicode(self):
        with self.assertRaises(ValueError): self.assess(domain='é.test')
    def test_future_observation(self):
        src=self.source(1)
        with self.assertRaises(ValueError): self.record(src,at='2026-12-07T11:30:00Z')
    def test_corrupt_config(self):
        self.record(self.source(1)); self.db.execute("UPDATE sources SET config_hash='invalid' WHERE id='s1'")
        with self.assertRaises(ValueError): self.assess()
    def test_double_classification(self):
        self.record(self.source(1)); self.record(self.source(2)); self.record(self.source(3,family='advertising',category='sdk')); self.record(self.source(4,family='advertising',category='sdk')); self.assertEqual(self.assess()['level'],'C3'); self.assertEqual(self.assess(family='advertising',category='sdk')['level'],'C3')
    def test_reused_review_cannot_refresh(self):
        src=self.source(1); self.record(src)
        later='2026-12-07T13:00:00Z'
        r.observe(self.db,'s1',src[1],r.digest(src[1].read_bytes()),self.psl,self.ph,later,later)
        new_seq=self.db.execute('SELECT MAX(seq) FROM observations').fetchone()[0]
        with self.assertRaises(ValueError): self.record((new_seq,*src[1:]),at=later)
        self.assertEqual(self.assess(at=later)['level'],'C0')
    def test_quarantined_observation_cannot_register(self):
        src=self.source(1); r.disable(self.db,'s1',NOW)
        with self.assertRaises(ValueError): self.record(src)
    def test_conflict_requires_matching_document(self):
        p=self.root/'conflict'; p.write_text('fixture')
        with self.assertRaises(ValueError): c.conflict(self.db,'bad.test','security','test','0'*64,p,NOW)
        self.assertEqual(self.assess()['level'],'C0')
    def test_batch(self):
        src=self.source(1); self.assertEqual(self.record(src,['bad.test','extra1.test']),2); self.assertEqual(self.assess(domain='extra1.test')['level'],'C2')

if __name__=='__main__': unittest.main()
