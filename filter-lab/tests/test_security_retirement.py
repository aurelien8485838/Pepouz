"""RSA-authenticated withdrawal, CAS and anti-rollback; test keys only."""
import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

import test_renewal_authorization as fixture
import security_retirement as retirement
import sequence_journal as journal
import renewal_authorization as renewal
import renewal_cycle as host
import trust_policy as trust

NOW=fixture.NOW


class RetirementTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.RenewalTest.setUpClass()
        cls.addClassCleanup(fixture.RenewalTest.doClassCleanups)
    def setUp(self):
        f=fixture.RenewalTest()
        f.setUp();self.addCleanup(f.doCleanups);self.f=f
        self.host=host.connect(':memory:');self.addCleanup(self.host.close)
        self.sec=f.args('security',old_expiry=NOW+fixture.DAY-1)
        self.ads=f.args('advertising')
        self.files={'_headers':host.HEADERS}
        for family,args in [('security',self.sec),('advertising',self.ads)]:
            p='signed-'+family
            self.files[p+'-manifest.txt']=args['predecessor']
            self.files[p+'-domains.txt']=args['body']
            self.files[p+'-ATTRIBUTION.txt']=args['attribution']
        self.pins=host._inventory(self.files)
        host.initialize(self.host,self.files,self.pins)

    def inputs(self,*,floor=4,changes=None,next_changes=None,signed_by='root'):
        f=self.f
        new=copy.deepcopy(f.policy);new.update(epoch=2,previous_sha256=f.checkpoint[1],issued_ms=NOW)
        new['families']['security']['floor']=floor
        if next_changes:next_changes(new)
        nd=trust.canonical(new);cp=(2,trust.digest(nd))
        a={'schema':'pepouz.filterlab.security-retirement.v1','previous_policy_sha256':f.checkpoint[1],
           'next_policy_sha256':cp[1],'previous_snapshot_sha256':host._identity(self.pins),
           'accepted_sequence':2,'retirement_floor':floor,'psl_sha256':f.ph,
           'reason':'source_withdrawal','issued_ms':NOW,'expires_ms':NOW+60000}
        a.update(changes or {});doc=trust.canonical(a)
        return dict(old_policy=f.doc,old_signature=f.sig,old_checkpoint=f.checkpoint,old_keys=f.keys,
                    next_policy=nd,next_signature=f.sign(nd),next_checkpoint=cp,next_keys=f.keys,
                    root_key=f.public['root'],root_pin=trust.digest(f.public['root']),
                    authorization=doc,authorization_signature=f.sign(doc,signed_by),authorization_pin=trust.digest(doc),
                    psl=f.psl,psl_hash=f.ph,now_ms=NOW)

    def retire(self,**changes):
        return retirement.retire(self.host,self.f.db,self.files,self.pins,clock_ms=lambda:NOW,**self.inputs(**changes))

    def test_retirement_cancels_pending_security_not_ads_and_readback(self):
        s=fixture.legacy_security_reservation(self.f.db,self.sec)
        a=renewal.reserve(self.f.db,**self.ads)
        self.assertEqual((s['sequence'],a['sequence']),(3,3))
        result=self.retire()
        self.assertEqual(journal.retirement_floor(self.f.db,'security'),4)
        self.assertEqual(journal.retirement_floor(self.f.db,'advertising'),0)
        self.assertEqual(self.f.db.execute('SELECT family,sequence FROM unchanged_renewal').fetchall(),[('advertising',3)])
        with self.assertRaisesRegex(ValueError,'freshly qualified candidate'):renewal.reserve(self.f.db,**self.sec)
        self.assertEqual(renewal.reserve(self.f.db,**self.ads),a)
        observed=host.observe(self.host,result['files_sha256'])
        self.assertEqual(observed,{k:v for k,v in self.files.items() if k in host.ADS_ONLY})
        self.assertEqual(self.retire(),result) # recover lost acknowledgement, no new key
        pin=trust.digest(trust.canonical(result))
        rb=retirement.readback(result,pin,fetcher=lambda n,l:observed.get(n))
        self.assertTrue(rb['security_endpoints_absent'])
        self.assertFalse(rb['cached_clients_revoked'])
        self.assertFalse(result['publication_authorized'])
        with self.assertRaisesRegex(ValueError,'unexpected hosted family asset'):
            retirement.readback(result,pin,fetcher=lambda n,l:self.files.get(n))

    def test_public_archive_contains_only_ads_and_stale_export_refused(self):
        import tempfile, zipfile
        self.retire()
        with tempfile.TemporaryDirectory() as work:
            out=Path(work)/'withdrawal.zip'
            args=self.inputs()
            args['authorization_signature']=self.f.sign(args['authorization'])
            # PKCS#1 v1.5 signature and authorization bytes are deterministic.
            result=retirement.export(self.host,self.f.db,out,self.files,self.pins,
                                     clock_ms=lambda:NOW,**args)
            self.assertTrue(result['archive_public_files_only'])
            with zipfile.ZipFile(out) as z:
                self.assertEqual(set(z.namelist()),host.ADS_ONLY)
                for n in z.namelist():self.assertEqual(z.read(n),self.files[n])
            with self.assertRaises(ValueError):
                retirement.export(self.host,self.f.db,out,self.files,self.pins,clock_ms=lambda:NOW,**args)
            self.f.db.execute('BEGIN IMMEDIATE')
            journal.advance(self.f.db,'security',5);self.f.db.commit()
            stale=Path(work)/'stale.zip'
            with self.assertRaisesRegex(ValueError,'superseded'):
                retirement.export(self.host,self.f.db,stale,self.files,self.pins,clock_ms=lambda:NOW,**args)
            self.assertFalse(stale.exists())

    def test_invalid_authorization_or_policy_leaves_both_journals_untouched(self):
        for args in (dict(signed_by='security'),dict(changes={'accepted_sequence':1}),
                     dict(changes={'previous_snapshot_sha256':'0'*64}),
                     dict(changes={'expires_ms':NOW}),
                     dict(next_changes=lambda p:p['families']['advertising'].update(floor=2))):
            with self.subTest(args=list(args)),self.assertRaises(ValueError):self.retire(**args)
            self.assertEqual(host.observe(self.host,self.pins),self.files)
            self.assertEqual(self.f.db.execute("SELECT count(*) FROM sqlite_master WHERE type='table'").fetchone()[0],0)

    def test_floor_must_exceed_pending_reservation(self):
        fixture.legacy_security_reservation(self.f.db,self.sec)
        with self.assertRaisesRegex(ValueError,'exceed all reserved'):self.retire(floor=3)
        self.assertEqual(host.observe(self.host,self.pins),self.files)
        self.assertEqual(journal.retirement_floor(self.f.db,'security'),0)

    def test_host_failure_preserves_fence_and_allows_identical_retry(self):
        fixture.legacy_security_reservation(self.f.db,self.sec)
        with patch.object(host,'_activate',side_effect=RuntimeError('test interruption')):
            with self.assertRaises(RuntimeError):self.retire()
        self.assertEqual(host.observe(self.host,self.pins),self.files)
        self.assertEqual(journal.retirement_floor(self.f.db,'security'),4)
        with self.assertRaises(ValueError):renewal.reserve(self.f.db,**self.sec)
        result=self.retire()
        self.assertEqual(set(host.observe(self.host,result['files_sha256'])),host.ADS_ONLY)

    def test_candidate_route_cannot_use_old_floor(self):
        self.retire()
        db=self.f.db
        db.execute('BEGIN IMMEDIATE')
        try:
            with self.assertRaisesRegex(ValueError,'predates authenticated retirement'):
                journal.switch_route(db,'security','candidate',2,NOW)
            self.assertEqual(journal.switch_route(db,'security','candidate',4,NOW),4)
        finally:db.rollback()

    def test_changed_host_never_overwritten(self):
        updated=dict(self.files,**{'signed-advertising-ATTRIBUTION.txt':b'new'})
        host._activate(self.host,self.pins,updated,host._inventory(updated),lambda:None)
        with self.assertRaisesRegex(ValueError,'host differs'):self.retire()
        self.assertEqual(host.observe(self.host,host._inventory(updated)),updated)
        self.assertEqual(journal.retirement_floor(self.f.db,'security'),0)
