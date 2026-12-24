import pathlib
import sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import hashlib
import sqlite3
import unittest
import zipfile

import ads_pages_checkpoint as checkpoint
import ads_pages_layout as layout
import ads_pages_worker as worker
import test_ads_pages_worker as fixture
import trust_policy as trust

NOW,DAY=fixture.NOW,fixture.DAY


class CheckpointTest(fixture.WorkerTest):
    # Inherit the worker's real signed test fixtures; avoid rerunning its
    # individual tests here (the regular discovery already runs them).
    def setUp(self):
        super().setUp()
        self.path=self.dir/"checkpoint.sqlite"
        self.pin=worker.record_identity(self.record)
        self.db=sqlite3.connect(self.path,isolation_level=None)
        self.addCleanup(lambda:self.db.close())

    def stage_checkpoint(self,**changes):
        args=dict(clock_ms=lambda:NOW,fetcher=lambda n,l:self.public.get(n))
        args.update(changes)
        return checkpoint.stage(self.db,self.pin,self.inputs,self.fx.db,
                                self.private,self.pages,self.key,**args)

    def test_persistent_cas_and_ambiguous_attempt(self):
        checkpoint.initialize(self.db,self.record,self.pin)
        self.assertEqual(checkpoint.inspect(self.db)["checkpoint_sha256"],self.pin)
        with self.assertRaises(ValueError):checkpoint.initialize(self.db,self.record,self.pin)
        receipt=self.stage_checkpoint()
        rp=trust.digest(trust.canonical(receipt))
        self.assertEqual(checkpoint.inspect(self.db)["pending_receipt_sha256"],rp)
        self.db.close();self.db=sqlite3.connect(self.path,isolation_level=None)
        self.assertEqual(self.stage_checkpoint()["status"],"RECONCILE_REQUIRED")
        self.assertEqual(self.calls,["advertising"])
        with self.assertRaises(ValueError):checkpoint.reserve_attempt(self.db,self.pin,rp)
        with self.assertRaises(ValueError):checkpoint.reserve_attempt(self.db,self.pin,"0"*64,consent=True)
        self.assertEqual(checkpoint.reserve_attempt(self.db,self.pin,rp,consent=True),receipt)
        self.db.close();self.db=sqlite3.connect(self.path,isolation_level=None)
        with self.assertRaises(ValueError):checkpoint.reserve_attempt(self.db,self.pin,rp,consent=True)
        with self.assertRaises(ValueError):checkpoint.confirm(self.db,self.pin,rp,self.inputs,
                clock_ms=lambda:NOW,fetcher=lambda n,l:self.public.get(n))
        self.assertTrue(checkpoint.inspect(self.db)["attempted"])
        with zipfile.ZipFile(self.pages) as z:target={n:z.read(n) for n in layout.LIMITS}
        result=checkpoint.confirm(self.db,self.pin,rp,self.inputs,clock_ms=lambda:NOW+2*DAY,
                                   fetcher=lambda n,l:target.get(n))
        self.assertTrue(result["checkpoint_advanced"])
        self.assertEqual(result["next_record"]["accepted_sequence"],3)
        self.assertIsNone(checkpoint.inspect(self.db)["pending_receipt_sha256"])
        with self.assertRaises(ValueError):self.stage_checkpoint()
        with self.assertRaises(ValueError):checkpoint.confirm(self.db,self.pin,rp,self.inputs,
            clock_ms=lambda:NOW+2*DAY,fetcher=lambda n,l:target.get(n))
        self.assertEqual(self.calls,["advertising"])

    def test_missing_and_wrong_pin_no_key(self):
        with self.assertRaises(ValueError):self.stage_checkpoint()
        with self.assertRaises(ValueError):checkpoint.initialize(self.db,self.record,"0"*64)
        checkpoint.initialize(self.db,self.record,self.pin)
        self.pin="0"*64
        with self.assertRaises(ValueError):self.stage_checkpoint()
        self.assertEqual(self.calls,[])

    def test_publication_adapter_recovers_ambiguous_post(self):
        import ads_pages_publish as publisher
        checkpoint.initialize(self.db,self.record,self.pin)
        receipt=self.stage_checkpoint();rp=trust.digest(trust.canonical(receipt))
        with zipfile.ZipFile(self.pages) as z:target={n:z.read(n) for n in layout.LIMITS}
        live=dict(self.public);calls=[];tokens=[]
        def fetch(n,l):return live.get(n)
        def token():
            tokens.append(True);return "fixture-account-token"
        def api(path,token,body=None,content_type=None):
            calls.append(path)
            trans=publisher.transport
            if path==trans.PROJECT:return dict(name="pepouze-filters",subdomain="pepouze-filters.pages.dev",production_branch="main")
            if path==trans.PROJECT+"/upload-token":return {"jwt":"fixture-scoped-upload-token"}
            if path=="/pages/assets/check-missing":return []
            if path=="/pages/assets/upsert-hashes":return None
            if path==trans.PROJECT+"/deployments":
                live.clear();live.update(target)
                raise RuntimeError("ambiguous response")
            self.fail("unexpected route")
        def run(consent):
            return publisher.publish(self.db,self.pin,rp,self.inputs,self.pages,self.dir/"attempt.json",
                token,clock_ms=lambda:NOW,fetcher=fetch,consent=consent,call=api,
                key=lambda b:hashlib.sha256(b).hexdigest()[:32],sleep=lambda _:None)
        self.assertEqual(run(False)["status"],"QUALIFICATION_ONLY")
        self.assertFalse(tokens);self.assertFalse(calls)
        result=run(True)
        self.assertTrue(result["checkpoint_advanced"])
        self.assertFalse(result["deployment_performed"])
        self.assertEqual(calls.count(publisher.transport.PROJECT+"/deployments"),1)
        with self.assertRaises(ValueError):run(True)
        self.assertEqual(len(tokens),1)
        self.assertEqual(self.calls,["advertising"])

    def test_not_due_never_pending(self):
        self.configure(expiry=NOW+8*DAY)
        self.pin=worker.record_identity(self.record)
        checkpoint.initialize(self.db,self.record,self.pin)
        self.assertEqual(self.stage_checkpoint()["status"],"NOT_DUE")
        self.assertIsNone(checkpoint.inspect(self.db)["pending_receipt_sha256"])
        self.assertEqual(self.calls,[])

# No duplicate inherited fixture tests in unittest discovery.
for name in fixture.WorkerTest.__dict__:
    if name.startswith("test_"):setattr(CheckpointTest,name,None)

if __name__=="__main__":unittest.main()
