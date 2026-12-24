import json
from pathlib import Path
import tempfile
import subprocess
import unittest
import zipfile

import ads_delegate_scope as scoped
import ads_pages_layout as layout
import ads_pages_worker as worker
import test_renewal_authorization as fixture
import trust_policy as trust
import renewal_cycle as host

NOW,DAY=fixture.NOW,fixture.DAY


class WorkerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.RenewalTest.setUpClass()
        cls.addClassCleanup(fixture.RenewalTest.doClassCleanups)

    def setUp(self):
        fx=fixture.RenewalTest()
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        fx.policy["families"]["advertising"]["source"]="adaway"
        fx.doc=trust.canonical(fx.policy);fx.sig=fx.sign(fx.doc)
        fx.checkpoint=(1,trust.digest(fx.doc))
        self.fx=fx
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir=Path(self.temp.name)
        self.private=self.dir/"private.zip"
        self.pages=self.dir/"pages.zip"
        self.calls=[]
        self.configure()

    def configure(self,expiry=NOW+DAY,maximum=9):
        fx=self.fx
        args=fx.args(source="adaway",minimum_sequence=2,maximum_sequence=maximum)
        self.inputs={k:args[k] for k in worker.SCOPE_FIELDS+("psl","psl_hash")}
        message,_,_=scoped.prepare(**dict({k:self.inputs[k] for k in worker.SCOPE_FIELDS},now_ms=NOW))
        self.inputs.update(scope_signature=fx.sign(message),scope_sha256=trust.digest(message))
        msg=(f"pepouze.advertising-feed.v1\nadaway\n2\n{expiry}\n"
             f"{len(fx.body)}\n{trust.digest(fx.body)}\n").encode("ascii")
        wire=msg+fx.sign(msg,"advertising").hex().encode("ascii")+b"\n"
        self.public={"_headers":host.HEADERS,layout.MANIFEST:wire,layout.BODY:fx.body,
                     layout.ATTR:fx.notice,layout.NOTICE:layout.exporter.transformation_notice("adaway",2,trust.digest(fx.body))}
        self.record={"schema":worker.SCHEMA,"root_sha256":args["root_pin"],
                     "policy_epoch":1,"policy_sha256":fx.checkpoint[1],"authorization_sha256":args["authorization_pin"],
                     "scope_sha256":trust.digest(message),"psl_sha256":args["psl_hash"],"accepted_sequence":2,
                     "snapshot_sha256":layout.identity(self.public)}

    def key(self,family,der):
        self.calls.append(family)
        return self.fx.private["advertising"]

    def stage(self,**changes):
        args=dict(clock_ms=lambda:NOW,fetcher=lambda n,l:self.public.get(n))
        args.update(changes)
        return worker.stage(self.record,self.inputs,self.fx.db,self.private,self.pages,self.key,**args)

    def test_due_private_stage_is_restartable(self):
        report=self.stage()
        self.assertEqual(report["status"],"STAGED_PRIVATE")
        self.assertEqual(report["sequence"],3)
        self.assertFalse(report["publication_authorized"])
        self.assertEqual(self.stage(),report)
        self.assertEqual(self.calls,["advertising"])
        with zipfile.ZipFile(self.pages) as z:
            self.assertEqual(set(z.namelist()),set(layout.LIMITS)|{worker.RECEIPT})
            self.assertEqual(z.read(layout.ATTR),self.public[layout.ATTR])
            self.assertEqual(json.loads(z.read(worker.RECEIPT)),report)
            self.assertEqual(trust.digest(z.read(layout.MANIFEST)),report["target_files_sha256"][layout.MANIFEST])
        self.pages.write_bytes(b"bad")
        with self.assertRaises((ValueError,zipfile.BadZipFile)):
            self.stage()
        self.assertEqual(self.calls,["advertising"])

    def test_confirm_exact_staged_generation_after_predecessor_expiry_and_next_cycle(self):
        report=self.stage()
        pin=trust.digest(trust.canonical(report))
        with zipfile.ZipFile(self.pages) as z:
            target={n:z.read(n) for n in layout.LIMITS}
        # Before publication the old host cannot advance the checkpoint.
        with self.assertRaises(ValueError):
            worker.confirm(self.record,self.inputs,report,pin,clock_ms=lambda:NOW,
                           fetcher=lambda n,l:self.public.get(n))
        # Recover an acknowledged target even after the old generation expires.
        result=worker.confirm(self.record,self.inputs,report,pin,clock_ms=lambda:NOW+2*DAY,
                              fetcher=lambda n,l:target.get(n))
        self.assertEqual(result["status"],"TARGET_READBACK_VERIFIED")
        self.assertFalse(result["checkpoint_advanced"])
        self.assertEqual(result["next_record"]["accepted_sequence"],3)
        self.assertEqual(result["next_checkpoint_sha256"],worker.record_identity(result["next_record"]))
        self.assertEqual(self.record["accepted_sequence"],2)
        with self.assertRaises(ValueError):
            worker.confirm(self.record,self.inputs,report,"0"*64,clock_ms=lambda:NOW,
                           fetcher=lambda n,l:target.get(n))
        # Use the verified record and same sequence journal for a second renewal.
        new_now=NOW+21*DAY # generation 3 expiry NOW+24 days, inside window
        nxt=worker.stage(result["next_record"],self.inputs,self.fx.db,self.dir/"p2.zip",
                         self.dir/"h2.zip",self.key,clock_ms=lambda:new_now,
                         fetcher=lambda n,l:target.get(n))
        self.assertEqual(nxt["sequence"],4)
        self.assertEqual(self.calls,["advertising","advertising"])

    def test_not_due_and_exhaustion_do_not_access_key(self):
        self.configure(expiry=NOW+8*DAY)
        self.assertEqual(self.stage()["status"],"NOT_DUE")
        self.configure(maximum=2)
        self.assertEqual(self.stage()["status"],"MANDATE_EXHAUSTED")
        self.assertEqual(self.calls,[])
        self.assertFalse(self.private.exists())
        self.assertFalse(self.pages.exists())

    def test_unknown_host_scope_and_signature_refused(self):
        with self.assertRaises(ValueError):
            self.stage(fetcher=lambda n,l:b"changed" if n==layout.MANIFEST else self.public.get(n))
        valid=self.inputs["scope_signature"]
        self.inputs["scope_signature"]=b"x"
        with self.assertRaises(ValueError):self.stage()
        self.inputs["scope_signature"]=valid
        # A self-consistent invented pin does not grant signature trust.
        wire=self.public[layout.MANIFEST]
        self.public[layout.MANIFEST]=wire[:-2]+(b"0" if wire[-2:-1]!=b"0" else b"1")+b"\n"
        self.record["snapshot_sha256"]=layout.identity(self.public)
        with self.assertRaises((ValueError,subprocess.SubprocessError)):self.stage()
        self.assertEqual(self.calls,[])

    def test_orphan_pages_handoff_is_not_resigned(self):
        self.pages.write_bytes(b"orphan")
        with self.assertRaises(ValueError):self.stage()
        self.assertEqual(self.calls,[])
        self.assertFalse(self.private.exists())

    def test_host_mutation_after_signature_does_not_export(self):
        count=0
        def fetch(n,l):
            nonlocal count
            if n==layout.MANIFEST:
                count+=1
                if count>2:return b"changed"
            return self.public.get(n)
        with self.assertRaises(ValueError):self.stage(fetcher=fetch)
        self.assertEqual(self.calls,["advertising"])
        self.assertTrue(self.private.exists())
        self.assertFalse(self.pages.exists())

    def test_public_request_exact_inventory_and_pin(self):
        review=self.dir/"review";review.mkdir()
        entries={"root-public.pem":self.inputs["root_key"],"policy.json":self.inputs["policy_document"],
                 "policy.sig":self.inputs["policy_signature"],"authorization.json":self.inputs["authorization"],
                 "authorization.sig":self.inputs["authorization_signature"],"scope-v2.sig":self.inputs["scope_signature"],
                 "public_suffix_list.dat":self.inputs["psl"].read_bytes(),
                 **{f+"-public.pem":b for f,b in self.inputs["family_keys"].items()}}
        for n,b in entries.items():(review/n).write_bytes(b)
        record=self.dir/"record.json";record.write_bytes(trust.canonical(self.record))
        pin=worker.record_identity(self.record)
        loaded,inputs=worker.load_request(review,record,pin)
        self.assertEqual(loaded,self.record)
        self.assertEqual(worker.inspect(loaded,inputs,clock_ms=lambda:NOW,fetcher=lambda n,l:self.public.get(n))[1]["status"],"READY_PRIVATE")
        with self.assertRaises(ValueError):worker.load_request(review,record,"0"*64)
        (review/"unexpected.pem").write_bytes(b"not allowed")
        with self.assertRaises(ValueError):worker.load_request(review,record,pin)


if __name__=="__main__":
    unittest.main()
