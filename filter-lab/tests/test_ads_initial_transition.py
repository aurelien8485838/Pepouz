import pathlib
import sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import subprocess
import unittest

import ads_initial_transition as transition
import ads_pages_layout as layout
import ads_pages_worker as worker
import test_renewal_authorization as fixture
import trust_policy as trust
import renewal_cycle as host

NOW,DAY=fixture.NOW,fixture.DAY


class TransitionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.RenewalTest.setUpClass()
        cls.addClassCleanup(fixture.RenewalTest.doClassCleanups)
        cls.direct=fixture.RenewalTest.root/"direct.key"
        subprocess.run(["openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",str(cls.direct)],check=True,capture_output=True,timeout=60)
        cls.direct_public=subprocess.check_output(["openssl","pkey","-in",str(cls.direct),"-pubout"],timeout=15)
        cls.direct_pin=trust.digest(cls.direct_public)

    def setUp(self):
        fx=fixture.RenewalTest();fx.setUp();self.addCleanup(fx.doCleanups);self.fx=fx
        fx.policy["families"]["advertising"].update(source="adaway",floor=3)
        fx.doc=trust.canonical(fx.policy);fx.sig=fx.sign(fx.doc);fx.checkpoint=(1,trust.digest(fx.doc))
        args=fx.args(source="adaway",minimum_sequence=4,maximum_sequence=7)
        self.inputs={k:args[k] for k in worker.SCOPE_FIELDS+("psl","psl_hash")}
        scope,_,_=transition.scoped.prepare(**dict({k:self.inputs[k] for k in worker.SCOPE_FIELDS},now_ms=NOW))
        self.inputs.update(scope_signature=fx.sign(scope),scope_sha256=trust.digest(scope))
        message=f"pepouze.advertising-feed.v1\nadaway\n3\n{NOW+DAY}\n{len(fx.body)}\n{trust.digest(fx.body)}\n".encode()
        sig=subprocess.run(["openssl","dgst","-sha256","-sign",str(self.direct)],input=message,check=True,capture_output=True).stdout
        self.public={"_headers":host.HEADERS,layout.MANIFEST:message+sig.hex().encode()+b"\n",
                     layout.BODY:fx.body,layout.ATTR:fx.notice,layout.NOTICE:layout.exporter.transformation_notice("adaway",3,trust.digest(fx.body))}
        self.record={"schema":worker.SCHEMA,"root_sha256":args["root_pin"],"policy_epoch":1,
                     "policy_sha256":fx.checkpoint[1],"authorization_sha256":args["authorization_pin"],
                     "scope_sha256":trust.digest(scope),"psl_sha256":args["psl_hash"],"accepted_sequence":3,
                     "snapshot_sha256":layout.identity(self.public)}
        self.expiry=NOW+25*DAY

    def request(self,**changes):
        args=dict(record=self.record,inputs=self.inputs,previous=self.public,direct_public=self.direct_public,
                  direct_pin=self.direct_pin,expiry=self.expiry,now_ms=NOW)
        args.update(changes)
        return transition.prepare(**args)
    def test_seed_and_checkpoint_roundtrip(self):
        msg,review,_,der=self.request()
        wire=msg+self.fx.sign(msg,"advertising").hex().encode()+b"\n"
        assets,public,record,report=transition.assemble(self.record,self.inputs,self.public,self.direct_public,
            self.direct_pin,self.expiry,wire,trust.digest(trust.canonical(review)),now_ms=NOW)
        self.assertEqual(assets["signed-advertising-previous-direct.der"],der)
        self.assertEqual(record["accepted_sequence"],4)
        self.assertEqual(public[layout.BODY],self.public[layout.BODY])
        self.assertEqual(report["checkpoint_sha256"],worker.record_identity(record))
        self.assertFalse(report["host_readback_verified"])
        self.assertFalse(report["publication_authorized"])
        self.assertEqual(worker.inspect(record,self.inputs,clock_ms=lambda:NOW,fetcher=lambda n,l:public.get(n))[1]["status"],"NOT_DUE")
        for bad in (wire[:-2]+(b"0" if wire[-2:-1]!=b"0" else b"1")+b"\n",msg+self.fx.sign(msg,"root").hex().encode()+b"\n"):
            with self.assertRaises((ValueError,subprocess.SubprocessError)):
                transition.assemble(self.record,self.inputs,self.public,self.direct_public,self.direct_pin,self.expiry,
                    bad,trust.digest(trust.canonical(review)),now_ms=NOW)
        with self.assertRaises(ValueError):
            transition.assemble(self.record,self.inputs,self.public,self.direct_public,self.direct_pin,self.expiry,
                wire,"0"*64,now_ms=NOW)
    def test_offline_root_review_requests_only_exact_scope(self):
        import ads_offline_review as root_review
        calls=[]
        def signer(message):
            calls.append(message);return self.fx.sign(message)
        args=(self.public,layout.identity(self.public),self.direct_public,self.direct_pin,
              self.fx.public["root"],trust.digest(self.fx.public["root"]),
              self.fx.public["advertising"],self.fx.public["security"],self.fx.psl,self.fx.ph,
              NOW,NOW+80*DAY,4,signer)
        with self.assertRaises(ValueError):root_review.create(*args)
        self.assertEqual(calls,[])
        files,record,report=root_review.create(*args,rights_reviewed=True)
        self.assertEqual(len(calls),3)
        self.assertEqual(set(files),set(worker.PUBLIC_INPUTS))
        self.assertEqual(report["record_sha256"],worker.record_identity(record))
        self.assertEqual(report["maximum_sequence"],7)
        with self.assertRaises(ValueError):root_review.create(*args[:2],self.direct_public,"0"*64,*args[4:],rights_reviewed=True)
        self.assertEqual(len(calls),3)

    def test_reject_untrusted_direct_and_changed_body_and_invalid_expiry(self):
        for changes in (dict(direct_pin="0"*64),dict(direct_public=self.fx.public["advertising"],
                   direct_pin=trust.digest(self.fx.public["advertising"])),
                   dict(previous=dict(self.public,**{layout.BODY:b"changed.test\n"})),
                   dict(expiry=NOW+DAY),dict(expiry=NOW+31*DAY)):
            with self.subTest(changes=list(changes)):
                with self.assertRaises((ValueError,subprocess.SubprocessError)):self.request(**changes)

if __name__=="__main__":unittest.main()
