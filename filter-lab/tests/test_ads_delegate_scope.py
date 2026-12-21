import pathlib
import sys
import unittest

sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import ads_delegate_scope as scope
import test_renewal_authorization as fixture_module
import trust_policy as trust

NOW,DAY=fixture_module.NOW,fixture_module.DAY


class ScopeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture_module.RenewalTest.setUpClass()
        cls.addClassCleanup(fixture_module.RenewalTest.doClassCleanups)

    def setUp(self):
        fx=fixture_module.RenewalTest()
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        fx.policy["families"]["advertising"]["source"]="adaway"
        fx.doc=trust.canonical(fx.policy);fx.sig=fx.sign(fx.doc)
        fx.checkpoint=(1,trust.digest(fx.doc))
        args=fx.args(source="adaway")
        self.inputs={k:args[k] for k in ("policy_document","policy_signature","root_key","root_pin",
            "checkpoint","family_keys","authorization","authorization_signature","authorization_pin","now_ms")}
        self.fx=fx

    def test_exact_authenticated_client_scope(self):
        message,der,draft=scope.prepare(**self.inputs)
        fields=message.decode("ascii").splitlines()
        self.assertEqual(fields,["pepouze.feed-delegation.v2","pepouze.advertising-feed.v1","adaway",
            "1","1",str(NOW-DAY),str(NOW+40*DAY),trust.digest(der),
            trust.digest(self.fx.body),"3","9"])
        self.assertFalse(draft["publication_authorized"])
        signature=self.fx.sign(message)
        assets,report=scope.verify_public_scope(signature,trust.digest(message),**self.inputs)
        self.assertEqual(assets["signed-advertising-delegation-v2.txt"],message)
        self.assertEqual(assets["signed-advertising-delegation-v2.sig"],signature)
        self.assertNotIn("signed-advertising-delegation.txt",assets)
        self.assertTrue(report["android_v2_support_required"])
        args=dict(body_sha256=trust.digest(self.fx.body),sequence=3,expires_ms=NOW+DAY,now_ms=NOW)
        self.assertTrue(scope.require_scope(report,**args))
        for overrides in (dict(sequence=2),dict(sequence=10),dict(sequence=True),
                          dict(body_sha256="0"*64),dict(expires_ms=NOW+31*DAY),
                          dict(now_ms=NOW+40*DAY,expires_ms=NOW+41*DAY)):
            with self.subTest(overrides=overrides),self.assertRaises(ValueError):
                scope.require_scope(report,**dict(args,**overrides))
        with self.assertRaises(ValueError):scope.require_scope(draft,**args)

    def test_untrusted_or_changed_authorization_or_scope_refused(self):
        message,_,_=scope.prepare(**self.inputs)
        for signature,pin in ((self.fx.sign(message,"advertising"),trust.digest(message)),
                              (self.fx.sign(message),"0"*64),
                              (self.fx.sign(message+b"x"),trust.digest(message))):
            with self.assertRaises(ValueError):
                scope.verify_public_scope(signature,pin,**self.inputs)
        for override in (dict(authorization_pin="0"*64),dict(now_ms=NOW+40*DAY),
                         dict(authorization_signature=b"x")):
            with self.assertRaises(ValueError):scope.prepare(**dict(self.inputs,**override))

    def test_scope_size_and_lifetime_are_bounded_even_by_valid_root(self):
        import json
        approval=json.loads(self.inputs["authorization"])
        approval["maximum_sequence"]=11 # 9 authorized generations
        raw=trust.canonical(approval)
        with self.assertRaises(ValueError):
            scope.prepare(**dict(self.inputs,authorization=raw,
                authorization_signature=self.fx.sign(raw),authorization_pin=trust.digest(raw)))
        self.fx.policy["expires_ms"]=NOW+91*DAY
        policy=trust.canonical(self.fx.policy)
        approval["maximum_sequence"]=9
        approval["policy_sha256"]=trust.digest(policy)
        approval["expires_ms"]=NOW+91*DAY
        raw=trust.canonical(approval)
        with self.assertRaises(ValueError):
            scope.prepare(**dict(self.inputs,policy_document=policy,policy_signature=self.fx.sign(policy),
                checkpoint=(1,trust.digest(policy)),authorization=raw,
                authorization_signature=self.fx.sign(raw),authorization_pin=trust.digest(raw)))



if __name__=="__main__":
    unittest.main()
