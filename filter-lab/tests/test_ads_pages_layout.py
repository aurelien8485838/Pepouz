import pathlib
import tempfile
import sys
import unittest

sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import ads_pages_layout as layout
import ads_delegate_scope as scoped
import renewal_authorization as renewal
import renewal_cycle as host
import trust_policy as trust
import test_renewal_authorization as fixture_module
NOW, DAY = fixture_module.NOW, fixture_module.DAY


class AdsPagesLayoutTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture_module.RenewalTest.setUpClass()
        cls.addClassCleanup(fixture_module.RenewalTest.doClassCleanups)

    def setUp(self):
        fixture=fixture_module.RenewalTest()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        # Reuse the real RSA fixture, but bind the existing AdAway source.
        fixture.policy["families"]["advertising"]["source"]="adaway"
        fixture.doc=trust.canonical(fixture.policy)
        fixture.sig=fixture.sign(fixture.doc)
        fixture.checkpoint=(1,trust.digest(fixture.doc))
        self.fx=fixture
        self.db=fixture.db
        self.inputs=fixture.args(source="adaway")
        def wire(seq,expiry):
            msg=(f"pepouze.advertising-feed.v1\nadaway\n{seq}\n{expiry}\n"
                 f"{len(fixture.body)}\n{trust.digest(fixture.body)}\n").encode("ascii")
            return msg+fixture.sign(msg,"advertising").hex().encode("ascii")+b"\n"
        predecessor=wire(2,NOW+DAY)
        self.inputs.update(predecessor=predecessor,predecessor_pin=trust.digest(predecessor))
        self.public={"_headers":host.HEADERS,layout.MANIFEST:predecessor,
                     layout.BODY:fixture.body,layout.ATTR:fixture.notice,
                     layout.NOTICE:layout.exporter.transformation_notice("adaway",2,trust.digest(fixture.body))}
        self.pins=layout.identity(self.public)
        self.plan=renewal.reserve(self.db,**self.inputs)
        self.signed=wire(self.plan["sequence"],self.plan["expires_ms"])

    def test_signed_renewal_preserves_live_layout_and_licence(self):
        result,receipt=layout.stage_snapshot(self.db,self.plan,self.signed,self.public,self.pins,**self.inputs)
        self.assertEqual(set(result),set(self.public))
        self.assertEqual({n for n in result if result[n]!=self.public[n]},
                         {layout.MANIFEST,layout.NOTICE})
        self.assertIn(b"generation 3",result[layout.NOTICE])
        self.assertEqual(result[layout.ATTR],self.public[layout.ATTR])
        self.assertTrue(receipt["signature_verified"])
        self.assertFalse(receipt["publication_authorized"])
        self.assertEqual(layout.observe(receipt["target_files_sha256"],fetcher=lambda n,l:result.get(n)),result)

    def test_refuse_tampering_even_when_supplied_pins_match(self):
        for changed in (dict(self.public,**{layout.NOTICE:b"not the licence"}),
                        dict(self.public,**{layout.BODY:b"other.test\n"}),
                        dict(self.public,**{layout.ATTR:b"unreviewed attribution"})):
            with self.subTest(changed=list(changed)),self.assertRaises(ValueError):
                layout.stage_snapshot(self.db,self.plan,self.signed,changed,layout.identity(changed),**self.inputs)
        self.assertRaises(ValueError,layout.stage_snapshot,self.db,self.plan,
                          self.signed[:-2]+b"z\n",self.public,self.pins,**self.inputs)

    def test_private_package_retry_projects_real_layout_without_second_key_access(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=pathlib.Path(tmp)/"candidate.zip"
            calls=[]
            scope_inputs={k:self.inputs[k] for k in ("policy_document","policy_signature","root_key","root_pin",
                "checkpoint","family_keys","authorization","authorization_signature","authorization_pin","now_ms")}
            message,_,_=scoped.prepare(**scope_inputs)
            scope_args=dict(scope_signature=self.fx.sign(message),scope_sha256=trust.digest(message))
            def key(family,der):
                calls.append(family)
                return self.fx.private["advertising"]
            with self.assertRaises(ValueError):
                layout.stage_package(self.db,out,self.public,dict(self.pins,**{layout.NOTICE:"0"*64}),
                                     key,clock_ms=lambda:NOW,**scope_args,**self.inputs)
            self.assertEqual(calls,[])
            with self.assertRaises(ValueError):
                layout.stage_package(self.db,out,self.public,self.pins,key,clock_ms=lambda:NOW,
                                     scope_signature=b"x",scope_sha256=scope_args["scope_sha256"],**self.inputs)
            self.assertEqual(calls,[])
            first=layout.stage_package(self.db,out,self.public,self.pins,key,clock_ms=lambda:NOW,**scope_args,**self.inputs)
            second=layout.stage_package(self.db,out,self.public,self.pins,
                                         lambda *_:self.fail("repeat key access"),clock_ms=lambda:NOW,**scope_args,**self.inputs)
            self.assertEqual(first,second)
            self.assertEqual(calls,["advertising"])
            self.assertEqual(first[0][layout.ATTR],self.public[layout.ATTR])
            self.assertIn(b"generation 3",first[0][layout.NOTICE])

    def test_public_readback_refuses_missing_or_changed_notice_and_manifest(self):
        for name in (layout.ATTR,layout.NOTICE,layout.MANIFEST):
            calls=[]
            def fetch(n,limit):
                calls.append(n)
                return b"changed" if n==name and (name!=layout.MANIFEST or calls.count(n)>1) else self.public.get(n)
            with self.subTest(name=name),self.assertRaises(ValueError):
                layout.observe(self.pins,fetcher=fetch)
        with self.assertRaises(ValueError): layout.observe(self.pins)
        unexpected="signed-security-manifest.txt"
        with self.assertRaises(ValueError):
            layout.observe(self.pins,fetcher=lambda n,l:b"unexpected" if n==unexpected else self.public.get(n))
        calls=[]
        def changed(n,l):
            calls.append(n)
            return b"concurrent" if n==unexpected and calls.count(n)>1 else self.public.get(n)
        with self.assertRaises(ValueError): layout.observe(self.pins,fetcher=changed)
        with self.assertRaises(ValueError): layout.logical_snapshot(dict(self.public,extra=b"x"),self.pins)


if __name__=="__main__":
    unittest.main()
