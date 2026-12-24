"""Public-only review export, strict inventory and synthetic crypto fixtures."""
import importlib.util
import pathlib
import tempfile
import unittest
from unittest import mock
import zipfile

import test_ads_initial_transition as fixture
import ads_initial_transition as transition
import ads_pages_layout as layout
import trust_policy as trust

ROOT=pathlib.Path(__file__).resolve().parents[2]


def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/"scripts"/(name+".py"))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


tool=load("export-ads-offline-review")
generator=load("create-ads-signing-key")
NOW=fixture.NOW


class PublicReviewTest(fixture.TransitionTest):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.keys=pathlib.Path(tmp.name)
        for role in tool.ROLES:
            generator.generate(cls.keys/(role+"-private"),cls.keys/(role+"-anchor"),
                               "synthetic-fixture-only-password")
    def setUp(self):
        super().setUp()
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.w=pathlib.Path(tmp.name)
        public=self.w/"public";public.mkdir()
        snap=public/"capture"
        self.pins=layout.identity(self.public)
        self.extra=dict(expected_pins=self.pins,expected_key=self.direct_pin,
                        expected_der=trust.digest(transition.public_der(self.direct_public)),
                        expected_psl=self.fx.ph)
        tool.capture.capture(snap,self.direct_file(),self.fx.psl,3,None,now_ms=NOW,
            fetcher=lambda n,l:self.public.get(n),inventory=self.pins,expected_key=self.direct_pin,
            expected_der=self.extra["expected_der"],expected_psl=self.fx.ph)
        for role in tool.ROLES:
            p=public/(role+"-anchor");p.mkdir()
            for f in (self.keys/(role+"-anchor")).iterdir():
                (p/f.name).write_bytes(f.read_bytes())
        self.files={n:(public/n).read_bytes() for n in tool.LIMITS}
    def direct_file(self):
        p=self.w/"direct.pem";p.write_bytes(self.direct_public);return p
    def review(self,files):
        return tool.review(files,3,None,NOW,**self.extra)
    def test_export_public_only_and_archive_verification(self):
        actual=tool.review
        def checked(files,generation,pin,now):
            return actual(files,generation,pin,now,**self.extra)
        archive=self.w/"review.zip"
        # Decoy in private and public workspaces must never be copied.
        (self.w/"private").mkdir()
        (self.w/"private"/"secret.pem").write_text("PRIVATE KEY")
        (self.w/"public"/"unexpected.pem").write_text("PRIVATE KEY")
        with mock.patch.object(tool,"review",side_effect=checked):
            r=tool.export(self.w,archive,3,None,NOW)
            self.assertEqual(tool.verify(archive,3,None,NOW),r)
            with zipfile.ZipFile(archive) as z:
                self.assertEqual(set(z.namelist()),set(tool.LIMITS)|{tool.REPORT})
                self.assertTrue(all(b"PRIVATE KEY" not in z.read(n) for n in z.namelist()))
            with zipfile.ZipFile(archive,"a") as z:
                z.writestr("private.pem","PRIVATE KEY")
            with self.assertRaises(ValueError):
                tool.verify(archive,3,None,NOW)
    def test_root_delegate_duplicate_and_extra_pem_refused(self):
        for changed in ("duplicate","extra","bad-receipt"):
            files=dict(self.files)
            if changed=="duplicate":
                for n in ("ads-public.pem","ads-public.der","anchor-review.json"):
                    files["delegate-anchor/"+n]=files["root-anchor/"+n]
            elif changed=="extra":
                files["root-anchor/ads-public.pem"]+=b"PRIVATE KEY"
            else:
                files["root-anchor/anchor-review.json"]+=b"unexpected"
            with self.assertRaises((ValueError,TypeError)):
                self.review(files)
    def test_crlf_public_anchor_receipt(self):
        files=dict(self.files)
        name="root-anchor/anchor-review.json"
        files[name]=files[name].replace(b"\r\n",b"\n").replace(b"\n",b"\r\n")
        report=self.review(files)
        self.assertFalse(report["publication_authorized"])
        self.assertEqual(report["anchors"]["root"]["pem_sha256"],
                         trust.digest(files["root-anchor/ads-public.pem"]))


if __name__=="__main__":
    unittest.main()
