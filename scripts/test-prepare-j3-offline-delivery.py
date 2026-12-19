#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
import json
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("delivery",Path(__file__).with_name("prepare-j3-offline-delivery.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class DeliveryTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        psl=root/"psl"
        psl.write_text("// ===BEGIN ICANN DOMAINS===\ncom\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.net\n// ===END PRIVATE DOMAINS===\n")
        feed=root/"body"
        feed.write_bytes(b"pepouz:ads:scope:v1\ne:ads.example.com\n")
        private=root/"private.pem"
        public=root/"public.pem"
        subprocess.run(["openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",str(private)],check=True,capture_output=True)
        subprocess.run(["openssl","pkey","-in",str(private),"-pubout","-out",str(public)],check=True,capture_output=True)
        self.a=SimpleNamespace(feed=feed,private_key=private,public_key=public,psl=psl,output=root/"delivery",
          source="synthetic",body_sha256=m.sha(feed),public_key_sha256=m.sha(public),psl_sha256=m.sha(psl),
          body_url="https://feeds.example.org/body",manifest_url="https://feeds.example.org/manifest",sequence=2,floor=1,valid_days=3)
    def test_valid(self):
        r=m.prepare(self.a)
        self.assertFalse(r["operational_approval"])
        self.assertFalse(r["publication_authorized"])
        self.assertEqual(len(r["assets_sha256"]),3)
        self.assertEqual(r["reviewed_body_sha256"],self.a.body_sha256)
        self.assertEqual(r["reviewed_key_sha256"],self.a.public_key_sha256)
        self.assertEqual(r["reviewed_psl_sha256"],self.a.psl_sha256)
        self.assertEqual(r["manifest_url"],self.a.manifest_url)
        self.assertEqual(r["body_url"],self.a.body_url)
        self.assertEqual(r["bootstrap_review_sha256"],m.sha(self.a.output/"android-review"/"bootstrap-review.txt"))
        overlay=json.loads((self.a.output/"android-review"/"overlay-review.json").read_text())
        self.assertEqual(r["expires_ms"],overlay["verification"]["expires_ms"])
        self.assertEqual(r["sequence"],overlay["verification"]["sequence"])
        for n,d in r["assets_sha256"].items():
            self.assertEqual(m.sha(self.a.output/"distribution"/n),d)
            self.assertEqual(m.sha(self.a.output/"android-review"/"assets"/n),d)
        self.assertFalse(any("private" in p.name for p in self.a.output.rglob("*")))
        self.assertEqual(json.loads((self.a.output/"delivery-review.json").read_text()),r)
        with self.assertRaises(ValueError): m.prepare(self.a)
    def test_initial_delivery_rejects_corrupted_copy(self):
        original=m.shutil.copytree
        for relative in ("distribution/signed-advertising-domains.txt",
                         "android-review/assets/signed-advertising-manifest.txt",
                         "android-review/bootstrap-review.txt",
                         "android-review/overlay-review.json"):
            def copy(src,dst,*pos,**kw):
                result=original(src,dst,*pos,**kw)
                target=self.a.output/relative
                if Path(dst).parent==self.a.output and target.is_file():
                    target.write_bytes(b"corrupted copy")
                return result
            with self.subTest(relative=relative), patch.object(m.shutil,"copytree",side_effect=copy):
                with self.assertRaises(ValueError):
                    m.prepare(self.a)
            self.assertFalse(self.a.output.exists())

    def test_encrypted_key_end_to_end(self):
        keygen=m.load("create-ads-signing-key")
        password="ephemeral-test-passphrase-only"
        root=self.a.output.parent
        keygen.generate(root/"encrypted-private",root/"public-review",password)
        self.a.private_key=root/"encrypted-private"/"ads-private.pem"
        self.a.public_key=root/"public-review"/"ads-public.pem"
        self.a.public_key_sha256=m.sha(self.a.public_key)
        signer=m.load("sign-security-feed")
        # Exercise the actual CLI preparation in-process, with only the
        # operator's interactive password prompt substituted by a test fixture.
        import sys
        original_run=subprocess.run
        prepare=m.load("prepare-ads-distribution")
        original_load=prepare.load
        def choose(name):
            return signer if name=="sign-security-feed" else original_load(name)
        original_sign_bytes=signer.sign_bytes
        def sign_with_fixture(key,message):
            return original_sign_bytes(key,message,passphrase_reader=lambda prompt: password)
        def run(args,*pos,**kw):
            if len(args)>1 and args[0]==sys.executable and Path(args[1]).name=="prepare-ads-distribution.py":
                with patch.object(sys,"argv",args[1:]),patch.object(prepare,"load",side_effect=choose),patch.object(signer,"sign_bytes",side_effect=sign_with_fixture):
                    prepare.main()
                return subprocess.CompletedProcess(args,0)
            return original_run(args,*pos,**kw)
        with patch.object(subprocess,"run",side_effect=run):
            report=m.prepare(self.a)
        self.assertFalse(report["operational_approval"])
        self.assertEqual(len(report["assets_sha256"]),3)
        for name,digest in report["assets_sha256"].items():
            self.assertEqual(m.sha(self.a.output/"android-review"/"assets"/name),digest)
        self.assertFalse(any("private" in p.name for p in self.a.output.rglob("*")))
        with self.assertRaises(subprocess.CalledProcessError):
            original_sign_bytes(self.a.private_key,b"test",passphrase_reader=lambda prompt:"incorrect")
    def test_local_preview(self):
        self.a.source="j3-phone-preview"
        self.a.sequence=1
        self.a.floor=0
        self.a.valid_days=14
        m.prepare(self.a)
        root=self.a.output.parent
        notice=root/"attribution.txt"
        notice.write_text("Synthetic test fixture; no third-party content.\n",encoding="utf-8")
        dist=self.a.output/"distribution"
        preview=m.load("stage-j3-phone-preview")
        a=SimpleNamespace(manifest=dist/"signed-advertising-manifest.txt",
            body=dist/"signed-advertising-domains.txt",key=self.a.public_key,
            psl=self.a.psl,attribution=notice,output=root/"preview",
            key_sha256=self.a.public_key_sha256,body_sha256=self.a.body_sha256,
            psl_sha256=self.a.psl_sha256,attribution_sha256=m.sha(notice),
            rights_reviewed=True)
        for field,bad in (("rights_reviewed",False),("attribution_sha256","0"*64),
                          ("body_sha256","0"*64),("key_sha256","0"*64)):
            old=getattr(a,field)
            setattr(a,field,bad)
            with self.assertRaises((ValueError,subprocess.CalledProcessError)):
                preview.stage(a)
            self.assertFalse(a.output.exists())
            setattr(a,field,old)
        report=preview.stage(a)
        self.assertFalse(report["operational_approval"])
        self.assertFalse(report["publication_authorized"])
        self.assertEqual(len(report["assets_sha256"]),6)
        assets=a.output/"assets"
        self.assertEqual((assets/"recipe-ads-phone-preview.txt").read_text(),"j3-phone-preview")
        self.assertEqual((assets/"recipe-ads-pin.txt").read_text(),report["verification"]["der_sha256"])
        self.assertEqual((assets/"ADS-ATTRIBUTION.txt").read_bytes(),notice.read_bytes())
        for name,digest in report["assets_sha256"].items():
            self.assertEqual(m.sha(assets/name),digest)
        self.assertFalse(any("private" in p.name for p in a.output.rglob("*")))
        with self.assertRaises(ValueError): preview.stage(a)
        # Verify the exact staged bytes using a synthetic APK-shaped ZIP.
        # This is not an Android build or APK signature test.
        import zipfile
        verifier=m.load("verify-j3-phone-preview-apk")
        apk=root/"preview-fixture.apk"
        review=a.output/"preview-review.json"
        def pack(change=None,extra=None):
            with zipfile.ZipFile(apk,"w") as z:
                for p in assets.iterdir():
                    z.writestr("assets/"+p.name,b"tampered" if p.name==change else p.read_bytes())
                if extra:
                    z.writestr("assets/"+extra,b"fixture")
        pack()
        verified=verifier.verify(apk,review)
        self.assertTrue(verified["asset_identity_verified"])
        self.assertFalse(verified["apk_signature_verified"])
        self.assertFalse(verified["android_execution_verified"])
        self.assertFalse(verified["publication_authorized"])
        self.assertEqual(verified["apk_sha256"],m.sha(apk))
        for name in report["assets_sha256"]:
            pack(change=name)
            with self.assertRaises(ValueError): verifier.verify(apk,review)
        for extra in ("recipe-ads-revision.txt","recipe-ads-next-body.txt",
                      "recipe-ads-next-manifest.txt","unexpected.pem"):
            pack(extra=extra)
            with self.assertRaises(ValueError): verifier.verify(apk,review)
    def test_local_build_orchestration(self):
        # Exercise the actual orchestration, not a real Gradle/SDK build.
        import os, sys, shutil, zipfile, hashlib
        builder=m.load("build-j3-local-phone-preview")
        root=self.a.output.parent
        checkout=root/"checkout"
        (checkout/"scripts").mkdir(parents=True)
        shutil.copyfile(Path(__file__).with_name("verify-j3-phone-preview-apk.py"),
                        checkout/"scripts/verify-j3-phone-preview-apk.py")
        for abi in ("arm64-v8a","armeabi-v7a","x86","x86_64"):
            lib=checkout/"app/src/main/jniLibs"/abi/"libbloquepub_tcp_spike.so"
            lib.parent.mkdir(parents=True)
            lib.write_bytes(b"fixture")
        apk=checkout/"app/build/outputs/apk/debug/app-debug.apk"
        apk.parent.mkdir(parents=True)
        sdk=root/"sdk"
        tools=sdk/"build-tools/35.0.0"
        tools.mkdir(parents=True)
        for name in ("apksigner","zipalign","apksigner.bat","zipalign.exe"):
            (tools/name).touch()
        staged=root/"staged"
        assets=staged/"assets"
        assets.mkdir(parents=True)
        names=("signed-advertising-public.der","signed-advertising-manifest.txt",
               "signed-advertising-domains.txt","recipe-ads-pin.txt",
               "recipe-ads-phone-preview.txt","ADS-ATTRIBUTION.txt")
        for name in names:
            (assets/name).write_bytes(b"j3-phone-preview" if name=="recipe-ads-phone-preview.txt" else b"fixture")
        (staged/"preview-review.json").write_text(json.dumps({
            "schema":"pepouz-j3-local-preview-v1","operational_approval":False,
            "publication_authorized":False,"rights_review_operator_declared":True,
            "assets_sha256":{n:hashlib.sha256((assets/n).read_bytes()).hexdigest() for n in names}
        }),encoding="utf-8")
        out=root/"built"
        argv=["build","--staged",str(staged),"--output",str(out),"--sdk",str(sdk)]
        calls=[]
        fail=[None]
        pin="ab"*32
        def verify_output(args,**kw):
            calls.append(args)
            if args[0]=="git":
                return "a"*40+"\n"
            self.assertIn("--print-certs",args)
            self.assertFalse(any(k in kw["env"] for k in builder.QUALIFICATION_PASSWORDS))
            if fail[0]=="signature":
                raise subprocess.CalledProcessError(1,args)
            if fail[0]=="missing-certificate":
                return "Verifies\n"
            return "Verifies\nSigner #1 certificate SHA-256 digest: "+pin+"\n"
        def run(args,**kw):
            calls.append(args)
            if args[0]=="fake-gradle":
                self.assertFalse(any(k in kw["env"] for k in builder.QUALIFICATION_PASSWORDS))
                self.assertFalse(apk.exists())
                if fail[0]=="gradle":
                    raise subprocess.CalledProcessError(1,args)
                with zipfile.ZipFile(apk,"w") as z:
                    for n in names:
                        z.write(assets/n,"assets/"+n)
            elif "apksigner" in Path(args[0]).name:
                self.assertIn("sign",args)
                self.assertIn("pepouz-qualification",args)
                for k in builder.QUALIFICATION_PASSWORDS:
                    self.assertIn("env:"+k,args)
                    self.assertEqual(kw["env"][k],"fixture-secret")
                self.assertNotIn("fixture-secret",args)
            return subprocess.CompletedProcess(args,0)
        with patch.object(builder,"ROOT",checkout),patch.object(sys,"argv",argv),patch.dict(os.environ,{},clear=True),patch.object(shutil,"which",return_value="fake-gradle"),patch.object(subprocess,"run",side_effect=run),patch.object(subprocess,"check_output",side_effect=verify_output):
            for mode in ("gradle","signature"):
                fail[0]=mode
                apk.write_bytes(b"old")
                with self.assertRaises(subprocess.CalledProcessError):
                    builder.main()
                self.assertFalse(out.exists())
                self.assertFalse(apk.exists())
            fail[0]="missing-certificate"
            with self.assertRaises(ValueError):
                builder.main()
            self.assertFalse(out.exists())
            self.assertFalse(apk.exists())
            fail[0]=None
            builder.main()
            result=json.loads((out/"verification.json").read_text())
            self.assertTrue(result["asset_identity_verified"])
            self.assertTrue(result["apk_signature_verified"])
            self.assertTrue(result["apk_alignment_verified"])
            self.assertFalse(result["android_execution_verified"])
            self.assertFalse(result["publication_authorized"])
            self.assertEqual(result["apk_sha256"],m.sha(out/"Pepouze-local-preview.apk"))
            self.assertFalse(apk.exists())
            self.assertTrue(any("-PpepouzLocalPreviewAssets="+str(assets) in args for args in calls))
            self.assertEqual(result["apk_signer_certificate_sha256"],pin)
            self.assertEqual(result["apk_signer_mode"],"debug-unpinned")
            with self.assertRaises(SystemExit):
                builder.main()
            # Dedicated test signer: no fallback on missing credentials or wrong pin.
            key=root/"qualification.p12";key.write_bytes(b"fixture")
            signed=root/"signed-build"
            signed_args=["build","--staged",str(staged),"--output",str(signed),"--sdk",str(sdk),
                         "--qualification-keystore",str(key),"--qualification-cert-sha256","00"*32]
            with patch.object(sys,"argv",signed_args):
                with self.assertRaises(SystemExit): builder.main()
                with patch.dict(os.environ,{k:"fixture-secret" for k in builder.QUALIFICATION_PASSWORDS}):
                    with self.assertRaises(ValueError): builder.main()
                    self.assertFalse(signed.exists())
                    self.assertFalse(apk.exists())
                    signed_args[-1]=pin
                    builder.main()
                    result=json.loads((signed/"verification.json").read_text())
                    self.assertEqual(result["apk_signer_certificate_sha256"],pin)
                    self.assertEqual(result["apk_signer_mode"],"operator-pinned-qualification")
                    self.assertEqual(result["apk_sha256"],m.sha(signed/"Pepouze-local-preview.apk"))

    def test_g4_operator_window_and_public_export(self):
        g4=m.load("qualify-g4-local")
        start=g4.PRIOR_EXPIRY-7*86400000
        self.assertFalse(g4.signing_window(start-1))
        self.assertTrue(g4.signing_window(start))
        self.assertTrue(g4.signing_window(g4.PRIOR_EXPIRY-1))
        for invalid in (g4.PRIOR_EXPIRY,g4.PRIOR_EXPIRY+1,True,float(start)):
            self.assertFalse(g4.signing_window(invalid))
        # Outside the window, do not inspect keys, PSL, local predecessor or network.
        for now in (start-1,g4.PRIOR_EXPIRY):
            with patch.object(g4.time,"time_ns",return_value=now*1000000), \
                    patch.object(g4,"previous",side_effect=AssertionError("unexpected predecessor access")), \
                    patch.object(g4,"sha",side_effect=AssertionError("unexpected key access")), \
                    patch.object(g4,"load",side_effect=AssertionError("unexpected network or signature")):
                self.assertEqual(g4.main(),3)
        root=self.a.output.parent
        candidate=root/"candidate"
        candidate.mkdir()
        for name in ("source.hosts","candidate.txt","ATTRIBUTION.txt","review.json","private.pem"):
            (candidate/name).write_text(name,encoding="utf-8")
        out=root/"candidate.zip"
        g4.archive(out,candidate)
        import zipfile
        with zipfile.ZipFile(out) as z:
            self.assertEqual(set(z.namelist()),{"candidate/"+n for n in
                ("source.hosts","candidate.txt","ATTRIBUTION.txt","review.json")})
            self.assertIsNone(z.testzip())

    def test_key_free_renewal_preflight(self):
        acquisition=m.load("acquire-j3-adaway")
        renewal=m.load("prepare-j3-renewal")
        root=self.a.output.parent
        previous=m.prepare(self.a)
        manifest=self.a.output/"distribution/signed-advertising-manifest.txt"
        candidate=root/"candidate"
        report=acquisition.acquire(self.a.psl,self.a.psl_sha256,candidate,
            lambda url:b"# AdAway\n# https://creativecommons.org/licenses/by/3.0/\n127.0.0.1 newads.example.com\n")
        # No private key or output attribute even exists in preflight options.
        self.a.private_key.unlink()
        args=SimpleNamespace(previous=self.a.output,candidate=candidate,
            public_key=self.a.public_key,psl=self.a.psl,source=self.a.source,
            key_sha256=self.a.public_key_sha256,psl_sha256=self.a.psl_sha256,
            body_sha256=report["candidate_sha256"],attribution_sha256=report["attribution_sha256"],
            previous_manifest_sha256=m.sha(manifest),body_url=self.a.body_url,
            manifest_url=self.a.manifest_url,rights_reviewed=False,valid_days=14)
        checked=renewal.preflight(args)
        self.assertEqual(checked["next_sequence"],previous["sequence"]+1)
        for flag in ("private_key_accessed","rights_reviewed","signing_performed","publication_authorized","operational_approval"):
            self.assertIs(checked[flag],False)
        with self.assertRaisesRegex(ValueError,"rights review"):
            renewal.prepare(args)
        for field,bad in (("valid_days",True),("valid_days",1),("body_sha256","0"*64),
                          ("previous_manifest_sha256","0"*64)):
            with self.subTest(field=field),self.assertRaises(ValueError):
                renewal.preflight(SimpleNamespace(**{**vars(args),field:bad}))

    def test_renewal_continuity(self):
        acquisition=m.load("acquire-j3-adaway")
        renewal=m.load("prepare-j3-renewal")
        root=self.a.output.parent
        previous=m.prepare(self.a)
        manifest=self.a.output/"distribution/signed-advertising-manifest.txt"
        candidate=root/"candidate"
        report=acquisition.acquire(self.a.psl,self.a.psl_sha256,candidate,
            lambda url:b"# AdAway\n# https://creativecommons.org/licenses/by/3.0/\n127.0.0.1 newads.example.com\n")
        args=SimpleNamespace(previous=self.a.output,candidate=candidate,private_key=self.a.private_key,
            public_key=self.a.public_key,psl=self.a.psl,output=root/"renewed",source=self.a.source,
            key_sha256=self.a.public_key_sha256,psl_sha256=self.a.psl_sha256,
            body_sha256=report["candidate_sha256"],attribution_sha256=report["attribution_sha256"],
            previous_manifest_sha256=m.sha(manifest),body_url=self.a.body_url,
            manifest_url=self.a.manifest_url,rights_reviewed=True,valid_days=14)
        for field,bad in (("previous_manifest_sha256","0"*64),("key_sha256","0"*64),
                          ("body_sha256","0"*64),("attribution_sha256","0"*64),
                          ("rights_reviewed",False),("source","different"),
                          ("body_url","https://other.example.org/body")):
            old=getattr(args,field)
            setattr(args,field,bad)
            with self.assertRaises((ValueError,subprocess.CalledProcessError)):
                renewal.prepare(args)
            self.assertFalse(args.output.exists())
            setattr(args,field,old)
        # Old acquisition metadata may be reconstructed for audit, but cannot renew.
        review_file=candidate/"review.json"
        stale=dict(report,collected_utc="2020-01-01T00:00:00+00:00")
        review_file.write_text(json.dumps(stale),encoding="utf-8")
        with self.assertRaises(ValueError):
            renewal.prepare(args)
        self.assertFalse(args.output.exists())
        review_file.write_text(json.dumps(report),encoding="utf-8")
        # A newer sequence must not shorten the authenticated validity window.
        shortened=SimpleNamespace(**{**vars(args),"valid_days":1})
        with self.assertRaisesRegex(ValueError,"must extend"):
            renewal.prepare(shortened)
        self.assertFalse(args.output.exists())
        result=renewal.prepare(args)
        self.assertGreater(result["expires_ms"],previous["expires_ms"])
        package_args=SimpleNamespace(**{**vars(args),"output":root/"renewal-package"})
        package=renewal.prepare_package(package_args)
        self.assertEqual(package["sequence"],result["sequence"])
        self.assertFalse(package["publication_authorized"])
        self.assertFalse(package["operational_approval"])
        self.assertFalse(package["independent_manifest_review"])
        self.assertEqual(package["manifest_sha256"],m.sha(package_args.output/"hosting/public/signed-advertising-manifest.txt"))
        self.assertEqual(package["manifest_sha256"],m.sha(package_args.output/"delivery/distribution/signed-advertising-manifest.txt"))
        self.assertEqual({p.name for p in (package_args.output/"hosting/public").iterdir()},
            {"signed-advertising-domains.txt","signed-advertising-manifest.txt","ATTRIBUTION.txt"})
        with self.assertRaises(ValueError):
            renewal.prepare_package(package_args)
        bad=SimpleNamespace(**{**vars(package_args),"output":root/"bad-package","body_sha256":"0"*64})
        with self.assertRaises(ValueError):
            renewal.prepare_package(bad)
        self.assertFalse(bad.output.exists())
        # A corrupt copy must not leave a deliverable or a success report.
        original_copy=renewal.shutil.copytree
        for relative in ("hosting/public/signed-advertising-domains.txt",
                         "delivery/distribution/signed-advertising-manifest.txt"):
            corrupt=SimpleNamespace(**{**vars(package_args),"output":root/"corrupt-package"})
            def copy(src,dst,*pos,**kw):
                result_path=original_copy(src,dst,*pos,**kw)
                target=corrupt.output/relative
                if Path(dst).parent==corrupt.output and target.is_file():
                    target.write_bytes(b"corrupted copy")
                return result_path
            with self.subTest(relative=relative), patch.object(renewal.shutil,"copytree",side_effect=copy):
                with self.assertRaises((ValueError,subprocess.CalledProcessError)):
                    renewal.prepare_package(corrupt)
            self.assertFalse(corrupt.output.exists())
        self.assertEqual(result["sequence"],previous["sequence"]+1)
        self.assertEqual(result["previous_floor"],previous["sequence"])
        self.assertEqual(result["reviewed_key_sha256"],previous["reviewed_key_sha256"])
        self.assertEqual(result["reviewed_body_sha256"],args.body_sha256)
        self.assertFalse(result["publication_authorized"])
        self.assertFalse(result["operational_approval"])
        self.assertEqual(m.sha(manifest),args.previous_manifest_sha256)
        self.assertEqual((args.output/"distribution/signed-advertising-domains.txt").read_bytes(),
                         (candidate/"candidate.txt").read_bytes())
        with self.assertRaises(ValueError):
            renewal.prepare(args)
        # Export the actual renewed signed record; only public files leave the package.
        exporter=m.load("export-j3-static-hosting")
        signed=args.output/"distribution/signed-advertising-manifest.txt"
        export=SimpleNamespace(delivery=args.output,candidate=candidate,public_key=args.public_key,
            psl=args.psl,output=root/"hosting",source=args.source,key_sha256=args.key_sha256,
            psl_sha256=args.psl_sha256,body_sha256=args.body_sha256,
            attribution_sha256=args.attribution_sha256,manifest_sha256=m.sha(signed),
            body_url=args.body_url,manifest_url=args.manifest_url,floor=previous["sequence"],
            rights_reviewed=True)
        for field,bad in (("manifest_sha256","0"*64),("attribution_sha256","0"*64),
                          ("floor",result["sequence"]),("rights_reviewed",False),
                          ("manifest_url","https://other.example.org/manifest")):
            old=getattr(export,field)
            setattr(export,field,bad)
            with self.assertRaises((ValueError,subprocess.CalledProcessError)):
                exporter.export(export)
            self.assertFalse(export.output.exists())
            setattr(export,field,old)
        evidence=exporter.export(export)
        public=export.output/"public"
        self.assertEqual({p.name for p in public.iterdir()},
            {"signed-advertising-domains.txt","signed-advertising-manifest.txt","ATTRIBUTION.txt"})
        self.assertEqual(evidence["sequence"],result["sequence"])
        self.assertFalse(evidence["publication_authorized"])
        self.assertFalse(evidence["operational_approval"])
        for name,digest in evidence["files_sha256"].items():
            self.assertEqual(m.sha(public/name),digest)
        self.assertEqual((public/"ATTRIBUTION.txt").read_bytes(),(candidate/"ATTRIBUTION.txt").read_bytes())
        with self.assertRaises(ValueError):
            exporter.export(export)

    def test_cloudflare_static_profile(self):
        exporter=m.load("export-j3-static-hosting")
        root=self.a.output.parent
        self.a.body_url="https://feeds.example.org/signed-advertising-domains.txt"
        self.a.manifest_url="https://feeds.example.org/signed-advertising-manifest.txt"
        acquisition=m.load("acquire-j3-adaway")
        candidate=root/"candidate"
        report=acquisition.acquire(self.a.psl,self.a.psl_sha256,candidate,
            lambda url:b"# AdAway\n# https://creativecommons.org/licenses/by/3.0/\n127.0.0.1 ads.example.com\n")
        self.a.feed=candidate/"candidate.txt"
        self.a.body_sha256=report["candidate_sha256"]
        result=m.prepare(self.a)
        manifest=self.a.output/"distribution/signed-advertising-manifest.txt"
        args=SimpleNamespace(delivery=self.a.output,candidate=candidate,public_key=self.a.public_key,
            psl=self.a.psl,output=root/"hosting",source=self.a.source,key_sha256=self.a.public_key_sha256,
            psl_sha256=self.a.psl_sha256,body_sha256=self.a.body_sha256,
            attribution_sha256=report["attribution_sha256"],manifest_sha256=m.sha(manifest),
            body_url=self.a.body_url,manifest_url=self.a.manifest_url,floor=self.a.floor,
            rights_reviewed=True,hosting_profile="cloudflare-static")
        evidence=exporter.export(args)
        public=args.output/"public"
        self.assertEqual({p.name for p in public.iterdir()},
            {"signed-advertising-domains.txt","signed-advertising-manifest.txt","ATTRIBUTION.txt","_headers"})
        self.assertEqual((public/"_headers").read_bytes(),
            b"/*\n  Cache-Control: no-store\n  X-Content-Type-Options: nosniff\n")
        self.assertEqual(evidence["deployment_config_sha256"]["_headers"],m.sha(public/"_headers"))
        self.assertFalse(evidence["publication_authorized"])
        self.assertFalse(evidence["operational_approval"])
        for url in ("https://other.example.org/signed-advertising-manifest.txt",
                    "https://feeds.example.org/nested/signed-advertising-manifest.txt",
                    "https://feeds.example.org/signed-advertising-domains.txt"):
            with self.assertRaises(ValueError):
                exporter.cloudflare_headers(args.body_url,url)
        self.assertEqual(evidence["sequence"],result["sequence"])
        args.export=args.output
        verified=exporter.verify_export(args)
        self.assertEqual(verified["sequence"],result["sequence"])
        self.assertFalse(verified["publication_authorized"])
        self.assertFalse(verified["operational_approval"])
        for name in ("signed-advertising-domains.txt","signed-advertising-manifest.txt","ATTRIBUTION.txt","_headers"):
            path=public/name
            original=path.read_bytes()
            path.write_bytes(original+b"tampered")
            with self.assertRaises(ValueError):
                exporter.verify_export(args)
            path.write_bytes(original)
        extra=public/"private.pem"
        extra.write_text("synthetic unexpected file")
        with self.assertRaises(ValueError):
            exporter.verify_export(args)
        extra.unlink()
        review_path=args.output/"export-review.json"
        original=review_path.read_bytes()
        altered=json.loads(original)
        altered["sequence"]+=1
        review_path.write_text(json.dumps(altered),encoding="utf-8")
        with self.assertRaises(ValueError):
            exporter.verify_export(args)
        review_path.write_bytes(original)
        self.assertEqual(exporter.verify_export(args),verified)

    def test_one_command_preview_preparation(self):
        import sys
        import os
        import shutil
        preview=m.load("prepare-j3-local-phone-test")
        acquisition=m.load("acquire-j3-adaway")
        root=self.a.output.parent
        candidate=root/"candidate"
        report=acquisition.acquire(self.a.psl,self.a.psl_sha256,candidate,
            lambda url:b"# AdAway\n# https://creativecommons.org/licenses/by/3.0/\n127.0.0.1 ads.example.com\n")
        output=root/"preview"
        argv=["prepare","--candidate",str(candidate),"--psl",str(self.a.psl),
              "--psl-sha256",self.a.psl_sha256,"--body-sha256",report["candidate_sha256"],
              "--attribution-sha256",report["attribution_sha256"],"--rights-reviewed",
              "--sdk",str(root/"sdk"),"--output",str(output)]
        original=subprocess.run
        builds=[]
        def run(args,*pos,**kw):
            if len(args)>1 and args[0]==sys.executable and Path(args[1]).name=="build-j3-local-phone-preview.py":
                stage=Path(args[args.index("--staged")+1])
                assets=stage/"assets"
                review=json.loads((stage/"preview-review.json").read_text())
                self.assertEqual(m.sha(assets/"signed-advertising-domains.txt"),report["candidate_sha256"])
                self.assertEqual(m.sha(assets/"ADS-ATTRIBUTION.txt"),report["attribution_sha256"])
                self.assertFalse(review["publication_authorized"])
                self.assertFalse(review["operational_approval"])
                self.assertFalse((stage.parent/"ephemeral.pem").exists())
                self.assertEqual(review["verification"]["sequence"],1)
                builds.append(stage.parent)
                output.mkdir()
                shutil.copyfile(stage/"preview-review.json",output/"fixture-review.json")
                return subprocess.CompletedProcess(args,0)
            return original(args,*pos,**kw)
        with patch.object(sys,"argv",argv),patch.dict(os.environ,{},clear=True),patch.object(subprocess,"run",side_effect=run):
            preview.main()
            self.assertEqual(len(builds),1)
            self.assertFalse(builds[0].exists())
            self.assertTrue((output/"fixture-review.json").is_file())
            with self.assertRaises(SystemExit):
                preview.main()
        # This test exercises actual acquisition reconstruction, RSA signing and
        # staging. Only the SDK-dependent final build is substituted.

    def test_bad_floor(self):
        self.a.floor=2
        with self.assertRaises(ValueError): m.prepare(self.a)
        self.assertFalse(self.a.output.exists())
    def test_bad_pin(self):
        self.a.body_sha256="0"*64
        with self.assertRaises(subprocess.CalledProcessError): m.prepare(self.a)
        self.assertFalse(self.a.output.exists())
    def test_ads_thirty_days(self):
        self.a.valid_days=30
        self.assertEqual(m.prepare(self.a)['sequence'],2)
    def test_bad_expiry(self):
        self.a.valid_days=31
        with self.assertRaises(ValueError): m.prepare(self.a)
        self.assertFalse(self.a.output.exists())
if __name__=="__main__": unittest.main(verbosity=2)
