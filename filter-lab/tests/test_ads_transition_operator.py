"""Public capture and local encrypted seed signing, with synthetic fixtures only."""
import importlib.util
import pathlib
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import os
import shutil

import test_ads_initial_transition as fixture
import ads_initial_transition as transition
import ads_pages_layout as layout
import ads_pages_worker as worker
import trust_policy as trust

ROOT = pathlib.Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


capture = load("capture-ads-transition-inputs")
seed = load("prepare-ads-initial-transition")
NOW = fixture.NOW
PASSWORD = "synthetic-passphrase-only"


class OperatorTest(fixture.TransitionTest):
    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = pathlib.Path(tmp.name)
        self.previous = self.directory / "previous"
        self.previous.mkdir()
        for n,b in self.public.items():
            (self.previous / n).write_bytes(b)
        self.direct_file = self.directory / "direct.pem"
        self.direct_file.write_bytes(self.direct_public)
        self.review_dir = self.directory / "review"
        self.review_dir.mkdir()
        files = {"root-public.pem": self.inputs["root_key"], "policy.json": self.inputs["policy_document"],
                 "policy.sig": self.inputs["policy_signature"], "advertising-public.pem": self.inputs["family_keys"]["advertising"],
                 "security-public.pem": self.inputs["family_keys"]["security"], "authorization.json": self.inputs["authorization"],
                 "authorization.sig": self.inputs["authorization_signature"], "scope-v2.sig": self.inputs["scope_signature"],
                 "public_suffix_list.dat": self.fx.psl.read_bytes()}
        for n,b in files.items():
            (self.review_dir/n).write_bytes(b)
        self.record_file = self.directory / "record.json"
        self.record_file.write_bytes(trust.canonical(self.record))
        self.delegate = self.encrypt("advertising")
        self.msg, self.request_review, _, _ = self.request()
        self.request_pin = trust.digest(trust.canonical(self.request_review))
        self.calls = 0

    def encrypt(self, family):
        out = self.directory / (family + "-encrypted.pem")
        subprocess.run(["openssl", "pkcs8", "-topk8", "-v2", "aes-256-cbc",
                        "-in", str(self.fx.private[family]), "-out", str(out), "-passout", "stdin"],
                       input=(PASSWORD+"\n").encode(), check=True, capture_output=True, timeout=30)
        out.chmod(0o600)
        return out

    def password(self, _):
        self.calls += 1
        return PASSWORD

    def args(self, **kw):
        base = dict(review_dir=self.review_dir, record=self.record_file,
                    record_sha256=worker.record_identity(self.record), previous=self.previous,
                    previous_direct_public=self.direct_file, previous_direct_sha256=self.direct_pin,
                    expires_ms=self.expiry, output=self.directory/"handoff",
                    seed_signature=None, delegate_private=self.delegate, consent_offline_delegate_signing=True,
                    request_sha256=self.request_pin)
        base.update(kw)
        return SimpleNamespace(**base)

    def test_seed_direct_signature_public_only(self):
        args=self.args()
        report=seed.run(args,NOW,passphrase_reader=self.password,clock_ms=lambda:NOW)
        self.assertEqual(self.calls,1)
        self.assertTrue(report["local_seed_verified"])
        self.assertFalse(report["publication_authorized"])
        self.assertEqual(set(p.name for p in args.output.iterdir()),
                         {"android","hosting","request.json","seed-message.txt","handoff.json","next-worker-record.json"})
        self.assertEqual((args.output/"request.json").read_bytes(),trust.canonical(self.request_review))
        for file in args.output.rglob("*"):
            if file.is_file():
                self.assertNotIn(b"PRIVATE KEY",file.read_bytes())

    def test_pin_and_consent_gate_before_key_prompt(self):
        for changed in (dict(request_sha256="0"*64),dict(consent_offline_delegate_signing=False),
                        dict(output=self.previous),dict(record_sha256="0"*64)):
            with self.assertRaises(ValueError):
                seed.run(self.args(**changed),NOW,passphrase_reader=self.password)
        self.assertEqual(self.calls,0)

    def test_wrong_root_key_refused_and_no_output(self):
        root=self.encrypt("root")
        with self.assertRaises(ValueError):
            seed.run(self.args(delegate_private=root),NOW,passphrase_reader=self.password)
        self.assertEqual(self.calls,1)
        self.assertFalse((self.directory/"handoff").exists())

    def test_clock_expired_during_signing(self):
        with self.assertRaises((ValueError,subprocess.SubprocessError)):
            seed.run(self.args(),NOW,passphrase_reader=self.password,clock_ms=lambda: NOW+2*fixture.DAY)
        self.assertFalse((self.directory/"handoff").exists())

    def test_capture_exact_and_reject_mixed_host(self):
        dest=self.directory/"capture"
        kw=dict(now_ms=NOW,fetcher=lambda n,l:self.public.get(n),
                expected_key=self.direct_pin,expected_der=trust.digest(transition.public_der(self.direct_public)),
                expected_psl=self.fx.ph,inventory=layout.identity(self.public))
        report=capture.capture(dest,self.direct_file,self.fx.psl,3,None,**kw)
        self.assertEqual(report["previous_pins_sha256"],trust.digest((dest/"previous-pins.json").read_bytes()))
        self.assertEqual({p.name:p.read_bytes() for p in (dest/"previous").iterdir()},self.public)
        self.assertFalse(report["publication_authorized"])
        kw["fetcher"]=lambda n,l: b"bad" if n==layout.MANIFEST else self.public.get(n)
        with self.assertRaises(ValueError):
            capture.capture(self.directory/"mixed",self.direct_file,self.fx.psl,3,None,**kw)
        self.assertFalse((self.directory/"mixed").exists())

    def test_capture_retry_preserves_bytes_and_rechecks_live(self):
        dest=self.directory/"capture"
        kw=dict(now_ms=NOW,fetcher=lambda n,l:self.public.get(n),
                expected_key=self.direct_pin,expected_der=trust.digest(transition.public_der(self.direct_public)),
                expected_psl=self.fx.ph,inventory=layout.identity(self.public))
        report=capture.capture(dest,self.direct_file,self.fx.psl,3,None,**kw)
        def snapshot():
            return {p.relative_to(dest):(p.read_bytes(),p.stat().st_mtime_ns)
                    for p in dest.rglob("*") if p.is_file()}
        before=snapshot()
        self.assertEqual(capture.capture(dest,self.direct_file,self.fx.psl,3,None,**kw),report)
        self.assertEqual(snapshot(),before)
        with self.assertRaises(ValueError):
            capture.capture(dest,self.direct_file,self.fx.psl,3,None,
                            **dict(kw,fetcher=lambda n,l:b"changed" if n==layout.MANIFEST else self.public.get(n)))
        self.assertEqual(snapshot(),before)
        with self.assertRaises(ValueError):
            capture.capture(dest,self.direct_file,self.fx.psl,3,None,
                            **dict(kw,now_ms=NOW+365*fixture.DAY))
        self.assertEqual(snapshot(),before)
        receipt=dest/"capture.json"
        receipt.write_bytes(b"tampered")
        tampered=snapshot()
        with self.assertRaisesRegex(ValueError,"existing public capture differs"):
            capture.capture(dest,self.direct_file,self.fx.psl,3,None,**kw)
        self.assertEqual(snapshot(),tampered)
        receipt.unlink()
        with self.assertRaisesRegex(ValueError,"existing capture inventory"):
            capture.capture(dest,self.direct_file,self.fx.psl,3,None,**kw)
        self.assertFalse(receipt.exists())
        receipt.write_bytes(before[pathlib.Path("capture.json")][0])
        extra=dest/"unexpected.txt"
        extra.write_bytes(b"preserve")
        with self.assertRaisesRegex(ValueError,"existing capture inventory"):
            capture.capture(dest,self.direct_file,self.fx.psl,3,None,**kw)
        self.assertEqual(extra.read_bytes(),b"preserve")
        extra.unlink()
        receipt.unlink()
        outside=self.directory/"unchanged.json"
        outside.write_bytes(before[pathlib.Path("capture.json")][0])
        receipt.symlink_to(outside)
        with self.assertRaisesRegex(ValueError,"existing public capture differs"):
            capture.capture(dest,self.direct_file,self.fx.psl,3,None,**kw)
        self.assertTrue(receipt.is_symlink())

    def test_ci_decryption_only_for_seed_and_matching_encrypted_delegate(self):
        materializer=load("materialize-ads-delegate")
        signed=self.msg+self.fx.sign(self.msg,"advertising").hex().encode()+b"\n"
        _,_,successor,_=transition.assemble(self.record,self.inputs,self.public,self.direct_public,
            self.direct_pin,self.expiry,signed,self.request_pin,now_ms=NOW)
        successor_file=self.directory/"seed.json"
        successor_file.write_bytes(trust.canonical(successor))
        pin=worker.record_identity(successor)
        out=self.directory/"runner-key.pem"
        with self.assertRaises(ValueError):
            materializer.materialize(out,self.review_dir,self.record_file,worker.record_identity(self.record),
                                     self.delegate.read_bytes(),PASSWORD,now_ms=NOW)
        with self.assertRaises(ValueError):
            materializer.materialize(out,self.review_dir,successor_file,pin,self.encrypt("root").read_bytes(),
                                     PASSWORD,now_ms=NOW)
        self.assertFalse(out.exists())
        materializer.materialize(out,self.review_dir,successor_file,pin,self.delegate.read_bytes(),
                                 PASSWORD,now_ms=NOW)
        self.assertTrue(out.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----"))
        # Windows stat exposes DOS mode bits, not the directory ACL. The
        # production decryptor runs in a private Linux runner directory.
        if os.name!="nt":
            self.assertEqual(out.stat().st_mode & 0o077,0)

    def test_remote_adapter_is_lazy_and_cleans_up(self):
        remote=load("operate-ads-remote")
        signed=self.msg+self.fx.sign(self.msg,"advertising").hex().encode()+b"\n"
        _,hosting,successor,_=transition.assemble(self.record,self.inputs,self.public,self.direct_public,
            self.direct_pin,self.expiry,signed,self.request_pin,now_ms=NOW)
        successor_file=self.directory/"seed.json"
        successor_file.write_bytes(trust.canonical(successor))
        pin=worker.record_identity(successor)
        production=self.directory/"production"
        shutil.copytree(self.review_dir,production/"review")
        shutil.copyfile(successor_file,production/"seed-record.json")
        (production/"seed-hosting").mkdir()
        for name,data in hosting.items():(production/"seed-hosting"/name).write_bytes(data)
        argv=["operate-ads-remote.py","--seed",str(production/"seed-record.json"),"--seed-sha256",pin,
              "--review-dir",str(production/"review"),"--allow-network","--encrypted-delegate-env"]
        stored=[]
        def cycle(_store,chain,key,_token,**kwargs):
            self.assertEqual([e.pin for e in chain],[pin])
            self.assertNotIn("PEPOUZ_ADS_DELEGATE_PEM",os.environ)
            self.assertNotIn("PEPOUZ_ADS_DELEGATE_PASSPHRASE",os.environ)
            if due:
                out=key("advertising",trust.identity(self.fx.public["advertising"],
                    trust.digest(self.fx.public["advertising"]))[1])
                self.assertTrue(out.is_file())
                stored.append(out)
            return {"status":"PASS"}
        for due in (False,True):
            with mock.patch.object(remote.sys,"argv",argv),mock.patch.object(remote.remote,"GitState"), \
                 mock.patch.object(remote.succession,"cycle",side_effect=cycle), \
                 mock.patch.object(remote.time,"time_ns",return_value=NOW*1000000), \
                 mock.patch.dict(os.environ,{"PEPOUZ_ADS_STATE_TOKEN":"fake",
                        "PEPOUZ_ADS_DELEGATE_PEM":self.delegate.read_text(),
                        "PEPOUZ_ADS_DELEGATE_PASSPHRASE":PASSWORD}):
                self.assertEqual(remote.main(),0)
            if not due:self.assertEqual(stored,[])
        self.assertEqual(len(stored),1)
        self.assertFalse(stored[0].exists())

    def test_official_inventory_pins(self):
        self.assertEqual(capture.pins_for(3)[layout.NOTICE],capture.official.G3_NOTICES[layout.NOTICE])
        with self.assertRaises(ValueError):
            capture.pins_for(4)
        self.assertEqual(capture.pins_for(4,"a"*64)[layout.MANIFEST],"a"*64)


class ConsolidatedDispatchTest(unittest.TestCase):
    def setUp(self):
        self.tool=load("operate-ads-offline")
        work=tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.w=pathlib.Path(work.name)/"operator"
        self.calls=[]
        self.invoke=lambda n,a:self.calls.append((n,list(map(str,a))))
        self.base=dict(workspace=self.w,allow_network=False,psl=None,direct_public=None,
                       generation=3,manifest_sha256=None,consent_offline=False,rights_reviewed=False,
                       previous_pins_sha256=None,root_sha256=None,record_sha256=None,request_sha256=None,
                       expires_ms=None)
    def args(self,mode,**kw):
        return SimpleNamespace(**dict(self.base,mode=mode,**kw))
    def test_explicit_capture_and_separate_key_roles(self):
        with self.assertRaises(ValueError):
            self.tool.operate(self.args("capture"),self.invoke)
        self.tool.operate(self.args("capture",allow_network=True,psl=pathlib.Path("psl")),self.invoke)
        self.assertEqual(self.calls[0][0],"capture-ads-transition-inputs.py")
        with self.assertRaises(ValueError):
            self.tool.operate(self.args("keys"),self.invoke)
        self.tool.operate(self.args("keys",consent_offline=True),self.invoke)
        commands=self.calls[1:]
        self.assertEqual(len(commands),3)
        self.assertEqual(len({c[1][1] for c in commands}),3)
        self.assertTrue(all("/private/" in c[1][1].replace("\\","/") for c in commands))
    def test_sign_dispatch_uses_pinned_request_and_only_delegate(self):
        self.tool.workspace(self.w)
        pub=self.w/"public"
        snap=pub/"capture";snap.mkdir()
        (snap/"capture.json").write_bytes(trust.canonical({
            "schema":"pepouz.ads-transition-capture.v1",
            "direct_sha256":capture.official.KEY,"direct_der_sha256":capture.DIRECT_DER,
            "psl_sha256":capture.reference.PSL,"expires_ms":NOW+fixture.DAY}))
        req=pub/"request";req.mkdir()
        raw=trust.canonical({"expires_ms":NOW+25*fixture.DAY})
        (req/"request.json").write_bytes(raw)
        with self.assertRaises(ValueError):
            self.tool.operate(self.args("sign",consent_offline=True,record_sha256="b"*64,
                                       request_sha256="0"*64),self.invoke)
        self.assertEqual(self.calls,[])
        self.tool.operate(self.args("sign",consent_offline=True,record_sha256="b"*64,
                                    request_sha256=trust.digest(raw)),self.invoke)
        name,args=self.calls[0]
        self.assertEqual(name,"prepare-ads-initial-transition.py")
        self.assertEqual(pathlib.Path(args[args.index("--delegate-private")+1]).resolve(),
                         (self.w/"private"/"delegate"/"ads-private.pem").resolve())
        self.assertNotEqual(pathlib.Path(args[args.index("--delegate-private")+1]).resolve(),
                            (self.w/"private"/"root"/"ads-private.pem").resolve())


if __name__ == "__main__":
    unittest.main()
