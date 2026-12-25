import base64
import hashlib
import importlib.util
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
import zipfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import ads_delegated_monitor as monitor
import ads_mandate_succession as m
import ads_pages_layout as layout
import ads_pages_worker as worker
import ads_remote_state as remote
import test_ads_pages_worker as fixture
import test_ads_remote_state as state_fixture
import trust_policy as trust

ROOT=pathlib.Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location("renew",ROOT/"scripts/renew-ads-mandate.py")
tool=importlib.util.module_from_spec(spec);spec.loader.exec_module(tool)
NOW,DAY=fixture.NOW,fixture.DAY
NEW=b"another.test\nbad.test\n"


class SuccessionTest(fixture.WorkerTest):
    """Real RSA fixtures, the actual worker, state, transport and import tool."""
    def setUp(self):
        super().setUp()
        self.configure(expiry=NOW+20*DAY)
        self.production=self.dir/"production"
        self.write(self.production,{"seed-record.json":trust.canonical(self.record),
            **{"review/"+n:b for n,b in {"root-public.pem":self.inputs["root_key"],"policy.json":self.inputs["policy_document"],
               "policy.sig":self.inputs["policy_signature"],"advertising-public.pem":self.inputs["family_keys"]["advertising"],
               "security-public.pem":self.inputs["family_keys"]["security"],"authorization.json":self.inputs["authorization"],
               "authorization.sig":self.inputs["authorization_signature"],"scope-v2.sig":self.inputs["scope_signature"],
               "public_suffix_list.dat":pathlib.Path(self.inputs["psl"]).read_bytes()}.items()},
            **{"seed-hosting/"+n:b for n,b in self.public.items()}})
        self.now=NOW;self.live=dict(self.public);self.posts=0;self.fail_posts=0;self.reach=True;self.signatures=[]
        self.store=state_fixture.FakeStore()
        self.pin=worker.record_identity(self.record)
        remote.cycle(self.store,self.record,self.inputs,self.key,None,clock_ms=lambda:self.now,fetcher=self.fetch,initialize_head=self.store.h)

    def write(self,base,files):
        for n,b in files.items():
            p=base/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
    def fetch(self,name,limit):
        if not self.reach:raise OSError("offline")
        return self.live.get(name)
    def chain(self):
        # Fully verified again after each installation, not at every simulated tick.
        epochs=self.production/"epochs";count=len(list(epochs.iterdir())) if epochs.is_dir() else 0
        if getattr(self,"loaded",(None,))[0]!=count:self.loaded=(count,m.load_chain(self.production,self.pin))
        return self.loaded[1]
    def create(self,body=None,**kw):
        old=self.chain()[-1]
        return m.create(old,body or old.hosting[layout.BODY],old.hosting[layout.ATTR],self.fx.sign,
            lambda b:self.fx.sign(b,"advertising"),self.now,rights_reviewed=True,**kw)
    def install(self,files):
        archive=self.dir/("m%d.zip"%len(list(self.dir.glob("m*.zip"))))
        tool.pack(files,archive)
        return tool.install(archive,self.production)
    def api(self,path,token,body=None,content_type=None):
        t=m.publisher.transport
        if path==t.PROJECT:return dict(name="pepouze-filters",subdomain="pepouze-filters.pages.dev",production_branch="main")
        if path.endswith("/upload-token"):return {"jwt":"fixture-scoped-upload-token"}
        if path.endswith("/check-missing"):return []
        if path.endswith("/upsert-hashes"):return None
        self.posts+=1
        if self.fail_posts:
            self.fail_posts-=1;raise RuntimeError("cloudflare outage")
        chain=self.chain();epoch=m.active(chain,self.store.raw)
        if epoch is not chain[-1]:self.live=dict(chain[-1].hosting)
        else:
            with zipfile.ZipFile(io.BytesIO(base64.b64decode(json.loads(self.store.raw)["pages"]))) as z:
                self.live={n:z.read(n) for n in z.namelist() if n!=worker.RECEIPT}
        return {"id":"fixture-deployment"}
    def run_cycle(self,consent=True):
        return m.cycle(self.store,self.chain(),self.key,lambda:"fixture-account-token",clock_ms=lambda:self.now,
            fetcher=self.fetch,consent=consent,transport_options=dict(call=self.api,
            key=lambda b:hashlib.sha256(b).hexdigest()[:32],sleep=lambda _:None))
    def watch(self):
        return monitor.monitor_chain(self.chain(),clock_ms=lambda:self.now,fetcher=self.fetch)

    def test_new_list_published_then_renewed(self):
        self.assertEqual(self.run_cycle()["status"],"NOT_DUE")
        self.install(self.create(NEW))
        self.assertTrue(self.watch()["succession_pending"])
        before=self.store.raw
        self.assertEqual(self.run_cycle(consent=False)["status"],"SUCCESSION_QUALIFIED")
        self.assertEqual((self.posts,self.store.raw),(0,before))
        r=self.run_cycle()
        self.assertEqual((r["status"],r["sequence"],r["policy_epoch"],self.posts),("MANDATE_SUCCEEDED",10,2,1))
        self.assertEqual(self.live[layout.BODY],NEW)
        w=self.watch()
        self.assertEqual((w["hosting_status"],w["sequence"],w["policy_epoch"],w["succession_pending"]),("VERIFIED",10,2,False))
        self.assertEqual(self.run_cycle()["status"],"NOT_DUE")
        self.now+=23*DAY
        self.assertEqual(self.run_cycle()["status"],"PUBLIC_READBACK_VERIFIED")
        w=self.watch()
        self.assertEqual((w["sequence"],w["renewal_status"]),(11,"NOT_DUE"))
        self.assertEqual(self.live[layout.MANDATE],self.chain()[1].hosting[layout.MANDATE])
        # Host rollback to the first mandate is authenticated as older and visibly pending.
        self.live=dict(self.public);w=self.watch()
        self.assertNotEqual((w["hosting_status"],w["succession_pending"]),("VERIFIED",False))
        with self.assertRaises(ValueError):self.run_cycle()

    def test_whole_domain_rules_published_then_renewed(self):
        """The committed supplement mixes e: and s: rules; the whole chain must carry them."""
        extra=(ROOT/"filter-lab/supplement/pepouz.txt").read_text(encoding="utf-8").splitlines()
        body=("pepouz:ads:scope:v1\n"+"".join(l+"\n" for l in sorted(l for l in extra if l and l[0]!="#"))).encode()
        self.install(self.create(body))
        self.assertEqual(self.run_cycle()["status"],"MANDATE_SUCCEEDED")
        self.now+=23*DAY
        self.assertEqual(self.run_cycle()["status"],"PUBLIC_READBACK_VERIFIED")
        self.assertEqual(self.live[layout.BODY],body)
        self.assertEqual(self.watch()["hosting_status"],"VERIFIED")
        assets,_=m.android_handoff(self.chain()[-1],(ROOT/"docs/codex/anchors/ads-public.pem").read_bytes())
        self.assertIn(body,assets.values())

    def test_recovery_after_outages_and_expiry(self):
        self.now+=14*DAY;self.fail_posts=9
        with self.assertRaises(RuntimeError):self.run_cycle()   # renewal attempt is now pending
        self.now+=30*DAY                                        # everything hosted has expired
        self.install(self.create())
        self.reach=False
        with self.assertRaises(OSError):self.run_cycle()
        self.reach=True;self.fail_posts=2
        for _ in range(2):
            with self.assertRaises(RuntimeError):self.run_cycle()
        self.assertEqual(self.run_cycle()["status"],"MANDATE_SUCCEEDED")
        self.assertEqual(self.watch()["hosting_status"],"VERIFIED")

    def test_lost_acknowledgement_never_posts_again(self):
        self.install(self.create())
        save=self.store.save;self.store.fail=True
        with self.assertRaises(ValueError):self.run_cycle()
        self.store.fail=False
        self.assertEqual((self.run_cycle()["status"],self.posts),("MANDATE_SUCCEEDED",1))

    def test_unknown_host_or_state_refused(self):
        self.install(self.create())
        self.live[layout.BODY]=b"unexpected.test\n"
        with self.assertRaises(ValueError):self.run_cycle()
        self.live=dict(self.public)
        self.store.raw=trust.canonical(dict(json.loads(self.store.raw),seed_sha256="0"*64))
        with self.assertRaises(ValueError):self.run_cycle()
        self.assertEqual(self.posts,0)

    def test_invalid_successors_refused(self):
        good=self.create(NEW)
        with self.assertRaises(ValueError):m.create(self.chain()[0],NEW,b"x",self.fx.sign,self.fx.sign,self.now)
        with self.assertRaises(ValueError):self.create(days=91)
        with self.assertRaises(ValueError):self.create(b"not a list")
        bad=[dict(good,**{n:good[n][:-2]+bytes([good[n][-2]^1])+good[n][-1:]}) for n in good]
        bad.append({k:v for k,v in good.items() if k!="seed-hosting/"+layout.MANDATE})
        bad.append(dict(good,**{"private.pem":b"-----BEGIN PRIVATE KEY-----"}))
        for index,files in enumerate(bad):
            with self.subTest(changed=(list(good)+["no mandate","private"])[index]),self.assertRaises((ValueError,KeyError,TypeError,subprocess.SubprocessError)):self.install(files)
        self.assertEqual(len(self.chain()),1)
        self.install(good)
        with self.assertRaises(ValueError):self.install(good)   # same epoch cannot be replayed on top
        # A delegate signature cannot stand in for the root.
        old=self.chain()[-1]
        with self.assertRaises((ValueError,subprocess.SubprocessError)):
            m.create(old,NEW,old.hosting[layout.ATTR],lambda b:self.fx.sign(b,"advertising"),
                     lambda b:self.fx.sign(b,"advertising"),self.now,rights_reviewed=True)

    def test_encrypted_operator_keys(self):
        for role,public in (("root",self.inputs["root_key"]),("advertising",self.inputs["family_keys"]["advertising"])):
            path=self.dir/(role+".pem")
            subprocess.run(["openssl","pkcs8","-topk8","-v2","aes-256-cbc","-in",str(self.fx.private[role]),"-out",str(path),
                "-passout","pass:fixture"],check=True,capture_output=True)
            path.chmod(0o600)
            self.assertEqual(tool.signer(path,public,role,lambda _:"fixture")(b"message"),self.fx.sign(b"message",role))
            with self.assertRaises(subprocess.SubprocessError):tool.signer(path,public,role,lambda _:"wrong")
            with self.assertRaises(ValueError):tool.signer(path,self.inputs["family_keys"]["security"],role,lambda _:"fixture")

    def rotated(self,**kw):
        """A real encrypted replacement key, created by the operator tool itself."""
        ws=self.dir/"operator";(ws/"private").mkdir(parents=True,exist_ok=True)
        pem,sign=tool.new_delegate(ws,len(self.chain())+1,lambda _:"fixture-passphrase-16")
        old=self.chain()[-1]
        return ws,pem,sign,m.create(old,old.hosting[layout.BODY],old.hosting[layout.ATTR],self.fx.sign,sign,self.now,
            rights_reviewed=True,**dict(dict(new_key=pem),**kw))

    def test_key_rotation_revokes_and_continues(self):
        first=self.inputs["family_keys"]["advertising"]
        ws,pem,sign,files=self.rotated()
        self.assertEqual(tool.new_delegate(ws,2,lambda _:"fixture-passphrase-16")[0],pem)  # interrupted: same key
        self.assertNotEqual(pem,first)
        self.install(files)
        self.assertEqual(self.run_cycle()["status"],"MANDATE_SUCCEEDED")
        self.assertEqual((self.watch()["hosting_status"],m.rotations(self.chain())),("VERIFIED",[2]))
        policy=json.loads(self.chain()[1].inputs["policy_document"])
        self.assertEqual(policy["revoked"],[json.loads(self.inputs["policy_document"])["families"]["advertising"]["modulus_id"]])
        # The old key can no longer renew; the new one can.
        self.now+=23*DAY;old=self.key
        with self.assertRaises((ValueError,subprocess.SubprocessError)):self.run_cycle()
        plain=self.dir/"rotated.pem"
        subprocess.run(["openssl","pkey","-in",str(tool.delegate_paths(ws,2)[0]/"ads-private.pem"),"-passin","pass:fixture-passphrase-16",
            "-out",str(plain)],check=True,capture_output=True);plain.chmod(0o600)
        self.key=lambda family,der:plain
        self.assertEqual(self.run_cycle()["status"],"PUBLIC_READBACK_VERIFIED")
        self.assertEqual(self.watch()["sequence"],11)
        # An ordinary mandate afterwards keeps the new key and the revocation; the old key never returns.
        epoch=self.chain()[-1]
        after=lambda **kw:m.create(epoch,NEW,epoch.hosting[layout.ATTR],self.fx.sign,kw.pop("by",sign),self.now,rights_reviewed=True,**kw)
        with self.assertRaises((ValueError,subprocess.SubprocessError)):after(by=lambda b:self.fx.sign(b,"advertising"))
        with self.assertRaises(ValueError):after(by=lambda b:self.fx.sign(b,"advertising"),new_key=first)
        self.install(after())
        self.assertEqual(self.run_cycle()["status"],"MANDATE_SUCCEEDED")
        self.assertEqual((m.rotations(self.chain()),json.loads(self.chain()[2].inputs["policy_document"])["revoked"]),([2],policy["revoked"]))
        self.key=old

    def test_operator_signs_a_third_mandate_after_a_rotation(self):
        """The exact command of the signing kit: prompts, encrypted keys, public ZIP, publication, then a renewal."""
        from unittest.mock import patch
        ws,_,_,second=self.rotated();self.install(second)
        self.assertEqual(self.run_cycle()["status"],"MANDATE_SUCCEEDED")
        root=ws/"private/root/ads-private.pem";root.parent.mkdir()
        subprocess.run(["openssl","pkcs8","-topk8","-v2","aes-256-cbc","-in",str(self.fx.private["root"]),"-out",str(root),
            "-passout","pass:fixture"],check=True,capture_output=True);root.chmod(0o600)
        body,notice=b"pepouz:ads:scope:v1\ne:ads.example.com\ns:tracker.example\n",b"notice\n"
        self.now+=DAY
        def run(answer="OUI",phrases=("fixture","fixture-passphrase-16")):
            said=iter(phrases)
            with patch.object(sys,"argv",["renew","sign","--candidate","liste","--workspace",str(ws)]),\
                 patch.object(tool.monitor,"load_production",lambda:self.chain()),patch.object(tool,"corpus",lambda *_:(body,notice)),\
                 patch.object(sys.stdin,"isatty",lambda:True,create=True),patch("builtins.input",lambda _:answer),\
                 patch.object(tool,"signer",lambda path,public,label,_signer=tool.signer:_signer(path,public,label,lambda _:next(said))),\
                 patch.object(tool.time,"time_ns",lambda:self.now*1000000),patch("sys.stdout",io.StringIO()) as out:
                return tool.main(),out.getvalue()
        zips=lambda:list(ws.glob("Mandat-Ads-3-public-*.zip"))
        self.assertEqual((run("non")[0],zips()),(1,[]))
        self.assertEqual((run(phrases=("fixture","wrong"))[0],zips()),(1,[]))
        code,said=run();self.assertEqual((code,len(zips())),(0,1),said)
        with zipfile.ZipFile(zips()[0]) as z:self.assertFalse(any(b"PRIVATE KEY" in z.read(n) for n in z.namelist()))
        tool.install(zips()[0],self.production)
        r=self.run_cycle();self.assertEqual((r["status"],r["policy_epoch"]),("MANDATE_SUCCEEDED",3))
        self.assertEqual(self.live[layout.BODY],body)

    def test_invalid_rotations_refused(self):
        family=self.inputs["family_keys"]
        for key in (family["advertising"],family["security"],self.inputs["root_key"],b"not a key"):
            with self.subTest(key=key[:40]),self.assertRaises((ValueError,subprocess.SubprocessError)):self.rotated(new_key=key)
        # Signed by the replaced key instead of the new one.
        ws,pem,sign,files=self.rotated();old=self.chain()[-1]
        with self.assertRaises((ValueError,subprocess.SubprocessError)):
            m.create(old,old.hosting[layout.BODY],old.hosting[layout.ATTR],self.fx.sign,lambda b:self.fx.sign(b,"advertising"),self.now,rights_reviewed=True,new_key=pem)
        # A rotation that forgets to revoke, even signed by the root, is not a successor.
        epoch=m.Epoch(json.loads(files["seed-record.json"]),dict(old.inputs,policy_document=files["review/policy.json"],
            family_keys=dict(family,advertising=pem)),old.hosting)
        m._successor(old,epoch)
        policy=json.loads(files["review/policy.json"])
        for revoked in ([],sorted(policy["revoked"]+["f"*64])):
            epoch.inputs["policy_document"]=trust.canonical(dict(policy,revoked=revoked))
            with self.assertRaises(ValueError):m._successor(old,epoch)
        phrases=iter(("fixture-passphrase-16","different-passphrase"))
        with self.assertRaises(ValueError):tool.new_delegate(ws,3,lambda _:next(phrases))
        self.assertFalse(tool.delegate_paths(ws,3)[0].exists())

    def test_application_handoff(self):
        self.install(self.rotated()[3])
        direct=(ROOT/"docs/codex/anchors/ads-public.pem").read_bytes()
        assets,report=m.android_handoff(self.chain()[-1],direct)
        self.assertEqual({n:trust.digest(b) for n,b in assets.items()},report["assets_sha256"])
        self.assertNotIn(layout.MANDATE,report["hosting_sha256"])
        self.assertFalse(any(b"PRIVATE" in b for b in assets.values()))
        with self.assertRaises(ValueError):m.android_handoff(self.chain()[-1],self.inputs["root_key"])

    def test_unattended_between_signatures(self):
        """Owner signs every ~70 days; the scheduled job does everything else."""
        epochs=1
        while self.now<NOW+260*DAY:
            w=self.watch()
            self.assertTrue(w["hosting_status"]=="VERIFIED" and monitor.healthy(w),w)
            if w["mandate_expires_ms"]-self.now<=10*DAY:
                self.install(self.create(b"another.test\nbad%d.test\n"%epochs));epochs+=1
            self.run_cycle()
            w=self.watch()
            # Next deadline, plus an ordinary delay of one scheduled tick.
            self.now=max(self.now+DAY,min(w["expires_ms"]-7*DAY,w["mandate_expires_ms"]-10*DAY)+DAY//4)
        self.assertGreaterEqual(epochs,4)
        self.assertEqual(self.watch()["policy_epoch"],epochs)


for name in fixture.WorkerTest.__dict__:
    if name.startswith("test_"):setattr(SuccessionTest,name,None)

if __name__=="__main__":unittest.main()
