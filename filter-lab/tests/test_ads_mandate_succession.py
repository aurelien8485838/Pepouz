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
