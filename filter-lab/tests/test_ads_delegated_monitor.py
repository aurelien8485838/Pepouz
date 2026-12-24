import base64
import hashlib
import io
import json
import pathlib
import subprocess
import sys
import unittest
import zipfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import ads_delegated_monitor as monitor
import ads_delegate_scope as scoped
import ads_pages_layout as layout
import ads_pages_worker as worker
import ads_remote_state as remote
import renewal_authorization as renewal
import test_ads_pages_worker as fixture
import test_ads_remote_state as state_fixture
import trust_policy as trust

NOW,DAY=fixture.NOW,fixture.DAY


class ProductionSeedTest(unittest.TestCase):
    """The committed public pieces, with their real signatures."""
    def setUp(self):
        self.chain=monitor.load_production();self.seed,self.inputs=self.chain[0].seed,self.chain[0].inputs;self.expiry=self.chain[0].expiry
        hosting=monitor.PRODUCTION/"seed-hosting"
        self.live={p.name:p.read_bytes() for p in hosting.iterdir()}
        self.now=1798000000000

    def run_monitor(self,now=None,live=None):
        live=self.live if live is None else live
        return monitor.monitor(self.seed,self.inputs,seed_expiry=self.expiry,clock_ms=lambda:self.now if now is None else now,
                               fetcher=lambda n,l:live.get(n))

    def test_seed_authenticates(self):
        r=self.run_monitor()
        self.assertEqual((r["hosting_status"],r["sequence"],r["expires_ms"],r["renewal_status"],r["mandate_status"]),
                         ("VERIFIED",4,self.expiry,"NOT_DUE","VALID"))
        self.assertEqual((r["mandate_generations_left"],r["mandate_expires_ms"]),(3,1804837341976))
        self.assertEqual(r["observed_files_sha256"],self.seed["snapshot_sha256"])
        self.assertTrue(monitor.healthy(r))
        self.assertFalse(r["publication_authorized"] or r["signing_performed"] or r["operational_approval"])

    def test_android_mandate_wire_is_frozen(self):
        """Same bytes and pin as Android's AdsMandateRenewalTest."""
        assets,_=scoped.verify_public_scope(self.inputs["scope_signature"],self.inputs["scope_sha256"],
            **dict({k:self.inputs[k] for k in worker.SCOPE_FIELDS},now_ms=self.now))
        parts=[assets["signed-advertising-delegation-v2."+x] for x in ("txt","sig")]
        self.assertEqual(trust.digest(scoped.mandate_wire(*parts)),"2203cc5bea6ad86aaa300c046f19228fd392dc38944e7bc8f264b2cd4210ff06")
        for bad in ((parts[0][:-1],parts[1]),(parts[0],b"x"),(b"",parts[1])):
            with self.assertRaises(ValueError):scoped.mandate_wire(*bad)

    def test_no_private_material_committed(self):
        for p in monitor.PRODUCTION.rglob("*"):
            if p.is_file():self.assertNotIn(b"PRIVATE KEY",p.read_bytes(),p.name)

    def test_window_and_overdue_boundaries(self):
        due=self.expiry-monitor.WINDOW
        for now,status,healthy in ((due-1,"NOT_DUE",True),(due,"RENEWAL_DUE",True),
                (due+monitor.OVERDUE_MS-1,"RENEWAL_DUE",True),(due+monitor.OVERDUE_MS,"RENEWAL_OVERDUE",False)):
            with self.subTest(now=now):
                r=self.run_monitor(now)
                self.assertEqual((r["renewal_status"],monitor.healthy(r)),(status,healthy))
        self.assertEqual(self.run_monitor(self.expiry)["hosting_status"],"UNVERIFIED")

    def test_tampering_refused(self):
        for name in (layout.MANIFEST,layout.BODY,layout.ATTR,layout.NOTICE):
            data=self.live[name]
            for bad in (data[:-2]+bytes([data[-2]^1])+data[-1:],None):
                with self.subTest(name=name):
                    r=self.run_monitor(live=dict(self.live,**{name:bad}))
                    self.assertEqual(r["failure_category"],"HOST_QUALIFICATION_REFUSED")
                    self.assertFalse(monitor.healthy(r))
        r=self.run_monitor(live=dict(self.live,**{"signed-security-manifest.txt":b"unexpected"}))
        self.assertEqual(r["hosting_status"],"UNVERIFIED")

    def test_forged_generation_without_delegate_key(self):
        manifest=self.live[layout.MANIFEST].replace(b"\n4\n",b"\n5\n",1)
        notice=layout.exporter.transformation_notice("adaway",5,trust.digest(self.live[layout.BODY]))
        r=self.run_monitor(live=dict(self.live,**{layout.MANIFEST:manifest,layout.NOTICE:notice}))
        self.assertEqual(r["failure_category"],"HOST_QUALIFICATION_REFUSED")

    def test_direct_predecessor_is_refused(self):
        manifest=self.live[layout.MANIFEST].replace(b"\n4\n",b"\n3\n",1)
        notice=layout.exporter.transformation_notice("adaway",3,trust.digest(self.live[layout.BODY]))
        r=self.run_monitor(live=dict(self.live,**{layout.MANIFEST:manifest,layout.NOTICE:notice}))
        self.assertEqual(r["hosting_status"],"UNVERIFIED")

    def test_network_failure_is_explicit(self):
        def offline(name,limit):raise OSError("offline")
        r=monitor.monitor(self.seed,self.inputs,seed_expiry=self.expiry,clock_ms=lambda:self.now,fetcher=offline)
        self.assertEqual((r["hosting_status"],r["failure_category"]),("UNVERIFIED","HOST_UNREACHABLE"))
        with self.assertRaises(ValueError):
            monitor.monitor(self.seed,self.inputs,seed_expiry=self.expiry,clock_ms=lambda:self.now)

    def test_expected_production_calendar(self):
        scope=1804837341976
        dates=[monitor.expected_expiry(n,4,self.expiry,scope) for n in range(4,8)]
        self.assertEqual([(b-a)/DAY for a,b in zip(dates,dates[1:3])],[23,23])
        self.assertEqual(dates[-1],scope)
        with self.assertRaises(ValueError):monitor.expected_expiry(8,4,self.expiry,scope)


class RotationTest(state_fixture.RemoteTest):
    """Fixture keys: actual worker output is followed by the same monitor."""
    def watch(self,live,now=NOW):
        expiry=int(self.public[layout.MANIFEST].split(b"\n")[3])
        return monitor.monitor(self.record,self.inputs,seed_expiry=expiry,clock_ms=lambda:now,
                               fetcher=lambda n,l:live.get(n))

    def test_rotation_then_rollback(self):
        self.assertEqual(self.watch(self.public)["sequence"],2)
        self.stage()
        with zipfile.ZipFile(self.pages) as z:successor={n:z.read(n) for n in layout.LIMITS}
        r=self.watch(successor)
        self.assertEqual((r["hosting_status"],r["sequence"],r["renewal_status"]),("VERIFIED",3,"NOT_DUE"))
        # One day of life left: the rolled-back predecessor cannot look healthy.
        r=self.watch(self.public)
        self.assertEqual(r["renewal_status"],"RENEWAL_OVERDUE")
        self.assertFalse(monitor.healthy(r))
        mixed=dict(successor,**{layout.NOTICE:self.public[layout.NOTICE]})
        self.assertEqual(self.watch(mixed)["hosting_status"],"UNVERIFIED")

    def test_signed_but_unexpected_expiry_refused(self):
        expiry=int(self.public[layout.MANIFEST].split(b"\n")[3])
        body=self.public[layout.BODY]
        msg=(f"pepouze.advertising-feed.v1\nadaway\n3\n{expiry+5*DAY}\n{len(body)}\n{trust.digest(body)}\n").encode("ascii")
        live=dict(self.public,**{layout.MANIFEST:msg+self.fx.sign(msg,"advertising").hex().encode("ascii")+b"\n",
            layout.NOTICE:layout.exporter.transformation_notice("adaway",3,trust.digest(body))})
        self.assertEqual(self.watch(live)["failure_category"],"HOST_QUALIFICATION_REFUSED")

    def test_mandate_deadline_is_reported(self):
        self.configure(maximum=2)
        r=self.watch(self.public)
        self.assertEqual((r["renewal_status"],r["mandate_status"],r["mandate_generations_left"]),
                         ("MANDATE_EXHAUSTED","RENEWAL_REQUIRED",0))

    def test_access_check_never_writes(self):
        self.initialize();writes=self.store.writes
        r=remote.verify_access(self.store,self.record,self.inputs,clock_ms=lambda:NOW,
                               fetcher=lambda n,l:self.live.get(n))
        self.assertEqual((r["status"],r["renewal_status"]),("ACCESS_VERIFIED","READY_PRIVATE"))
        self.assertEqual((self.store.writes,self.tokens,self.posts,self.calls,self.store.tags),(writes,[],[],[],{}))
        self.run_cycle()
        r=remote.verify_access(self.store,self.record,self.inputs,clock_ms=lambda:NOW,
                               fetcher=lambda n,l:self.live.get(n))
        self.assertEqual((r["status"],r["attempted"]),("RECONCILE_REQUIRED",False))

    def test_unattended_life_of_mandate_with_outage(self):
        """Daily fresh runners, no operator: renew, survive an outage, stop at the mandate."""
        self.configure(expiry=NOW+8*DAY)
        self.live=dict(self.public);self.initialize()
        transport=remote.publisher.transport;posts=[];pending={}
        def api(path,token,body=None,content_type=None):
            if path==transport.PROJECT:return dict(name="pepouze-filters",subdomain="pepouze-filters.pages.dev",production_branch="main")
            if path.endswith("/upload-token"):return {"jwt":"fixture-scoped-upload-token"}
            if path.endswith("/check-missing"):return []
            if path.endswith("/upsert-hashes"):return None
            # Deploy exactly what the durable private state recorded.
            with zipfile.ZipFile(io.BytesIO(base64.b64decode(json.loads(self.store.raw)["pages"]))) as z:
                self.live={n:z.read(n) for n in layout.LIMITS}
            posts.append(path);return {"id":"fixture-deployment"}
        seen=[]
        for day in range(40):
            now=NOW+day*DAY
            def fetcher(name,limit):
                if day in (1,2):raise OSError("host outage")
                return self.live.get(name)
            def run():
                return remote.cycle(self.store,self.record,self.inputs,self.key,lambda:"fixture-account-token",
                    clock_ms=lambda:now,fetcher=fetcher,consent=True,
                    transport_options=dict(call=api,key=lambda b:hashlib.sha256(b).hexdigest()[:32],sleep=lambda _:None))
            if day in (1,2):
                with self.assertRaises(OSError):run()
                continue
            status=run()["status"]
            if not seen or seen[-1]!=status:seen.append(status)
            if day%8==3:
                r=monitor.monitor(self.record,self.inputs,seed_expiry=NOW+8*DAY,clock_ms=lambda:now,fetcher=fetcher)
                self.assertTrue(monitor.healthy(r),r)
        self.assertEqual(seen,["NOT_DUE","PUBLIC_READBACK_VERIFIED","NOT_DUE","PUBLIC_READBACK_VERIFIED","MANDATE_EXHAUSTED"])
        self.assertEqual((len(posts),sorted(self.store.tags),self.calls),(2,[3,4],["advertising"]*2))
        self.assertEqual(layout.generation(self.live),4)


for name in state_fixture.RemoteTest.__dict__:
    if name.startswith("test_"):setattr(RotationTest,name,None)

if __name__=="__main__":unittest.main()
