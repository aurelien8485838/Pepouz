"""One altered detail at a time, everything else genuine and re-signed: each guard of the publication must refuse alone."""
import json
import os
import pathlib
import sqlite3
import sys
import unittest
import zipfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import ads_delegate_scope as scoped
import ads_delegated_monitor as monitor
import ads_mandate_succession as succession
import ads_pages_checkpoint as checkpoint
import ads_pages_layout as layout
import ads_pages_publish as publisher
import ads_pages_worker as worker
import renewal_authorization as renewal
import test_ads_pages_worker as fixture
import trust_policy as trust

NOW,DAY=fixture.NOW,fixture.DAY


def pin_of(value):return trust.digest(trust.canonical(value))


class Refusals(fixture.WorkerTest):
    def setUp(self):
        super().setUp()
        self.pin=worker.record_identity(self.record)
        self.db=sqlite3.connect(":memory:",isolation_level=None);self.addCleanup(self.db.close)

    def prepared(self):
        report=self.stage()
        with zipfile.ZipFile(self.pages) as z:self.target={n:z.read(n) for n in layout.LIMITS}
        return report

    def confirm(self,receipt,pin=None,now=NOW,target=None):
        target=self.target if target is None else target
        return worker.confirm(self.record,self.inputs,receipt,pin_of(receipt) if pin is None else pin,
                              clock_ms=lambda:now,fetcher=lambda n,l:target.get(n))

    def test_every_field_of_a_staged_receipt_is_checked(self):
        good=self.prepared();self.assertEqual(self.confirm(good)["status"],"TARGET_READBACK_VERIFIED")
        changes=[dict(schema="other"),dict(status="NOT_DUE"),dict(previous_checkpoint_sha256="1"*64),dict(scope_sha256="1"*64),
                 dict(publication_authorized=True),dict(publication_authorized=0),dict(operational_approval=True),
                 dict(renewal_receipt_sha256="x"),dict(previous_expires_ms=0),dict(previous_expires_ms=good["previous_expires_ms"]-1),
                 dict(previous_expires_ms=good["previous_expires_ms"]+1),dict(previous_expires_ms="1"),dict(sequence=2),dict(sequence=4),
                 dict(sequence=True),dict(extra=1)]
        for change in changes:
            with self.subTest(change=change),self.assertRaises(ValueError):self.confirm(dict(good,**change))
        for field in good:
            with self.subTest(missing=field),self.assertRaises((ValueError,KeyError)):self.confirm({k:v for k,v in good.items() if k!=field})
        for pin in ("0"*64,"x",pin_of(good).upper()):
            with self.subTest(pin=pin),self.assertRaises(ValueError):self.confirm(good,pin)
        with self.assertRaises(ValueError):self.confirm([good])
        old=self.record["snapshot_sha256"];new=good["target_files_sha256"]
        for change in ({layout.BODY:"1"*64},{layout.ATTR:"1"*64},{"_headers":"1"*64},{layout.MANIFEST:old[layout.MANIFEST]},
                       {layout.NOTICE:old[layout.NOTICE]},{"other.txt":"1"*64}):
            with self.subTest(target=change),self.assertRaises(ValueError):self.confirm(dict(good,target_files_sha256=dict(new,**change)))
        with self.assertRaises(ValueError):self.confirm(good,now=NOW+24*DAY)  # the successor itself has expired

    def test_an_altered_handoff_never_leaves(self):
        report=self.prepared();whole=self.pages.read_bytes();files=dict(self.target,**{worker.RECEIPT:trust.canonical(report)})
        def write(members,compression=zipfile.ZIP_STORED):
            self.pages.unlink()
            with zipfile.ZipFile(self.pages,"w",compression) as z:
                for name,data in members:z.writestr(name,data)
        self.assertEqual(publisher._archive(self.pages,report),self.target)
        items=list(files.items())
        cases={"compressed":(items,zipfile.ZIP_DEFLATED),"missing":(items[1:],0),"extra":(items+[("x",b"1")],0),
               "other receipt":([(n,trust.canonical(dict(report,sequence=9)) if n==worker.RECEIPT else d) for n,d in items],0),
               "other list":([(n,d+b"evil.test\n" if n==layout.BODY else d) for n,d in items],0),
               "empty member":([(n,b"" if n==layout.NOTICE else d) for n,d in items],0),
               "oversized":([(n,b"x"*(layout.LIMITS[n]+1) if n==layout.NOTICE else d) for n,d in items],0),
               "renamed":([("y" if n==layout.NOTICE else n,d) for n,d in items],0)}
        for name,(members,compression) in cases.items():
            with self.subTest(name=name):
                write(members,compression)
                with self.assertRaises(ValueError):publisher._archive(self.pages,report)
                with self.assertRaises(ValueError):self.stage()  # the restart does not adopt it either
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore");write(items+[items[0]])
        with self.assertRaises(ValueError):publisher._archive(self.pages,report)
        self.pages.write_bytes(b"")
        with self.assertRaises(ValueError):publisher._archive(self.pages,report)
        with self.assertRaises(ValueError):publisher._archive(self.dir,report)
        if os.name!="nt":
            real=self.dir/"real";real.write_bytes(whole);self.pages.unlink();self.pages.symlink_to(real)
            with self.assertRaises(ValueError):publisher._archive(self.pages,report)
            with self.assertRaises(ValueError):self.stage()
        self.assertEqual(self.calls,["advertising"])

    def test_stage_needs_distinct_places_and_a_quiet_journal(self):
        for pages in (self.private,self.dir/"pages.txt",self.dir/"absent"/"pages.zip"):
            with self.subTest(pages=pages.name),self.assertRaises(ValueError):
                worker.stage(self.record,self.inputs,self.fx.db,self.private if pages is self.private else self.dir/(pages.stem+"-p.zip"),pages,self.key,
                             clock_ms=lambda:NOW,fetcher=lambda n,l:self.public.get(n))
        self.fx.db.execute("BEGIN")
        with self.assertRaises(ValueError):self.stage()
        self.fx.db.rollback()

    def test_the_predecessor_may_not_expire_or_change_on_the_way(self):
        """The clock jumps, or the host moves, while the signature is being made."""
        jumped=[]
        def key(family,der):
            jumped.append(1);return self.key(family,der)
        expired=dict(clock_ms=lambda:NOW+DAY if jumped else NOW,fetcher=lambda n,l:self.public.get(n))
        with self.assertRaises(ValueError):worker.stage(self.record,self.inputs,self.fx.db,self.private,self.pages,key,**expired)
        self.assertFalse(self.pages.exists())
        moved=dict(clock_ms=lambda:NOW,fetcher=lambda n,l:b"moved" if jumped and n==layout.BODY else self.public.get(n))
        with self.assertRaises(ValueError):worker.stage(self.record,self.inputs,self.fx.db,self.private,self.pages,key,**moved)
        self.assertFalse(self.pages.exists())

    def provision(self):
        checkpoint.initialize(self.db,self.record,self.pin)
        receipt=checkpoint.stage(self.db,self.pin,self.inputs,self.fx.db,self.private,self.pages,self.key,
                                 clock_ms=lambda:NOW,fetcher=lambda n,l:self.public.get(n))
        with zipfile.ZipFile(self.pages) as z:self.target={n:z.read(n) for n in layout.LIMITS}
        return receipt,pin_of(receipt)

    def test_a_tampered_checkpoint_is_not_read(self):
        receipt,rp=self.provision()
        for change in (dict(status="NOT_DUE"),dict(previous_checkpoint_sha256="1"*64),dict(sequence=2),dict(sequence=None)):
            fake=dict(receipt,**change)
            self.db.execute("UPDATE ads_pages_checkpoint SET pending=?,pending_pin=?",(trust.canonical(fake),pin_of(fake)))
            with self.subTest(change=change),self.assertRaises(ValueError):checkpoint._read(self.db)
        self.db.execute("UPDATE ads_pages_checkpoint SET pending=?,pending_pin=?",(trust.canonical(receipt),"1"*64))
        with self.assertRaises(ValueError):checkpoint._read(self.db)
        self.db.execute("UPDATE ads_pages_checkpoint SET pending_pin=?",(rp,))
        self.assertEqual(checkpoint._read(self.db)[3],rp)
        self.db.execute("CREATE TABLE stranger (x)")
        with self.assertRaises(ValueError):checkpoint._read(self.db)
        self.db.execute("DROP TABLE stranger");self.db.execute("DELETE FROM ads_pages_checkpoint")
        with self.assertRaises(ValueError):checkpoint._read(self.db)
        # A table without its constraints, as a forged state could carry one.
        self.db.execute("DROP TABLE ads_pages_checkpoint")
        self.db.execute("CREATE TABLE ads_pages_checkpoint (id,record,record_pin,pending,pending_pin,attempted)")
        raw=trust.canonical(self.record)
        for row in ((1,raw,self.pin,None,None,1),(1,raw,self.pin,None,rp,0),(1,raw,self.pin,trust.canonical(receipt),rp,2),(2,raw,self.pin,None,None,0)):
            self.db.execute("DELETE FROM ads_pages_checkpoint");self.db.execute("INSERT INTO ads_pages_checkpoint VALUES (?,?,?,?,?,?)",row)
            with self.subTest(row=(row[0],row[4],row[5])),self.assertRaises(ValueError):checkpoint._read(self.db)
        self.db.execute("DELETE FROM ads_pages_checkpoint")
        for _ in range(2):self.db.execute("INSERT INTO ads_pages_checkpoint VALUES (?,?,?,?,?,?)",(1,raw,self.pin,None,None,0))
        with self.assertRaises(ValueError):checkpoint._read(self.db)

    def test_each_step_names_the_exact_state_it_expects(self):
        from unittest import mock
        with self.assertRaises(ValueError):checkpoint.stage(self.fx.db,self.pin,self.inputs,self.fx.db,self.private,self.pages,self.key,clock_ms=lambda:NOW)
        checkpoint.initialize(self.db,self.record,self.pin)
        for act in (lambda:checkpoint.reserve_attempt(self.db,self.pin,None,consent=True),lambda:checkpoint.confirm(self.db,self.pin,None,self.inputs)):
            with self.assertRaises(ValueError):act()
        self.db.close();self.db=sqlite3.connect(":memory:",isolation_level=None)
        receipt,rp=self.provision()
        live=dict(clock_ms=lambda:NOW,fetcher=lambda n,l:self.target.get(n))
        for pin,other in (("1"*64,rp),(self.pin,"1"*64)):
            with self.assertRaises(ValueError):checkpoint.reserve_attempt(self.db,pin,other,consent=True)
            with self.assertRaises(ValueError):checkpoint.confirm(self.db,pin,other,self.inputs,**live)
            with self.assertRaises(ValueError):publisher.publish(self.db,pin,other,self.inputs,self.pages,self.dir/"a",None,consent=True,**live)
        self.db.execute("BEGIN")
        with self.assertRaises(ValueError):checkpoint.reserve_attempt(self.db,self.pin,rp,consent=True)
        self.db.rollback()
        genuine=worker.confirm(self.record,self.inputs,receipt,rp,**live);other=dict(genuine["next_record"],accepted_sequence=9)
        for change in (dict(next_checkpoint_sha256="1"*64),dict(prior_checkpoint_sha256="1"*64),dict(next_record=other,next_checkpoint_sha256=worker.record_identity(other))):
            with self.subTest(change=list(change)),mock.patch.object(worker,"confirm",return_value=dict(genuine,**change)),self.assertRaises(ValueError):
                checkpoint.confirm(self.db,self.pin,rp,self.inputs,**live)
        self.assertEqual(checkpoint.inspect(self.db)["checkpoint_sha256"],self.pin)
        self.assertTrue(checkpoint.confirm(self.db,self.pin,rp,self.inputs,**live)["checkpoint_advanced"])

    def test_no_deployment_outside_its_window_or_after_an_unexplained_attempt(self):
        receipt,rp=self.provision();calls=[]
        def publish(now,**kw):
            return publisher.publish(self.db,self.pin,rp,self.inputs,self.pages,self.dir/"attempt",lambda:calls.append("token") or "t"*20,
                clock_ms=now,fetcher=lambda n,l:self.public.get(n),consent=True,call=lambda *a,**k:calls.append(a[0]),sleep=lambda _:None,**kw)
        # The host still shows the predecessor when it is read, but its life ends right before the request.
        seen=[];stop=0
        def closing():
            seen.append(1);return NOW+(DAY if stop and len(seen)>stop else 0)
        checkpoint.reserve_attempt(self.db,self.pin,rp,consent=True)
        with self.assertRaises(ValueError):publish(lambda:NOW)
        self.assertEqual(calls,[])
        # A retry must be claimed, and only inside the window.
        claims=[]
        for wrong in (True,"now",None):
            with self.assertRaises((ValueError,TypeError)):publish(lambda:wrong,claim_retry=lambda:claims.append(1))
        self.assertEqual((claims,calls),([],[]))
        for total in range(1,60):
            seen.clear();stop=total
            try:publish(closing,claim_retry=lambda:claims.append(len(seen)))
            except (ValueError,RuntimeError,TypeError):pass
            self.assertFalse([c for c in calls if str(c).endswith("/deployments")])

    def scope_report(self):
        return scoped.verify_public_scope(self.inputs["scope_signature"],self.inputs["scope_sha256"],
            **dict({k:self.inputs[k] for k in worker.SCOPE_FIELDS},now_ms=NOW))[1]

    def test_a_scope_covers_exactly_its_bounds(self):
        r=self.scope_report();end=r["expires_ms"]
        ok=dict(body_sha256=r["body_sha256"],sequence=r["maximum_sequence"],expires_ms=end,now_ms=end-30*DAY)
        self.assertTrue(scoped.require_scope(r,**ok))
        self.assertTrue(scoped.require_scope(r,**dict(ok,sequence=r["minimum_sequence"],now_ms=r["issued_ms"],expires_ms=r["issued_ms"]+30*DAY)))
        for change in (dict(expires_ms=end+1),dict(now_ms=end-30*DAY-1),dict(sequence=r["maximum_sequence"]+1),dict(now_ms=end),
                       dict(sequence=str(ok["sequence"])),dict(now_ms=r["issued_ms"]-1,expires_ms=r["issued_ms"]+DAY)):
            with self.subTest(change=change),self.assertRaises((ValueError,TypeError)):scoped.require_scope(r,**dict(ok,**change))
        for change in (dict(schema="pepouz.filterlab.ads-delegate-scope-draft.v1"),dict(root_signature_verified=1),dict(root_signature_verified=False)):
            with self.subTest(change=change),self.assertRaises(ValueError):scoped.require_scope(dict(r,**change),**ok)

    def test_the_mandate_wire_has_strict_bounds(self):
        sig=b"s"*256
        self.assertEqual(scoped.mandate_wire(b"m\n",sig),b"m\n"+sig.hex().encode()+b"\n")
        scoped.mandate_wire(b"m"*1023+b"\n",b"s"*512)
        for message,signature in ((b"m"*1024+b"\n",sig),(b"",sig),(b"m",sig),("m\n",sig),(b"m\n",b"s"*255),(b"m\n",b"s"*513),(b"m\n","s"*256)):
            with self.subTest(size=(len(message),len(signature))),self.assertRaises(ValueError):scoped.mandate_wire(message,signature)
        for signature in (b"s"*255,b"s"*513,"s"*256):
            with self.assertRaises(ValueError):
                scoped.verify_public_scope(signature,self.inputs["scope_sha256"],**dict({k:self.inputs[k] for k in worker.SCOPE_FIELDS},now_ms=NOW))

    def hosted(self,sequence,body=None,expiry=None):
        """Any generation the delegated key could really sign, honest or not."""
        body=self.fx.body if body is None else body;expiry=NOW+DAY if expiry is None else expiry
        message=(f"pepouze.advertising-feed.v1\nadaway\n{sequence}\n{expiry}\n{len(body)}\n{trust.digest(body)}\n").encode("ascii")
        return dict(self.public,**{layout.BODY:body,layout.MANIFEST:message+self.fx.sign(message,"advertising").hex().encode()+b"\n",
                                   layout.NOTICE:layout.exporter.transformation_notice("adaway",sequence,trust.digest(body))})

    def test_the_monitor_refuses_what_even_the_delegated_key_may_not_do(self):
        def authenticate(live):
            return monitor.authenticate(self.record,self.inputs,NOW+DAY,clock_ms=lambda:NOW,fetcher=lambda n,l:live.get(n))
        self.assertEqual(authenticate(self.public)[0],self.record)
        for live,reason in ((self.hosted(1),"below reviewed seed"),(self.hosted(2,expiry=NOW+2*DAY),"differs from independent record"),
                            (self.hosted(3,b"evil.test\n"),"hosted corpus differs"),(dict(self.public,**{layout.BODY:"text"}),"unavailable"),
                            (dict(self.public,**{layout.NOTICE:b""}),"unavailable"),
                            (dict(self.public,**{layout.NOTICE:b"x"*(layout.ALL_LIMITS[layout.NOTICE]+1)}),"unavailable")):
            with self.subTest(reason=reason),self.assertRaisesRegex(ValueError,reason):authenticate(live)
        with self.assertRaisesRegex(ValueError,"unexpected generation expiry"):authenticate(self.hosted(3,expiry=NOW+5*DAY))
        self.assertEqual(authenticate(self.hosted(3,expiry=NOW+24*DAY))[0]["accepted_sequence"],3)

    def test_the_reminder_starts_thirty_days_before_the_mandate_ends(self):
        end=self.scope_report()["expires_ms"];self.configure(expiry=end)
        for now,status in ((end-30*DAY,"RENEWAL_REQUIRED"),(end-30*DAY+1,"RENEWAL_REQUIRED")):
            r=monitor.monitor(self.record,self.inputs,clock_ms=lambda:now,seed_expiry=end,fetcher=lambda n,l:self.public.get(n))
            self.assertEqual((r["hosting_status"],r["mandate_status"]),("VERIFIED",status),r)
        early=end-30*DAY-1;expiry=early+20*DAY;self.configure(expiry=expiry)
        r=monitor.monitor(self.record,self.inputs,clock_ms=lambda:early,seed_expiry=expiry,fetcher=lambda n,l:self.public.get(n))
        self.assertEqual((r["hosting_status"],r["mandate_status"]),("VERIFIED","VALID"),r)
        self.assertEqual(monitor.monitor(self.record,self.inputs,clock_ms=lambda:expiry,seed_expiry=expiry,fetcher=lambda n,l:self.public.get(n))["hosting_status"],"UNVERIFIED")
        for clock in (None,True,"1"):
            with self.assertRaises(ValueError):monitor.monitor(self.record,self.inputs,clock_ms=lambda:clock,seed_expiry=expiry,fetcher=lambda n,l:None)

    def test_the_monitor_names_the_mandate_really_on_line(self):
        from unittest import mock
        class E:
            def __init__(s,n):s.seed={"policy_epoch":n,"snapshot_sha256":{layout.BODY:n,layout.ATTR:n}};s.inputs=None;s.expiry=0
        chain=[E(1),E(2),E(3)]
        def run(answers):
            asked=[]
            def one(seed,inputs,**kw):
                asked.append(seed["policy_epoch"]);status,failure=answers[seed["policy_epoch"]]
                return {"hosting_status":status,"failure_category":failure}
            with mock.patch.object(monitor,"monitor",side_effect=one):r=monitor.monitor_chain(chain)
            return asked,r["policy_epoch"],r["succession_pending"],r["hosting_status"]
        no=("UNVERIFIED","HOST_QUALIFICATION_REFUSED");yes=("VERIFIED",None);down=("UNVERIFIED","HOST_UNREACHABLE")
        self.assertEqual(run({3:yes,2:yes,1:yes}),([3],3,False,"VERIFIED"))
        self.assertEqual(run({3:no,2:yes,1:yes}),([3,2],2,True,"VERIFIED"))
        self.assertEqual(run({3:down,2:yes,1:yes}),([3],3,False,"UNVERIFIED"))
        self.assertEqual(run({3:no,2:no,1:no}),([3,2,1],1,True,"UNVERIFIED"))

    def test_a_new_mandate_stays_inside_its_limits(self):
        self.configure(expiry=NOW+20*DAY)
        old=succession.Epoch(self.record,self.inputs,self.public);calls=[]
        def create(now=NOW,**kw):
            return succession.create(old,self.fx.body,self.fx.notice,lambda b:calls.append(1) or self.fx.sign(b),lambda b:self.fx.sign(b,"advertising"),now,
                                     **dict(dict(rights_reviewed=True),**kw))
        issued=json.loads(self.inputs["policy_document"])["issued_ms"]
        for kw in (dict(now=issued-1),dict(now="1"),dict(now=None),dict(days=30),dict(days=91),dict(days=80.0),dict(days=True),dict(generations=1),
                   dict(generations=scoped.MAX_GENERATIONS+1),dict(generations=8.0),dict(rights_reviewed=1),
                   dict(new_key=self.inputs["family_keys"]["advertising"])):
            with self.subTest(kw={k:v for k,v in kw.items() if k!="new_key"}),self.assertRaises((ValueError,TypeError)):create(**kw)
        self.assertEqual(calls,[])  # refused before any signature

    def test_a_successor_must_continue_its_predecessor(self):
        self.configure(expiry=NOW+20*DAY)
        old=succession.Epoch(self.record,self.inputs,self.public)
        files=succession.create(old,self.fx.body,self.fx.notice,self.fx.sign,lambda b:self.fx.sign(b,"advertising"),NOW,rights_reviewed=True)
        base=self.dir/"next"
        for name,data in files.items():
            p=base/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
        new=succession.load_epoch(base);succession._successor(old,new)
        def altered(seed=None,inputs=None):
            e=object.__new__(succession.Epoch);e.seed=dict(new.seed,**(seed or {}));e.inputs=dict(new.inputs,**(inputs or {}));e.hosting=new.hosting;return e
        keys=new.inputs["family_keys"]
        for name,bad in (("root",altered(dict(root_sha256="1"*64))),("sequence too low",altered(dict(accepted_sequence=new.seed["accepted_sequence"]-1))),
                         ("sequence too high",altered(dict(accepted_sequence=new.seed["accepted_sequence"]+1))),
                         ("security key",altered(inputs=dict(family_keys=dict(keys,security=keys["advertising"])))),
                         ("silent new key",altered(inputs=dict(family_keys=dict(keys,advertising=keys["security"]))))):
            with self.subTest(name=name),self.assertRaises(ValueError):succession._successor(old,bad)
        if os.name!="nt":
            (base/"seed-hosting").rename(base/"kept");(base/"seed-hosting").symlink_to(base/"kept")
            with self.assertRaises(ValueError):succession.load_epoch(base)


# The inherited worker tests already run in their own file.
for _name in [n for n in dir(fixture.WorkerTest) if n.startswith("test_")]:setattr(Refusals,_name,None)

if __name__=="__main__":unittest.main()
