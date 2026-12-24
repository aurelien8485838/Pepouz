from contextlib import closing
import sys
import pathlib
import sqlite3
import subprocess
import tempfile
import unittest
from unittest import mock

sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import renewal_authorization as m
import renewal_cycle as cycle
import renewal_package as package
import zipfile
import trust_policy as trust
import recovery

NOW=1796659200000
DAY=m.DAY

class RenewalTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory();cls.addClassCleanup(tmp.cleanup)
        cls.root=pathlib.Path(tmp.name)
        cls.private={};cls.public={}
        for name in ("root","advertising","security"):
            key=cls.root/(name+".key");pub=cls.root/(name+".pub")
            subprocess.run(["openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",str(key)],check=True,capture_output=True,timeout=60)
            subprocess.run(["openssl","pkey","-in",str(key),"-pubout","-out",str(pub)],check=True,capture_output=True,timeout=15)
            cls.private[name]=key;cls.public[name]=pub.read_bytes()
        cls.psl=cls.root/"psl";cls.psl.write_text("// ===BEGIN ICANN DOMAINS===\ncom\norg\nnet\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.com\n// ===END PRIVATE DOMAINS===\n")
        cls.ph=trust.digest(cls.psl.read_bytes())
        cls.body=b"bad.test\n";cls.notice=b"Synthetic license fixture only\n"

    def setUp(self):
        self.db=sqlite3.connect(":memory:",isolation_level=None);self.addCleanup(self.db.close)
        self.policy={"schema":"pepouz.filterlab.trust.rehearsal.v1","epoch":1,"issued_ms":NOW-2*DAY,
                     "expires_ms":NOW+40*DAY,"previous_sha256":None,"families":{},"revoked":[]}
        for f in recovery.FAMILIES:
            pin=trust.digest(self.public[f])
            self.policy["families"][f]={"key_sha256":pin,"modulus_id":trust.identity(self.public[f],pin)[0],
                                        "floor":1,"source":"rehearsal-"+f}
        self.doc=trust.canonical(self.policy);self.sig=self.sign(self.doc)
        self.checkpoint=(1,trust.digest(self.doc));self.keys={f:self.public[f] for f in recovery.FAMILIES}
    def sign(self,doc,name="root"):
        return subprocess.run(["openssl","dgst","-sha256","-sign",str(self.private[name])],input=doc,check=True,capture_output=True,timeout=15).stdout
    def wire(self,f,seq,expiry):
        c=f"pepouze.{f}-feed.v1\nrehearsal-{f}\n{seq}\n{expiry}\n{len(self.body)}\n{trust.digest(self.body)}\n".encode()
        return c+self.sign(c,f).hex().encode()+b"\n"
    def args(self,f="advertising",seq=2,old_expiry=NOW+DAY,**approval_changes):
        a={"schema":"pepouz.filterlab.unchanged-renewal.authorization.v1","family":f,
           "policy_sha256":self.checkpoint[1],"source":"rehearsal-"+f,
           "key_sha256":trust.digest(self.public[f]),"body_sha256":trust.digest(self.body),
           "attribution_sha256":trust.digest(self.notice),"psl_sha256":self.ph,"issued_ms":NOW-DAY,
           "expires_ms":NOW+40*DAY,"minimum_sequence":3,"maximum_sequence":9,"rights_reviewed":True}
        a.update(approval_changes);doc=trust.canonical(a);pred=self.wire(f,seq,old_expiry)
        return dict(policy_document=self.doc,policy_signature=self.sig,root_key=self.public["root"],
                    root_pin=trust.digest(self.public["root"]),checkpoint=self.checkpoint,family_keys=self.keys,
                    authorization=doc,authorization_signature=self.sign(doc),authorization_pin=trust.digest(doc),
                    predecessor=pred,predecessor_pin=trust.digest(pred),accepted_sequence=seq,
                    body=self.body,attribution=self.notice,psl=self.psl,psl_hash=self.ph,now_ms=NOW)
    def test_signed_roundtrip_and_idempotent_reservation(self):
        args=self.args()
        p=m.reserve(self.db,**args)
        self.assertEqual(p["sequence"],3)
        self.assertEqual(m.reserve(self.db,**dict(args,now_ms=NOW+1000)),p)
        self.assertEqual(p["signature"],"forbidden");self.assertFalse(p["operational_approval"])
        wire,report=trust.sign_reviewed_family(self.doc,self.sig,self.public["root"],args["root_pin"],
            self.checkpoint,self.keys,NOW,family="advertising",body=self.body,
            reviewed_body_sha256=p["body_sha256"],sequence=p["sequence"],expires_ms=p["expires_ms"],
            external_floor=2,private_key=self.private["advertising"],psl=self.psl,psl_hash=self.ph)
        self.assertEqual(report["verified"]["sequence"],3)
        receipt=m.review_signed(self.db,p,wire,**args)
        self.assertEqual(receipt["verified"]["sequence"],3)
        self.assertFalse(receipt["publication_authorized"])
        self.assertEqual(receipt["hosting_files_sha256"]["signed-advertising-manifest.txt"],trust.digest(wire))
        files={"_headers":b"/*\n  Cache-Control: no-store\n  X-Content-Type-Options: nosniff\n",
               "signed-advertising-manifest.txt":args["predecessor"],"signed-advertising-domains.txt":self.body,
               "signed-advertising-ATTRIBUTION.txt":self.notice,
               "signed-security-manifest.txt":self.wire("security",2,NOW+DAY),
               "signed-security-domains.txt":self.body,"signed-security-ATTRIBUTION.txt":self.notice}
        pins={n:trust.digest(b) for n,b in files.items()}
        updated,stage=m.stage_snapshot(self.db,p,wire,files,pins,**args)
        self.assertEqual(set(updated),set(files))
        self.assertEqual([n for n in updated if updated[n]!=files[n]],["signed-advertising-manifest.txt"])
        self.assertTrue(stage["peer_preserved"]);self.assertFalse(stage["publication_authorized"])
        self.assertFalse(stage["peer_freshness_verified"])
        for bad in (dict(files,**{"signed-security-domains.txt":b"tampered"}),dict(files,**{"private.key":b"no"}),
                    {k:v for k,v in files.items() if k!="signed-security-manifest.txt"}):
            with self.assertRaises(ValueError):m.stage_snapshot(self.db,p,wire,bad,pins,**args)
        ads_only={k:v for k,v in files.items() if not k.startswith("signed-security-")}
        out,ads_stage=m.stage_snapshot(self.db,p,wire,ads_only,{n:trust.digest(b) for n,b in ads_only.items()},**args)
        self.assertEqual(set(out),set(ads_only))
        self.assertFalse(ads_stage["peer_present"]);self.assertIsNone(ads_stage["peer_preserved"])

        with self.assertRaises((ValueError,subprocess.SubprocessError)):
            m.review_signed(self.db,p,wire[:-2]+(b"0" if wire[-2:-1]!=b"0" else b"1")+b"\n",**args)
        with self.assertRaises(ValueError):m.review_signed(self.db,dict(p,sequence=4),wire,**args)
        # Deliver only after the receipt, into a disposable local retention database.
        retained=recovery.connect(":memory:");self.addCleanup(retained.close)
        reviewed=dict.fromkeys(recovery.FAMILIES,trust.digest(self.body))
        for pair in ((args["predecessor"],self.body),(wire,self.body)):
            trust.apply("retain",retained,"advertising",self.doc,self.sig,self.public["root"],
                args["root_pin"],self.checkpoint,self.keys,reviewed,self.psl,self.ph,NOW,pair)
        self.assertEqual(trust.apply("recover",retained,"advertising",self.doc,self.sig,self.public["root"],
            args["root_pin"],self.checkpoint,self.keys,reviewed,self.psl,self.ph,NOW)["families"]["advertising"]["sequence"],3)
        self.assertEqual(trust.digest(b"\n".join(wire.split(b"\n")[:6])+b"\n"),p["canonical_sha256"])
        new=self.args(seq=3,old_expiry=p["expires_ms"])
        new.update(predecessor=wire,predecessor_pin=trust.digest(wire),now_ms=NOW+18*DAY)
        self.assertEqual(m.reserve(self.db,**new)["sequence"],4)
        with self.assertRaisesRegex(ValueError,"rollback"):m.reserve(self.db,**args)
    def test_conflict_after_process_restart(self):
        path=self.root/"journal.sqlite"
        args=self.args()
        with closing(sqlite3.connect(path,isolation_level=None)) as db:
            first=m.reserve(db,**args)
        with closing(sqlite3.connect(path,isolation_level=None)) as db:
            self.assertEqual(m.reserve(db,**args),first)
            with self.assertRaisesRegex(ValueError,"conflicting"):m.reserve(db,**self.args(expires_ms=NOW+6*DAY))
            self.assertEqual(m.reserve(db,**args),first)
    def test_security_unchanged_renewal_refused_without_affecting_ads(self):
        a=self.args("advertising");sec=self.args("security",old_expiry=NOW+DAY-1)
        self.assertEqual(m.reserve(self.db,**a)["sequence"],3)
        with self.assertRaisesRegex(ValueError,"freshly qualified candidate"):
            m.reserve(self.db,**sec)
        self.assertEqual(self.db.execute("SELECT family,sequence FROM unchanged_renewal").fetchall(),[("advertising",3)])

    def test_reject_modified_inputs_signature_and_predecessor(self):
        a=self.args()
        for change in (dict(authorization_signature=b"x"*256),dict(authorization_pin="0"*64),
            dict(body=b"changed.test\n"),dict(attribution=b"changed"),dict(psl_hash="0"*64),
            dict(predecessor_pin="0"*64),dict(accepted_sequence=1),dict(accepted_sequence=3),
            dict(now_ms=NOW+DAY)):
            with self.subTest(change=list(change)),self.assertRaises((ValueError,subprocess.SubprocessError)):
                m.reserve(self.db,**dict(a,**change))
        self.assertEqual(m.reserve(self.db,**a)["sequence"],3)
    def test_expired_or_exhausted_authorization_and_wrong_family(self):
        for changes in (dict(expires_ms=NOW),dict(minimum_sequence=4),dict(maximum_sequence=2),
                        dict(source="different"),dict(key_sha256=trust.digest(self.public["security"])),
                        dict(policy_sha256="0"*64),dict(issued_ms=NOW+1),dict(minimum_sequence=True),dict(rights_reviewed=False)):
            with self.subTest(changes=changes),self.assertRaises(ValueError):m.reserve(self.db,**self.args(**changes))
        with self.assertRaisesRegex(ValueError,"not due"):
            m.reserve(self.db,**self.args(old_expiry=NOW+8*DAY))
        with self.assertRaises((ValueError,subprocess.SubprocessError)):
            m.reserve(self.db,**self.args(old_expiry=NOW))
    def hosted_fixture(self):
        a=self.args("advertising");sec=self.args("security",old_expiry=NOW+DAY-1)
        files={"_headers":cycle.HEADERS}
        for f,args in (("advertising",a),("security",sec)):
            prefix="signed-"+f
            files[prefix+"-manifest.txt"]=args["predecessor"]
            files[prefix+"-domains.txt"]=self.body
            files[prefix+"-ATTRIBUTION.txt"]=self.notice
        pins={n:trust.digest(b) for n,b in files.items()}
        host=cycle.connect(":memory:");self.addCleanup(host.close)
        cycle.initialize(host,files,pins)
        return host,files,pins,a,sec

    def sign_plan(self,plan):
        return self.wire(plan["family"],plan["sequence"],plan["expires_ms"])

    def test_atomic_cycle_retries_and_independent_families(self):
        host,files,pins,a,sec=self.hosted_fixture()
        def interrupted(plan):raise OSError("signer offline")
        with self.assertRaises(OSError):cycle.tick(host,self.db,pins,interrupted,**a)
        self.assertEqual(cycle.observe(host,pins),files)
        with self.assertRaises(ValueError):cycle.tick(host,self.db,pins,lambda p:b"corrupt",**a)
        self.assertEqual(cycle.observe(host,pins),files)
        result=cycle.tick(host,self.db,pins,self.sign_plan,**a)
        after=cycle.observe(host,result["files_sha256"])
        self.assertEqual([n for n in after if after[n]!=files[n]],["signed-advertising-manifest.txt"])
        self.assertTrue(result["local_atomic_activation"]);self.assertFalse(result["publication_authorized"])
        with self.assertRaises(ValueError):cycle.tick(host,self.db,pins,lambda p:self.fail("stale signer reached"),**sec)
        with self.assertRaisesRegex(ValueError,"predecessor differs"):
            cycle.tick(host,self.db,result["files_sha256"],lambda p:self.fail("stale predecessor reached signer"),**a)

        with self.assertRaisesRegex(ValueError,"freshly qualified candidate"):
            cycle.tick(host,self.db,result["files_sha256"],lambda p:self.fail("Security signer reached"),**sec)
        self.assertEqual(cycle.observe(host,result["files_sha256"]),after)

    def test_recover_lost_activation_acknowledgement(self):
        _,files,pins,a,sec=self.hosted_fixture()
        with tempfile.TemporaryDirectory() as work:
            host_path=pathlib.Path(work)/"host.sqlite"
            journal_path=pathlib.Path(work)/"journal.sqlite"
            with closing(cycle.connect(host_path)) as host, closing(sqlite3.connect(journal_path,isolation_level=None)) as journal:
                cycle.initialize(host,files,pins)
                plan=m.reserve(journal,**a)
                with self.assertRaisesRegex(ValueError,"no activated successor"):
                    cycle.recover_activated(host,journal,pins,plan,**a)
                result=cycle.tick(host,journal,pins,self.sign_plan,**a)
            # Process dies after CAS but before saving the receipt externally.
            with closing(cycle.connect(host_path)) as host, closing(sqlite3.connect(journal_path,isolation_level=None)) as journal:
                self.assertEqual(cycle.recover_activated(host,journal,pins,plan,**a),result)
                self.assertEqual(cycle.recover_activated(host,journal,pins,plan,**a),result)
                with self.assertRaises(ValueError):
                    cycle.recover_activated(host,journal,dict(pins,_headers="0"*64),plan,**a)
                with self.assertRaises(ValueError):
                    cycle.recover_activated(host,journal,pins,dict(plan,sequence=4),**a)
                with self.assertRaises((ValueError,subprocess.SubprocessError)):
                    cycle.recover_activated(host,journal,pins,plan,**dict(a,now_ms=NOW+DAY))
                # Independently signed fixture simulates a peer candidate activation.
                after=cycle.observe(host,result["files_sha256"])
                other=dict(after,**{"signed-security-manifest.txt":self.wire("security",3,NOW+3600000)})
                other_pins=cycle._inventory(other)
                cycle._activate(host,result["files_sha256"],other,other_pins,lambda:None)
                with self.assertRaisesRegex(ValueError,"reconstructed predecessor"):
                    cycle.recover_activated(host,journal,pins,plan,**a)
                self.assertEqual(cycle.observe(host,other_pins)["signed-advertising-manifest.txt"],
                                 self.sign_plan(plan))
                self.assertFalse(host.in_transaction)

    def test_atomic_cycle_concurrent_peer_update(self):
        host,files,pins,a,sec=self.hosted_fixture()
        expected=dict(files,**{"signed-security-manifest.txt":self.wire("security",3,NOW+3600000)})
        new_pins=cycle._inventory(expected)
        def racing(plan):
            # Simulate the independent peer candidate CAS between reservation and commit.
            cycle._activate(host,pins,expected,new_pins,lambda:None)
            return self.sign_plan(plan)
        with self.assertRaisesRegex(ValueError,"stale snapshot"):
            cycle.tick(host,self.db,pins,racing,**a)
        self.assertEqual(cycle.observe(host,new_pins),expected)
        result=cycle.tick(host,self.db,new_pins,self.sign_plan,**a)
        final=cycle.observe(host,result["files_sha256"])
        self.assertEqual([n for n in final if final[n]!=expected[n]],["signed-advertising-manifest.txt"])

    def test_atomic_cycle_corruption_and_reinitialization_refused(self):
        host,files,pins,a,_=self.hosted_fixture()
        with self.assertRaises(ValueError):cycle.initialize(host,files,pins)
        host.execute("UPDATE rehearsal_static_files SET content=? WHERE name='signed-advertising-domains.txt'",(b"tamper",))
        with self.assertRaises(ValueError):cycle.tick(host,self.db,pins,lambda p:self.fail("corrupt signer reached"),**a)
        self.assertFalse(host.in_transaction)

    def test_delegated_ads_signer_security_refused_before_key(self):
        host,files,pins,a,sec=self.hosted_fixture()
        requests=[]
        def key_supplier(family,der):
            requests.append((family,der))
            self.assertEqual(der,trust.identity(self.public[family],trust.digest(self.public[family]))[1])
            return self.private[family]
        one=cycle.tick_delegated(host,self.db,pins,key_supplier,clock_ms=lambda:NOW,**a)
        with self.assertRaisesRegex(ValueError,"freshly qualified candidate"):
            cycle.tick_delegated(host,self.db,one["files_sha256"],key_supplier,clock_ms=lambda:NOW,**sec)
        self.assertEqual([x[0] for x in requests],["advertising"])
        image=cycle.observe(host,one["files_sha256"])
        self.assertNotEqual(image["signed-advertising-manifest.txt"],files["signed-advertising-manifest.txt"])
        self.assertEqual(image["signed-security-manifest.txt"],files["signed-security-manifest.txt"])
        self.assertFalse(one["publication_authorized"])

    def test_delegated_signer_rejects_root_and_peer_before_signing(self):
        host,files,pins,a,_=self.hosted_fixture()
        for wrong in ("root","security"):
            with mock.patch.object(trust,"sign_reviewed_family",side_effect=AssertionError("wrong key signed")):
                with self.assertRaisesRegex(ValueError,"key identity mismatch"):
                    cycle.tick_delegated(host,self.db,pins,lambda f,d:self.private[wrong],clock_ms=lambda:NOW,**a)
            self.assertEqual(cycle.observe(host,pins),files)
        result=cycle.tick_delegated(host,self.db,pins,lambda f,d:self.private[f],clock_ms=lambda:NOW,**a)
        self.assertEqual(result["sequence"],3)

    def test_delegated_signer_no_key_access_for_unapproved_request(self):
        host,files,pins,a,_=self.hosted_fixture()
        no_key=lambda f,d:self.fail("invalid request reached key supplier")
        for changed in (dict(a,body=b"changed.test\\n"),dict(a,authorization_pin="0"*64),
                        dict(a,now_ms=NOW+DAY)):
            with self.assertRaises((ValueError,subprocess.SubprocessError)):
                cycle.tick_delegated(host,self.db,pins,no_key,clock_ms=lambda:changed["now_ms"],**changed)
        plan=m.reserve(self.db,**a)
        with self.assertRaisesRegex(ValueError,"missing immutable"):
            m.sign_reserved(self.db,dict(plan,sequence=4),no_key,clock_ms=lambda:NOW,**a)
        self.assertEqual(cycle.observe(host,pins),files)

    @unittest.skipIf(sys.platform=="win32","POSIX mode check; Windows ACL is an operator boundary")
    def test_delegated_signer_refuses_world_readable_key(self):
        host,files,pins,a,_=self.hosted_fixture()
        with tempfile.TemporaryDirectory() as work:
            key=pathlib.Path(work)/"test.key"
            key.write_bytes(self.private["advertising"].read_bytes())
            key.chmod(0o644)
            with mock.patch.object(trust,"sign_reviewed_family",side_effect=AssertionError("unprotected key used")):
                with self.assertRaisesRegex(ValueError,"protected regular file"):
                    cycle.tick_delegated(host,self.db,pins,lambda f,d:key,clock_ms=lambda:NOW,**a)
        self.assertEqual(cycle.observe(host,pins),files)

    def test_delegated_signer_expiry_while_obtaining_key(self):
        host,files,pins,a,_=self.hosted_fixture()
        clock=[NOW]
        def supplier(family,der):
            clock[0]=NOW+DAY
            return self.private[family]
        with mock.patch.object(trust,"sign_reviewed_family",side_effect=AssertionError("expired key used")):
            with self.assertRaises((ValueError,subprocess.SubprocessError)):
                cycle.tick_delegated(host,self.db,pins,supplier,clock_ms=lambda:clock[0],**a)
        self.assertEqual(cycle.observe(host,pins),files)

    def test_signing_delay_cannot_activate_expired_predecessor(self):
        host,files,pins,a,_=self.hosted_fixture()
        clock=[NOW]
        def late(plan):
            clock[0]=NOW+DAY
            return self.sign_plan(plan)
        with self.assertRaisesRegex(ValueError,"expired during cycle"):
            cycle.tick(host,self.db,pins,late,clock_ms=lambda:clock[0],**a)
        self.assertEqual(cycle.observe(host,pins),files)
        self.assertFalse(host.in_transaction)
        # At the same expired time, retry is refused before signing; the
        # immutable reservation remains available for reconciliation.
        with self.assertRaises((ValueError,subprocess.SubprocessError)):
            cycle.tick(host,self.db,pins,lambda p:self.fail("expired retry reached signer"),
                       clock_ms=lambda:clock[0],**a)
        self.assertEqual(self.db.execute("SELECT sequence FROM unchanged_renewal").fetchone()[0],3)

    def test_expiry_during_transaction_rolls_back_full_image(self):
        host,files,pins,a,_=self.hosted_fixture()
        # Checks: reservation, before signer, after signer, before SQLite commit.
        readings=iter([NOW,NOW,NOW,NOW+DAY])
        with self.assertRaisesRegex(ValueError,"expired during cycle"):
            cycle.tick(host,self.db,pins,self.sign_plan,clock_ms=lambda:next(readings),**a)
        self.assertEqual(cycle.observe(host,pins),files)
        self.assertFalse(host.in_transaction)

    def test_backwards_clock_refused_without_signing(self):
        host,files,pins,a,_=self.hosted_fixture()
        with self.assertRaisesRegex(ValueError,"clock moved backwards"):
            cycle.tick(host,self.db,pins,lambda p:self.fail("signer must not be called"),
                       clock_ms=lambda:NOW-1,**a)
        self.assertEqual(cycle.observe(host,pins),files)

    def test_atomic_cycle_mid_write_failure_rolls_back(self):
        host,files,pins,a,_=self.hosted_fixture()
        host.execute("CREATE TRIGGER fail_write BEFORE INSERT ON rehearsal_static_files WHEN new.name='signed-security-domains.txt' BEGIN SELECT RAISE(ABORT,'fixture fault'); END")
        with self.assertRaises(sqlite3.IntegrityError):cycle.tick(host,self.db,pins,self.sign_plan,**a)
        self.assertEqual(cycle.observe(host,pins),files)
        host.execute("DROP TRIGGER fail_write")
        updated=cycle.tick(host,self.db,pins,self.sign_plan,**a)
        self.assertEqual(updated["sequence"],3)
        self.assertNotEqual(cycle.observe(host,updated["files_sha256"]),files)

    def test_atomic_cycle_refuses_unrelated_or_same_db(self):
        host,files,pins,a,_=self.hosted_fixture()
        with self.assertRaises(ValueError):cycle.tick(host,host,pins,lambda p:self.fail("same database"),**a)
        path=self.root/"unrelated.sqlite"
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE unrelated (value TEXT)")
            db.commit()
        with self.assertRaises(ValueError):cycle.connect(path)
        with closing(sqlite3.connect(path)) as db:
            self.assertEqual(db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall(),[("unrelated",)])

    def test_private_ads_package_restart_and_security_guard(self):
        _,files,pins,a,sec=self.hosted_fixture()
        with tempfile.TemporaryDirectory() as work:
            folder=pathlib.Path(work)
            journal_path=folder/"journal.sqlite"
            output=folder/"ads.zip"
            with closing(sqlite3.connect(journal_path,isolation_level=None)) as db:
                report=package.stage(db,output,files,pins,lambda f,d:self.private[f],
                                     clock_ms=lambda:NOW,**a)
            self.assertFalse(report["publication_authorized"])
            new=package._read_archive(output,files)
            self.assertEqual(set(new),set(files)|{package.RECEIPT})
            new.pop(package.RECEIPT)
            self.assertEqual([n for n in files if files[n]!=new[n]],["signed-advertising-manifest.txt"])
            with closing(sqlite3.connect(journal_path,isolation_level=None)) as db:
                no_key=lambda f,d:self.fail("reopened package must not request key")
                self.assertEqual(package.stage(db,output,files,pins,no_key,
                                               clock_ms=lambda:NOW,**a),report)
                with self.assertRaisesRegex(ValueError,"freshly qualified candidate"):
                    package.stage(db,folder/"security.zip",new,report["stage"]["files_sha256"],
                                  no_key,clock_ms=lambda:NOW,**sec)
                self.assertFalse((folder/"security.zip").exists())
            self.assertFalse(list(folder.glob(".renewal-*")))

    def test_private_package_rejects_bad_snapshot_and_archive_without_key(self):
        _,files,pins,a,_=self.hosted_fixture()
        with tempfile.TemporaryDirectory() as work:
            output=pathlib.Path(work)/"ads.zip"
            no_key=lambda f,d:self.fail("unvalidated snapshot reached key")
            with self.assertRaises(ValueError):
                package.stage(self.db,output,files,dict(pins,_headers="0"*64),no_key,
                              clock_ms=lambda:NOW,**a)
            self.assertFalse(output.exists())
            package.stage(self.db,output,files,pins,lambda f,d:self.private[f],
                          clock_ms=lambda:NOW,**a)
            # Archive entry injection and damaged receipt are both rejected.
            with zipfile.ZipFile(output,"a") as z:
                z.writestr("private.key",b"fixture")
            damaged=output.read_bytes()
            with self.assertRaises(ValueError):
                package.stage(self.db,output,files,pins,no_key,clock_ms=lambda:NOW,**a)
            self.assertEqual(output.read_bytes(),damaged)
            with self.assertRaises(ValueError):
                package.stage(self.db,output,files,pins,no_key,clock_ms=lambda:NOW+DAY,**a)

    def test_private_package_atomic_failure_and_retry(self):
        _,files,pins,a,_=self.hosted_fixture()
        with tempfile.TemporaryDirectory() as work:
            output=pathlib.Path(work)/"ads.zip"
            with mock.patch.object(package.os,"link",side_effect=OSError("disk fault")):
                with self.assertRaises(OSError):
                    package.stage(self.db,output,files,pins,lambda f,d:self.private[f],
                                  clock_ms=lambda:NOW,**a)
            self.assertFalse(output.exists())
            self.assertEqual(list(pathlib.Path(work).glob(".renewal-*")),[])
            self.assertEqual(package.stage(self.db,output,files,pins,lambda f,d:self.private[f],
                                           clock_ms=lambda:NOW,**a)["plan"]["sequence"],3)

    def test_private_package_operator_entrypoint(self):
        _,files,pins,a,_=self.hosted_fixture()
        import contextlib,io
        with tempfile.TemporaryDirectory() as work:
            folder=pathlib.Path(work)
            review=folder/"review";review.mkdir()
            snapshot=folder/"snapshot";snapshot.mkdir()
            for name,data in files.items():(snapshot/name).write_bytes(data)
            for name,data in (("policy.json",a["policy_document"]),("policy.sig",a["policy_signature"]),
                              ("root-public.pem",a["root_key"]),("authorization.json",a["authorization"]),
                              ("authorization.sig",a["authorization_signature"]),
                              ("public_suffix_list.dat",self.psl.read_bytes())):
                (review/name).write_bytes(data)
            for family,key in a["family_keys"].items():(review/(family+"-public.pem")).write_bytes(key)
            independent=trust.canonical({"schema":"pepouz.filterlab.renewal-input.v1","family":"advertising",
                "accepted_sequence":a["accepted_sequence"],"root_sha256":a["root_pin"],
                "policy_epoch":a["checkpoint"][0],"policy_sha256":a["checkpoint"][1],
                "authorization_sha256":a["authorization_pin"],"psl_sha256":a["psl_hash"],
                "snapshot_sha256":pins})
            record=folder/"pins.json";record.write_bytes(independent)
            output=folder/"private.zip";journal=folder/"private.sqlite"
            argv=["--review-dir",str(review),"--snapshot-dir",str(snapshot),"--pins",str(record),
                  "--journal",str(journal),"--output",str(output),"--delegated-key",str(self.private["advertising"]),
                  "--family","advertising","--authorize-local-delegated-signature","--pins-sha256"]
            with mock.patch("time.time_ns",return_value=NOW*1000000),contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(package.main(argv+["0"*64]),1)
                self.assertFalse(journal.exists())
                self.assertEqual(package.main(argv+[trust.digest(independent)]),0)
                self.assertTrue(output.exists())
                # Retry works even if the private key is no longer available.
                argv[argv.index("--delegated-key")+1]=str(folder/"missing")
                self.assertEqual(package.main(argv+[trust.digest(independent)]),0)

    def test_private_package_never_writes_private_memory_database(self):
        _,files,pins,a,_=self.hosted_fixture()
        self.db.execute("CREATE TABLE unrelated_memory (id INTEGER)")
        with tempfile.TemporaryDirectory() as work:
            with self.assertRaisesRegex(ValueError,"dedicated private renewal journal"):
                package.stage(self.db,pathlib.Path(work)/"ads.zip",files,pins,
                              lambda f,d:self.fail("unrelated journal reached key"),clock_ms=lambda:NOW,**a)
        self.assertEqual(self.db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall(),
                         [("unrelated_memory",)])

    def test_security_operator_cli_refuses_before_reading_input(self):
        with mock.patch.object(package.Path,"open",side_effect=AssertionError("unexpected file access")):
            with self.assertRaisesRegex(ValueError,"freshly qualified candidate"):
                package.load_request("missing","missing","missing","0"*64,"security")

    def test_legacy_security_reservation_cannot_be_signed_or_reviewed(self):
        import sequence_journal as journal
        args=self.args("security",old_expiry=NOW+DAY-1)
        plan=legacy_security_reservation(self.db,args)
        with self.assertRaisesRegex(ValueError,"freshly qualified candidate"):
            m.sign_reserved(self.db,plan,lambda *_:self.fail("legacy key accessed"),clock_ms=lambda:NOW,**args)
        with self.assertRaisesRegex(ValueError,"freshly qualified candidate"):
            m.review_signed(self.db,plan,self.sign_plan(plan),**args)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.assertEqual(journal.switch_route(self.db,"security","candidate",2,NOW),3)
            self.assertIsNone(self.db.execute("SELECT 1 FROM unchanged_renewal WHERE family='security'").fetchone())
        finally:self.db.rollback()


def legacy_security_reservation(db,args):
    """Model the pre-upgrade journal without enabling its retired signing route."""
    import sequence_journal as journal
    sequence=args["accepted_sequence"]+1
    expiry=NOW+7*DAY-1
    canonical=f"pepouze.security-feed.v1\nrehearsal-security\n{sequence}\n{expiry}\n{len(args['body'])}\n{trust.digest(args['body'])}\n".encode()
    plan={"schema":"pepouz.filterlab.unchanged-renewal.plan.v1","family":"security",
          "source":"rehearsal-security","sequence":sequence,"expires_ms":expiry,
          "predecessor_sequence":args["accepted_sequence"],"predecessor_sha256":args["predecessor_pin"],
          "policy_sha256":args["checkpoint"][1],"authorization_sha256":args["authorization_pin"],
          "body_sha256":trust.digest(args["body"]),"attribution_sha256":trust.digest(args["attribution"]),
          "psl_sha256":args["psl_hash"],"canonical_sha256":trust.digest(canonical),
          "signature":"forbidden","publication":"forbidden","operational_approval":False}
    db.execute("BEGIN IMMEDIATE")
    journal.prepare(db);journal.advance(db,"security",sequence)
    db.execute("INSERT INTO unchanged_renewal VALUES (?,?,?)",("security",sequence,trust.canonical(plan)))
    db.commit()
    return plan
