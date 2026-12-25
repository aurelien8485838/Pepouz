"""The policy, the authorization and the reservation, genuinely signed again after each single alteration."""
import json
import os
import pathlib
import sys
import unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import renewal_authorization as m
import sequence_journal as journal
import test_renewal_authorization as fixture
import trust_policy as trust

NOW,DAY=fixture.NOW,fixture.DAY
MISSING=object()


class TrustRefusals(fixture.RenewalTest):
    def policy_check(self,now=NOW,checkpoint=None,keys=None,signature=None,document=None,**changes):
        p=dict(self.policy)
        for k,v in changes.items():
            if v is MISSING:p.pop(k)
            else:p[k]=v
        doc=trust.canonical(p) if document is None else document
        root=self.public["root"]
        return trust.verify(doc,self.sign(doc) if signature is None else signature,root,trust.digest(root),
                            (p.get("epoch",1),trust.digest(doc)) if checkpoint is None else checkpoint,self.keys if keys is None else keys,now)

    def test_numbers_and_fingerprints_have_one_form(self):
        for x in ("a"*63,"a"*65,"A"*64,"g"*64,b"a"*64,None,["a"]*64):self.assertFalse(trust.hexhash(x),x)
        self.assertTrue(trust.hexhash("0123456789abcdef"*4))
        for x in (-1,True,1.0,"1",None,trust.MAX+1):self.assertFalse(trust.number(x),x)
        self.assertTrue(trust.number(0) and trust.number(trust.MAX) and trust.number(1,1));self.assertFalse(trust.number(0,1))
        key=self.public["root"];pin=trust.digest(key)
        for k,p in ((key.decode(),pin),(b"",trust.digest(b"")),(key,"1"*64),(key,pin.upper()),(key+b"\n"*16384,trust.digest(key+b"\n"*16384))):
            with self.assertRaises(ValueError):trust.identity(k,p)

    def test_every_field_of_the_policy(self):
        self.assertEqual(self.policy_check(),self.policy)
        root_id=trust.identity(self.public["root"],trust.digest(self.public["root"]))[0]
        families=self.policy["families"];ads,sec=families["advertising"],families["security"]
        def ads_with(**kw):return dict(families=dict(families,advertising=dict(ads,**kw)))
        hashes=["1"*64,"2"*64];self.policy_check(revoked=hashes)
        self.policy_check(epoch=2,previous_sha256="1"*64)
        cases=[dict(schema="other"),dict(epoch=0),dict(epoch=True),dict(epoch=2),dict(previous_sha256="1"*64),dict(epoch=2,previous_sha256="x"),
               dict(issued_ms=NOW+1),dict(expires_ms=NOW),dict(issued_ms=None),dict(expires_ms=str(NOW+DAY)),dict(extra=1),dict(revoked=MISSING),
               dict(revoked={}),dict(revoked=hashes[::-1]),dict(revoked=["1"*64]*2),dict(revoked=["x"]),dict(revoked=[root_id]),dict(revoked=[ads["modulus_id"]]),
               dict(families={"advertising":ads}),dict(families=[]),dict(families=dict(families,other=ads)),ads_with(floor=-1),ads_with(floor="1"),ads_with(source=""),
               ads_with(source=1),ads_with(source="é"),ads_with(source="a\nb"),ads_with(source="a"*129),ads_with(extra=1),ads_with(modulus_id=sec["modulus_id"]),
               ads_with(key_sha256=sec["key_sha256"])]
        for case in cases:
            with self.subTest(case=str(case)[:90]),self.assertRaises(ValueError):self.policy_check(**case)
        self.policy_check(issued_ms=NOW,expires_ms=NOW+1);self.policy_check(**ads_with(source="a"*128))
        for now in (True,None,"1"):
            with self.assertRaises((ValueError,TypeError)):self.policy_check(now=now)
        for checkpoint in ([1,self.checkpoint[1]],(1,),(2,self.checkpoint[1]),(1,"1"*64),(True,self.checkpoint[1]),(1,self.checkpoint[1],1)):
            with self.subTest(checkpoint=str(checkpoint)[:20]),self.assertRaises(ValueError):self.policy_check(checkpoint=checkpoint)
        with self.assertRaises(ValueError):self.policy_check(document=json.dumps(self.policy).encode())  # not canonical
        with self.assertRaises(ValueError):self.policy_check(signature=self.sign(self.doc,"advertising"))
        for signature in (b"",self.sig.hex(),b"s"*2049):
            with self.assertRaises(ValueError):self.policy_check(signature=signature)
        with self.assertRaises(ValueError):self.policy_check(keys={"advertising":self.public["advertising"]})
        # One key may not hold two roles, whatever the paper says.
        same=dict(families=dict(families,security=dict(ads)))
        with self.assertRaises(ValueError):self.policy_check(keys={f:self.public["advertising"] for f in families},**same)
        rooted=dict(families=dict(families,advertising=dict(ads,key_sha256=trust.digest(self.public["root"]),modulus_id=root_id)))
        with self.assertRaises(ValueError):self.policy_check(keys=dict(self.keys,advertising=self.public["root"]),**rooted)

    def test_a_policy_only_moves_forward(self):
        old=self.policy;ads=old["families"]["advertising"]
        new=dict(old,epoch=2,previous_sha256=trust.digest(trust.canonical(old)))
        self.assertTrue(trust.transition(old,new))
        def family(**kw):return dict(new,families=dict(old["families"],advertising=dict(ads,**kw)))
        self.assertTrue(trust.transition(old,family(floor=2)))
        for bad in (dict(new,epoch=3),dict(new,epoch=1),dict(new,previous_sha256="1"*64),dict(new,issued_ms=old["issued_ms"]-1),family(floor=0),
                    family(source="other"),family(modulus_id="1"*64)):
            with self.assertRaises(ValueError):trust.transition(old,bad)
        self.assertTrue(trust.transition(old,dict(family(modulus_id="1"*64),revoked=[ads["modulus_id"]])))
        with self.assertRaises(ValueError):trust.transition(dict(old,revoked=["1"*64]),dict(new,previous_sha256=trust.digest(trust.canonical(dict(old,revoked=["1"*64])))))

    def test_every_field_of_the_authorization(self):
        def check(now=NOW,raw=None,signature=None,pin=None,**kw):
            a=self.args();doc=json.loads(a["authorization"])
            for k,v in kw.items():
                if v is MISSING:doc.pop(k)
                else:doc[k]=v
            doc=trust.canonical(doc) if raw is None else raw(doc)
            return m._verify_authorization(doc,self.sign(doc) if signature is None else signature,trust.digest(doc) if pin is None else pin,
                a["root_key"],a["root_pin"],self.policy,self.checkpoint,now)
        self.assertEqual(check()["family"],"advertising")
        end=self.policy["expires_ms"];start=self.policy["issued_ms"]
        check(issued_ms=start,expires_ms=end);check(issued_ms=NOW,expires_ms=NOW+1);check(minimum_sequence=2,maximum_sequence=2)
        for kw in (dict(schema="x"),dict(family="other"),dict(family=1),dict(policy_sha256="1"*64),dict(rights_reviewed=1),dict(rights_reviewed=False),dict(source="x"),
                   dict(key_sha256="1"*64),dict(body_sha256="x"),dict(attribution_sha256=None),dict(psl_sha256="X"*64),dict(issued_ms=start-1),dict(issued_ms=NOW+1),
                   dict(expires_ms=NOW),dict(expires_ms=end+1),dict(minimum_sequence=1),dict(minimum_sequence=5,maximum_sequence=4),dict(maximum_sequence="9"),
                   dict(extra=1),dict(rights_reviewed=MISSING)):
            with self.subTest(kw=str(kw)[:60]),self.assertRaises((ValueError,TypeError)):check(**kw)
        for kw in (dict(raw=lambda d:json.dumps(d).encode()),dict(raw=lambda d:b""),dict(raw=lambda d:trust.canonical(dict(d,source="x"*9000))),dict(pin="1"*64),dict(pin="x"),
                   dict(signature=b"s"*255),dict(signature=b"s"*513),dict(signature="s"*256),dict(now="1")):
            with self.subTest(kw=list(kw)),self.assertRaises((ValueError,TypeError)):check(**kw)

    def test_a_reservation_needs_the_exact_genuine_predecessor(self):
        self.assertEqual(m.reserve(self.db,**self.args(old_expiry=NOW+7*DAY))["expires_ms"],NOW+30*DAY)
        self.db.execute("DELETE FROM unchanged_renewal");self.db.execute("DELETE FROM rehearsal_sequences")
        good=self.args();other=self.wire("advertising",3,NOW+DAY)
        for change in (dict(accepted_sequence=0),dict(accepted_sequence=True),dict(accepted_sequence=trust.MAX),dict(accepted_sequence=3),dict(accepted_sequence=1),
                       dict(body=b""),dict(body=self.body+b"x.test\n"),dict(body=self.body.decode()),dict(attribution=b""),dict(attribution=b"other"),dict(psl_hash="1"*64),
                       dict(predecessor=b""),dict(predecessor=other),dict(predecessor_pin="1"*64),dict(predecessor=other,predecessor_pin=trust.digest(other)),
                       self.args(old_expiry=NOW+7*DAY+1),self.args(old_expiry=NOW),self.args(seq=1),self.args(minimum_sequence=4),self.args(expires_ms=NOW+DAY),self.args("security")):
            with self.subTest(change=sorted(change)[:3]),self.assertRaises((ValueError,TypeError,AttributeError)):m.reserve(self.db,**dict(good,**change))
        self.assertFalse(self.db.in_transaction)
        self.db.execute("BEGIN")
        with self.assertRaises(ValueError):m.reserve(self.db,**good)
        self.db.rollback()
        self.assertEqual(m.reserve(self.db,**good)["sequence"],3)

    def signed(self,plan,**changes):
        p=dict(plan,**changes);c=f"pepouze.advertising-feed.v1\n{p['source']}\n{p['sequence']}\n{p['expires_ms']}\n{len(self.body)}\n{p['body_sha256']}\n".encode()
        return c+self.sign(c,"advertising").hex().encode()+b"\n"

    def test_a_signature_is_only_given_and_accepted_for_the_reserved_plan(self):
        args=self.args();plan=m.reserve(self.db,**args);asked=[]
        def key(*_):asked.append(1);return self.private["advertising"]
        def sign(plan=plan,supplier=key,clock=lambda:NOW,**changes):return m.sign_reserved(self.db,plan,supplier,clock_ms=clock,**dict(args,**changes))
        wrong=[dict(plan=None),dict(plan=dict(plan,family="other")),dict(plan=dict(plan,family="security")),dict(plan=dict(plan,family=1)),dict(plan=dict(plan,sequence=4)),
               dict(plan=dict(plan,expires_ms=plan["expires_ms"]+1)),dict(supplier=None),dict(clock=None),dict(clock=lambda:NOW-1),dict(clock=lambda:"1"),dict(now_ms=None),
               dict(clock=lambda:NOW+DAY)]
        for kw in wrong:
            with self.subTest(kw=str(kw)[:50]),self.assertRaises((ValueError,TypeError,AttributeError)):sign(**kw)
        self.assertEqual(asked,[])
        for name in ("security","root"):
            with self.assertRaises(ValueError):sign(supplier=lambda *_:self.private[name])
        wire=self.signed(plan);self.assertEqual(m.review_signed(self.db,plan,wire,**args)["verified"]["sequence"],3)
        for bad in (b"",wire.decode(),self.signed(plan,sequence=4),self.signed(plan,expires_ms=plan["expires_ms"]-1),wire+b"x"*2048):
            with self.assertRaises((ValueError,TypeError)):m.review_signed(self.db,plan,bad,**args)
        for p in (None,dict(plan,family="security"),dict(plan,family="other"),dict(plan,sequence=4),dict(plan,publication="allowed")):
            with self.assertRaises((ValueError,TypeError)):m.review_signed(self.db,p,wire,**args)
        for change in (dict(authorization_pin="1"*64),dict(predecessor_pin="1"*64),dict(accepted_sequence=3)):
            with self.assertRaises(ValueError):m.review_signed(self.db,plan,wire,**dict(args,**change))

    @unittest.skipIf(os.name=="nt","POSIX permissions")
    def test_only_the_protected_expected_key_file_is_used(self):
        der=trust.identity(self.public["advertising"],trust.digest(self.public["advertising"]))[1]
        base=self.root/"cle";base.mkdir(exist_ok=True);good=base/"k";data=self.private["advertising"].read_bytes()
        def write(content,mode=0o600):
            good.write_bytes(content);good.chmod(mode);return good
        key,identity=m.protected_key(write(data),der);m.assert_key_unchanged(key,identity)
        write(data+b"\n")
        with self.assertRaises(ValueError):m.assert_key_unchanged(key,identity)
        for content,mode in ((data,0o640),(data,0o604),(b"",0o600),(data+b"\n"*16384,0o600),(self.private["security"].read_bytes(),0o600),
                             (b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n",0o600),(b"x"+data,0o600),(self.public["advertising"],0o600),(data+b"ENCRYPTED",0o600)):
            with self.subTest(size=len(content),mode=oct(mode)),self.assertRaises(ValueError):m.protected_key(write(content,mode),der)
        with self.assertRaises(ValueError):m.protected_key(base,der)

    def test_a_forged_journal_entry_is_refused(self):
        plan=m.reserve(self.db,**self.args());good=trust.canonical(plan)
        self.assertEqual(journal.renewal_record((3,good),"advertising"),plan);self.assertIsNone(journal.renewal_record(None,"advertising"))
        for change in (dict(schema="x"),dict(family="security"),dict(sequence=4),dict(sequence=True),dict(predecessor_sequence=3),dict(predecessor_sequence=-1),dict(expires_ms=0),
                       dict(expires_ms="1"),dict(signature="allowed"),dict(publication="allowed"),dict(operational_approval=0),dict(canonical_sha256="x")):
            with self.subTest(change=change),self.assertRaises(ValueError):journal.renewal_record((3,trust.canonical(dict(plan,**change))),"advertising")
        for row in ((3,good.decode()),(3,json.dumps(plan).encode()),(-1,good),(3,b"[]")):
            with self.assertRaises(ValueError):journal.renewal_record(row,"advertising")
        self.db.execute("CREATE TABLE stranger (x)")
        with self.assertRaises(ValueError):journal.schema(self.db)


# The inherited tests already run in their own file.
for _name in [n for n in dir(fixture.RenewalTest) if n.startswith("test_")]:setattr(TrustRefusals,_name,None)

if __name__=="__main__":unittest.main()
