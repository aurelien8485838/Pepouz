import pathlib
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import recovery as rec
import registry as r

NOW=1796659200000

class RecoveryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(); cls.addClassCleanup(cls.tmp.cleanup)
        cls.root=pathlib.Path(cls.tmp.name)
        cls.psl=cls.root/'psl'; cls.psl.write_text('// ===BEGIN ICANN DOMAINS===\ncom\norg\nnet\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.com\n// ===END PRIVATE DOMAINS===\n')
        cls.ph=r.digest(cls.psl.read_bytes()); cls.keys={}; cls.policy={}
        cls.body=b'bad.test\n'
        for f in rec.FAMILIES:
            key=cls.root/(f+'.key'); pub=cls.root/(f+'.pub')
            subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(key)],check=True,capture_output=True)
            subprocess.run(['openssl','pkey','-in',str(key),'-pubout','-out',str(pub)],check=True,capture_output=True)
            cls.keys[f]=key; p=pub.read_bytes(); cls.policy[f]=(p,'rehearsal-only',r.digest(p),r.digest(cls.body))
        cls.pairs={i:cls.make_pairs(i) for i in (1,2)}
    @classmethod
    def make_pairs(cls,seq):
        out={}
        for f in rec.FAMILIES:
            canonical=f'pepouze.{f}-feed.v1\nrehearsal-only\n{seq}\n{NOW+3600000}\n{len(cls.body)}\n{r.digest(cls.body)}\n'.encode()
            signature=subprocess.run(['openssl','dgst','-sha256','-sign',str(cls.keys[f])],input=canonical,check=True,capture_output=True).stdout
            out[f]=(canonical+signature.hex().encode()+b'\n',cls.body)
        return out
    def setUp(self):
        self.tmpdb=tempfile.TemporaryDirectory(); self.addCleanup(self.tmpdb.cleanup)
        self.path=pathlib.Path(self.tmpdb.name)/'retained.sqlite'; self.db=rec.connect(self.path); self.addCleanup(self.db.close)
        self.floor=dict.fromkeys(rec.FAMILIES,0)
    def put(self,seq=1,pairs=None):
        return rec.retain(self.db,pairs or self.pairs[seq],self.policy,self.psl,self.ph,NOW,self.floor)
    def read(self,now=NOW):
        return rec.recover(self.db,self.policy,self.psl,self.ph,now,self.floor)
    def test_persistence(self):
        self.put(); other=rec.connect(self.path); self.addCleanup(other.close)
        self.assertEqual(rec.recover(other,self.policy,self.psl,self.ph,NOW,self.floor)['families']['security']['sequence'],1)
    def test_replacement(self):
        self.put(); self.put(2); self.assertEqual(self.read()['families']['advertising']['sequence'],2)
    def test_rollback(self):
        self.put(2)
        with self.assertRaises(ValueError): self.put()
        self.assertEqual(self.read()['families']['security']['sequence'],2)
    def test_corrupted_new_pair_retains_old(self):
        self.put(); pairs=dict(self.pairs[2]); pairs['advertising']=(pairs['advertising'][0],b'changed.test\n')
        with self.assertRaises(ValueError): self.put(pairs=pairs)
        self.assertEqual(self.read()['families']['security']['sequence'],1)
    def test_transaction_interruption(self):
        self.put(); self.db.execute("CREATE TRIGGER fail_second BEFORE INSERT ON retained WHEN NEW.family='advertising' BEGIN SELECT RAISE(ABORT,'simulated interruption'); END")
        with self.assertRaises(sqlite3.IntegrityError): self.put(2)
        self.assertEqual(self.read()['families']['security']['sequence'],1)
    def test_expired(self):
        self.put()
        with self.assertRaises(ValueError): self.read(NOW+3600000)
    def test_corrupt_storage(self):
        self.put(); self.db.execute("UPDATE retained SET body=X'00' WHERE family='security'")
        with self.assertRaises(ValueError): self.read()
    def test_external_floor(self):
        self.put(); self.floor['security']=2
        with self.assertRaises(ValueError): self.read()
    def test_missing_family(self):
        self.put(); self.db.execute("DELETE FROM retained WHERE family='advertising'")
        with self.assertRaises(ValueError): self.read()
    def test_missing_store(self):
        with self.assertRaises(ValueError): self.read()
    def test_wrong_pin(self):
        self.put(); policy=dict(self.policy); key,source,pin,reviewed=policy['security']; policy['security']=(key,source,'0'*64,reviewed)
        with self.assertRaises(ValueError): rec.recover(self.db,policy,self.psl,self.ph,NOW,self.floor)
    def test_metadata_tamper(self):
        self.put(2); self.db.execute("UPDATE retained SET sequence=1 WHERE family='security'")
        with self.assertRaises(ValueError): self.read()

    def single_put(self,family,seq=1,pair=None,policy=None,now=NOW):
        return rec.retain_family(self.db,family,pair or self.pairs[seq][family],policy or self.policy,self.psl,self.ph,now,self.floor[family])
    def single_read(self,family,now=NOW):
        return rec.recover_family(self.db,family,self.policy,self.psl,self.ph,now,self.floor[family])
    def test_single_initial_without_peer(self):
        self.single_put('security')
        self.assertEqual(self.single_read('security')['families']['security']['sequence'],1)
        with self.assertRaises(ValueError): self.single_read('advertising')
    def test_independent_sequences(self):
        self.put(); self.single_put('security',2)
        self.assertEqual(self.read()['families']['advertising']['sequence'],1)
        self.assertEqual(self.single_read('security')['families']['security']['sequence'],2)
        self.single_put('advertising',2)
        self.assertEqual(self.read()['families']['advertising']['sequence'],2)
    def test_peer_corruption_isolated(self):
        self.put(); self.db.execute("UPDATE retained SET body=X'00' WHERE family='advertising'")
        self.single_put('security',2)
        self.assertEqual(self.single_read('security')['families']['security']['sequence'],2)
        with self.assertRaises(ValueError): self.single_read('advertising')
    def test_peer_expiration_isolated(self):
        self.put()
        family='security'; seq=2
        canonical=f'pepouze.{family}-feed.v1\nrehearsal-only\n{seq}\n{NOW+7200000}\n{len(self.body)}\n{r.digest(self.body)}\n'.encode()
        signature=subprocess.run(['openssl','dgst','-sha256','-sign',str(self.keys[family])],input=canonical,check=True,capture_output=True).stdout
        self.single_put(family,pair=(canonical+signature.hex().encode()+b'\n',self.body),now=NOW+3600000)
        self.assertEqual(self.single_read(family,NOW+3600000)['families'][family]['sequence'],2)
        with self.assertRaises(ValueError): self.single_read('advertising',NOW+3600000)
    def test_single_rollback_and_floor(self):
        self.single_put('security',2)
        with self.assertRaises(ValueError): self.single_put('security')
        self.floor['security']=3
        with self.assertRaises(ValueError): self.single_read('security')
    def test_single_corrupt_update_preserves_both(self):
        self.put(); m,b=self.pairs[2]['security']
        with self.assertRaises(ValueError): self.single_put('security',pair=(m,b'corrupt.test\n'))
        self.assertEqual({f:v['sequence'] for f,v in self.read()['families'].items()},dict.fromkeys(rec.FAMILIES,1))
    def test_single_shared_key_refused(self):
        policy=dict(self.policy); policy['advertising']=policy['security']
        with self.assertRaises(ValueError): self.single_put('security',policy=policy)
    def test_single_wrong_peer_pin(self):
        policy=dict(self.policy); k,s,p,b=policy['advertising']; policy['advertising']=(k,s,'0'*64,b)
        with self.assertRaises(ValueError): self.single_put('security',policy=policy)
    def test_single_wrong_family_manifest(self):
        with self.assertRaises(ValueError): self.single_put('security',pair=self.pairs[1]['advertising'])
    def test_single_failed_write(self):
        self.put(); self.db.execute("CREATE TRIGGER fail_one BEFORE INSERT ON retained WHEN NEW.family='security' BEGIN SELECT RAISE(ABORT,'simulated interruption'); END")
        with self.assertRaises(sqlite3.IntegrityError): self.single_put('security',2)
        self.assertEqual(self.single_read('security')['families']['security']['sequence'],1)
        self.assertEqual(self.single_read('advertising')['families']['advertising']['sequence'],1)
