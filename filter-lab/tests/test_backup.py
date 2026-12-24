import copy
import pathlib
import sqlite3
import subprocess
import tempfile
import unittest
import sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import backup
import recovery as rec
import trust_policy as trust

NOW=1796659200000
class BackupTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(); cls.addClassCleanup(cls.tmp.cleanup)
        cls.root=pathlib.Path(cls.tmp.name); cls.keys={}; cls.private={}
        for name in ('root','security','advertising','replacement'):
            private=cls.root/(name+'.key'); public=cls.root/(name+'.pub')
            subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(private)],check=True,capture_output=True)
            subprocess.run(['openssl','pkey','-in',str(private),'-pubout','-out',str(public)],check=True,capture_output=True)
            cls.keys[name]=public.read_bytes(); cls.private[name]=private
        cls.psl=cls.root/'psl'; cls.psl.write_text('// ===BEGIN ICANN DOMAINS===\ncom\norg\nnet\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.com\n// ===END PRIVATE DOMAINS===\n')
        cls.ph=trust.digest(cls.psl.read_bytes()); cls.body=b'bad.test\n'
    def sign(self,blob,key):
        return subprocess.run(['openssl','dgst','-sha256','-sign',str(self.private[key])],input=blob,check=True,capture_output=True).stdout
    def entry(self,name,floor):
        key=self.keys[name]; pin=trust.digest(key)
        return {'key_sha256':pin,'modulus_id':trust.identity(key,pin)[0],'floor':floor,'source':'rehearsal-only'}
    def args(self,p=None,keys=None,at=NOW):
        p=self.policy if p is None else p; doc=trust.canonical(p)
        return (doc,self.sign(doc,'root'),self.keys['root'],trust.digest(self.keys['root']),(p['epoch'],trust.digest(doc)),keys or self.family_keys,dict.fromkeys(rec.FAMILIES,trust.digest(self.body)),self.psl,self.ph,at)
    def setUp(self):
        self.policy={'schema':'pepouz.filterlab.trust.rehearsal.v1','epoch':1,'issued_ms':NOW-1000,'expires_ms':NOW+7200000,'previous_sha256':None,'families':{f:self.entry(f,0) for f in rec.FAMILIES},'revoked':[]}
        self.family_keys={f:self.keys[f] for f in rec.FAMILIES}; self.current=self.args()
        self.db=rec.connect(':memory:'); self.addCleanup(self.db.close); self.target=rec.connect(':memory:'); self.addCleanup(self.target.close)
        for f in rec.FAMILIES:
            canonical=f'pepouze.{f}-feed.v1\nrehearsal-only\n2\n{NOW+3600000}\n{len(self.body)}\n{trust.digest(self.body)}\n'.encode()
            pair=(canonical+self.sign(canonical,f).hex().encode()+b'\n',self.body)
            trust.apply('retain',self.db,f,*self.current,pair=pair)
    def create(self,f='security',seq=2): return backup.create(self.db,f,seq,self.current)
    def restore(self,blob,info,seq=2,f='security',args=None):
        return backup.restore(self.target,f,blob,info['archive_sha256'],seq,args or self.current)
    def test_roundtrip_reproducible(self):
        blob,info=self.create(); self.assertEqual(blob,self.create()[0]); self.restore(blob,info)
        self.assertEqual(trust.apply('recover',self.target,'security',*self.current)['families']['security']['sequence'],2)
        self.assertEqual(self.target.execute('SELECT COUNT(*) FROM retained').fetchone()[0],1)
    def test_peer_independent(self):
        for f in rec.FAMILIES:
            blob,info=self.create(f); self.restore(blob,info,f=f)
        self.assertEqual(self.target.execute('SELECT COUNT(*) FROM retained').fetchone()[0],2)
    def test_wrong_external_sequence(self):
        with self.assertRaises(ValueError): self.create(seq=1)
        blob,info=self.create()
        with self.assertRaises(ValueError): self.restore(blob,info,seq=3)
    def test_digest_corruption(self):
        blob,info=self.create()
        with self.assertRaises(ValueError): self.restore(blob+b'x',info)
    def test_no_overwrite(self):
        blob,info=self.create(); self.restore(blob,info)
        with self.assertRaises(ValueError): self.restore(blob,info)
    def test_expired(self):
        blob,info=self.create()
        with self.assertRaises(ValueError): self.restore(blob,info,args=self.args(at=NOW+3600000))
    def test_current_floor(self):
        blob,info=self.create(); p=copy.deepcopy(self.policy); p['epoch']=2; p['previous_sha256']=trust.digest(trust.canonical(self.policy)); p['families']['security']['floor']=3
        with self.assertRaises(ValueError): self.restore(blob,info,args=self.args(p))
    def test_revoked_after_backup(self):
        blob,info=self.create(); p=copy.deepcopy(self.policy); p['epoch']=2; p['previous_sha256']=trust.digest(trust.canonical(self.policy)); p['revoked']=[p['families']['security']['modulus_id']]; p['families']['security']=self.entry('replacement',2)
        with self.assertRaises((ValueError,subprocess.SubprocessError)): self.restore(blob,info,args=self.args(p,dict(self.family_keys,security=self.keys['replacement'])))
    def test_policy_checkpoint_rollback(self):
        blob,info=self.create(); p=copy.deepcopy(self.policy); p['families']['security']['floor']=1
        with self.assertRaises(ValueError): self.restore(blob,info,args=self.args(p))
    def test_corrupt_storage_not_backed_up(self):
        self.db.execute("UPDATE retained SET body=X'00' WHERE family='security'")
        with self.assertRaises(ValueError): self.create()

    def inspect_path(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        path=pathlib.Path(tmp.name)/'offline.sqlite'
        disk=rec.connect(path)
        try: self.db.backup(disk)
        finally: disk.close()
        return path
    def inspect(self,path,at=NOW,sequences=None):
        return backup.inspect_store(path,sequences if sequences is not None else dict.fromkeys(rec.FAMILIES,2),self.args(at=at))
    def test_inspect_valid_read_only(self):
        path=self.inspect_path(); before=path.read_bytes()
        report=self.inspect(path)
        self.assertEqual(report['families'],{f:{'status':'verified','sequence':2} for f in rec.FAMILIES})
        self.assertFalse(report['operational_approval']); self.assertEqual(before,path.read_bytes())
    def test_inspect_missing_not_created(self):
        path=self.inspect_path(); path.unlink()
        self.assertEqual(self.inspect(path)['store'],'unreadable'); self.assertFalse(path.exists())
    def test_inspect_corrupt_database(self):
        path=self.inspect_path(); path.write_bytes(b'corrupt')
        report=self.inspect(path)
        self.assertEqual(report['store'],'unreadable'); self.assertEqual(path.read_bytes(),b'corrupt')
    def test_inspect_corrupt_peer(self):
        path=self.inspect_path(); disk=rec.connect(path)
        try: disk.execute("UPDATE retained SET body=X'00' WHERE family='advertising'")
        finally: disk.close()
        report=self.inspect(path)
        self.assertEqual(report['families']['security']['status'],'verified')
        self.assertEqual(report['families']['advertising']['status'],'unavailable')
    def test_inspect_expired(self):
        report=self.inspect(self.inspect_path(),at=NOW+3600000)
        self.assertTrue(all(v['status']=='unavailable' for v in report['families'].values()))
    def test_inspect_exact_checkpoint(self):
        report=self.inspect(self.inspect_path(),sequences={'security':3,'advertising':2})
        self.assertEqual(report['families']['security']['status'],'unavailable')
        self.assertEqual(report['families']['advertising']['status'],'verified')
    def test_inspect_oversize(self):
        path=self.inspect_path(); disk=rec.connect(path)
        try: disk.execute("UPDATE retained SET body=zeroblob(4194305) WHERE family='security'")
        finally: disk.close()
        self.assertEqual(self.inspect(path)['families']['security']['status'],'unavailable')
