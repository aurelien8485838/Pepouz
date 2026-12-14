import copy
import pathlib
import subprocess
import tempfile
import unittest
import trust_policy as t
import recovery as rec

NOW=1796659200000

class TrustPolicyTest(unittest.TestCase):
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
        cls.ph=t.digest(cls.psl.read_bytes()); cls.body=b'bad.test\n'
    def setUp(self):
        self.p={'schema':'pepouz.filterlab.trust.rehearsal.v1','epoch':1,'issued_ms':NOW-1000,'expires_ms':NOW+3600000,'previous_sha256':None,'families':{},'revoked':[]}
        for f in rec.FAMILIES: self.p['families'][f]=self.entry(f,0)
        self.family_keys={f:self.keys[f] for f in rec.FAMILIES}
    def entry(self,name,floor):
        key=self.keys[name]; pin=t.digest(key)
        return {'key_sha256':pin,'modulus_id':t.identity(key,pin)[0],'floor':floor,'source':'rehearsal-only'}
    def sign(self,doc,name='root'):
        return subprocess.run(['openssl','dgst','-sha256','-sign',str(self.private[name])],input=doc,check=True,capture_output=True).stdout
    def check(self,p=None,keys=None,checkpoint=None,signature=None,now=NOW):
        p=self.p if p is None else p; doc=t.canonical(p)
        return t.verify(doc,self.sign(doc) if signature is None else signature,self.keys['root'],t.digest(self.keys['root']),checkpoint or (p['epoch'],t.digest(doc)),keys or self.family_keys,now)
    def next(self):
        p=copy.deepcopy(self.p); p['epoch']=2; p['previous_sha256']=t.digest(t.canonical(self.p)); p['issued_ms']=NOW; return p
    def test_valid(self): self.assertEqual(self.check(),self.p)
    def test_bad_signature(self):
        with self.assertRaises(ValueError): self.check(signature=b'x')
    def test_old_checkpoint(self):
        with self.assertRaises(ValueError): self.check(self.next(),checkpoint=(1,t.digest(t.canonical(self.p))))
    def test_expired(self):
        with self.assertRaises(ValueError): self.check(now=self.p['expires_ms'])
    def test_same_modulus(self):
        self.p['families']['security']=self.entry('advertising',0); self.family_keys['security']=self.keys['advertising']
        with self.assertRaises(ValueError): self.check()
    def test_root_as_feed(self):
        self.p['families']['security']=self.entry('root',0); self.family_keys['security']=self.keys['root']
        with self.assertRaises(ValueError): self.check()
    def test_revoked(self):
        self.p['revoked']=[self.p['families']['security']['modulus_id']]
        with self.assertRaises(ValueError): self.check()
    def test_revoked_root(self):
        self.p['revoked']=[t.identity(self.keys['root'],t.digest(self.keys['root']))[0]]
        with self.assertRaisesRegex(ValueError,'revoked root'): self.check()
    def test_rotation(self):
        p=self.next(); p['families']['security']=self.entry('replacement',3); p['revoked']=[self.p['families']['security']['modulus_id']]; keys=dict(self.family_keys,security=self.keys['replacement'])
        self.assertTrue(t.transition(self.check(),self.check(p,keys)))
        with self.assertRaises(ValueError): self.check(p)
    def test_rotation_without_revocation(self):
        p=self.next(); p['families']['security']=self.entry('replacement',0)
        with self.assertRaises(ValueError): t.transition(self.check(),self.check(p,dict(self.family_keys,security=self.keys['replacement'])))
    def test_floor_decrease(self):
        self.p['families']['security']['floor']=8; p=self.next(); p['families']['security']['floor']=7
        with self.assertRaises(ValueError): t.transition(self.check(),self.check(p))
    def test_revocation_removal(self):
        self.p['revoked']=['a'*64]; p=self.next(); p['revoked']=[]
        with self.assertRaises(ValueError): t.transition(self.check(),self.check(p))
    def test_source_substitution(self):
        p=self.next(); p['families']['security']['source']='different'
        with self.assertRaises(ValueError): t.transition(self.check(),self.check(p))
    def test_wrong_predecessor(self):
        p=self.next(); p['previous_sha256']='a'*64
        with self.assertRaises(ValueError): t.transition(self.check(),self.check(p))
    def test_retention_recovery_with_rotation(self):
        def pair(seq,name):
            c=f'pepouze.security-feed.v1\nrehearsal-only\n{seq}\n{NOW+3600000}\n{len(self.body)}\n{t.digest(self.body)}\n'.encode()
            return c+self.sign(c,name).hex().encode()+b'\n',self.body
        def apply(op,p,keys,pair=None):
            doc=t.canonical(p)
            return t.apply(op,db,'security',doc,self.sign(doc),self.keys['root'],t.digest(self.keys['root']),(p['epoch'],t.digest(doc)),keys,dict.fromkeys(rec.FAMILIES,t.digest(self.body)),self.psl,self.ph,NOW,pair)
        db=rec.connect(':memory:'); self.addCleanup(db.close)
        def peer_read(p,keys):
            doc=t.canonical(p)
            return t.apply('recover',db,'advertising',doc,self.sign(doc),self.keys['root'],t.digest(self.keys['root']),(p['epoch'],t.digest(doc)),keys,dict.fromkeys(rec.FAMILIES,t.digest(self.body)),self.psl,self.ph,NOW)
        doc=t.canonical(self.p)
        c=f'pepouze.advertising-feed.v1\nrehearsal-only\n1\n{NOW+3600000}\n{len(self.body)}\n{t.digest(self.body)}\n'.encode()
        t.apply('retain',db,'advertising',doc,self.sign(doc),self.keys['root'],t.digest(self.keys['root']),(1,t.digest(doc)),self.family_keys,dict.fromkeys(rec.FAMILIES,t.digest(self.body)),self.psl,self.ph,NOW,(c+self.sign(c,'advertising').hex().encode()+b'\n',self.body))
        apply('retain',self.p,self.family_keys,pair(1,'security'))
        p=self.next(); p['families']['security']=self.entry('replacement',1); p['revoked']=[self.p['families']['security']['modulus_id']]; keys=dict(self.family_keys,security=self.keys['replacement'])
        self.assertTrue(t.transition(self.check(),self.check(p,keys)))
        with self.assertRaises((ValueError,subprocess.SubprocessError)): apply('recover',p,keys)
        self.assertEqual(peer_read(p,keys)['families']['advertising']['sequence'],1)
        with self.assertRaises((ValueError,subprocess.SubprocessError)): apply('retain',p,keys,pair(2,'security'))
        with self.assertRaises((ValueError,subprocess.SubprocessError)): apply('retain',p,keys,pair(1,'replacement'))
        apply('retain',p,keys,pair(2,'replacement'))
        self.assertEqual(apply('recover',p,keys)['families']['security']['sequence'],2)
        self.assertEqual(peer_read(p,keys)['families']['advertising']['sequence'],1)


    def test_signing_preflight(self):
        doc=t.canonical(self.p)
        sig=self.sign(doc)
        args=dict(family='advertising',source='rehearsal-only',sequence=2,
                  expires_ms=NOW+1000,external_floor=1,body=self.body,
                  reviewed_body_sha256=t.digest(self.body))
        def check(**overrides):
            return t.signing_preflight(doc,sig,self.keys['root'],t.digest(self.keys['root']),
                (1,t.digest(doc)),self.family_keys,NOW,**{**args,**overrides})
        result=check()
        canonical=f"pepouze.advertising-feed.v1\nrehearsal-only\n2\n{NOW+1000}\n{len(self.body)}\n{t.digest(self.body)}\n".encode('ascii')
        self.assertEqual(result['canonical_sha256'],t.digest(canonical))
        self.assertEqual(result['key_sha256'],t.digest(self.keys['advertising']))
        self.assertFalse(result['operational_approval'])
        self.assertEqual(result['signature'],'forbidden')
        self.assertEqual(result['publication'],'forbidden')
        for change in (dict(family='unknown'),dict(source='different'),dict(sequence=1),
                       dict(sequence=True),dict(external_floor=2),dict(expires_ms=NOW),
                       dict(expires_ms=self.p['expires_ms']+1),dict(body=b'changed'),
                       dict(reviewed_body_sha256='0'*64)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check(**change)
        with self.assertRaises(ValueError):
            t.signing_preflight(doc,b'bad',self.keys['root'],t.digest(self.keys['root']),
                (1,t.digest(doc)),self.family_keys,NOW,**args)

    def test_signing_preflight_family_lifetime_and_policy_floor(self):
        self.p['expires_ms']=NOW+40*86400000
        self.p['families']['security']['floor']=8
        doc=t.canonical(self.p)
        sig=self.sign(doc)
        args=dict(family='security',source='rehearsal-only',sequence=9,
                  expires_ms=NOW+7*86400000,external_floor=0,body=self.body,
                  reviewed_body_sha256=t.digest(self.body))
        def check(**overrides):
            return t.signing_preflight(doc,sig,self.keys['root'],t.digest(self.keys['root']),
                (1,t.digest(doc)),self.family_keys,NOW,**{**args,**overrides})
        self.assertEqual(check()['sequence'],9)
        for change in (dict(sequence=8),dict(expires_ms=NOW+7*86400000+1)):
            with self.assertRaises(ValueError):
                check(**change)
        self.assertEqual(check(family='advertising',expires_ms=NOW+30*86400000)['family'],'advertising')
        with self.assertRaises(ValueError):
            check(family='advertising',expires_ms=NOW+30*86400000+1)


    def test_delegated_crypto_end_to_end(self):
        import rehearsal_crypto as crypto
        args=dict(bodies=dict.fromkeys(rec.FAMILIES,self.body),
                  reviewed=dict.fromkeys(rec.FAMILIES,t.digest(self.body)),
                  sources=dict.fromkeys(rec.FAMILIES,'rehearsal-only'),
                  floors={'security':4,'advertising':12},psl=self.psl,psl_hash=self.ph,
                  now_ms=NOW,expires_ms={'security':NOW+3600000,'advertising':NOW+7200000})
        result=crypto.rehearse_delegated(**args)
        self.assertEqual(result['technical_checks'],'passed')
        self.assertEqual(result['families']['security']['sequence'],5)
        self.assertEqual(result['families']['advertising']['sequence'],13)
        self.assertTrue(result['temporary_keys'])
        self.assertFalse(result['operational_approval'])
        self.assertEqual(result['publication'],'forbidden')
        for change in (dict(reviewed={'security':'0'*64,'advertising':t.digest(self.body)}),
                       dict(expires_ms={'security':NOW+8*86400000,'advertising':NOW+3600000}),
                       dict(floors={'security':True,'advertising':12})):
            with self.subTest(change=change),self.assertRaises(ValueError):
                crypto.rehearse_delegated(**{**args,**change})
