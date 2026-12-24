"""Synthetic transport responses with real RSA signatures; no network access."""
import copy
from pathlib import Path
import subprocess
import tempfile
import unittest
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import distribution as d

NOW=1796659200000


class DistributionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory(); cls.addClassCleanup(tmp.cleanup); cls.root=Path(tmp.name)
        cls.psl=cls.root/'psl'; cls.psl.write_text('// ===BEGIN ICANN DOMAINS===\ncom\norg\nnet\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.com\n// ===END PRIVATE DOMAINS===\n')
        cls.ph=d.digest(cls.psl.read_bytes()); cls.keys={}; cls.profiles={}
        cls.body=b'bad.test\n'
        for f in d.FAMILIES:
            key=cls.root/(f+'.key'); pub=cls.root/(f+'.pem')
            subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(key)],check=True,capture_output=True,timeout=60)
            subprocess.run(['openssl','pkey','-in',str(key),'-pubout','-out',str(pub)],check=True,capture_output=True,timeout=15)
            cls.keys[f]=key
            cls.profiles[f]={'manifest_url':f'https://example.test/{f}/manifest.txt','body_url':f'https://example.test/{f}/body.txt','key':pub,'key_sha256':d.digest(pub.read_bytes()),'body_sha256':d.digest(cls.body),'source':'rehearsal','floor':0}
        cls.wires={}
        for seq in (1,2):
            cls.wires[seq]={}
            for f in d.FAMILIES:
                canonical=f'pepouze.{f}-feed.v1\nrehearsal\n{seq}\n{NOW+3600000}\n{len(cls.body)}\n{d.digest(cls.body)}\n'.encode()
                sig=subprocess.run(['openssl','dgst','-sha256','-sign',str(cls.keys[f])],input=canonical,capture_output=True,check=True,timeout=15).stdout
                cls.wires[seq][cls.profiles[f]['manifest_url']]=canonical+sig.hex().encode()+b'\n'
                cls.wires[seq][cls.profiles[f]['body_url']]=cls.body

    def cap(self, seq=1, network='network-a', wave='initial', now=NOW, profiles=None, wires=None, clock=None):
        if profiles is None:
            profiles=copy.deepcopy(self.profiles)
            for f in d.FAMILIES: profiles[f]['floor']=seq-1
        wires=self.wires[seq] if wires is None else wires
        return d.capture(profiles,self.psl,self.ph,network,wave,clock or (lambda:now),lambda url,limit:wires[url])

    def test_real_signatures_four_routes(self):
        calls=[]
        out=d.capture(self.profiles,self.psl,self.ph,'network-a','initial',lambda:NOW,lambda u,l:(calls.append((u,l)) or self.wires[1][u]))
        self.assertEqual(len(set(u for u,l in calls)),4)
        self.assertEqual(sorted(l for u,l in calls),[2048,2048,4194304,4194304])
        self.assertEqual(out['families']['security']['sequence'],1)
        self.assertFalse(out['operational_approval'])
        self.assertEqual(out['publication'],'forbidden')
    def test_cross_family_alias_before_network(self):
        p=copy.deepcopy(self.profiles); p['security']['body_url']=p['advertising']['manifest_url'].replace('example.test','EXAMPLE.TEST:443')
        with self.assertRaises(ValueError):
            d.capture(p,self.psl,self.ph,'network-a','initial',lambda:NOW,lambda *a:self.fail('unexpected network'))
    def test_shared_key_before_network(self):
        p=copy.deepcopy(self.profiles); p['security'].update(key=p['advertising']['key'],key_sha256=p['advertising']['key_sha256'])
        with self.assertRaises(ValueError):
            d.capture(p,self.psl,self.ph,'network-a','initial',lambda:NOW,lambda *a:self.fail('unexpected network'))
    def test_wrong_psl_before_network(self):
        with self.assertRaises(ValueError):
            d.capture(self.profiles,self.psl,'0'*64,'network-a','initial',lambda:NOW,lambda *a:self.fail('unexpected network'))
    def test_body_substitution(self):
        w=dict(self.wires[1]); w[self.profiles['security']['body_url']]=b'changed.test\n'
        with self.assertRaises(ValueError): self.cap(wires=w)
    def test_review_pin_mismatch(self):
        p=copy.deepcopy(self.profiles); p['security']['body_sha256']='a'*64
        with self.assertRaises(ValueError): self.cap(profiles=p)
    def test_expiry_during_capture(self):
        ticks=iter([NOW,NOW+3600000])
        with self.assertRaises(ValueError): self.cap(clock=lambda:next(ticks))
    def test_clock_rollback(self):
        ticks=iter([NOW,NOW-1])
        with self.assertRaises(ValueError): self.cap(clock=lambda:next(ticks))
    @classmethod
    def receipts(cls):
        # No network independence is asserted: labels are test fixtures.
        out=[]
        for seq,wave in [(1,'initial'),(2,'renewal')]:
            p=copy.deepcopy(cls.profiles)
            for f in d.FAMILIES: p[f]['floor']=seq-1
            for i,net in enumerate(('network-a','network-b')):
                out.append(d.capture(p,cls.psl,cls.ph,net,wave,lambda:NOW+(seq-1)*1000+i,lambda url,limit:cls.wires[seq][url]))
        return out
    @classmethod
    def compare(cls, entries, pins=None):
        blobs=[d.canonical(e) for e in entries]
        return d.compare(blobs,pins if pins is not None else [d.digest(b) for b in blobs])
    def test_two_waves(self):
        out=self.compare(self.receipts())
        self.assertEqual(out['technical_receipt_comparison'],'passed'); self.assertFalse(out['network_independence_verified']); self.assertFalse(out['operational_approval'])
    def test_receipt_digest(self):
        with self.assertRaises(ValueError): self.compare(self.receipts(),['0'*64]*4)
    def test_duplicate_network(self):
        e=self.receipts(); e[1]['network_label']=e[0]['network_label']
        with self.assertRaises(ValueError): self.compare(e)
    def test_divergence(self):
        e=self.receipts(); e[1]['families']['security']['manifest_sha256']='0'*64
        with self.assertRaises(ValueError): self.compare(e)
    def test_renewal_rollback(self):
        e=self.receipts()
        for r in e[2:]: r['families']['security']=copy.deepcopy(e[0]['families']['security'])
        with self.assertRaises(ValueError): self.compare(e)
    def test_route_changed(self):
        e=self.receipts()
        for r in e[2:]: r['families']['security']['manifest_url']='https://example.test/other'
        with self.assertRaises(ValueError): self.compare(e)


if __name__=='__main__': unittest.main()
