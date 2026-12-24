#!/usr/bin/env python3
"""Private host capacity test. Ephemeral keys, no upload, no admission of source rights.
Optional real security corpus and pinned PSL; advertising always synthetic.
"""
import argparse
import hashlib
import importlib
from pathlib import Path
import subprocess
import tempfile

signer=importlib.import_module('sign-security-feed')
bundle=importlib.import_module('verify-filter-bundle')
q=signer.qualify
ROOT=Path(__file__).resolve().parents[1]

def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def run(*args, **kwargs): return subprocess.run(args,check=True,timeout=90,**kwargs)
def synthetic(prefix,count): return b''.join(f'{prefix}{i}.test\n'.encode() for i in range(count))

def exercise(work, classes, psl, digest, body, expected, heap):
    work.mkdir()
    pairs={}
    for family, data in [('security',body),('advertising',synthetic('ad',100000))]:
        feed=work/(family+'.body'); feed.write_bytes(data)
        private=work/(family+'.private'); pub=work/(family+'.pem'); der=work/(family+'.der')
        run('openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(private),stderr=subprocess.DEVNULL)
        run('openssl','pkey','-in',str(private),'-pubout','-out',str(pub))
        run('openssl','pkey','-pubin','-in',str(pub),'-outform','DER','-out',str(der))
        for seq,expiry in [(2,200),(3,300)]:
            manifest=work/f'{family}-{seq}.manifest'
            manifest.write_bytes(signer.sign(feed,private,'qualification',seq,expiry,100,sha(feed),psl,digest,family))
        pairs[family]=(manifest,feed,pub,'qualification',2,sha(pub),sha(feed))
        private.unlink()
    result=bundle.verify_bundle(pairs['security'],pairs['advertising'],psl,digest,100)
    if result['security']['domains']!=expected or result['advertising']['domains']!=100000:
        raise AssertionError('unexpected signed body count')
    print(f"Joint signature verification: cyber={expected} ads=100000; no operational approval",flush=True)
    run('/usr/bin/time','-f','max_rss_kib=%M exit=%x','java','-Xms16m',f'-Xmx{heap}m','-XX:+UseSerialGC','-cp',str(classes),'fr.pepouz.app.LargeSignedFeedTest',str(work),str(expected),'100000')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--security',type=Path); p.add_argument('--psl',type=Path); p.add_argument('--psl-sha256'); p.add_argument('--heap',type=int,default=64)
    a=p.parse_args()
    if any((a.security,a.psl,a.psl_sha256)) and not all((a.security,a.psl,a.psl_sha256)): p.error('supply all three real inputs')
    with tempfile.TemporaryDirectory() as tmp:
        work=Path(tmp); classes=work/'classes'; classes.mkdir()
        psl=work/'psl'; psl.write_text('// ===BEGIN ICANN DOMAINS===\ntest\n*.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nexample.net\n// ===END PRIVATE DOMAINS===\n')
        src=ROOT/'app/src/main/java/fr/pepouz/app'
        names=('RuleParser','FilterIndex','SecurityDomainFeed','SecurityFeedManifest','SecurityManifestWire','SecurityFeedStore','DelegatedFeedTrust','ScopedAdvertisingFeed')
        run('javac','--release','17','-d',str(classes),*(str(src/(n+'.java')) for n in names),str(ROOT/'tests/LargeSignedFeedTest.java'))
        exercise(work/'synthetic',classes,psl,sha(psl),synthetic('cyber',150000),150000,a.heap)
        if a.security:
            report=q.inspect(a.security, family='security')
            print('Real security source SHA-256:',report['sha256'],flush=True)
            exercise(work/'real',classes,a.psl,a.psl_sha256,a.security.read_bytes(),report['unique_domains'],a.heap)
if __name__=='__main__': main()
