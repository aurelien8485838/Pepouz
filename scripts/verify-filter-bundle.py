#!/usr/bin/env python3
"""Offline joint admission checks. No publication or approval of source rights."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import time


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


v = load('verify-security-distribution')
q = load('qualify-security-feed')
s = load('security-feed-suffixes')


def key_identity(key, expected_hash):
    with tempfile.TemporaryDirectory() as directory:
        k = Path(directory)/'key'
        data = v.bounded(key,16384)
        if hashlib.sha256(data).hexdigest() != expected_hash:
            raise ValueError('key differs from independent pin')
        k.write_bytes(data)
        modulus = subprocess.run(['openssl','rsa','-pubin','-in',str(k),'-modulus','-noout'],check=True,capture_output=True,timeout=15).stdout
        der = subprocess.run(['openssl','pkey','-pubin','-in',str(k),'-outform','DER'],check=True,capture_output=True,timeout=15).stdout
        return int(modulus.strip().split(b'=',1)[1],16), hashlib.sha256(der).hexdigest()


def verify_family(family, args, peer_key, peer_pin, psl, psl_hash, now):
    if family not in ('security','advertising'):
        raise ValueError('unknown family')
    if (peer_key is None) != (peer_pin is None):
        raise ValueError('incomplete peer trust')
    if peer_key is None and family != 'advertising':
        raise ValueError('standalone mode requires advertising family')
    rules = s.load(psl, psl_hash)
    manifest, body, key, source, floor, key_hash, body_hash = args
    with tempfile.TemporaryDirectory() as directory:
        m,b,k = (Path(directory)/n for n in ('manifest','body','key'))
        for path,target,limit in [(manifest,m,2048),(body,b,4194304),(key,k,16384)]:
            target.write_bytes(v.bounded(path,limit))
        seq,expiry,length = v.verify(m,b,k,source,floor,now,key_hash,family)
        review = q.inspect(b,lambda domain:s.blocked(domain,rules),family=family)
        if review['sha256'] != body_hash:
            raise ValueError('body differs from independent review')
        modulus,der_hash = key_identity(k,key_hash)
        if peer_key is not None:
            peer_modulus,_ = key_identity(peer_key,peer_pin)
            if modulus == peer_modulus:
                raise ValueError('families share an RSA modulus')
        return dict(sequence=seq,expires_ms=expiry,bytes=length,domains=review['unique_domains'],body_sha256=body_hash,der_sha256=der_hash)


def verify_bundle(security, advertising, psl, psl_hash, now):
    # Snapshot both public keys so both family checks use the same anchors.
    with tempfile.TemporaryDirectory() as directory:
        args = {}
        for family, original in [('security',security),('advertising',advertising)]:
            key = Path(directory)/family
            key.write_bytes(v.bounded(original[2],16384))
            args[family] = (*original[:2],key,*original[3:])
        return {f:verify_family(f,args[f],args[peer][2],args[peer][5],psl,psl_hash,now)
                for f,peer in [('security','advertising'),('advertising','security')]}


def verify_ads_only(advertising, psl, psl_hash, now):
    """Technical verification only; DNS Security providers are admitted separately."""
    return {'advertising': verify_family('advertising',advertising,None,None,psl,psl_hash,now)}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--psl',required=True,type=Path)
    p.add_argument('--psl-sha256',required=True)
    p.add_argument('--ads-only', action='store_true', help='Explicitly omit the optional local Security list; no DNS provider admission implied')
    fields=('manifest','body','key','source','floor','key-sha256','body-sha256')
    for family in ('security','advertising'):
        for field in fields:
            p.add_argument('--'+family+'-'+field,required=family=='advertising',type=int if field=='floor' else str)
    a=p.parse_args()
    def args(family):
        return tuple(getattr(a,family+'_'+field.replace('-','_')) for field in fields)
    try:
        security=args('security')
        now=time.time_ns()//1000000
        if a.ads_only:
            if any(value is not None for value in security):
                raise ValueError('local security arguments forbidden in Ads-only mode')
            result=verify_ads_only(args('advertising'),a.psl,a.psl_sha256,now)
        else:
            if any(value is None for value in security):
                raise ValueError('both families required unless Ads-only explicitly selected')
            result=verify_bundle(security,args('advertising'),a.psl,a.psl_sha256,now)
        print(json.dumps({'technical_checks': 'passed', 'operational_approval': False, 'families':result},sort_keys=True))
    except (ValueError,OSError,subprocess.SubprocessError):
        p.exit(1,'Bundle rejected. Do not publish.\n')

if __name__=='__main__': main()
