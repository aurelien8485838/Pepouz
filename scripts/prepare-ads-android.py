#!/usr/bin/env python3
"""Prepare a verified Android Ads seed offline, without activating production trust."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

spec = importlib.util.spec_from_file_location('bundle', Path(__file__).with_name('verify-filter-bundle.py'))
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)

def prepare(args, psl, psl_hash, now, output):
    output = Path(output)
    if output.exists():
        raise ValueError('output already exists')
    manifest, body, key, source, floor, pin, digest = args
    # Verify the same immutable snapshots that will be exported.
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        m,b,k = (root/name for name in ('manifest','body','public.pem'))
        for original,target,limit in ((manifest,m,2048),(body,b,4194304),(key,k,16384)):
            target.write_bytes(bundle.v.bounded(original,limit))
        result = bundle.verify_ads_only((m,b,k,source,floor,pin,digest),psl,psl_hash,now)['advertising']
        der = subprocess.run(['openssl','pkey','-pubin','-in',str(k),'-outform','DER'],
                             check=True,capture_output=True,timeout=15).stdout
        if not der or len(der)>1024 or hashlib.sha256(der).hexdigest()!=result['der_sha256']:
            raise ValueError('DER pin mismatch')
        # Never copy private keys, edit source code or enable APPROVED.
        output.mkdir(parents=False,exist_ok=False)
        try:
            (output/'signed-advertising-public.der').write_bytes(der)
            shutil.copyfile(m,output/'signed-advertising-manifest.txt')
            shutil.copyfile(b,output/'signed-advertising-domains.txt')
            (output/'review.json').write_text(json.dumps({
                'source':source,'technical_checks':'passed','operational_approval':False,
                'android_seed':result,'previous_sequence_floor':floor
            },sort_keys=True,indent=2)+'\n',encoding='utf-8')
        except BaseException:
            shutil.rmtree(output)
            raise
        return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('manifest','body','key','psl','output'):
        p.add_argument('--'+name,required=True,type=Path)
    for name in ('source','key-sha256','body-sha256','psl-sha256'):
        p.add_argument('--'+name,required=True)
    p.add_argument('--floor',required=True,type=int)
    a=p.parse_args()
    try:
        prepare((a.manifest,a.body,a.key,a.source,a.floor,a.key_sha256,a.body_sha256),
                a.psl,a.psl_sha256,time.time_ns()//1000000,a.output)
    except (ValueError,OSError,subprocess.SubprocessError):
        p.exit(1,'Seed preparation rejected; no operational approval.\n')
    print('Verified Android seed prepared; independent production approval required.')

if __name__=='__main__':
    main()
