#!/usr/bin/env python3
"""Key-free candidate review draft. Requires independent input pins; never approves."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import time
import zipfile

import candidate_authorization as auth
import candidate_package as package
import production
import trust_policy as trust

FIELDS={'schema','root_sha256','policy_epoch','policy_sha256','grant_sha256',
        'bundle_sha256','attribution_sha256','psl_sha256','family','accepted_sequence',
        'maximum_sequence','maximum_expiry_ms'}


def prepare(folder,pins_path,pins_sha256,registry_db,now_ms):
    raw=package.read_public(pins_path,32768)
    if not trust.hexhash(pins_sha256) or trust.digest(raw)!=pins_sha256:
        raise ValueError('independent draft input pin')
    pins=json.loads(raw)
    if (type(pins) is not dict or set(pins)!=FIELDS or trust.canonical(pins)!=raw or
        pins['schema']!='pepouz.filterlab.review-draft-input.v1'):
        raise ValueError('draft input schema')
    folder=Path(folder)
    limits={'policy.json':65536,'policy.sig':2048,'root-public.pem':16384,
            'grant.json':8192,'grant.sig':512,'reviewer-public.pem':16384,
            'candidate.zip':package.REQUEST_LIMIT,'ATTRIBUTION.txt':65536,
            'public_suffix_list.dat':4194304,
            **{f+'-public.pem':16384 for f in trust.FAMILIES}}
    if folder.is_symlink() or not folder.is_dir() or {p.name for p in folder.iterdir()}!=set(limits):
        raise ValueError('unexpected review input inventory')
    data={n:package.read_public(folder/n,k) for n,k in limits.items()}
    for name,pin in [('policy.json','policy_sha256'),('root-public.pem','root_sha256'),
                     ('grant.json','grant_sha256'),('candidate.zip','bundle_sha256'),
                     ('ATTRIBUTION.txt','attribution_sha256'),('public_suffix_list.dat','psl_sha256')]:
        if not trust.hexhash(pins[pin]) or trust.digest(data[name])!=pins[pin]:
            raise ValueError('draft input changed')
    return auth.draft_review(registry_db=registry_db,policy_document=data['policy.json'],
        policy_signature=data['policy.sig'],root_key=data['root-public.pem'],root_pin=pins['root_sha256'],
        checkpoint=(pins['policy_epoch'],pins['policy_sha256']),
        family_keys={f:data[f+'-public.pem'] for f in trust.FAMILIES},
        grant=data['grant.json'],grant_signature=data['grant.sig'],grant_pin=pins['grant_sha256'],
        reviewer_key=data['reviewer-public.pem'],family=pins['family'],bundle=data['candidate.zip'],
        bundle_pin=pins['bundle_sha256'],attribution=data['ATTRIBUTION.txt'],attribution_pin=pins['attribution_sha256'],
        psl=folder/'public_suffix_list.dat',psl_hash=pins['psl_sha256'],
        accepted_sequence=pins['accepted_sequence'],maximum_sequence=pins['maximum_sequence'],
        maximum_expiry_ms=pins['maximum_expiry_ms'],now_ms=now_ms)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('input-dir','pins','registry','output'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--pins-sha256',required=True)
    a=p.parse_args(argv)
    try:
        if a.registry.is_symlink() or not a.registry.is_file():
            raise ValueError('local private registry required')
        with closing(sqlite3.connect(a.registry.resolve().as_uri()+'?mode=ro',uri=True)) as db:
            result=prepare(a.input_dir,a.pins,a.pins_sha256,db,time.time_ns()//1000000)
        data=trust.canonical(result)
        production.write_private_bundle(a.output,data)
        print(trust.canonical({'schema':result['schema'],'draft_sha256':trust.digest(data),
              'safe_expiry_ms':result['safe_expiry_ms'],'independent_review_required':True,
              'publication_authorized':False}).decode('ascii'))
    except (ValueError,TypeError,KeyError,OSError,sqlite3.Error,OverflowError,
            zipfile.BadZipFile,subprocess.SubprocessError):
        p.exit(2,'Review draft refused; no signature or approval granted.\n')
    return 0


if __name__=='__main__':raise SystemExit(main())
