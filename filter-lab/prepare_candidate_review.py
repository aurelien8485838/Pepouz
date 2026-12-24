#!/usr/bin/env python3
"""Key-free candidate review draft. Requires independent input pins; never approves."""
import argparse
from contextlib import closing
import json
import io
from pathlib import Path
import sqlite3
import subprocess
import time
import zipfile

import candidate_authorization as auth
import candidate_package as package
import cycle
import production
import trust_policy as trust

FIELDS={'schema','root_sha256','policy_epoch','policy_sha256','grant_sha256',
        'bundle_sha256','attribution_sha256','psl_sha256','family','accepted_sequence',
        'maximum_sequence','maximum_expiry_ms'}


CYCLE_FIELDS=(FIELDS-{"bundle_sha256"})|{"cycle_config_sha256"}

def prepare(folder,pins_path,pins_sha256,registry_db,now_ms,*,cycle_db=None):
    raw=package.read_public(pins_path,32768)
    if not trust.hexhash(pins_sha256) or trust.digest(raw)!=pins_sha256:
        raise ValueError('independent draft input pin')
    pins=json.loads(raw)
    expected_fields=FIELDS if cycle_db is None else CYCLE_FIELDS
    schema='pepouz.filterlab.review-draft-input.v1' if cycle_db is None else 'pepouz.filterlab.review-cycle-input.v1'
    if (type(pins) is not dict or set(pins)!=expected_fields or trust.canonical(pins)!=raw or
        pins['schema']!=schema):
        raise ValueError('draft input schema')
    folder=Path(folder)
    limits={'policy.json':65536,'policy.sig':2048,'root-public.pem':16384,
            'grant.json':8192,'grant.sig':512,'reviewer-public.pem':16384,
            'candidate.zip':package.REQUEST_LIMIT,'ATTRIBUTION.txt':65536,
            'public_suffix_list.dat':4194304,
            **{f+'-public.pem':16384 for f in trust.FAMILIES}}
    if cycle_db is not None:
        del limits['candidate.zip']
    if folder.is_symlink() or not folder.is_dir() or {p.name for p in folder.iterdir()}!=set(limits):
        raise ValueError('unexpected review input inventory')
    data={n:package.read_public(folder/n,k) for n,k in limits.items()}
    for name,pin in [('policy.json','policy_sha256'),('root-public.pem','root_sha256'),
                     ('grant.json','grant_sha256'),
                     ('ATTRIBUTION.txt','attribution_sha256'),('public_suffix_list.dat','psl_sha256')]:
        if not trust.hexhash(pins[pin]) or trust.digest(data[name])!=pins[pin]:
            raise ValueError('draft input changed')
    identity=None
    if cycle_db is None:
        bundle=data['candidate.zip']
        bundle_pin=pins['bundle_sha256']
        if not trust.hexhash(bundle_pin) or trust.digest(bundle)!=bundle_pin:
            raise ValueError('candidate input changed')
    else:
        bundle,identity=cycle.latest_for_review(cycle_db,pins['family'],pins['cycle_config_sha256'],auth.utc(now_ms))
        bundle_pin=identity['bundle_sha256']
    result=auth.draft_review(registry_db=registry_db,policy_document=data['policy.json'],
        policy_signature=data['policy.sig'],root_key=data['root-public.pem'],root_pin=pins['root_sha256'],
        checkpoint=(pins['policy_epoch'],pins['policy_sha256']),
        family_keys={f:data[f+'-public.pem'] for f in trust.FAMILIES},
        grant=data['grant.json'],grant_signature=data['grant.sig'],grant_pin=pins['grant_sha256'],
        reviewer_key=data['reviewer-public.pem'],family=pins['family'],bundle=bundle,
        bundle_pin=bundle_pin,attribution=data['ATTRIBUTION.txt'],attribution_pin=pins['attribution_sha256'],
        psl=folder/'public_suffix_list.dat',psl_hash=pins['psl_sha256'],
        accepted_sequence=pins['accepted_sequence'],maximum_sequence=pins['maximum_sequence'],
        maximum_expiry_ms=pins['maximum_expiry_ms'],now_ms=now_ms)
    if identity is not None:
        # A concurrent cycle may have refused or replaced this candidate while
        # qualification ran. No stale draft may be emitted from this command.
        _,confirmed=cycle.latest_for_review(cycle_db,pins['family'],pins['cycle_config_sha256'],auth.utc(now_ms))
        with zipfile.ZipFile(io.BytesIO(bundle)) as z:
            qualified=json.loads(z.read('manifest.json'))['as_of']
        if identity!=confirmed or qualified!=identity['as_of']:
            raise ValueError('cycle changed or production time differs')
        result['cycle_identity']=identity
        result['bundle_independently_pinned']=False
    return result


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('input-dir','pins','registry','output'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--pins-sha256',required=True)
    p.add_argument('--cycle-db',type=Path,help='read the latest qualifying candidate directly from the private cycle journal')
    a=p.parse_args(argv)
    try:
        if a.registry.is_symlink() or not a.registry.is_file():
            raise ValueError('local private registry required')
        from contextlib import ExitStack
        with ExitStack() as stack:
            db=stack.enter_context(closing(sqlite3.connect(a.registry.resolve().as_uri()+'?mode=ro',uri=True)))
            cycles=None
            if a.cycle_db is not None:
                if a.cycle_db.is_symlink() or not a.cycle_db.is_file() or a.cycle_db.samefile(a.registry):
                    raise ValueError('separate private cycle journal required')
                cycles=stack.enter_context(closing(sqlite3.connect(a.cycle_db.resolve().as_uri()+'?mode=ro',uri=True)))
            started=time.time_ns()//1000000
            result=prepare(a.input_dir,a.pins,a.pins_sha256,db,started,cycle_db=cycles)
            finished=time.time_ns()//1000000
            if not started<=finished<result['safe_expiry_ms']:
                raise ValueError('draft expired during preparation or clock rollback')
            if cycles is not None:
                identity=result['cycle_identity']
                _,confirmed=cycle.latest_for_review(cycles,result['draft']['family'],identity['config_sha256'],auth.utc(finished))
                if identity!=confirmed:raise ValueError('cycle superseded before export')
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
