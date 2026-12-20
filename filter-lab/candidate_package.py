"""Private restart-safe candidate handoff and key-free static export.

Only reviewed public hosting bytes may leave the package. No hosting token or
deployment client, no publication and no operational approval.
"""
import argparse
from contextlib import closing
import json
import http.client
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import tempfile
import time
import zipfile

import candidate_authorization as candidate
import candidate_cycle as cycle
import renewal_cycle as host
import host_readback
import sequence_journal
import signing_plan
import trust_policy as trust

RECEIPT='qualification.json'
RECEIPT_LIMIT=32768
ARCHIVE_LIMIT=sum(host.LIMITS.values())+RECEIPT_LIMIT+8192
REQUEST_LIMIT=sum(signing_plan.LIMITS.values())+65536


def clock_guard(clock, initial):
    if not callable(clock) or not trust.number(initial):
        raise ValueError('trusted clock required')
    latest=initial
    def read():
        nonlocal latest
        value=clock()
        if not trust.number(value) or value<latest:
            raise ValueError('candidate clock rollback')
        latest=value
        return value
    return read


def names_for(previous, bootstrap):
    names=set(previous)
    if bootstrap:
        names.update(n for n in host.LIMITS if n.startswith('signed-security-'))
    if names not in (host.ADS_ONLY,set(host.LIMITS)):
        raise ValueError('invalid static archive inventory')
    return names


def read_archive(path,names,*,private):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or not 0<path.stat().st_size<=ARCHIVE_LIMIT:
        raise ValueError('invalid handoff archive')
    limits={n:host.LIMITS[n] for n in names}
    if private:limits[RECEIPT]=RECEIPT_LIMIT
    with zipfile.ZipFile(path) as archive:
        members=archive.infolist()
        if len(members)!=len(limits) or {i.filename for i in members}!=set(limits):
            raise ValueError('unexpected handoff inventory')
        for i in members:
            if (i.compress_type!=zipfile.ZIP_STORED or i.flag_bits & 1 or i.is_dir() or
                i.compress_size!=i.file_size or not 0<i.file_size<=limits[i.filename]):
                raise ValueError('invalid handoff member')
        return {i.filename:archive.read(i) for i in members}


def write_new(path,files,verify,*,final_gate=lambda:None):
    """Atomic no-clobber local filename; never extract or overwrite an archive."""
    path=Path(path)
    if path.suffix!='.zip' or not path.parent.is_dir() or os.path.lexists(path):
        raise ValueError('unused ZIP destination required')
    fd,tmp=tempfile.mkstemp(prefix='.candidate-',suffix='.tmp',dir=path.parent)
    temporary=Path(tmp)
    try:
        with os.fdopen(fd,'w+b') as stream:
            with zipfile.ZipFile(stream,'w',compression=zipfile.ZIP_STORED) as archive:
                for name,data in sorted(files.items()):
                    entry=zipfile.ZipInfo(name);entry.external_attr=0o600<<16
                    archive.writestr(entry,data)
            stream.flush();os.fsync(stream.fileno())
        verify(temporary)
        final_gate()
        os.link(temporary,path)
        if os.name!='nt':
            directory=os.open(path.parent,os.O_RDONLY)
            try:os.fsync(directory)
            finally:os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def receipt_for(plan,report,bootstrap):
    return {'schema':'pepouz.filterlab.candidate-package.v1','plan':plan,'stage':report,
            'bootstrap_security':bootstrap,'publication_authorized':False,'operational_approval':False}


def check(journal, package, previous, pins, *, registry_db, clock_ms, bootstrap_security=False, **inputs):
    """Verify exact live reservation and archive; NEVER reserve or sign."""
    cycle.separate(journal,registry_db);sequence_journal.schema(journal)
    clock=clock_guard(clock_ms,inputs.get('now_ms'))
    data=read_archive(package,names_for(previous,bootstrap_security),private=True)
    raw=data.pop(RECEIPT)
    stored=json.loads(raw)
    if type(stored) is not dict or type(stored.get('plan')) is not dict:
        raise ValueError('invalid handoff receipt')
    plan=stored['plan'];family=plan.get('family')
    if not isinstance(family,str) or family not in trust.FAMILIES:
        raise ValueError('invalid handoff family')
    signed=data['signed-'+family+'-manifest.txt']
    updated,report=cycle.stage_snapshot(journal,plan,signed,previous,pins,registry_db=registry_db,
                                        bootstrap_security=bootstrap_security,**dict(inputs,now_ms=clock()))
    expected=receipt_for(plan,report,bootstrap_security)
    if raw!=trust.canonical(expected) or data!=updated:
        raise ValueError('handoff archive differs from authenticated snapshot')
    if clock()>=candidate.milliseconds(plan['expires_at']):
        raise ValueError('candidate expired during handoff verification')
    return data,expected


def stage(journal,output,previous,pins,key_supplier,*,registry_db,clock_ms,bootstrap_security=False,**inputs):
    cycle.separate(journal,registry_db);sequence_journal.schema(journal)
    output=Path(output)
    if output.suffix!='.zip' or not output.parent.is_dir():
        raise ValueError('private ZIP destination required')
    clock=clock_guard(clock_ms,inputs.get('now_ms'))
    # Existing package must be verified without touching a key OR allocating a new sequence.
    if os.path.lexists(output):
        return check(journal,output,previous,pins,registry_db=registry_db,clock_ms=clock,
                     bootstrap_security=bootstrap_security,**inputs)[1]
    current=dict(inputs,now_ms=clock())
    cycle.predecessor(previous,pins,bootstrap_security=bootstrap_security,**current)
    plan=candidate.reserve(journal,registry_db=registry_db,**current)
    wire,_=candidate.sign_reserved(journal,plan,key_supplier,registry_db=registry_db,clock_ms=clock,**current)
    updated,report=cycle.stage_snapshot(journal,plan,wire,previous,pins,registry_db=registry_db,
                                       bootstrap_security=bootstrap_security,**dict(inputs,now_ms=clock()))
    receipt=receipt_for(plan,report,bootstrap_security)
    def verify(path):
        return check(journal,path,previous,pins,registry_db=registry_db,clock_ms=clock,
                     bootstrap_security=bootstrap_security,**inputs)
    def final_gate():
        candidate.preflight(journal,plan,registry_db=registry_db,**dict(inputs,now_ms=clock()))
        if clock()>=candidate.milliseconds(plan['expires_at']):
            raise ValueError('candidate expired before handoff')
    write_new(output,dict(updated,**{RECEIPT:trust.canonical(receipt)}),verify,final_gate=final_gate)
    return receipt


def export(journal,package,output,previous,pins,*,registry_db,clock_ms,bootstrap_security=False,**inputs):
    """Write an exact public-assets-only ZIP, without review receipt or secrets."""
    clock=clock_guard(clock_ms,inputs.get('now_ms'))
    data,receipt=check(journal,package,previous,pins,registry_db=registry_db,clock_ms=clock,
                       bootstrap_security=bootstrap_security,**inputs)
    expected=receipt['stage']['files_sha256'];plan=receipt['plan']
    def verify(path):
        if host._inventory(read_archive(path,set(data),private=False))!=expected:
            raise ValueError('static export differs from verified package')
    def final_gate():
        checked,again=check(journal,package,previous,pins,registry_db=registry_db,clock_ms=clock,
                            bootstrap_security=bootstrap_security,**inputs)
        if checked!=data or again!=receipt or clock()>=candidate.milliseconds(plan['expires_at']):
            raise ValueError('handoff changed or expired during static export')
    output=Path(output)
    if os.path.lexists(output):
        verify(output);final_gate()
    else:
        write_new(output,data,verify,final_gate=final_gate)
    return {'schema':'pepouz.filterlab.candidate-static-export.v1','family':plan['family'],
            'sequence':plan['sequence'],'files_sha256':expected,
            'snapshot_sha256':host._identity(expected),'publication_authorized':False,
            'operational_approval':False}


def preflight_host(journal,package,previous,pins,*,registry_db,clock_ms,bootstrap_security=False,
                   allow_network=False,fetcher=None,**inputs):
    """Match the live predecessor before a separately authorized deployment."""
    clock=clock_guard(clock_ms,inputs.get('now_ms'))
    _,receipt=check(journal,package,previous,pins,registry_db=registry_db,clock_ms=clock,
                    bootstrap_security=bootstrap_security,**inputs)
    observed=host_readback.observe(pins,allow_network=allow_network,fetcher=fetcher)
    plan=receipt['plan']
    candidate.preflight(journal,plan,registry_db=registry_db,**dict(inputs,now_ms=clock()))
    if clock()>=candidate.milliseconds(plan['expires_at']):
        raise ValueError('candidate expired during host preflight')
    return {'schema':'pepouz.filterlab.candidate-host-preflight.v1','family':plan['family'],
            'sequence':plan['sequence'],'observed_snapshot_sha256':observed['snapshot_sha256'],
            'target_snapshot_sha256':receipt['stage']['snapshot_sha256'],'transport':observed['transport'],
            'status':'PREDECESSOR_MATCHED_QUALIFICATION_ONLY','publication_authorized':False,
            'operational_approval':False}


def readback(journal,package,previous,pins,*,registry_db,clock_ms,bootstrap_security=False,
             allow_network=False,fetcher=None,**inputs):
    """Check the real host against a reverified private handoff; no key or write."""
    clock=clock_guard(clock_ms,inputs.get('now_ms'))
    _,receipt=check(journal,package,previous,pins,registry_db=registry_db,clock_ms=clock,
                    bootstrap_security=bootstrap_security,**inputs)
    report=host_readback.observe(receipt['stage']['files_sha256'],allow_network=allow_network,fetcher=fetcher)
    plan=receipt['plan']
    candidate.preflight(journal,plan,registry_db=registry_db,**dict(inputs,now_ms=clock()))
    if clock()>=candidate.milliseconds(plan['expires_at']):
        raise ValueError('candidate expired during host readback')
    return dict(report,family=plan['family'],sequence=plan['sequence'])


def read_public(path,limit):
    path=Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError('regular public input required')
    with path.open('rb') as stream:data=stream.read(limit+1)
    if not 0<len(data)<=limit:raise ValueError('public input size')
    return data


def load_request(review_dir,snapshot_dir,pins_path,pins_sha256):
    """Read an independently pinned public request; exact directory inventories."""
    raw=read_public(pins_path,RECEIPT_LIMIT)
    if not trust.hexhash(pins_sha256) or trust.digest(raw)!=pins_sha256:
        raise ValueError('independent request pin mismatch')
    p=json.loads(raw)
    fields={'schema','root_sha256','policy_epoch','policy_sha256','grant_sha256','review_sha256',
            'psl_sha256','family','accepted_sequence','snapshot_sha256','bootstrap_security'}
    if (type(p) is not dict or trust.canonical(p)!=raw or set(p)!=fields or p['schema']!='pepouz.filterlab.candidate-input.v1' or
        p['family'] not in trust.FAMILIES or not trust.number(p['policy_epoch'],1) or
        not trust.number(p['accepted_sequence']) or type(p['bootstrap_security']) is not bool or
        any(not trust.hexhash(p[k]) for k in ('root_sha256','policy_sha256','grant_sha256','review_sha256','psl_sha256'))):
        raise ValueError('invalid independent request')
    pins=p['snapshot_sha256']
    if (type(pins) is not dict or set(pins) not in (host.ADS_ONLY,set(host.LIMITS)) or
        any(not trust.hexhash(v) for v in pins.values())):
        raise ValueError('invalid predecessor inventory')
    review_dir,snapshot_dir=Path(review_dir),Path(snapshot_dir)
    limits={'policy.json':65536,'policy.sig':2048,'root-public.pem':16384,'grant.json':8192,'grant.sig':512,
            'reviewer-public.pem':16384,'review.json':8192,'review.sig':512,
            'candidate.zip':REQUEST_LIMIT,'ATTRIBUTION.txt':65536,'public_suffix_list.dat':4194304,
            **{f+'-public.pem':16384 for f in trust.FAMILIES}}
    for folder,names in ((review_dir,limits),(snapshot_dir,pins)):
        if folder.is_symlink() or not folder.is_dir() or {x.name for x in folder.iterdir()}!=set(names):
            raise ValueError('unexpected public directory inventory')
    data={n:read_public(review_dir/n,k) for n,k in limits.items()}
    previous={n:read_public(snapshot_dir/n,host.LIMITS[n]) for n in pins}
    if host._inventory(previous)!=pins or any(trust.digest(data[n])!=p[k] for n,k in (
        ('root-public.pem','root_sha256'),('policy.json','policy_sha256'),('grant.json','grant_sha256'),
        ('review.json','review_sha256'),('public_suffix_list.dat','psl_sha256'))):
        raise ValueError('independent request contents changed')
    if json.loads(data['review.json']).get('family')!=p['family']:
        raise ValueError('request family differs')
    args=dict(policy_document=data['policy.json'],policy_signature=data['policy.sig'],root_key=data['root-public.pem'],
              root_pin=p['root_sha256'],checkpoint=(p['policy_epoch'],p['policy_sha256']),
              family_keys={f:data[f+'-public.pem'] for f in trust.FAMILIES},grant=data['grant.json'],
              grant_signature=data['grant.sig'],grant_pin=p['grant_sha256'],reviewer_key=data['reviewer-public.pem'],
              review=data['review.json'],review_signature=data['review.sig'],bundle=data['candidate.zip'],
              attribution=data['ATTRIBUTION.txt'],psl=review_dir/'public_suffix_list.dat',
              psl_hash=p['psl_sha256'],accepted_sequence=p['accepted_sequence'])
    return previous,pins,p['bootstrap_security'],args


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['stage','verify','export','preflight','readback'])
    for name in ('review-dir','snapshot-dir','pins','journal','registry','package'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--pins-sha256',required=True)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--delegated-key',type=Path)
    parser.add_argument('--authorize-local-delegated-signature',action='store_true')
    parser.add_argument('--allow-network',action='store_true')
    a=parser.parse_args(argv)
    try:
        if ((a.action=='stage')!=(a.authorize_local_delegated_signature and a.delegated_key is not None) or
            (a.action=='export')!=(a.output is not None) or
            (a.action in ('preflight','readback'))!=a.allow_network or
            (a.action!='stage' and (a.delegated_key is not None or a.authorize_local_delegated_signature))):
            raise ValueError('explicit local signing or key-free verification required')
        previous,pins,bootstrap,args=load_request(a.review_dir,a.snapshot_dir,a.pins,a.pins_sha256)
        if a.registry.is_symlink() or not a.registry.is_file() or a.journal.is_symlink():
            raise ValueError('separate protected journal and registry required')
        if a.journal.exists() and a.journal.samefile(a.registry):
            raise ValueError('registry cannot be the journal')
        if not a.journal.exists():
            if a.action!='stage':raise ValueError('existing journal required')
            fd=os.open(a.journal,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
        st=a.journal.stat()
        if not stat.S_ISREG(st.st_mode) or (os.name!='nt' and st.st_mode & 0o077):
            raise ValueError('protected journal required')
        def clock():return time.time_ns()//1000000
        args.update(now_ms=clock(),clock_ms=clock,bootstrap_security=bootstrap)
        with closing(sqlite3.connect(a.registry.resolve().as_uri()+'?mode=ro',uri=True)) as registry, \
             closing(sqlite3.connect(a.journal,isolation_level=None)) as journal:
            args['registry_db']=registry
            if a.action=='stage':
                result=stage(journal,a.package,previous,pins,lambda f,d:a.delegated_key,**args)
            elif a.action=='verify':
                _,result=check(journal,a.package,previous,pins,**args)
            elif a.action=='export':
                result=export(journal,a.package,a.output,previous,pins,**args)
            elif a.action=='preflight':
                result=preflight_host(journal,a.package,previous,pins,allow_network=True,**args)
            else:
                result=readback(journal,a.package,previous,pins,allow_network=True,**args)
        print(trust.canonical(result).decode('ascii'))
        return 0
    except (OSError,ValueError,TypeError,KeyError,AttributeError,sqlite3.Error,zipfile.BadZipFile,subprocess.SubprocessError,http.client.HTTPException):
        print('Candidate handoff refused; no publication.')
        return 1


if __name__=='__main__':
    raise SystemExit(main())
