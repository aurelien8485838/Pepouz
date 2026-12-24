"""Private atomic static-image rehearsal for a newly qualified candidate.

No hosting API, production signing authority or deployment credentials.
The caller supplies independently retained snapshot pins and accepted sequence.
"""
from pathlib import Path
import re

import candidate_authorization as candidate
import recovery
import renewal_cycle as host
import trust_policy as trust


def separate(*connections):
    paths=[]
    for db in connections:
        if db.in_transaction or any(db is other for other,_ in paths):
            raise ValueError('separate idle rehearsal databases required')
        path=db.execute('PRAGMA database_list').fetchone()[2]
        for _,previous in paths:
            if path and previous and Path(path).samefile(previous):
                raise ValueError('separate idle rehearsal databases required')
        paths.append((db,path))


def predecessor(previous, pins, *, bootstrap_security=False, **inputs):
    """Authenticate the selected predecessor against its independent pins.

    An expired predecessor is checked at its last valid millisecond solely to
    authenticate the old bytes/floor; it is never reported as currently fresh.
    A first Security feed requires an explicit bootstrap and the policy floor.
    """
    if host._inventory(previous)!=pins:
        raise ValueError('independent predecessor pins required')
    policy,approval,body,_,_=candidate.authenticate(**inputs)
    family=approval['family'];prefix='signed-'+family
    accepted=inputs['accepted_sequence']
    filename=prefix+'-manifest.txt'
    if filename not in previous:
        if (family!='security' or bootstrap_security is not True or
            set(previous)!=host.ADS_ONLY or accepted!=policy['families'][family]['floor']):
            raise ValueError('explicit Security bootstrap at policy floor required')
        return family,body
    if bootstrap_security:
        raise ValueError('bootstrap requested for existing family')
    old=previous[filename];old_body=previous[prefix+'-domains.txt']
    fields=old.split(b'\n')
    if (len(fields)!=8 or not re.fullmatch(rb'[1-9][0-9]{0,18}',fields[3]) or
        not trust.number(accepted,1)):
        raise ValueError('invalid predecessor manifest or floor')
    expiry=int(fields[3])
    if not trust.number(expiry,1):
        raise ValueError('invalid predecessor expiry')
    old_pins={f:(inputs['family_keys'][f],e['source'],e['key_sha256'],trust.digest(old_body))
              for f,e in policy['families'].items()}
    previous_result=recovery._single(family,(old,old_body),old_pins,inputs['psl'],inputs['psl_hash'],
                                      min(inputs['now_ms'],expiry-1),accepted-1)
    if previous_result['sequence']!=accepted:
        raise ValueError('hosted predecessor differs from independently accepted sequence')
    return family,body


def stage_snapshot(journal, plan, signed, previous, pins, *, registry_db,
                   bootstrap_security=False, **inputs):
    family,body=predecessor(previous,pins,bootstrap_security=bootstrap_security,**inputs)
    receipt=candidate.review_signed(journal,plan,signed,registry_db=registry_db,**inputs)
    if receipt['family']!=family:
        raise ValueError('candidate family differs from plan')
    prefix='signed-'+family
    updated=dict(previous)
    updated.update({prefix+'-manifest.txt':signed,prefix+'-domains.txt':body,
                    prefix+'-ATTRIBUTION.txt':inputs['attribution']})
    new_pins=host._inventory(updated)
    if any(new_pins.get(n)!=p for n,p in receipt['hosting_files_sha256'].items()):
        raise ValueError('staged files differ from signed receipt')
    if any(updated[n]!=previous[n] for n in previous if not n.startswith(prefix)):
        raise ValueError('peer files changed')
    return updated,{'schema':'pepouz.filterlab.candidate-static.rehearsal.v1','family':family,
                    'sequence':plan['sequence'],'previous_snapshot_sha256':host._identity(pins),
                    'snapshot_sha256':host._identity(new_pins),'files_sha256':new_pins,
                    'receipt_sha256':trust.digest(trust.canonical(receipt)),
                    'peer_preserved':True,'peer_freshness_verified':False,
                    'operational_approval':False,'publication_authorized':False}


def tick(host_db,journal,independent_pins,key_supplier,*,registry_db,clock_ms,bootstrap_security=False,**inputs):
    """CAS complete local image, or leave predecessor untouched on failure."""
    separate(host_db,journal,registry_db)
    if not callable(clock_ms) or not callable(key_supplier) or not trust.number(inputs.get('now_ms')):
        raise ValueError('trusted clock and key supplier required')
    latest=inputs['now_ms']
    def clock():
        nonlocal latest
        value=clock_ms()
        if not trust.number(value) or value<latest:
            raise ValueError('candidate clock rollback')
        latest=value
        return value
    previous=host.observe(host_db,independent_pins)
    current=dict(inputs,now_ms=clock())
    predecessor(previous,independent_pins,bootstrap_security=bootstrap_security,**current)
    plan=candidate.reserve(journal,registry_db=registry_db,**current)
    signed,_=candidate.sign_reserved(journal,plan,key_supplier,registry_db=registry_db,clock_ms=clock,**current)
    updated,receipt=stage_snapshot(journal,plan,signed,previous,independent_pins,registry_db=registry_db,
                                   bootstrap_security=bootstrap_security,**dict(inputs,now_ms=clock()))
    def final_gate():
        # Under host CAS lock, revalidate the exact reservation and all evidence;
        # use separate databases so rollback of the host is always possible.
        candidate.preflight(journal,plan,registry_db=registry_db,**dict(inputs,now_ms=clock()))
        if clock()>=candidate.milliseconds(plan['expires_at']):
            raise ValueError('candidate expired during activation')
    host._activate(host_db,independent_pins,updated,receipt['files_sha256'],final_gate)
    return dict(receipt,local_atomic_activation=True)


def recover_activated(host_db,journal,previous,previous_pins,plan,*,registry_db,bootstrap_security=False,**inputs):
    """Recover lost local acknowledgement without a key or another activation."""
    separate(host_db,journal,registry_db)
    host_db.execute('BEGIN')
    try:
        current,current_pins=host._read(host_db)
        family=plan['family'];name='signed-'+family+'-manifest.txt'
        if name not in current or current.get(name)==previous.get(name):
            raise ValueError('no activated candidate successor')
        staged,receipt=stage_snapshot(journal,plan,current[name],previous,previous_pins,
                                      registry_db=registry_db,bootstrap_security=bootstrap_security,**inputs)
        if staged!=current or receipt['files_sha256']!=current_pins:
            raise ValueError('activated candidate differs from independently reconstructed stage')
        host_db.commit()
        return dict(receipt,local_atomic_activation=True)
    except BaseException:
        host_db.rollback()
        raise
