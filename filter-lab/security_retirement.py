"""Authenticated Security withdrawal rehearsal; no live deployment/signing key.

A root-authorized, exact image transition raises the independent policy floor,
burns pending reservations, removes the three Security endpoints atomically,
and leaves Ads byte-for-byte unchanged. Legacy phones are not changed by
this simulation; their already cached feed remains subject to its expiry.
"""
import re

import candidate_authorization as review
import candidate_cycle
import candidate_package
import host_readback
import recovery
import renewal_cycle as host
import sequence_journal as journal
import trust_policy as trust

FIELDS={'schema','previous_policy_sha256','next_policy_sha256','previous_snapshot_sha256',
        'accepted_sequence','retirement_floor','psl_sha256','reason','issued_ms','expires_ms'}
REASONS={'source_withdrawal','false_positive','compromise','qualification_failed'}
SECURITY={'signed-security-manifest.txt','signed-security-domains.txt','signed-security-ATTRIBUTION.txt'}


def inspect(previous,pins,*,old_policy,old_signature,old_checkpoint,old_keys,
            next_policy,next_signature,next_checkpoint,next_keys,
            root_key,root_pin,authorization,authorization_signature,authorization_pin,
            psl,psl_hash,now_ms):
    if host._inventory(previous)!=pins or set(previous)!=set(host.LIMITS):
        raise ValueError('complete independently pinned predecessor required')
    if not trust.hexhash(authorization_pin) or trust.digest(authorization)!=authorization_pin:
        raise ValueError('independent retirement authorization pin required')
    old=trust.verify(old_policy,old_signature,root_key,root_pin,old_checkpoint,old_keys,now_ms)
    new=trust.verify(next_policy,next_signature,root_key,root_pin,next_checkpoint,next_keys,now_ms)
    trust.transition(old,new)
    if new['families']['advertising']!=old['families']['advertising']:
        raise ValueError('retirement must preserve Ads policy')
    if set(new['revoked'])-set(old['revoked'])- {old['families']['security']['modulus_id']}:
        raise ValueError('unrelated revocation during Security retirement')
    a=review.signed_document(authorization,authorization_signature,root_key,FIELDS)
    if (a['schema']!='pepouz.filterlab.security-retirement.v1' or
        a['previous_policy_sha256']!=old_checkpoint[1] or a['next_policy_sha256']!=next_checkpoint[1] or
        a['previous_snapshot_sha256']!=host._identity(pins) or a['psl_sha256']!=psl_hash or
        not isinstance(a['reason'],str) or a['reason'] not in REASONS or
        not all(trust.number(a[k],1) for k in ('accepted_sequence','retirement_floor','issued_ms','expires_ms')) or
        not old['families']['security']['floor']<a['accepted_sequence']<a['retirement_floor']<trust.MAX or
        a['retirement_floor']!=new['families']['security']['floor'] or
        not new['issued_ms']<=a['issued_ms']<=now_ms<a['expires_ms']<=min(old['expires_ms'],new['expires_ms'])):
        raise ValueError('retirement scope, time, reason or policy floor')
    manifest=previous['signed-security-manifest.txt'];body=previous['signed-security-domains.txt']
    fields=manifest.split(b'\n')
    if len(fields)!=8 or not re.fullmatch(rb'[1-9][0-9]{0,18}',fields[3]):
        raise ValueError('invalid predecessor expiry')
    expiry=int(fields[3])
    if not trust.number(expiry,1):raise ValueError('invalid predecessor expiry')
    keys={f:(old_keys[f],entry['source'],entry['key_sha256'],trust.digest(body))
          for f,entry in old['families'].items()}
    # Verify old bytes at their last valid millisecond if already expired.
    # This authenticates history, not current freshness.
    result=recovery._single('security',(manifest,body),keys,psl,psl_hash,
                            min(now_ms,expiry-1),a['accepted_sequence']-1)
    if result['sequence']!=a['accepted_sequence']:
        raise ValueError('retirement predecessor differs from authorized sequence')
    updated={n:b for n,b in previous.items() if n not in SECURITY}
    new_pins=host._inventory(updated)
    return updated,{'schema':'pepouz.filterlab.security-retirement.receipt.v1',
        'retired_sequence':a['accepted_sequence'],'retirement_floor':a['retirement_floor'],
        'next_checkpoint':list(next_checkpoint),'authorization_sha256':authorization_pin,
        'previous_snapshot_sha256':host._identity(pins),'snapshot_sha256':host._identity(new_pins),
        'files_sha256':new_pins,'removed_endpoints':sorted(SECURITY),'ads_preserved':True,
        'cached_clients_revoked':False,'publication_authorized':False,'operational_approval':False}


def retire(host_db,journal_db,previous,pins,*,clock_ms,**inputs):
    """Fail closed: durable fence first, CAS second; retry same authorized image.

    If host CAS fails, do not roll the floor back or reuse old reservations.
    An acknowledgement lost after commit can be recovered without a key.
    """
    candidate_cycle.separate(host_db,journal_db)
    if not callable(clock_ms) or not trust.number(inputs.get('now_ms')):raise ValueError('trusted clock required')
    last=inputs['now_ms']
    def clock():
        nonlocal last
        value=clock_ms()
        if not trust.number(value) or value<last:raise ValueError('retirement clock rollback')
        last=value
        return value
    updated,receipt=inspect(previous,pins,**dict(inputs,now_ms=clock()))
    new_pins=receipt['files_sha256']
    # Accept only the independently reconstructed old or exact new image.
    host_db.execute('BEGIN')
    try:
        current,current_pins=host._read(host_db)
        if not ((current==previous and current_pins==pins) or (current==updated and current_pins==new_pins)):
            raise ValueError('host differs from retirement snapshots')
        host_db.commit()
    except BaseException:
        host_db.rollback();raise
    journal.retire(journal_db,'security',receipt['retirement_floor'],receipt['authorization_sha256'])
    def gate():
        _,confirmed=inspect(previous,pins,**dict(inputs,now_ms=clock()))
        if confirmed!=receipt:raise ValueError('retirement identity changed')
    if current_pins==pins:
        host._activate(host_db,pins,updated,new_pins,gate)
    else:
        gate()
    return dict(receipt,local_atomic_retirement=True)


def readback(receipt,receipt_pin,*,allow_network=False,fetcher=None):
    """Require absence of all three retired endpoints plus exact peer assets."""
    if (type(receipt) is not dict or not trust.hexhash(receipt_pin) or trust.digest(trust.canonical(receipt))!=receipt_pin or receipt.get('schema')!='pepouz.filterlab.security-retirement.receipt.v1'
        or receipt.get('removed_endpoints')!=sorted(SECURITY) or receipt.get('ads_preserved') is not True
        or type(receipt.get('files_sha256')) is not dict or set(receipt['files_sha256'])!=host.ADS_ONLY
        or receipt.get('snapshot_sha256')!=host._identity(receipt['files_sha256'])):
        raise ValueError('invalid independently verified retirement receipt')
    result=host_readback.observe(receipt['files_sha256'],allow_network=allow_network,fetcher=fetcher)
    return dict(result,security_endpoints_absent=True,cached_clients_revoked=False)

def export(host_db,journal_db,output,previous,pins,*,clock_ms,**inputs):
    """Key-free public image ZIP after local retirement; no upload or overwriting.

    Require the same signed retirement authority, exact simulated image,
    and unchanged durable fence. A new reservation prevents stale export.
    """
    from pathlib import Path
    candidate_cycle.separate(host_db,journal_db)
    clock=candidate_package.clock_guard(clock_ms,inputs.get('now_ms'))
    updated,receipt=inspect(previous,pins,**dict(inputs,now_ms=clock()))
    def gate():
        _,confirmed=inspect(previous,pins,**dict(inputs,now_ms=clock()))
        if confirmed!=receipt or host.observe(host_db,receipt['files_sha256'])!=updated:
            raise ValueError('retirement result changed')
        journal_db.execute('BEGIN')
        try:
            if journal.retirement_floor(journal_db,'security')!=receipt['retirement_floor']:
                raise ValueError('retirement fence missing or changed')
            high=journal.state(journal_db,'security')[0]
            binding=journal_db.execute("SELECT authorization_sha256 FROM retirement_fence WHERE family='security'").fetchone()
            if high!=receipt['retirement_floor'] or not binding or binding[0]!=receipt['authorization_sha256']:
                raise ValueError('retirement superseded or unbound')
            journal_db.commit()
        except BaseException:
            journal_db.rollback();raise
    gate()
    output=Path(output)
    def verify(path):
        if candidate_package.read_archive(path,host.ADS_ONLY,private=False)!=updated:
            raise ValueError('retirement archive differs')
    candidate_package.write_new(output,updated,verify,final_gate=gate)
    return dict(receipt,archive_sha256=trust.digest(output.read_bytes()),archive_public_files_only=True)
