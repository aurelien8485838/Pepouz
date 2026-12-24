"""Authenticated review-to-signing bridge for changed candidates; qualification only.

An offline root delegates finite review authority to a separate reviewer key.
That reviewer authenticates each exact candidate, not an unrestricted signing
command. The online family signer can never grant its own review. No network,
production key provisioning, publication or implicit activation is provided.
"""
from datetime import datetime, timezone, timedelta
import io
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile

import registry as r
import recovery
import renewal_authorization as renewal
import signing_plan as plans
import trust_policy as trust

GRANT_FIELDS = {'schema','policy_sha256','reviewer_key_sha256','families','issued_ms',
                'expires_ms','maximum_sequence'}
REVIEW_FIELDS = {'schema','grant_sha256','family','source','bundle_sha256','body_sha256',
                 'attribution_sha256','psl_sha256','accepted_sequence','maximum_sequence',
                 'issued_ms','expires_ms','rights_reviewed','corpus_reviewed'}


def signed_document(document, signature, key, fields):
    if (type(document) is not bytes or not 0<len(document)<=8192 or
        type(signature) is not bytes or not 256<=len(signature)<=512):
        raise ValueError('review document bounds')
    with tempfile.TemporaryDirectory(prefix='pepouz-candidate-review-') as tmp:
        pub,sig,msg=(Path(tmp)/n for n in ('public','signature','document'))
        pub.write_bytes(key);sig.write_bytes(signature);msg.write_bytes(document)
        if subprocess.run(['openssl','dgst','-sha256','-verify',str(pub),'-signature',str(sig),str(msg)],
                          capture_output=True,timeout=15).returncode:
            raise ValueError('review signature rejected')
    value=json.loads(document)
    if type(value) is not dict or set(value)!=fields or trust.canonical(value)!=document:
        raise ValueError('noncanonical review document')
    return value


def utc(ms):
    return datetime.fromtimestamp(ms//1000,timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def milliseconds(stamp):
    return int(r.stamp(stamp).timestamp())*1000


def authenticate_grant(*,policy_document,policy_signature,root_key,root_pin,checkpoint,family_keys,
                       grant,grant_signature,grant_pin,reviewer_key,now_ms):
    policy=trust.verify(policy_document,policy_signature,root_key,root_pin,checkpoint,family_keys,now_ms)
    if not trust.hexhash(grant_pin) or trust.digest(grant)!=grant_pin:
        raise ValueError('independent reviewer grant pin')
    g=signed_document(grant,grant_signature,root_key,GRANT_FIELDS)
    if (g['schema']!='pepouz.filterlab.candidate-review.grant.v1' or g['policy_sha256']!=checkpoint[1] or
        type(g['families']) is not list or not g['families'] or
        any(type(f) is not str or f not in trust.FAMILIES for f in g['families']) or
        g['families']!=sorted(set(g['families'])) or
        not all(trust.number(g[k],1) for k in ('issued_ms','expires_ms','maximum_sequence')) or
        not policy['issued_ms']<=g['issued_ms']<=now_ms<g['expires_ms']<=policy['expires_ms']):
        raise ValueError('reviewer grant scope or expiry')
    reviewer_id,_=trust.identity(reviewer_key,g['reviewer_key_sha256'])
    root_id,_=trust.identity(root_key,root_pin)
    if reviewer_id in {root_id,*(e['modulus_id'] for e in policy['families'].values()),*policy['revoked']}:
        raise ValueError('reviewer must be a distinct unrevoked key')
    return policy,g


def authenticate(*,policy_document,policy_signature,root_key,root_pin,checkpoint,family_keys,
                 grant,grant_signature,grant_pin,reviewer_key,review,review_signature,
                 bundle,attribution,psl,psl_hash,accepted_sequence,now_ms):
    policy,g=authenticate_grant(policy_document=policy_document,policy_signature=policy_signature,
        root_key=root_key,root_pin=root_pin,checkpoint=checkpoint,family_keys=family_keys,
        grant=grant,grant_signature=grant_signature,grant_pin=grant_pin,reviewer_key=reviewer_key,now_ms=now_ms)
    a=signed_document(review,review_signature,reviewer_key,REVIEW_FIELDS)
    family=a['family']
    if (a['schema']!='pepouz.filterlab.candidate-review.approval.v1' or a['grant_sha256']!=grant_pin or
        not isinstance(family,str) or family not in g['families'] or
        a['rights_reviewed'] is not True or a['corpus_reviewed'] is not True or
        not all(trust.number(a[k]) for k in ('issued_ms','expires_ms','accepted_sequence','maximum_sequence')) or
        not g['issued_ms']<=a['issued_ms']<=now_ms<a['expires_ms']<=g['expires_ms']):
        raise ValueError('candidate approval scope or expiry')
    entry=policy['families'][family]
    if (a['source']!=entry['source'] or not trust.number(accepted_sequence) or
        a['accepted_sequence']!=accepted_sequence or
        not entry['floor']<=accepted_sequence<a['maximum_sequence']<=g['maximum_sequence']):
        raise ValueError('candidate approval sequence or source')
    if (type(bundle) is not bytes or len(bundle)>sum(plans.LIMITS.values())+65536 or
        type(attribution) is not bytes or not 0<len(attribution)<=65536 or
        not all(trust.hexhash(a[k]) for k in ('bundle_sha256','body_sha256','attribution_sha256','psl_sha256')) or
        trust.digest(bundle)!=a['bundle_sha256'] or trust.digest(attribution)!=a['attribution_sha256'] or
        psl_hash!=a['psl_sha256']):
        raise ValueError('candidate approval inputs changed')
    now=utc(now_ms);cap=utc(a['expires_ms'])
    manifest=plans.inspect(bundle,a['bundle_sha256'],family,now,
                          (r.stamp(now)+timedelta(seconds=1)).strftime('%Y-%m-%dT%H:%M:%SZ'))
    if manifest['body_sha256']!=a['body_sha256'] or milliseconds(manifest['as_of'])>a['issued_ms']:
        raise ValueError('approval does not bind qualified body')
    with zipfile.ZipFile(io.BytesIO(bundle)) as z:
        body=z.read('candidate.txt')
    verify_serving_format(body,family,psl,psl_hash,a['body_sha256'])
    if r.stamp(cap)<=r.stamp(now):
        raise ValueError('review expiry')
    return policy,a,body,now,cap


def verify_serving_format(body,family,psl,psl_hash,body_pin):
    """Same serving format/PSL gate for draft and signed review."""
    signer=recovery.crypto.signer
    suffixes=signer.suffixes.load(psl,psl_hash)
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/'body';path.write_bytes(body)
        result=signer.qualify.inspect(path,lambda domain:signer.suffixes.blocked(domain,suffixes),family=family)
    if result['sha256']!=body_pin:
        raise ValueError('reviewed candidate format')


def draft_review(*,registry_db,policy_document,policy_signature,root_key,root_pin,checkpoint,
                 family_keys,grant,grant_signature,grant_pin,reviewer_key,family,
                 bundle,bundle_pin,attribution,attribution_pin,psl,psl_hash,
                 accepted_sequence,maximum_sequence,maximum_expiry_ms,now_ms):
    """Prepare exact unsigned review fields, without granting or consuming authority.

    The two attestations are always false. A real independent reviewer must
    establish them and sign the exact final document; the signer rechecks all
    current evidence and the real journal regardless of this preview.
    """
    import sqlite3
    policy,g=authenticate_grant(policy_document=policy_document,policy_signature=policy_signature,
        root_key=root_key,root_pin=root_pin,checkpoint=checkpoint,family_keys=family_keys,
        grant=grant,grant_signature=grant_signature,grant_pin=grant_pin,reviewer_key=reviewer_key,now_ms=now_ms)
    if (family not in g['families'] or not all(trust.number(n) for n in
            (accepted_sequence,maximum_sequence,maximum_expiry_ms,now_ms)) or
        not policy['families'][family]['floor']<=accepted_sequence<maximum_sequence<=g['maximum_sequence'] or
        not now_ms<maximum_expiry_ms<=g['expires_ms']):
        raise ValueError('draft authority bounds')
    if (type(bundle) is not bytes or not 0<len(bundle)<=sum(plans.LIMITS.values())+65536 or
        type(attribution) is not bytes or not 0<len(attribution)<=65536 or
        any(not trust.hexhash(x) for x in (bundle_pin,attribution_pin,psl_hash)) or
        trust.digest(bundle)!=bundle_pin or trust.digest(attribution)!=attribution_pin):
        raise ValueError('draft input pins')
    now=utc(now_ms)
    manifest=plans.inspect(bundle,bundle_pin,family,now,
                          (r.stamp(now)+timedelta(seconds=1)).strftime('%Y-%m-%dT%H:%M:%SZ'))
    with zipfile.ZipFile(io.BytesIO(bundle)) as z:
        body=z.read('candidate.txt')
    verify_serving_format(body,family,psl,psl_hash,manifest['body_sha256'])
    # In-memory journal only: the preview cannot consume the real sequence.
    ephemeral=sqlite3.connect(':memory:',isolation_level=None)
    try:
        preview=plans.reserve_auto(ephemeral,bundle,bundle_pin,family,policy['families'][family]['source'],
            accepted_sequence,now,utc(maximum_expiry_ms),registry_db=registry_db,
            _maximum_sequence=maximum_sequence)
    finally:
        ephemeral.close()
    expiry=milliseconds(preview['expires_at'])
    if expiry<=now_ms:
        raise ValueError('draft validity exhausted')
    draft={'schema':'pepouz.filterlab.candidate-review.approval.v1','grant_sha256':grant_pin,
           'family':family,'source':policy['families'][family]['source'],'bundle_sha256':bundle_pin,
           'body_sha256':manifest['body_sha256'],'attribution_sha256':attribution_pin,'psl_sha256':psl_hash,
           'accepted_sequence':accepted_sequence,'maximum_sequence':maximum_sequence,
           'issued_ms':now_ms,'expires_ms':expiry,'rights_reviewed':False,'corpus_reviewed':False}
    return {'schema':'pepouz.filterlab.unsigned-review-draft.v1','draft':draft,
            'safe_expiry_ms':expiry,'sequence_consumed':False,'independent_review_required':True,
            'signature_performed':False,'publication_authorized':False,'operational_approval':False}


def reserve(db, *, registry_db, **inputs):
    _,a,_,now,cap=authenticate(**inputs)
    return plans.reserve_auto(db,inputs['bundle'],a['bundle_sha256'],a['family'],a['source'],
                              inputs['accepted_sequence'],now,cap,registry_db=registry_db,
                              _maximum_sequence=a['maximum_sequence'])


def preflight(db, plan, *, registry_db, **inputs):
    policy,a,body,now,cap=authenticate(**inputs)
    plans.verify_reserved(db,plan,inputs['bundle'],a['bundle_sha256'],a['family'],a['source'],
                          inputs['accepted_sequence'],now,cap,registry_db=registry_db)
    expiry=milliseconds(plan['expires_at'])
    if plan['sequence']>a['maximum_sequence'] or expiry>a['expires_ms']:
        raise ValueError('reservation outside review authority')
    checked=trust.signing_preflight(inputs['policy_document'],inputs['policy_signature'],inputs['root_key'],
        inputs['root_pin'],inputs['checkpoint'],inputs['family_keys'],inputs['now_ms'],
        family=a['family'],source=a['source'],sequence=plan['sequence'],expires_ms=expiry,
        external_floor=inputs['accepted_sequence'],body=body,reviewed_body_sha256=a['body_sha256'])
    if checked['canonical_sha256']!=plan['canonical_sha256']:
        raise ValueError('canonical reservation mismatch')
    return policy,a,body,checked


def review_signed(db, plan, wire, *, registry_db, **inputs):
    policy,a,body,checked=preflight(db,plan,registry_db=registry_db,**inputs)
    if (type(wire) is not bytes or not 0<len(wire)<=2048 or
        trust.digest(b'\n'.join(wire.split(b'\n')[:6])+b'\n')!=plan['canonical_sha256']):
        raise ValueError('signed candidate differs from reservation')
    pins={f:(inputs['family_keys'][f],e['source'],e['key_sha256'],a['body_sha256'])
          for f,e in policy['families'].items()}
    family=a['family']
    verified=recovery._single(family,(wire,body),pins,inputs['psl'],inputs['psl_hash'],
                               inputs['now_ms'],inputs['accepted_sequence'])
    if (verified['sequence'],verified['expires_ms'])!=(plan['sequence'],checked['expires_ms']):
        raise ValueError('signed candidate identity mismatch')
    prefix='signed-'+family
    return {'schema':'pepouz.filterlab.candidate-review.receipt.v1','family':family,
            'reservation_sha256':trust.digest(trust.canonical(plan)),
            'review_sha256':trust.digest(inputs['review']),'grant_sha256':inputs['grant_pin'],
            'verified':verified,'hosting_files_sha256':{prefix+'-manifest.txt':trust.digest(wire),
                prefix+'-domains.txt':a['body_sha256'],prefix+'-ATTRIBUTION.txt':a['attribution_sha256']},
            'operational_approval':False,'publication_authorized':False}


def sign_reserved(db, plan, key_supplier, *, registry_db, clock_ms, **inputs):
    if not callable(key_supplier) or not callable(clock_ms) or not trust.number(inputs.get('now_ms')):
        raise ValueError('signing clock and key supplier required')
    latest=inputs['now_ms']
    def fresh():
        nonlocal latest
        now=clock_ms()
        if not trust.number(now) or now<latest:
            raise ValueError('backwards signing clock')
        latest=now
        current=dict(inputs,now_ms=now)
        return current,preflight(db,plan,registry_db=registry_db,**current)
    current,(_,a,_,_)=fresh()
    family=a['family']
    expected=trust.identity(current['family_keys'][family],
                            trust.digest(current['family_keys'][family]))[1]
    supplied=key_supplier(family,expected)
    fresh()
    key,identity=renewal.protected_key(supplied,expected)
    current,(_,a,body,checked)=fresh()
    renewal.assert_key_unchanged(key,identity)
    wire,_=trust.sign_reviewed_family(current['policy_document'],current['policy_signature'],
        current['root_key'],current['root_pin'],current['checkpoint'],current['family_keys'],current['now_ms'],
        family=family,body=body,reviewed_body_sha256=a['body_sha256'],sequence=plan['sequence'],
        expires_ms=checked['expires_ms'],external_floor=current['accepted_sequence'],private_key=key,
        psl=current['psl'],psl_hash=current['psl_hash'])
    current,_=fresh()
    receipt=review_signed(db,plan,wire,registry_db=registry_db,**current)
    finished=clock_ms()
    if not trust.number(finished) or not latest<=finished<milliseconds(plan['expires_at']):
        raise ValueError('signing deadline passed during verification')
    return wire,receipt
