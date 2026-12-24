"""Local rehearsal only: transactional retention of a verified signed pair.

External pins, reviewed digests and accepted sequence floors must come from an
independent trusted record. This module neither establishes trust nor publishes.
"""
import sqlite3
import tempfile
from pathlib import Path
import rehearsal_crypto as crypto
import registry as r

FAMILIES = ('security', 'advertising')


def connect(path):
    db = sqlite3.connect(path, isolation_level=None)
    try:
        db.execute('PRAGMA synchronous=FULL')
        db.execute('CREATE TABLE IF NOT EXISTS retained (family TEXT PRIMARY KEY, sequence INTEGER NOT NULL, manifest BLOB NOT NULL, body BLOB NOT NULL)')
        return db
    except BaseException:
        db.close()
        raise


def _verify(pairs, policy, psl, psl_hash, now, floors):
    if set(pairs) != set(FAMILIES) or set(policy) != set(FAMILIES) or set(floors) != set(FAMILIES):
        raise ValueError('both families required')
    with tempfile.TemporaryDirectory(prefix='pepouz-retention-') as tmp:
        args = {}
        for family in FAMILIES:
            manifest, body = pairs[family]
            key, source, pin, reviewed = policy[family]
            floor = floors[family]
            if type(floor) is not int or not 0 <= floor < 2**63:
                raise ValueError('invalid independent floor')
            root = Path(tmp)/family
            root.mkdir()
            for name, data, limit in [('manifest',manifest,2048),('body',body,4194304),('public',key,16384)]:
                if type(data) is not bytes or not 0 < len(data) <= limit:
                    raise ValueError('invalid retained size')
                (root/name).write_bytes(data)
            args[family] = (root/'manifest',root/'body',root/'public',source,floor,pin,reviewed)
        return crypto.verifier.verify_bundle(args['security'],args['advertising'],psl,psl_hash,now)


def _rows(db):
    return {f:(seq,m,b) for f,seq,m,b in db.execute('SELECT family,sequence,manifest,body FROM retained')}


def retain(db, pairs, policy, psl, psl_hash, now, external_floors):
    """Strictly newer joint pair; failure leaves the prior transaction intact.

    Floors supplied here are last accepted sequences (exclusive for replacement).
    No official signing, automatic downgrade or publishing path exists.
    """
    if db.in_transaction:
        raise ValueError('unexpected transaction')
    db.execute('BEGIN IMMEDIATE')
    try:
        old = _rows(db)
        if old and set(old) != set(FAMILIES):
            raise ValueError('incomplete retained generation')
        if set(external_floors) != set(FAMILIES) or any(type(v) is not int or not 0 <= v < 2**63 for v in external_floors.values()):
            raise ValueError('invalid independent floors')
        floors = {f:max(external_floors[f],old[f][0] if old else 0) for f in FAMILIES}
        verified = _verify(pairs,policy,psl,psl_hash,now,floors)
        for f in FAMILIES:
            db.execute('INSERT OR REPLACE INTO retained VALUES (?,?,?,?)',(f,verified[f]['sequence'],*pairs[f]))
        db.commit()
    except BaseException:
        db.rollback()
        raise
    return {'families':verified,'publication':'forbidden','operational_approval':False}


def recover(db, policy, psl, psl_hash, now, external_floors):
    """Reverify current pair, never serve expired, corrupt or older bytes.

    External floors are inclusive for reading the last accepted generation.
    A lost/corrupt store is not silently recreated or rolled back by this call.
    """
    old = _rows(db)
    if set(old) != set(FAMILIES) or set(external_floors) != set(FAMILIES):
        raise ValueError('missing retained generation or independent floors')
    for f in FAMILIES:
        floor = external_floors[f]
        if type(floor) is not int or not 0 <= floor <= old[f][0] < 2**63 or old[f][0] < 1:
            raise ValueError('retained rollback or invalid floor')
    pairs = {f:old[f][1:] for f in FAMILIES}
    result = _verify(pairs,policy,psl,psl_hash,now,{f:old[f][0]-1 for f in FAMILIES})
    if any(result[f]['sequence'] != old[f][0] for f in FAMILIES):
        raise ValueError('retained metadata mismatch')
    return {'families':result,'publication':'forbidden','operational_approval':False}


def _single(family, pair, policy, psl, psl_hash, now, floor):
    if family not in FAMILIES or set(policy) != set(FAMILIES):
        raise ValueError('invalid family or missing trust anchors')
    if type(floor) is not int or not 0 <= floor < 2**63:
        raise ValueError('invalid independent floor')
    peer = next(f for f in FAMILIES if f != family)
    key, source, pin, reviewed = policy[family]
    peer_key, _, peer_pin, _ = policy[peer]
    manifest, body = pair
    with tempfile.TemporaryDirectory(prefix='pepouz-family-') as tmp:
        root = Path(tmp)
        for name,data,limit in [('manifest',manifest,2048),('body',body,4194304),('key',key,16384),('peer',peer_key,16384)]:
            if type(data) is not bytes or not 0 < len(data) <= limit:
                raise ValueError('invalid retained size')
            (root/name).write_bytes(data)
        args = (root/'manifest',root/'body',root/'key',source,floor,pin,reviewed)
        return crypto.verifier.verify_family(family,args,root/'peer',peer_pin,psl,psl_hash,now)


def retain_family(db, family, pair, policy, psl, psl_hash, now, external_floor):
    """Independent rehearsal replacement; peer feed need not exist or be fresh."""
    if family not in FAMILIES or type(external_floor) is not int or not 0 <= external_floor < 2**63 or db.in_transaction:
        raise ValueError('invalid family, floor or transaction')
    db.execute('BEGIN IMMEDIATE')
    try:
        old = db.execute('SELECT sequence FROM retained WHERE family=?',(family,)).fetchone()
        floor = max(external_floor,old[0] if old else 0)
        result = _single(family,pair,policy,psl,psl_hash,now,floor)
        db.execute('INSERT OR REPLACE INTO retained VALUES (?,?,?,?)',(family,result['sequence'],*pair))
        db.commit()
    except BaseException:
        db.rollback()
        raise
    return {'families':{family:result},'publication':'forbidden','operational_approval':False}


def recover_family(db, family, policy, psl, psl_hash, now, external_floor):
    """Verify only requested family's bytes; still require distinct pinned keys."""
    if family not in FAMILIES or type(external_floor) is not int or not 0 <= external_floor < 2**63 or db.in_transaction:
        raise ValueError('invalid family, floor or transaction')
    old = db.execute('SELECT sequence,manifest,body FROM retained WHERE family=?',(family,)).fetchone()
    if not old or type(old[0]) is not int or not max(1,external_floor) <= old[0] < 2**63:
        raise ValueError('missing retained family or rollback')
    result = _single(family,old[1:],policy,psl,psl_hash,now,old[0]-1)
    if result['sequence'] != old[0]:
        raise ValueError('retained metadata mismatch')
    return {'families':{family:result},'publication':'forbidden','operational_approval':False}
