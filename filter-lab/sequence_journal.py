"""One private sequence high-water mark for both signing routes.

All reservation mutations happen in the caller's BEGIN IMMEDIATE transaction.
No keys, network access, production activation or cross-database merge.
"""
import json
import registry as r

MAX=2**63-1
FAMILIES={'advertising','security'}
TABLES={'rehearsal_sequences','automatic_signing_plans','unchanged_renewal','retirement_fence'}


def schema(db):
    tables={row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not tables<=TABLES or (bool({'automatic_signing_plans','retirement_fence'} & tables) and 'rehearsal_sequences' not in tables):
        raise ValueError('dedicated sequence journal required')
    return tables


def number(x):
    return type(x) is int and 0<=x<=MAX


def renewal_record(row,family):
    if not row:
        return None
    sequence,encoded=row
    if type(encoded) is not bytes:
        raise ValueError('invalid persisted renewal plan')
    value=json.loads(encoded)
    if (type(value) is not dict or r.canonical(value).encode('ascii')!=encoded or
        value.get('schema')!='pepouz.filterlab.unchanged-renewal.plan.v1' or
        value.get('family')!=family or not number(sequence) or
        type(value.get('sequence')) is not int or value['sequence']!=sequence or
        not number(value.get('predecessor_sequence')) or value['predecessor_sequence']>=sequence or
        not number(value.get('expires_ms')) or value['expires_ms']==0 or
        value.get('signature')!='forbidden' or value.get('publication')!='forbidden' or
        value.get('operational_approval') is not False or
        not r.valid_hash(value.get('canonical_sha256'))):
        raise ValueError('invalid persisted renewal plan')
    return value


def automatic_record(row,family,sequence):
    if not row:
        return None
    floor,cap,encoded=row
    value=json.loads(encoded)
    if (type(value) is not dict or not number(sequence) or not number(floor) or floor>=sequence or
        type(value.get('sequence')) is not int or value['sequence']!=sequence or value.get('family')!=family or
        encoded!=r.canonical(value) or value.get('signature')!='forbidden' or value.get('publication')!='forbidden' or
        value.get('admissible') is not False or value.get('schema')!='pepouz.filterlab.signing.rehearsal.v1' or
        not r.valid_hash(value.get('bundle_sha256')) or not r.valid_hash(value.get('canonical_sha256')) or
        not r.stamp(value['prepared_at'])<r.stamp(value['expires_at'])<=r.stamp(cap)):
        raise ValueError('invalid persisted automatic plan')
    return value


def prepare(db):
    if not db.in_transaction:
        raise ValueError('sequence transaction required')
    previous=schema(db)
    db.execute('CREATE TABLE IF NOT EXISTS rehearsal_sequences (family TEXT PRIMARY KEY,sequence INTEGER NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS automatic_signing_plans (family TEXT PRIMARY KEY,floor INTEGER NOT NULL,cap TEXT NOT NULL,plan TEXT NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS unchanged_renewal (family TEXT PRIMARY KEY,sequence INTEGER NOT NULL,plan BLOB NOT NULL)')
    # An existing standalone renewal journal is upgraded without dropping a reservation.
    # Do NOT merge two independently used journal files: their history is not knowable.
    if previous=={'unchanged_renewal'}:
        for family,sequence,encoded in db.execute('SELECT family,sequence,plan FROM unchanged_renewal'):
            if family not in FAMILIES:
                raise ValueError('invalid persisted renewal family')
            renewal_record((sequence,encoded),family)
            db.execute('INSERT INTO rehearsal_sequences VALUES (?,?)',(family,sequence))


def state(db,family):
    if not db.in_transaction or family not in FAMILIES:
        raise ValueError('sequence transaction or family')
    row=db.execute('SELECT sequence FROM rehearsal_sequences WHERE family=?',(family,)).fetchone()
    sequence=row[0] if row else 0
    if not number(sequence):
        raise ValueError('invalid persisted sequence')
    a=db.execute('SELECT floor,cap,plan FROM automatic_signing_plans WHERE family=?',(family,)).fetchone()
    b=db.execute('SELECT sequence,plan FROM unchanged_renewal WHERE family=?',(family,)).fetchone()
    automatic=automatic_record(a,family,sequence)
    renewal=renewal_record(b,family)
    if renewal and renewal['sequence']!=sequence or automatic and renewal:
        raise ValueError('inconsistent shared sequence journal')
    return sequence,a,automatic,b,renewal



def retirement_floor(db,family):
    if 'retirement_fence' not in schema(db): return 0
    row=db.execute('SELECT floor,authorization_sha256 FROM retirement_fence WHERE family=?',(family,)).fetchone()
    if row is None:return 0
    if not number(row[0]) or not row[0] or not r.valid_hash(row[1]):
        raise ValueError('invalid persisted retirement fence')
    return row[0]


def retire(db,family,floor,authorization_sha256):
    """Abort pending sequences and burn a strictly higher authenticated floor.

    Caller is the authenticated retirement adapter. This is a private
    rehearsal journal; commit before the hosting CAS, never undo on CAS failure.
    """
    if db.in_transaction or family!='security' or not number(floor) or floor>=MAX or not r.valid_hash(authorization_sha256):
        raise ValueError('invalid retirement fence')
    db.execute('BEGIN IMMEDIATE')
    try:
        prepare(db)
        high,*_=state(db,family)
        old=retirement_floor(db,family)
        if old:
            row=db.execute('SELECT authorization_sha256 FROM retirement_fence WHERE family=?',(family,)).fetchone()
            if old==floor and row[0]==authorization_sha256 and high==floor:
                db.commit();return
        if floor<=max(high,old):
            raise ValueError('retirement floor must exceed all reserved sequences')
        db.execute('CREATE TABLE IF NOT EXISTS retirement_fence (family TEXT PRIMARY KEY,floor INTEGER NOT NULL,authorization_sha256 TEXT NOT NULL)')
        db.execute('DELETE FROM automatic_signing_plans WHERE family=?',(family,))
        db.execute('DELETE FROM unchanged_renewal WHERE family=?',(family,))
        advance(db,family,floor)
        db.execute('INSERT INTO retirement_fence VALUES (?,?,?) ON CONFLICT(family) DO UPDATE SET floor=excluded.floor,authorization_sha256=excluded.authorization_sha256',(family,floor,authorization_sha256))
        db.commit()
    except BaseException:
        db.rollback();raise


def switch_route(db,family,route,floor,now_ms,*,expected=False,manual=False):
    """Refuse competing live reservation; allow higher sequence after expiry/ack."""
    sequence,a,auto,b,renewal=state(db,family)
    if floor<retirement_floor(db,family):
        raise ValueError('accepted floor predates authenticated retirement')
    if route=='candidate' and renewal:
        other_floor=renewal['predecessor_sequence']
        # Legacy Security unchanged reservations are no longer signable.
        # A fresh independently reviewed automatic candidate may burn one
        # without waiting days for its obsolete expiry. Never reuse its number.
        legacy_security=family=='security' and not manual
        if (expected or floor<other_floor or
            floor<sequence and (manual or not legacy_security and now_ms<renewal['expires_ms'])):
            raise ValueError('competing renewal reservation or floor rollback')
        db.execute('DELETE FROM unchanged_renewal WHERE family=?',(family,))
    elif route=='renewal' and auto:
        if (expected or floor<a[0] or now_ms<int(r.stamp(auto['prepared_at']).timestamp())*1000 or
            floor<sequence and now_ms<int(r.stamp(auto['expires_at']).timestamp())*1000):
            raise ValueError('competing automatic reservation or floor rollback')
        db.execute('DELETE FROM automatic_signing_plans WHERE family=?',(family,))
    return sequence


def advance(db,family,sequence):
    db.execute('INSERT INTO rehearsal_sequences VALUES (?,?) ON CONFLICT(family) DO UPDATE SET sequence=excluded.sequence',
               (family,sequence))
