"""Independent-media rehearsal backup of one signed family.

The expected archive digest, exact last accepted sequence and current trust
checkpoint MUST be obtained from an independent authenticated operator record.
A local ZIP, its own metadata or a restored SQLite file cannot establish trust.
No official admission, private key, network or deployment.
"""
from contextlib import closing
import io
import json
import zipfile
import recovery
import trust_policy as trust

LIMITS={'metadata.json':4096,'manifest.txt':2048,'body.txt':4194304}
MAX_ARCHIVE=sum(LIMITS.values())+65536


def _sequence(sequence):
    if not trust.number(sequence,1): raise ValueError('independent exact sequence required')


def _check(db,family,sequence,trust_args):
    _sequence(sequence)
    if family not in recovery.FAMILIES: raise ValueError('unknown family')
    result=trust.apply('recover',db,family,*trust_args)
    if result['families'][family]['sequence']!=sequence:
        raise ValueError('different from independent accepted sequence')
    return result


def create(db,family,expected_sequence,trust_args):
    """Return deterministic private archive and digest for external recording.

    trust_args are snapshot, signature, root_key, root_pin, checkpoint, keys,
    reviewed, psl, psl_hash, now_ms (see trust_policy.apply).
    """
    _sequence(expected_sequence)
    if db.in_transaction: raise ValueError('idle store required')
    with closing(recovery.connect(':memory:')) as snapshot:
        db.backup(snapshot)
        verified=_check(snapshot,family,expected_sequence,trust_args)
        row=snapshot.execute('SELECT sequence,manifest,body FROM retained WHERE family=?',(family,)).fetchone()
        seq,manifest,body=row
        if seq!=expected_sequence: raise ValueError('snapshot sequence mismatch')
    meta={'schema':'pepouz.filterlab.backup.rehearsal.v1','family':family,'sequence':seq,
          'manifest_sha256':trust.digest(manifest),'body_sha256':trust.digest(body),
          'policy_epoch':trust_args[4][0],'policy_sha256':trust_args[4][1],
          'publication':'forbidden'}
    out=io.BytesIO()
    with zipfile.ZipFile(out,'w',compression=zipfile.ZIP_STORED) as z:
        for name,blob in sorted({'metadata.json':trust.canonical(meta),'manifest.txt':manifest,'body.txt':body}.items()):
            info=zipfile.ZipInfo(name); info.create_system=3; info.external_attr=0o600<<16; z.writestr(info,blob)
    archive=out.getvalue()
    return archive,{'family':family,'sequence':seq,'archive_sha256':trust.digest(archive),
                    'verification':verified,'publication':'forbidden'}


def restore(target,family,archive,expected_digest,expected_sequence,trust_args):
    """Restore only a missing family; do not overwrite or reset existing state.

    Reverify with the current policy (not the archived policy). A rotation or
    expiry can intentionally make a previously authentic backup unusable.
    """
    _sequence(expected_sequence)
    if family not in recovery.FAMILIES or target.in_transaction or type(archive) is not bytes or not 0<len(archive)<=MAX_ARCHIVE or not trust.hexhash(expected_digest) or trust.digest(archive)!=expected_digest:
        raise ValueError('invalid independent backup inputs')
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        infos=z.infolist()
        if len(infos)!=len(LIMITS) or {i.filename for i in infos}!=set(LIMITS) or any(not 0<i.file_size<=LIMITS[i.filename] or i.compress_type!=zipfile.ZIP_STORED for i in infos):
            raise ValueError('invalid archive members')
        files={i.filename:z.read(i) for i in infos}
    meta=json.loads(files['metadata.json']); manifest=files['manifest.txt']; body=files['body.txt']
    fields={'schema','family','sequence','manifest_sha256','body_sha256','policy_epoch','policy_sha256','publication'}
    if (type(meta) is not dict or set(meta)!=fields or trust.canonical(meta)!=files['metadata.json'] or
        meta['schema']!='pepouz.filterlab.backup.rehearsal.v1' or meta['family']!=family or
        not trust.number(meta['sequence'],1) or meta['sequence']!=expected_sequence or
        meta['manifest_sha256']!=trust.digest(manifest) or meta['body_sha256']!=trust.digest(body) or
        meta['publication']!='forbidden' or not trust.number(meta['policy_epoch'],1) or not trust.hexhash(meta['policy_sha256'])):
        raise ValueError('invalid backup metadata')
    # Archived policy hash is forensic only. Current independently pinned
    # checkpoint is used below, and may be newer but never older than archive.
    epoch,pin=trust_args[4]
    if epoch<meta['policy_epoch'] or (epoch==meta['policy_epoch'] and pin!=meta['policy_sha256']):
        raise ValueError('policy rollback or mismatch')
    with closing(recovery.connect(':memory:')) as snapshot:
        snapshot.execute('INSERT INTO retained VALUES (?,?,?,?)',(family,expected_sequence,manifest,body))
        verified=_check(snapshot,family,expected_sequence,trust_args)
    target.execute('BEGIN IMMEDIATE')
    try:
        if target.execute('SELECT 1 FROM retained WHERE family=?',(family,)).fetchone():
            raise ValueError('refuse overwrite of existing family')
        target.execute('INSERT INTO retained VALUES (?,?,?,?)',(family,expected_sequence,manifest,body))
        target.commit()
    except BaseException:
        target.rollback(); raise
    return {'verification':verified,'archive_sha256':expected_digest,'publication':'forbidden','operational_approval':False}


def inspect_store(path, expected_sequences, trust_args):
    """Read-only offline rehearsal. Never repair, admit or return feed bytes.

    Exact sequences and trust checkpoint must come from an independent record.
    Read both families in one SQLite statement; verify each separately.
    """
    from pathlib import Path
    import sqlite3
    import subprocess
    if set(expected_sequences) != set(recovery.FAMILIES):
        raise ValueError('both independent sequences required')
    for sequence in expected_sequences.values():
        _sequence(sequence)
    result = {'families': {}, 'publication': 'forbidden', 'operational_approval': False}
    try:
        uri = Path(path).resolve().as_uri() + '?mode=ro'
        with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
            # Never materialize oversized or non-BLOB retained content.
            raw = db.execute('''
                SELECT family, sequence,
                    CASE WHEN typeof(manifest)='blob' AND length(manifest) BETWEEN 1 AND 2048 THEN manifest END,
                    CASE WHEN typeof(body)='blob' AND length(body) BETWEEN 1 AND 4194304 THEN body END
                FROM retained WHERE family IN ('security','advertising') LIMIT 3
            ''').fetchall()
            rows = {f: (s, m, b) for f, s, m, b in raw}
            if len(raw) != len(rows):
                raise sqlite3.DatabaseError('duplicate family')
    except (sqlite3.Error, OSError):
        result['store'] = 'unreadable'
        result['families'] = {f: {'status': 'unavailable'} for f in recovery.FAMILIES}
        return result
    result['store'] = 'readable'
    for family in recovery.FAMILIES:
        row = rows.get(family)
        status = {'status': 'unavailable'}
        if row is not None:
            try:
                if type(row[0]) is not int or row[0] != expected_sequences[family] or row[1] is None or row[2] is None:
                    raise ValueError('invalid retained metadata')
                with closing(recovery.connect(':memory:')) as snapshot:
                    snapshot.execute('INSERT INTO retained VALUES (?,?,?,?)', (family, *row))
                    _check(snapshot, family, expected_sequences[family], trust_args)
                status = {'status': 'verified', 'sequence': row[0]}
            except (ValueError, sqlite3.Error, OSError, subprocess.SubprocessError):
                pass
        result['families'][family] = status
    return result
