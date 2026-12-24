#!/usr/bin/env python3
"""Local source register and quarantine. No network, admission or signature."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import tempfile
from urllib.parse import urlsplit

import stage

FAMILIES = {
    'advertising': frozenset('ad-network ad-serving ad-tracking profiling marketing-attribution ad-measurement sdk intrusive-ads redirects interstitials'.split()),
    'security': frozenset('phishing smishing malware trojan ransomware spyware botnet fake-update scam malvertising exfiltration cybercrime-infrastructure'.split()),
}
FIELDS = {'source_id', 'family', 'provider', 'origin', 'license', 'categories',
          'independence_group', 'rights', 'attribution', 'max_age_hours', 'semantics'}
RIGHTS = {'status', 'modification', 'redistribution', 'evidence_ref', 'evidence_sha256', 'reviewed_at', 'expires_at'}
ID = re.compile(r'[a-z0-9][a-z0-9._-]{0,63}\Z')
HEX = re.compile(r'[a-f0-9]{64}\Z')
STAMP = re.compile(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\Z')
SCHEMA = '''
CREATE TABLE IF NOT EXISTS sources (id TEXT PRIMARY KEY, config TEXT NOT NULL, config_hash TEXT NOT NULL, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)));
CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, source_id TEXT NOT NULL REFERENCES sources(id), kind TEXT NOT NULL, at TEXT NOT NULL, details TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS observations (seq INTEGER PRIMARY KEY REFERENCES events(seq), source_id TEXT NOT NULL REFERENCES sources(id), digest TEXT NOT NULL, config_hash TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('prequalified','quarantine')), report TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS source_event_history ON events(source_id,seq);
'''


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':'), allow_nan=False)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def stamp(value):
    if not isinstance(value, str) or not STAMP.fullmatch(value):
        raise ValueError('UTC timestamp required')
    return datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)


def now_stamp():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def valid_text(value):
    return isinstance(value, str) and 0 < len(value) <= 2048 and bool(value.strip()) and all(ord(c) >= 32 and ord(c) != 127 for c in value)


def valid_hash(value):
    return isinstance(value, str) and bool(HEX.fullmatch(value))


def validate(config):
    if not isinstance(config, dict) or not FIELDS <= set(config) <= FIELDS | {'source_format', 'max_age_seconds'}:
        raise ValueError('invalid source schema')
    for key in ('source_id', 'provider', 'origin', 'license', 'independence_group', 'attribution'):
        if not valid_text(config[key]):
            raise ValueError('invalid source field: ' + key)
    if not ID.fullmatch(config['source_id']) or not ID.fullmatch(config['independence_group']):
        raise ValueError('invalid identifier')
    url = urlsplit(config['origin'])
    if url.scheme != 'https' or not url.hostname or url.username is not None or url.password is not None or url.query or url.fragment or any(c.isspace() for c in config['origin']) or '\\' in config['origin']:
        raise ValueError('origin must be HTTPS without credentials/query/fragment')
    if config['semantics'] != 'deny-suffix' and not (config['semantics']=='deny-exact' and config['family']=='advertising'):
        raise ValueError('unsupported declared source semantics')
    if config.get('source_format', 'candidate') not in ('candidate', 'hosts') or (config.get('source_format') == 'hosts' and (config['family'], config['semantics']) != ('advertising', 'deny-exact')):
        raise ValueError('unsupported source format')
    family = config['family']
    if not isinstance(family, str) or family not in FAMILIES:
        raise ValueError('invalid family')
    cats = config['categories']
    if not isinstance(cats, list) or not cats or any(not isinstance(c, str) or c not in FAMILIES[family] for c in cats) or len(set(cats)) != len(cats):
        raise ValueError('invalid categories')
    if type(config['max_age_hours']) is not int or not 1 <= config['max_age_hours'] <= 720:
        raise ValueError('max_age_hours must be 1..720 (local source policy)')
    if 'max_age_seconds' in config and (type(config['max_age_seconds']) is not int or
            not 1 <= config['max_age_seconds'] <= 3600*config['max_age_hours']):
        raise ValueError('max_age_seconds must be a positive integer no greater than the hours ceiling')
    r = config['rights']
    if not isinstance(r, dict) or set(r) != RIGHTS or r['status'] not in ('unreviewed', 'declared_compatible', 'incompatible'):
        raise ValueError('invalid rights schema')
    if type(r['modification']) is not bool or type(r['redistribution']) is not bool:
        raise ValueError('rights must be explicit booleans')
    if not valid_text(r['evidence_ref']) or not valid_hash(r['evidence_sha256']):
        raise ValueError('rights evidence reference and digest required')
    if stamp(r['reviewed_at']) >= stamp(r['expires_at']):
        raise ValueError('invalid rights validity window')
    if r['status'] == 'declared_compatible' and not (r['modification'] and r['redistribution']):
        raise ValueError('contradictory rights declaration')



def source_age_limit(config):
    """Effective source lifetime in seconds. Call after validate(config)."""
    return config.get('max_age_seconds', 3600*config['max_age_hours'])


def collection_fresh(config, collected, now):
    """Legacy hour policies retain their inclusive boundary; explicit second caps expire strictly."""
    age = (now-collected).total_seconds()
    limit = source_age_limit(config)
    return 0 <= age < limit if 'max_age_seconds' in config else 0 <= age <= limit


def connect(path):
    db = sqlite3.connect(path, isolation_level=None)
    db.row_factory = sqlite3.Row
    try:
        db.execute('PRAGMA foreign_keys=ON')
        db.execute('PRAGMA busy_timeout=5000')
        version = db.execute('PRAGMA user_version').fetchone()[0]
        if version == 0:
            if db.execute("SELECT 1 FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchone():
                raise ValueError('not an empty Pépouz’ Filter Lab database')
            db.executescript('BEGIN IMMEDIATE;'+SCHEMA+'PRAGMA user_version=1; COMMIT;')
        elif version != 1:
            raise ValueError('unsupported registry schema')
        return db
    except BaseException:
        db.close()
        raise


def event(db, source_id, kind, at, details):
    return db.execute('INSERT INTO events(source_id,kind,at,details) VALUES(?,?,?,?)',
                      (source_id, kind, at, canonical(details))).lastrowid



def acquisition_event(db, source_id):
    """Last observation or acquisition barrier, including interrupted workers."""
    return db.execute("""SELECT seq,kind,at,details FROM events WHERE source_id=?
        AND kind IN ('collection_started','collection_failed','observe','review_variation')
        ORDER BY seq DESC LIMIT 1""",(source_id,)).fetchone()


def begin_acquisition(db, source_id, config_hash, at):
    """Commit a fence before transport; a newer acquisition supersedes any older one."""
    now=stamp(at)
    db.execute('BEGIN IMMEDIATE')
    try:
        row=db.execute('SELECT * FROM sources WHERE id=?',(source_id,)).fetchone()
        if row is None or not row['enabled'] or row['config_hash']!=config_hash:
            raise ValueError('source changed before acquisition')
        cfg=json.loads(row['config']); validate(cfg)
        if digest(canonical(cfg).encode())!=config_hash:
            raise ValueError('invalid acquisition configuration')
        rights=cfg['rights']
        if rights['status']!='declared_compatible' or not stamp(rights['reviewed_at'])<=now<stamp(rights['expires_at']):
            raise ValueError('rights not eligible')
        latest=db.execute('SELECT MAX(at) FROM events WHERE source_id=?',(source_id,)).fetchone()[0]
        if latest and stamp(latest)>now: raise ValueError('clock rollback')
        token=event(db,source_id,'collection_started',at,{'config_sha256':config_hash})
        db.commit()
        return token
    except BaseException:
        db.rollback(); raise


def fail_acquisition(db, source_id, token, at):
    """Record a terminal failure without raw exception data; never supersede a newer worker."""
    now=stamp(at)
    db.execute('BEGIN IMMEDIATE')
    try:
        last=acquisition_event(db,source_id)
        if last is None or last['kind']!='collection_started' or last['seq']!=token or now<stamp(last['at']):
            db.commit(); return False
        event(db,source_id,'collection_failed',at,{'acquisition':token})
        db.commit(); return True
    except BaseException:
        db.rollback(); raise


def observation_current(db, source_id, seq):
    last=acquisition_event(db,source_id)
    return last is not None and last['seq']==seq and last['kind'] in ('observe','review_variation')


def register(db, config, evidence, at):
    validate(config)
    stamp(at)
    if stamp(config['rights']['reviewed_at']) > stamp(at):
        raise ValueError('rights review in the future')
    with Path(evidence).open('rb') as f:
        proof = f.read(4*1024*1024+1)
    if not proof or len(proof) > 4*1024*1024 or digest(proof) != config['rights']['evidence_sha256']:
        raise ValueError('rights evidence digest or size mismatch')
    raw = canonical(config)
    db.execute('BEGIN IMMEDIATE')
    try:
        db.execute('INSERT INTO sources VALUES(?,?,?,1)', (config['source_id'], raw, digest(raw.encode())))
        event(db, config['source_id'], 'register', at, {'config': config, 'config_sha256': digest(raw.encode())})
        db.commit()
    except BaseException:
        db.rollback()
        raise


def disable(db, source_id, at):
    stamp(at)
    db.execute('BEGIN IMMEDIATE')
    try:
        if db.execute('UPDATE sources SET enabled=0 WHERE id=? AND enabled=1', (source_id,)).rowcount != 1:
            raise ValueError('unknown or already disabled source')
        event(db, source_id, 'disable', at, {})
        db.commit()
    except BaseException:
        db.rollback()
        raise


def revise(db, config, evidence, expected_hash, reviewer, reference, at, reactivate=False):
    """Explicit local revision, preserving history and invalidating old proofs.

    Source identity, family and provenance cannot be reassigned. A changed
    origin or provider requires a new source ID and independent review.
    """
    validate(config); now = stamp(at)
    if not valid_hash(expected_hash) or not valid_text(reviewer) or not valid_text(reference) or type(reactivate) is not bool:
        raise ValueError('invalid revision metadata')
    rights = config['rights']
    if not stamp(rights['reviewed_at']) <= now < stamp(rights['expires_at']):
        raise ValueError('revision rights outside validity')
    with Path(evidence).open('rb') as f:
        proof = f.read(4*1024*1024+1)
    if not proof or len(proof)>4*1024*1024 or digest(proof)!=rights['evidence_sha256']:
        raise ValueError('revision evidence invalid')
    raw=canonical(config); new_hash=digest(raw.encode()); source_id=config['source_id']
    db.execute('BEGIN IMMEDIATE')
    try:
        row=db.execute('SELECT * FROM sources WHERE id=?',(source_id,)).fetchone()
        if row is None or row['config_hash']!=expected_hash or digest(row['config'].encode())!=expected_hash:
            raise ValueError('stale or invalid source configuration')
        old=json.loads(row['config']); validate(old)
        if any(config[k]!=old[k] for k in ('family','provider','origin','independence_group','semantics')) or config.get('source_format','candidate') != old.get('source_format','candidate'):
            raise ValueError('source identity/provenance reassignment forbidden')
        if stamp(rights['reviewed_at'])<=stamp(old['rights']['reviewed_at']):
            raise ValueError('new rights review required')
        latest=db.execute('SELECT MAX(at) FROM events WHERE source_id=?',(source_id,)).fetchone()[0]
        if latest and stamp(latest)>now:
            raise ValueError('clock rollback')
        for previous in db.execute("SELECT details FROM events WHERE source_id=? AND kind IN ('register','revise')",(source_id,)):
            if json.loads(previous['details']).get('config_sha256')==new_hash:
                raise ValueError('configuration replay')
        if new_hash==expected_hash:
            raise ValueError('unchanged configuration')
        if reactivate and (row['enabled'] or rights['status']!='declared_compatible'):
            raise ValueError('reactivation requires disabled source and compatible declared rights')
        enabled=int(reactivate or bool(row['enabled']))
        db.execute('UPDATE sources SET config=?,config_hash=?,enabled=? WHERE id=?',(raw,new_hash,enabled,source_id))
        seq=event(db,source_id,'revise',at,dict(previous_config_sha256=expected_hash,config_sha256=new_hash,config=config,reviewer=reviewer,reference=reference,reactivated=reactivate))
        db.commit()
        return dict(seq=seq,config_sha256=new_hash,enabled=bool(enabled),approval='not_granted',publication='forbidden')
    except BaseException:
        db.rollback(); raise


def baseline(db, source_id):
    """Use the first eligible baseline, or an explicitly reviewed replacement.

    All previous observations remain immutable. A review is an auditable event,
    not a licence validation, a rule qualification or an approval to distribute.
    """
    reviewed = db.execute("SELECT e.details,o.digest,o.state,o.config_hash,o.report FROM events e LEFT JOIN observations o ON o.seq=e.seq WHERE e.source_id=? AND e.kind='review_variation' ORDER BY e.seq DESC LIMIT 1", (source_id,)).fetchone()
    if reviewed is not None:
        details = json.loads(reviewed['details'])
        if (reviewed['state'] != 'prequalified' or not valid_hash(reviewed['digest'])
            or details.get('new_sha256') != reviewed['digest'] or details.get('config_sha256') != reviewed['config_hash']
            or json.loads(reviewed['report']).get('variation_review') != details):
            raise ValueError('variation review integrity mismatch')
        return reviewed['digest']
    first = db.execute("SELECT digest FROM observations WHERE source_id=? AND state='prequalified' ORDER BY seq LIMIT 1", (source_id,)).fetchone()
    if first is not None and not valid_hash(first['digest']):
        raise ValueError('baseline integrity mismatch')
    return first['digest'] if first is not None else None


VARIATION_FIELDS = {'source_id','observation','old_sha256','new_sha256','psl_sha256','reviewer','reference','proof_sha256','variation_checked','scope_checked','rights_checked'}


def review_variation(db, source_id, observation, candidate, psl, psl_hash, review, document, at):
    """Advance only a reviewed, otherwise-valid changed baseline.

    Recheck the exact quarantined bytes and original collection date. Never
    clear a licence/syntax/PSL error, enable a disabled source, revive old rule
    evidence or overwrite the quarantined record. No network or admission.
    """
    now = stamp(at)
    if type(observation) is not int or observation <= 0 or not isinstance(review, dict) or set(review) != VARIATION_FIELDS:
        raise ValueError('invalid variation review schema')
    if review['source_id'] != source_id or type(review['observation']) is not int or review['observation'] != observation or review['psl_sha256'] != psl_hash:
        raise ValueError('review not bound to observation and PSL')
    if not all(valid_hash(review[k]) for k in ('old_sha256','new_sha256','psl_sha256','proof_sha256')) or not all(valid_text(review[k]) for k in ('reviewer','reference')):
        raise ValueError('invalid variation review')
    if not all(review[k] is True for k in ('variation_checked','scope_checked','rights_checked')):
        raise ValueError('documented review required')
    with Path(document).open('rb') as f:
        proof = f.read(4*1024*1024+1)
    if not proof or len(proof)>4*1024*1024 or digest(proof)!=review['proof_sha256']:
        raise ValueError('variation evidence invalid')
    db.execute('BEGIN IMMEDIATE')
    try:
        row = db.execute('SELECT * FROM sources WHERE id=?',(source_id,)).fetchone()
        if row is None or not row['enabled']:
            raise ValueError('unknown or disabled source')
        config = json.loads(row['config']); validate(config)
        if digest(canonical(config).encode()) != row['config_hash']:
            raise ValueError('registry configuration integrity failure')
        obs = db.execute('SELECT * FROM observations WHERE source_id=? ORDER BY seq DESC LIMIT 1',(source_id,)).fetchone()
        if obs is None or not observation_current(db,source_id,observation) or obs['seq'] != observation or obs['state'] != 'quarantine' or obs['digest'] != review['new_sha256'] or obs['config_hash'] != row['config_hash']:
            raise ValueError('latest quarantined observation required')
        report = json.loads(obs['report']); rights = config['rights']
        if (report['source_id'] != source_id or report['family'] != config['family'] or report['config_sha256'] != row['config_hash']
            or report['state'] != 'quarantine' or report['candidate_sha256'] != obs['digest'] or report['candidate_sha256_expected'] != obs['digest']
            or report['reasons'] != ['changed_from_prequalification_baseline'] or not report['technical']['technical_gate']):
            raise ValueError('quarantine has other or inconsistent causes')
        old = baseline(db, source_id)
        if old is None or old != review['old_sha256'] or old == obs['digest']:
            raise ValueError('incorrect baseline transition')
        collected = stamp(report['collected_at_declared']); observed = stamp(report['observed_at'])
        if not collected <= observed <= now or not collection_fresh(config,collected,now) or rights['status'] != 'declared_compatible' or not stamp(rights['reviewed_at']) <= now < stamp(rights['expires_at']):
            raise ValueError('observation or rights no longer fresh')
        latest_event = db.execute('SELECT MAX(at) FROM events WHERE source_id=?',(source_id,)).fetchone()[0]
        if latest_event is not None and stamp(latest_event)>now:
            raise ValueError('clock rollback')
        for previous in db.execute("SELECT details FROM events WHERE kind='review_variation'"):
            if json.loads(previous['details']).get('proof_sha256')==review['proof_sha256']:
                raise ValueError('variation proof already used')
        meta = {'source_id':source_id,'family':config['family'],'origin':config['origin'],'license':config['license'],
                'evidence_ref':rights['evidence_ref'],'sha256':obs['digest'],'semantics':config['semantics']}
        technical = stage.stage(meta,candidate,psl,psl_hash)
        if not technical['technical_gate'] or technical['review']['sha256']!=obs['digest']:
            raise ValueError('new baseline no longer passes technical gate')
        details = dict(review,config_sha256=row['config_hash'],reviewed_at=at)
        new_report = dict(report,state='prequalified',reasons=[],observed_at=at,technical=technical,variation_review=details)
        seq = event(db,source_id,'review_variation',at,details)
        db.execute('INSERT INTO observations VALUES(?,?,?,?,?,?)',(seq,source_id,obs['digest'],row['config_hash'],'prequalified',canonical(new_report)))
        db.commit()
        return dict(seq=seq,**new_report)
    except BaseException:
        db.rollback(); raise


def observe(db, source_id, candidate, candidate_hash_expected, psl, psl_hash, collected_at, at, *, expected_config_hash=None, raw_source=None, raw_sha256=None, acquisition=None):
    now, collected = stamp(at), stamp(collected_at)
    if not valid_hash(candidate_hash_expected):
        raise ValueError('expected candidate SHA-256 required')
    db.execute('BEGIN IMMEDIATE')
    try:
        row = db.execute('SELECT * FROM sources WHERE id=?', (source_id,)).fetchone()
        if row is None:
            raise ValueError('unknown source')
        if expected_config_hash is not None and row['config_hash'] != expected_config_hash:
            raise ValueError('configuration changed during acquisition')
        config = json.loads(row['config'])
        validate(config)
        if digest(canonical(config).encode()) != row['config_hash']:
            raise ValueError('registry configuration integrity failure')
        last=acquisition_event(db,source_id)
        if acquisition is not None:
            if (type(acquisition) is not int or last is None or last['kind']!='collection_started'
                or last['seq']!=acquisition or collected_at!=last['at']
                or json.loads(last['details'])!={'config_sha256':row['config_hash']}
                or now<collected):
                raise ValueError('acquisition superseded, failed or mismatched')
        elif last is not None and last['kind'] in ('collection_started','collection_failed'):
            raise ValueError('fresh fenced acquisition required after interruption')
        previous_start=db.execute("SELECT MAX(at) FROM events WHERE source_id=? AND kind='collection_started'",(source_id,)).fetchone()[0]
        if previous_start is not None and (stamp(previous_start)>collected or stamp(previous_start)>now):
            raise ValueError('collection predates latest acquisition')
        r = config['rights']
        reasons = []
        if not row['enabled']:
            reasons.append('source_disabled')
        if r['status'] != 'declared_compatible':
            reasons.append('rights_not_declared_compatible')
        if not stamp(r['reviewed_at']) <= now < stamp(r['expires_at']):
            reasons.append('rights_review_outside_validity')
        if not collection_fresh(config,collected,now):
            reasons.append('collection_outside_validity')
        revision = db.execute("SELECT MAX(at) FROM events WHERE source_id=? AND kind='revise'", (source_id,)).fetchone()[0]
        if revision is not None and collected < stamp(revision):
            reasons.append('collection_predates_revision')
        candidate_hash, technical, conversion = '', None, None
        try:
            with Path(candidate).open('rb') as f:
                data = f.read(stage.review.qualify.MAX_BYTES+1)
            if len(data) > stage.review.qualify.MAX_BYTES:
                reasons.append('candidate_too_large')
            else:
                candidate_hash = digest(data)
                if config.get('source_format') == 'hosts':
                    if raw_source is None:
                        raise ValueError('original Hosts source required')
                    conversion, converted = stage.load('prepare-advertising-candidate').prepare_exact_hosts(raw_source, psl, psl_hash)
                    if converted is None or converted != data or conversion['source_sha256'] != raw_sha256:
                        raise ValueError('Hosts conversion mismatch')
                elif raw_source is not None or raw_sha256 is not None:
                    raise ValueError('unexpected raw source')
                if candidate_hash != candidate_hash_expected:
                    reasons.append('candidate_digest_mismatch')
                meta = {'source_id': source_id, 'family': config['family'], 'origin': config['origin'],
                        'license': config['license'], 'evidence_ref': r['evidence_ref'],
                        'sha256': candidate_hash_expected, 'semantics': config['semantics']}
                with tempfile.TemporaryDirectory() as tmp:
                    snap = Path(tmp)/'candidate'
                    snap.write_bytes(data)
                    technical = stage.stage(meta, snap, psl, psl_hash)
                if not technical['technical_gate']:
                    reasons.append('technical_gate_failed')
        except (ValueError, OSError):
            reasons.append('candidate_or_reference_invalid')
        # Conservatively quarantine any byte change against the first eligible baseline.
        # This is a local preliminary policy, not a contractual threshold or approval.
        previous = baseline(db, source_id)
        if previous is not None and candidate_hash != previous:
            reasons.append('changed_from_prequalification_baseline')
        report = {'schema': 'pepouz.filterlab.registry.observation.v1', 'source_id': source_id,
                  'family': config['family'], 'config_sha256': row['config_hash'], 'candidate_sha256': candidate_hash or None,
                  'candidate_sha256_expected': candidate_hash_expected, 'collected_at_declared': collected_at, 'observed_at': at, 'state': 'quarantine' if reasons else 'prequalified',
                  'reasons': reasons, 'technical': technical, 'rights': 'operator_declaration_only',
                  'confidence': 'not_assessed', 'approval': 'not_granted', 'publication': 'forbidden'}
        if config.get('source_format') == 'hosts':
            report['conversion'] = conversion
        details={'state':report['state'],'candidate_sha256':report['candidate_sha256']}
        if acquisition is not None: details['acquisition']=acquisition
        seq = event(db, source_id, 'observe', at, details)
        db.execute('INSERT INTO observations VALUES(?,?,?,?,?,?)', (seq, source_id, candidate_hash, row['config_hash'], report['state'], canonical(report)))
        db.commit()
        return report
    except BaseException:
        db.rollback()
        raise


def export(db):
    db.execute('BEGIN')
    try:
        sources = [{'config': json.loads(r['config']), 'config_sha256': r['config_hash'], 'enabled': bool(r['enabled'])}
                   for r in db.execute('SELECT * FROM sources ORDER BY id')]
        events = [dict(r, details=json.loads(r['details'])) for r in db.execute('SELECT * FROM events ORDER BY seq')]
        observations = [dict(seq=r['seq'], **json.loads(r['report'])) for r in db.execute('SELECT * FROM observations ORDER BY seq')]
        db.commit()
        return {'schema': 'pepouz.filterlab.registry.v1', 'sources': sources, 'events': events, 'observations': observations, 'publication': 'forbidden'}
    except BaseException:
        db.rollback()
        raise


def read_json(path):
    def unique(pairs):
        result = {}
        for k, v in pairs:
            if k in result:
                raise ValueError('duplicate JSON key')
            result[k] = v
        return result
    with Path(path).open('rb') as f:
        raw = f.read(65537)
    if len(raw) > 65536:
        raise ValueError('configuration too large')
    return json.loads(raw, object_pairs_hook=unique)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--db', required=True, type=Path)
    sub = p.add_subparsers(dest='command', required=True)
    r = sub.add_parser('register'); r.add_argument('config', type=Path); r.add_argument('--rights-evidence', required=True, type=Path)
    sub.add_parser('disable').add_argument('source_id')
    rev=sub.add_parser('revise'); rev.add_argument('config',type=Path); rev.add_argument('--rights-evidence',required=True,type=Path); rev.add_argument('--expected-hash',required=True); rev.add_argument('--reviewer',required=True); rev.add_argument('--reference',required=True); rev.add_argument('--reactivate',action='store_true')
    o = sub.add_parser('observe')
    o.add_argument('source_id'); o.add_argument('candidate', type=Path)
    o.add_argument('--psl', required=True, type=Path); o.add_argument('--psl-sha256', required=True)
    o.add_argument('--collected-at', required=True); o.add_argument('--candidate-sha256', required=True)
    v = sub.add_parser('review-variation'); v.add_argument('source_id'); v.add_argument('observation',type=int); v.add_argument('candidate',type=Path); v.add_argument('review',type=Path); v.add_argument('document',type=Path); v.add_argument('--psl',type=Path,required=True); v.add_argument('--psl-sha256',required=True)
    sub.add_parser('export')
    a = p.parse_args()
    try:
        db = connect(a.db)
        try:
            if a.command == 'register':
                register(db, read_json(a.config), a.rights_evidence, now_stamp())
            elif a.command == 'revise':
                print(canonical(revise(db,read_json(a.config),a.rights_evidence,a.expected_hash,a.reviewer,a.reference,now_stamp(),a.reactivate)))
            elif a.command == 'disable':
                disable(db, a.source_id, now_stamp())
            elif a.command == 'observe':
                result = observe(db, a.source_id, a.candidate, a.candidate_sha256, a.psl, a.psl_sha256, a.collected_at, now_stamp())
                print(canonical(result))
                return int(result['state'] == 'quarantine')
            elif a.command == 'review-variation':
                print(canonical(review_variation(db,a.source_id,a.observation,a.candidate,a.psl,a.psl_sha256,read_json(a.review),a.document,now_stamp())))
            else:
                print(canonical(export(db)))
        finally:
            db.close()
    except (ValueError, OSError, sqlite3.Error, RecursionError):
        p.exit(2, 'Registry operation refused; no approval granted.\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
