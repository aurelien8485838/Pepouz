#!/usr/bin/env python3
"""Local candidate preparation per UTC slot. Never signs, publishes or accesses network.
Invoke periodically through an approved scheduler; this is not a daemon.
"""
import argparse
import csv
from contextlib import closing
import json
import os
import tempfile
from pathlib import Path
import re
import sqlite3
import registry as r
import production as p
import quality as q

PERIOD = {'advertising': 86400, 'security': 21600}
URGENT = re.compile(r'[a-z0-9][a-z0-9._-]{0,63}\Z')
SCHEMA = '''
CREATE TABLE IF NOT EXISTS cycles(family TEXT NOT NULL, token TEXT NOT NULL,
  started TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('running','ready','refused','failed','abandoned')),
  artifact_sha256 TEXT, config_sha256 TEXT NOT NULL, PRIMARY KEY(family,token));
CREATE TABLE IF NOT EXISTS latest(family TEXT PRIMARY KEY, token TEXT NOT NULL,
  digest TEXT NOT NULL, bundle BLOB NOT NULL);
'''


def connect(path):
    db = sqlite3.connect(path, isolation_level=None)
    try:
        db.execute('PRAGMA synchronous=FULL')
        db.executescript(SCHEMA)
        # Serialize schema upgrades across workers; never invent legacy timestamps.
        if 'as_of' not in {row[1] for row in db.execute('PRAGMA table_info(cycles)')}:
            db.execute('BEGIN IMMEDIATE')
            if 'as_of' not in {row[1] for row in db.execute('PRAGMA table_info(cycles)')}:
                db.execute('ALTER TABLE cycles ADD COLUMN as_of TEXT')
            db.commit()
        return db
    except BaseException:
        db.close()
        raise


def cycle_token(family, at, urgent=None):
    if family not in PERIOD:
        raise ValueError('unknown family')
    seconds = int(r.stamp(at).timestamp())
    if seconds < 0:
        raise ValueError('invalid time')
    if urgent is not None:
        if not isinstance(urgent, str) or not URGENT.fullmatch(urgent):
            raise ValueError('invalid urgent reference')
        return 'urgent:' + urgent
    return 'slot:' + str(seconds // PERIOD[family] * PERIOD[family])


def run(db, family, at, producer, config_sha256, urgent=None, *, allow_later_production=False):
    if not r.valid_hash(config_sha256):
        raise ValueError('configuration digest required')
    token = cycle_token(family, at, urgent)
    db.execute('BEGIN IMMEDIATE')
    try:
        # A legacy successful/refused preparation has no recorded production
        # timestamp. Fail closed rather than assume collection was instantaneous.
        if db.execute("SELECT 1 FROM cycles WHERE family=? AND state IN ('ready','refused') AND as_of IS NULL", (family,)).fetchone():
            raise ValueError('legacy journal needs chronological review')
        last = db.execute('SELECT MAX(MAX(started,COALESCE(as_of,started))) FROM cycles WHERE family=?',(family,)).fetchone()[0]
        if last is not None and at < last:
            raise ValueError('clock rollback')
        if db.execute('SELECT 1 FROM cycles WHERE family=? AND state=\'running\'',(family,)).fetchone():
            raise ValueError('unresolved cycle; inspect before restarting')
        old = db.execute('SELECT state,config_sha256 FROM cycles WHERE family=? AND token=?',(family,token)).fetchone()
        if old:
            if old[1] != config_sha256:
                raise ValueError('cycle token already bound to another configuration')
            db.commit()
            return {'state':'skipped','prior_state':old[0],'family':family,'token':token,'publication':'forbidden'}
        db.execute('INSERT INTO cycles(family,token,started,state,artifact_sha256,config_sha256) VALUES (?,?,?,\'running\',NULL,?)',(family,token,at,config_sha256))
        db.commit()
    except BaseException:
        db.rollback(); raise
    try:
        manifest, bundle = producer(family, at)
        if (manifest.get('family') != family or (manifest.get('as_of') != at and not (allow_later_production is True and r.stamp(manifest['as_of']) >= r.stamp(at))) or
            manifest.get('publication') != 'forbidden' or manifest.get('signature') != 'forbidden' or
            manifest.get('admissible') is not False or type(manifest.get('candidate_ready')) is not bool or
            type(bundle) is not bytes or not bundle):
            raise ValueError('invalid candidate output')
        state = 'ready' if manifest['candidate_ready'] else 'refused'
        digest = r.digest(bundle)
        db.execute('BEGIN IMMEDIATE')
        if db.execute('UPDATE cycles SET state=?,artifact_sha256=?,as_of=? WHERE family=? AND token=? AND state=\'running\'',(state,digest,manifest['as_of'],family,token)).rowcount != 1:
            raise ValueError('cycle no longer active')
        # Preserve only the last successful candidate per family, not a trusted generation.
        if state == 'ready':
            db.execute('INSERT OR REPLACE INTO latest VALUES (?,?,?,?)',(family,token,digest,bundle))
        db.commit()
    except Exception:
        db.rollback()
        db.execute('UPDATE cycles SET state=\'failed\' WHERE family=? AND token=? AND state=\'running\'',(family,token))
        raise
    return {'state':state,'family':family,'token':token,'artifact_sha256':digest,'publication':'forbidden'}


def abandon(db, family, token):
    """Explicit operator action only, after independently verifying worker stopped."""
    if family not in PERIOD or db.execute('UPDATE cycles SET state=\'abandoned\' WHERE family=? AND token=? AND state=\'running\'',(family,token)).rowcount != 1:
        raise ValueError('no matching running cycle')


def latest_for_review(db, family, config_sha256, at):
    """Read the exact latest successful private cycle, without mutating state.

    A scheduled run that failed, refused or is still running supersedes any
    older candidate. The config pin is independent; the returned bundle hash
    is an observed local identity, not an external reviewer attestation.
    """
    if family not in PERIOD or not r.valid_hash(config_sha256) or db.in_transaction:
        raise ValueError('invalid review cycle inputs')
    now=r.stamp(at)
    db.execute('BEGIN')
    try:
        last=db.execute("""SELECT token,started,state,artifact_sha256,config_sha256,as_of
            FROM cycles WHERE family=? ORDER BY started DESC,rowid DESC LIMIT 1""",(family,)).fetchone()
        if not last or last[2]!='ready' or last[4]!=config_sha256 or not r.valid_hash(last[3]):
            raise ValueError('latest cycle not ready or configuration changed')
        token,started,_,digest,_,qualified=last
        if not r.stamp(started)<=r.stamp(qualified)<=now or (now-r.stamp(qualified)).total_seconds()>=PERIOD[family]:
            raise ValueError('latest cycle is stale or future')
        row=db.execute('SELECT token,digest,length(bundle) FROM latest WHERE family=?',(family,)).fetchone()
        import signing_plan
        if not row or tuple(row[:2])!=(token,digest) or not 0<row[2]<=sum(signing_plan.LIMITS.values())+65536:
            raise ValueError('latest cycle identity or size')
        body=db.execute('SELECT bundle FROM latest WHERE family=?',(family,)).fetchone()[0]
        if type(body) is not bytes or r.digest(body)!=digest:
            raise ValueError('latest cycle digest mismatch')
        db.commit()
        return body,{'token':token,'as_of':qualified,'config_sha256':config_sha256,'bundle_sha256':digest}
    except BaseException:
        db.rollback()
        raise


def export(db, family, output):
    if family not in PERIOD:
        raise ValueError('unknown family')
    # Serialize the eligibility check and export with cycle reservation/abandonment.
    # Publish only a complete file, without replacing an existing target.
    target = Path(output)
    temp = None
    db.execute('BEGIN IMMEDIATE')
    try:
        row = db.execute('SELECT token,digest,bundle FROM latest WHERE family=?',(family,)).fetchone()
        if not row or r.digest(row[2]) != row[1]:
            raise ValueError('missing or corrupt candidate')
        last = db.execute('SELECT token,state,artifact_sha256 FROM cycles WHERE family=? ORDER BY started DESC,rowid DESC LIMIT 1',(family,)).fetchone()
        if last != (row[0],'ready',row[1]):
            raise ValueError('latest preparation failed, refused, unresolved or inconsistent')
        with tempfile.NamedTemporaryFile(dir=target.parent, prefix='.filter-lab-', delete=False) as f:
            temp = Path(f.name)
            f.write(row[2]); f.flush(); os.fsync(f.fileno())
        os.link(temp, target)  # Atomic no-overwrite publication of the local candidate only.
        db.commit()
    except BaseException:
        db.rollback()
        raise
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)
    return {'family':family,'token':row[0],'sha256':row[1],'status':'historical_candidate_requires_revalidation','publication':'forbidden'}


def config_producer(path, sha, cycle_db=None):
    def unique(pairs):
        result = {}
        for k,v in pairs:
            if k in result: raise ValueError('duplicate configuration key')
            result[k]=v
        return result
    cfg = json.loads(q.checked(path,sha,65536),object_pairs_hook=unique)
    if type(cfg) is not dict or set(cfg) not in ({'registry','selection','validation','development','policy','psl'}, {'registry','selection','validation','development','policy','psl','previous'}):
        raise ValueError('invalid cycle configuration')
    if not isinstance(cfg['registry'],str): raise ValueError('invalid registry path')
    root = Path(path).resolve().parent
    registry_path = (root/cfg['registry']).resolve()
    if cycle_db is not None:
        from quota import require_distinct
        require_distinct(cycle_db, registry_path)
    def input_file(name):
        spec = cfg[name]
        if type(spec) is not dict or set(spec) != {'path','sha256'} or not isinstance(spec['path'],str) or not r.valid_hash(spec['sha256']):
            raise ValueError('invalid input configuration')
        return root/spec['path'], spec['sha256']
    def produce(family, at):
        automatic=cfg['selection']=={'mode':'all-current-c3-security'}
        if automatic and family!='security': raise ValueError('automatic selection requires Security family')
        data = {n:q.checked(*input_file(n),limit) for n,limit in [('validation',64*1024*1024),('development',64*1024*1024),('policy',65536)]}
        selection=None if automatic else q.checked(*input_file('selection'),q.Q.MAX_BYTES)
        psl, ph = input_file('psl')
        previous = q.checked(*input_file('previous'),q.Q.MAX_BYTES) if 'previous' in cfg else None
        with closing(sqlite3.connect(registry_path.as_uri()+'?mode=ro',uri=True)) as db:
            return p.produce(db,family,selection,data['validation'],data['development'],json.loads(data['policy'],object_pairs_hook=unique),psl,ph,at,previous)
    return produce


def exit_status(result):
    state = result.get('state')
    if state == 'skipped':
        state = result.get('prior_state')
    return 1 if state in ('refused','failed','abandoned') else 0


def main():
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument('--db',type=Path,required=True)
    sub=ap.add_subparsers(dest='operation',required=True)
    rp=sub.add_parser('run'); rp.add_argument('family',choices=PERIOD); rp.add_argument('--config',type=Path,required=True); rp.add_argument('--config-sha256',required=True); rp.add_argument('--urgent')
    sub.add_parser('status')
    ep=sub.add_parser('export'); ep.add_argument('family',choices=PERIOD); ep.add_argument('--output',type=Path,required=True)
    ab=sub.add_parser('abandon'); ab.add_argument('family',choices=PERIOD); ab.add_argument('token'); ab.add_argument('--worker-stopped',action='store_true',required=True)
    a=ap.parse_args()
    try:
        producer = config_producer(a.config,a.config_sha256,a.db) if a.operation=='run' else None
        with closing(connect(a.db)) as db:
            if a.operation=='run': result=run(db,a.family,r.now_stamp(),producer,a.config_sha256,a.urgent)
            elif a.operation=='status':
                result={'cycles':[dict(zip(('family','token','started','state','sha256','config_sha256','as_of'),x)) for x in db.execute('SELECT * FROM cycles ORDER BY started,family,token')],'publication':'forbidden'}
            elif a.operation=='export': result=export(db,a.family,a.output)
            else: abandon(db,a.family,a.token); result={'state':'abandoned','publication':'forbidden'}
        print(r.canonical(result)); return exit_status(result)
    except (ValueError,OSError,TypeError,KeyError,sqlite3.Error,RuntimeError,csv.Error): ap.exit(2,'Cycle refused or failed; no publication authorized. Inspect local status.\n')

if __name__=='__main__': raise SystemExit(main())
