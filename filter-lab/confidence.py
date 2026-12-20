#!/usr/bin/env python3
"""Offline rule evidence and provisional confidence. Never admits or publishes rules."""
import argparse
import itertools
import json
from pathlib import Path
import sqlite3
from urllib.parse import urlsplit
import registry as r

# Only categories with explicit contractual review intervals. Other categories
# remain C1/C2 candidates until their policy is documented and approved.
HOURS = {**dict.fromkeys(('phishing','smishing','malware','botnet'),24),
         **dict.fromkeys(('scam','fake-update'),48),
         **dict.fromkeys(('ad-network','ad-tracking','sdk'),720)}
SCHEMA = '''CREATE TABLE IF NOT EXISTS rule_evidence (
 id INTEGER PRIMARY KEY, domain TEXT NOT NULL, family TEXT NOT NULL, category TEXT NOT NULL,
 observation INTEGER REFERENCES observations(seq), recorded_at TEXT NOT NULL,
 claim TEXT NOT NULL, review_hash TEXT NOT NULL, review TEXT NOT NULL, member_hash TEXT NOT NULL,
 UNIQUE(domain,family,category,observation,claim,review_hash));
CREATE INDEX IF NOT EXISTS rule_evidence_key ON rule_evidence(domain,family,category,id);
CREATE INDEX IF NOT EXISTS rule_evidence_review ON rule_evidence(review_hash,observation);
CREATE TABLE IF NOT EXISTS rule_conflicts (
 id INTEGER PRIMARY KEY, domain TEXT NOT NULL, family TEXT NOT NULL, recorded_at TEXT NOT NULL,
 proof_hash TEXT NOT NULL, reason TEXT NOT NULL, UNIQUE(domain,family,proof_hash));'''
REVIEW_FIELDS = {'reviewer','reference','sha256','rights_checked','scope_checked','lineage_checked','lineage_group'}
MAX_PROOF = 4*1024*1024


def init(db):
    # Additive companion schema; older registry CLI remains readable.
    db.executescript('BEGIN IMMEDIATE;'+SCHEMA+'COMMIT;')


def domain(value):
    if not isinstance(value,str):
        raise ValueError('domain must be ASCII text')
    try:
        return r.stage.review.qualify.normalized_domain(value.encode('ascii')).decode('ascii')
    except UnicodeError as exc:
        raise ValueError('use explicitly normalized ASCII IDN') from exc


def category_check(family, category):
    if family not in r.FAMILIES or category not in r.FAMILIES[family]:
        raise ValueError('invalid family/category')


def proof(path, expected):
    if not r.valid_hash(expected):
        raise ValueError('proof SHA-256 required')
    with Path(path).open('rb') as f:
        data = f.read(MAX_PROOF+1)
    if not data or len(data)>MAX_PROOF or r.digest(data)!=expected:
        raise ValueError('proof bytes invalid')


def validate_review(review):
    if not isinstance(review,dict) or set(review)!=REVIEW_FIELDS:
        raise ValueError('invalid review schema')
    for key in ('reviewer','reference','lineage_group'):
        if not r.valid_text(review[key]):
            raise ValueError('invalid review field')
    if not r.ID.fullmatch(review['lineage_group']) or not r.valid_hash(review['sha256']):
        raise ValueError('invalid review identifier/hash')
    if any(type(review[k]) is not bool for k in ('rights_checked','scope_checked','lineage_checked')):
        raise ValueError('review flags must be booleans')


def observation(db, seq, historical=False):
    row = db.execute('SELECT o.*,s.config,s.config_hash AS current_hash,s.enabled FROM observations o JOIN sources s ON s.id=o.source_id WHERE o.seq=?',(seq,)).fetchone()
    if row is None:
        raise ValueError('unknown observation')
    config = json.loads(row['config']); r.validate(config)
    if r.digest(r.canonical(config).encode())!=row['current_hash']:
        raise ValueError('current configuration integrity mismatch')
    if row['config_hash']!=row['current_hash'] and historical:
        # Only a recorded configuration can explain a superseded observation.
        matches=[]
        for entry in db.execute("SELECT details FROM events WHERE source_id=? AND kind IN ('register','revise') AND seq<?",(row['source_id'],seq)):
            detail=json.loads(entry['details'])
            if detail.get('config_sha256')==row['config_hash']:
                matches.append(detail['config'])
        if len(matches)!=1 or r.digest(r.canonical(matches[0]).encode())!=row['config_hash']:
            raise ValueError('historical configuration integrity mismatch')
        config=matches[0]; r.validate(config)
    report = json.loads(row['report'])
    if (r.digest(r.canonical(config).encode())!=row['config_hash']
        or report['config_sha256']!=row['config_hash'] or report['source_id']!=row['source_id']
        or report['family']!=config['family'] or report['state']!=row['state'] or report['candidate_sha256']!=row['digest']):
        raise ValueError('observation integrity mismatch')
    return row,config,report


def eligible(db,row,config,report,at):
    now=r.stamp(at); collected=r.stamp(report['collected_at_declared']); observed=r.stamp(report['observed_at'])
    rights=config['rights']
    latest=db.execute('SELECT MAX(seq) FROM observations WHERE source_id=?',(row['source_id'],)).fetchone()[0]
    return (row['config_hash']==row['current_hash'] and bool(row['enabled']) and row['state']=='prequalified' and latest==row['seq']
            and report['technical']['technical_gate'] is True and report['technical']['review']['sha256']==row['digest'] and collected<=observed<=now
            and r.collection_fresh(config,collected,now)
            and rights['status']=='declared_compatible' and r.stamp(rights['reviewed_at'])<=now<r.stamp(rights['expires_at']))


def record(db, seq, candidate, category, domains, review, review_file, at):
    """One transaction per batch; bind exact suffixes to observed candidate bytes."""
    r.stamp(at); validate_review(review); proof(review_file,review['sha256'])
    if not isinstance(domains,list) or not 1<=len(domains)<=150_000:
        raise ValueError('invalid batch size')
    names=[domain(d) for d in domains]
    if len(set(names))!=len(names):
        raise ValueError('duplicate rule in batch')
    db.execute('BEGIN IMMEDIATE')
    try:
        row,cfg,report=observation(db,seq)
        family=cfg['family']; category_check(family,category)
        if category not in cfg['categories'] or not eligible(db,row,cfg,report,at):
            raise ValueError('observation not eligible for category')
        with Path(candidate).open('rb') as f:
            data=f.read(MAX_PROOF+1)
        if r.digest(data)!=row['digest']:
            raise ValueError('candidate digest mismatch')
        _,typed=r.stage.review.qualify.parse_feed(data,family)
        expected_scope=b'e' if cfg['semantics']=='deny-exact' else b's'
        if any(scope!=expected_scope for scope,_ in typed):
            raise ValueError('candidate scope mismatch')
        members={d for _,d in typed}
        if any(d.encode('ascii') not in members for d in names):
            raise ValueError('exact candidate membership required')
        # A new collection may not refresh a classification using the same review artifact.
        if db.execute('SELECT 1 FROM rule_evidence e JOIN observations o ON o.seq=e.observation WHERE e.review_hash=? AND o.source_id=? AND e.observation<>? LIMIT 1', (review['sha256'],row['source_id'],seq)).fetchone():
            raise ValueError('review artifact already used for another observation')
        # Compare normalized membership as well as raw bytes to detect reordered copies.
        member_hash=r.digest(b'\n'.join(sorted(members)))
        # Reviews are operator attestations, not independently verified by software.
        db.executemany('INSERT INTO rule_evidence(domain,family,category,observation,recorded_at,claim,review_hash,review,member_hash) VALUES(?,?,?,?,?,?,?,?,?)',
            ((d,family,category,seq,at,'support',review['sha256'],r.canonical(review),member_hash) for d in sorted(names)))
        db.commit()
    except BaseException:
        db.rollback(); raise
    return len(names)


def conflict(db, name, family, reason, expected, document, at):
    """Sticky contradiction for a whole family and suffix; no automatic clearing."""
    name=domain(name); r.stamp(at); proof(document,expected)
    if family not in r.FAMILIES or not r.valid_text(reason):
        raise ValueError('invalid contradiction')
    db.execute('INSERT INTO rule_conflicts(domain,family,recorded_at,proof_hash,reason) VALUES(?,?,?,?,?)',(name,family,at,expected,reason))


def operational_status(candidates, conflicts):
    """V1.2 review status, not admission; contradictions always prevail."""
    if conflicts:
        return 'quarantine'
    return 'reviewed_source_candidate' if candidates else 'insufficient_evidence'


def assess(db,name,family,category,at,*,scope='suffix'):
    name=domain(name); category_check(family,category); now=r.stamp(at)
    if scope!='suffix' and not (scope=='exact' and family=='advertising'):
        raise ValueError('invalid requested scope')
    db.execute('BEGIN')
    try:
        # A conflicting parent OR child may invalidate a suffix claim; never
        # infer that a conflict in Ads invalidates Security or vice versa.
        conflicts=[dict(x) for x in db.execute('SELECT * FROM rule_conflicts WHERE family=? AND (domain=? OR domain LIKE ? OR ? LIKE \'%.\'||domain) ORDER BY id',(family,name,'%.'+name,name))]
        entries=[]; candidates=[]
        for x in db.execute('SELECT * FROM rule_evidence WHERE domain=? AND family=? AND category=? ORDER BY id',(name,family,category)):
            row,cfg,report=observation(db,x['observation'],historical=True); review=json.loads(x['review']); validate_review(review)
            if review['sha256']!=x['review_hash'] or cfg['family']!=family or category not in cfg['categories'] or not r.valid_hash(x['member_hash']):
                raise ValueError('evidence integrity mismatch')
            age=(now-r.stamp(report['collected_at_declared'])).total_seconds()
            interval=HOURS.get(category)
            valid=r.stamp(x['recorded_at'])<=now and eligible(db,row,cfg,report,at) and (scope=='exact' or cfg['semantics']=='deny-suffix')
            fresh=interval is not None and 0<=age<interval*3600
            reviewed=all(review[k] for k in ('rights_checked','scope_checked','lineage_checked'))
            entries.append({'id':x['id'],'source':row['source_id'],'observation':row['seq'],'valid_source':valid,
                'category_fresh':fresh,'review_attested':reviewed,'review_sha256':x['review_hash'],
                'review':review,'recorded_at':x['recorded_at'],'source_config_sha256':row['config_hash'],
                'source_semantics':cfg['semantics'],'source_independence_group':cfg['independence_group'],'provider':cfg['provider'],'origin':cfg['origin'],
                'candidate_sha256':row['digest'],'membership_sha256':x['member_hash'],'collected_at':report['collected_at_declared']})
            if valid and fresh and reviewed:
                candidates.append((x['id'],row['source_id'],cfg['provider'].strip().casefold(),urlsplit(cfg['origin']).hostname.rstrip('.').casefold(),cfg['independence_group'],review['lineage_group'],row['digest'],x['review_hash'],x['member_hash']))
        # Require distinct values on every lineage dimension, including content
        # and review bytes. This detects some copies, not all common provenance.
        pair=None
        for a,b in itertools.combinations(candidates,2):
            if all(a[i]!=b[i] for i in range(1,len(a))):
                pair=[a[0],b[0]]; break
        if conflicts:
            level,state='R','quarantine'
        elif pair:
            level,state='C3','candidate_only'
        elif candidates:
            level,state='C2','quarantine'
        elif any(x['valid_source'] for x in entries):
            level,state='C1','analysis'
        else:
            level,state='C0','no_action'
        result={'schema':'pepouz.filterlab.confidence.v1','domain':name,'family':family,'category':category,'as_of':at,
                'scope':scope,'level':level,'state':state,'qualification':'provisional_operator_attestations_only',
                'category_review_hours':HOURS.get(category),'evidence':entries,'independent_pair_candidate':pair,
                'operational_status_v12':operational_status(candidates,conflicts),
                'contradictions':conflicts,'admissible':False,'approval':'not_granted','publication':'forbidden'}
        db.commit(); return result
    except BaseException:
        db.rollback(); raise


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--db',required=True,type=Path)
    sub=p.add_subparsers(dest='command',required=True)
    a=sub.add_parser('record'); a.add_argument('observation',type=int); a.add_argument('candidate',type=Path); a.add_argument('category'); a.add_argument('domains',type=Path); a.add_argument('review',type=Path); a.add_argument('proof',type=Path)
    a=sub.add_parser('conflict'); a.add_argument('domain'); a.add_argument('family'); a.add_argument('reason'); a.add_argument('sha256'); a.add_argument('proof',type=Path)
    a=sub.add_parser('assess'); a.add_argument('domain'); a.add_argument('family'); a.add_argument('category'); a.add_argument('--scope',choices=('suffix','exact'),default='suffix')
    args=p.parse_args(); db=None
    try:
        db=r.connect(args.db); init(db); at=r.now_stamp()
        if args.command=='record':
            # Reuse the bounded candidate parser for batch names, no implicit suffix widening.
            _,names=r.stage.review.qualify.read_domains(args.domains,max_domains=150_000)
            n=record(db,args.observation,args.candidate,args.category,[x.decode('ascii') for x in sorted(names)],r.read_json(args.review),args.proof,at)
            print(r.canonical({'recorded':n,'approval':'not_granted'}))
        elif args.command=='conflict': conflict(db,args.domain,args.family,args.reason,args.sha256,args.proof,at)
        else: print(r.canonical(assess(db,args.domain,args.family,args.category,at,scope=args.scope)))
    except (ValueError,OSError,sqlite3.Error,KeyError,TypeError,RecursionError):
        p.exit(2,'Evidence operation refused; no approval granted.\n')
    finally:
        if db is not None: db.close()
    return 0

if __name__=='__main__':
    raise SystemExit(main())
