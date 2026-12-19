#!/usr/bin/env python3
"""Offline rehearsal of manifest preparation; never signs or authorizes signing."""
import argparse
import io
import json
import re
import sqlite3
import zipfile
from datetime import timedelta
from pathlib import Path
import registry as r
import quality as q
import confidence as c
import production

MAX_SEQUENCE = 2**63-1
LIMITS = {'manifest.json': 1048576, 'candidate.txt': 4194304,
          'evidence.json': 256*1024*1024, 'quality.json': 64*1024*1024}

def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise ValueError('duplicate JSON key')
        result[key] = value
    return result

def decode(data):
    return json.loads(data, object_pairs_hook=unique)

def inspect(bundle, digest, family, now, expires):
    if not r.valid_hash(digest) or r.digest(bundle) != digest: raise ValueError('bundle digest mismatch')
    if family not in q.LIMITS: raise ValueError('family')
    at, end = r.stamp(now), r.stamp(expires)
    if not at < end <= at + timedelta(days=30 if family=='advertising' else 7): raise ValueError('expiry')
    with zipfile.ZipFile(io.BytesIO(bundle)) as z:
        infos = z.infolist()
        if len(infos)!=len(LIMITS) or {i.filename for i in infos}!=set(LIMITS): raise ValueError('bundle members')
        if any(i.file_size>LIMITS[i.filename] or i.compress_type!=zipfile.ZIP_STORED for i in infos): raise ValueError('bundle bounds')
        files = {i.filename:z.read(i) for i in infos}
    m = decode(files['manifest.json']); evidence = decode(files['evidence.json']); quality = decode(files['quality.json'])
    if (m['schema']!='pepouz.filterlab.production.candidate.v1' or m['family']!=family or
        m['candidate_ready'] is not True or m['quality_candidate'] is not True or m['admissible'] is not False or
        m['signature']!='forbidden' or m['approval']!='not_granted' or m['publication']!='forbidden' or m['rejected'] or
        quality['quality_candidate'] is not True): raise ValueError('not a ready candidate')
    if quality.get('family')!=family or quality.get('as_of')!=m['as_of'] or quality.get('candidate',{}).get('sha256')!=m['body_sha256']: raise ValueError('quality binding')
    qualified = r.stamp(m['as_of'])
    if qualified>at: raise ValueError('future qualification')
    # Historical statistical success is not current qualification.
    freshness=quality.get('validation_freshness')
    if not isinstance(freshness,dict) or not freshness: raise ValueError('missing validation freshness')
    positive=False
    for category, summary in freshness.items():
        if category=='legitimate': continue
        c.category_check(family,category)
        hours=c.HOURS.get(category)
        if (hours is None or summary['review_hours']!=hours or summary['stale']!=0 or
            summary['unknown_interval']!=0 or type(summary['count']) is not int or summary['count']<=0):
            raise ValueError('invalid validation freshness')
        oldest,newest=r.stamp(summary['oldest']),r.stamp(summary['newest'])
        if not oldest<=newest<=qualified or end>=oldest+timedelta(hours=hours):
            raise ValueError('validation label expiry')
        positive=True
    if not positive: raise ValueError('missing positive validation freshness')
    body=files['candidate.txt']
    for field,name in [('body_sha256','candidate.txt'),('evidence_sha256','evidence.json'),('quality_sha256','quality.json')]:
        if m[field]!=r.digest(files[name]): raise ValueError('member digest')
    _,typed=q.parse_candidate(family,body)
    names={d for _,d in typed}
    scoped=body.startswith(q.SCOPED_HEADER)
    if scoped and any(scope!=b'e' for scope,_ in typed): raise ValueError('unqualified scoped selection')
    if m['body_bytes']!=len(body) or m['domains']!=len(set(names)): raise ValueError('body metadata')
    canonical=(q.SCOPED_HEADER+b''.join(b'e:'+d+b'\n' for d in sorted(names)) if scoped else b'\n'.join(sorted(names))+b'\n')
    if body != canonical: raise ValueError('noncanonical body')
    covered=set()
    for e in evidence:
        if e.get('scope')!=('exact' if scoped else 'suffix') or e['family']!=family or e['as_of']!=m['as_of'] or e['level']!='C3' or e['contradictions'] or e['admissible'] is not False: raise ValueError('invalid candidate evidence')
        pair=e['independent_pair_candidate']; hours=e['category_review_hours']
        if hours!=c.HOURS.get(e['category']) or not isinstance(pair,list) or len(pair)!=2 or len(set(pair))!=2 or type(hours)!=int or hours<=0: raise ValueError('missing pair')
        selected=[x for x in e['evidence'] if x['id'] in pair]
        if len(selected)!=2: raise ValueError('missing evidence')
        for x in selected:
            if (x.get('source_semantics') not in (('deny-exact','deny-suffix') if scoped else ('deny-suffix',)) or
                not all(x[k] is True for k in ('valid_source','category_fresh','review_attested'))): raise ValueError('invalid evidence')
            collected=r.stamp(x['collected_at'])
            if collected>qualified or end>collected+timedelta(hours=hours): raise ValueError('category expiry')
        covered.add(e['domain'].encode('ascii'))
    if covered!=set(names): raise ValueError('evidence coverage')
    return m

def recheck(registry_db, bundle, family, now, expires):
    """Reassess the exact selected evidence against a consistent current snapshot.

    This is rehearsal only: a snapshot cannot prevent later revocation.
    """
    with zipfile.ZipFile(io.BytesIO(bundle)) as z:
        evidence = decode(z.read('evidence.json'))
        scoped=z.read('candidate.txt').startswith(q.SCOPED_HEADER)
    snapshot = sqlite3.connect(':memory:', isolation_level=None)
    snapshot.row_factory = sqlite3.Row
    try:
        registry_db.backup(snapshot)
        seen = set()
        for old in evidence:
            key = (c.domain(old['domain']), old['category'])
            if key in seen: raise ValueError('duplicate evidence decision')
            seen.add(key)
            ids = old['independent_pair_candidate']
            original = [x for x in old['evidence'] if x['id'] in ids]
            for at in (now, expires):
                current = c.assess(snapshot, key[0], family, key[1], at,scope='exact' if scoped else 'suffix')
                if current['level'] != 'C3' or current['independent_pair_candidate'] != ids:
                    raise ValueError('current evidence no longer qualifies')
                selected = [x for x in current['evidence'] if x['id'] in ids]
                if selected != original:
                    raise ValueError('selected evidence changed')
        selection = production.selection_bytes(seen,scoped)
        return r.digest(selection)
    finally:
        snapshot.close()


def require_journals(db,registry_db):
    if registry_db is db or registry_db.in_transaction or db.in_transaction:
        raise ValueError('separate idle registry required')
    tables={row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if tables not in (set(),{'rehearsal_sequences'}):
        raise ValueError('dedicated sequence journal required')
    first=db.execute('PRAGMA database_list').fetchone()[2]
    second=registry_db.execute('PRAGMA database_list').fetchone()[2]
    if first and second and Path(first).samefile(second):
        raise ValueError('separate registry and sequence journal required')


def reserve(db, bundle, digest, family, source, floor, now, expires, *, registry_db):
    """Reserve rehearsal-only sequence; external floor must be supplied every time."""
    if not isinstance(source,str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}',source): raise ValueError('source')
    if type(floor)!=int or not 0<=floor<MAX_SEQUENCE: raise ValueError('floor')
    m=inspect(bundle,digest,family,now,expires)
    require_journals(db,registry_db)
    if recheck(registry_db, bundle, family, now, expires) != m['selection_sha256']: raise ValueError('selection binding')
    db.execute('CREATE TABLE IF NOT EXISTS rehearsal_sequences (family TEXT PRIMARY KEY, sequence INTEGER NOT NULL)')
    db.execute('BEGIN IMMEDIATE')
    try:
        row=db.execute('SELECT sequence FROM rehearsal_sequences WHERE family=?',(family,)).fetchone()
        if row and (type(row[0]) is not int or not 0<=row[0]<=MAX_SEQUENCE): raise ValueError('invalid persisted sequence')
        seq=max(floor,row[0] if row else 0)+1
        if seq>MAX_SEQUENCE: raise ValueError('sequence exhausted')
        expiry=int(r.stamp(expires).timestamp())*1000
        canonical=f"pepouze.{family}-feed.v1\n{source}\n{seq}\n{expiry}\n{m['body_bytes']}\n{m['body_sha256']}\n"
        plan=dict(schema='pepouz.filterlab.signing.rehearsal.v1',family=family,sequence=seq,source=source,qualified_at=m['as_of'],prepared_at=now,expires_at=expires,bundle_sha256=digest,canonical_sha256=r.digest(canonical.encode('ascii')),signature='forbidden',publication='forbidden',admissible=False)
        db.execute('INSERT INTO rehearsal_sequences VALUES (?,?) ON CONFLICT(family) DO UPDATE SET sequence=excluded.sequence',(family,seq)); db.commit()
        return plan
    except BaseException:
        db.rollback(); raise

def reserve_auto(db, bundle, digest, family, source, floor, now, maximum_expiry, *, registry_db):
    """Select an expiry bounded by all current evidence and an external cap.

    The caller supplies the independent authority deadline; it is a ceiling,
    not a grant. No key is requested and no sequence is consumed if a safe
    strictly positive validity interval cannot be established.
    """
    require_journals(db,registry_db)
    started=r.stamp(now)
    cap=r.stamp(maximum_expiry)
    if cap<=started or family not in q.LIMITS:
        raise ValueError('invalid automatic expiry cap')
    def stamp(t): return t.strftime('%Y-%m-%dT%H:%M:%SZ')
    # Authenticate the whole bundle before deriving anything from its report.
    inspect(bundle,digest,family,now,stamp(started+timedelta(seconds=1)))
    with zipfile.ZipFile(io.BytesIO(bundle)) as z:
        quality=decode(z.read('quality.json'))
        evidence=decode(z.read('evidence.json'))
    end=min(cap,started+timedelta(days=30 if family=='advertising' else 7))
    second=timedelta(seconds=1)
    for category,summary in quality['validation_freshness'].items():
        if category!='legitimate':
            end=min(end,r.stamp(summary['oldest'])+timedelta(hours=c.HOURS[category])-second)
    snapshot=sqlite3.connect(':memory:',isolation_level=None);snapshot.row_factory=sqlite3.Row
    try:
        registry_db.backup(snapshot)
        configs={}
        for decision in evidence:
            pair=decision['independent_pair_candidate']
            for entry in decision['evidence']:
                if entry['id'] not in pair: continue
                seq=entry['observation']
                if seq not in configs:
                    row,cfg,report=c.observation(snapshot,seq,historical=True)
                    if not c.eligible(snapshot,row,cfg,report,now):
                        raise ValueError('current evidence no longer qualifies')
                    configs[seq]=(cfg,report)
                cfg,report=configs[seq]
                collected=r.stamp(entry['collected_at'])
                if entry['collected_at']!=report['collected_at_declared']:
                    raise ValueError('observation time mismatch')
                end=min(end,collected+timedelta(hours=decision['category_review_hours'])-second,
                        collected+timedelta(hours=cfg['max_age_hours'])-second,
                        r.stamp(cfg['rights']['expires_at'])-second)
        if end<=started: raise ValueError('no safe automatic validity interval')
        # reserve repeats full bundle verification and current registry checks
        # at both timestamps before it writes a sequence. Same frozen snapshot.
        return reserve(db,bundle,digest,family,source,floor,now,stamp(end),registry_db=snapshot)
    finally:
        snapshot.close()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--db',type=Path,required=True); p.add_argument('--registry',type=Path,required=True); p.add_argument('--bundle',type=Path,required=True); p.add_argument('--sha256',required=True); p.add_argument('--family',choices=q.LIMITS,required=True); p.add_argument('--source',required=True); p.add_argument('--floor',type=int,required=True); p.add_argument('--expires',required=True); p.add_argument('--auto-expiry',action='store_true',help='treat --expires as independent upper bound')
    a=p.parse_args()
    try:
        with a.bundle.open('rb') as f: bundle=f.read(sum(LIMITS.values())+65537)
        if len(bundle)>sum(LIMITS.values())+65536: raise ValueError('bundle size')
        if a.db.resolve()==a.registry.resolve(): raise ValueError('separate registry required')
        current=sqlite3.connect(a.registry.resolve().as_uri()+'?mode=ro',uri=True)
        try:
            db=sqlite3.connect(a.db,isolation_level=None)
            try: plan=(reserve_auto if a.auto_expiry else reserve)(db,bundle,a.sha256,a.family,a.source,a.floor,r.now_stamp(),a.expires,registry_db=current)
            finally: db.close()
        finally: current.close()
        print(r.canonical(plan))
    except (ValueError,TypeError,KeyError,OSError,sqlite3.Error,zipfile.BadZipFile,OverflowError): p.exit(2,'Rehearsal refused; no signing authorized.\n')

if __name__=='__main__': main()
