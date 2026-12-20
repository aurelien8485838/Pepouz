#!/usr/bin/env python3
"""Deterministic offline candidate production; never authorizes signing."""
import argparse
import csv
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import zipfile
import confidence as c
import quality as q
import registry as r


def selection_bytes(keys, scoped):
    return (('domain,category,scope\n' if scoped else 'domain,category\n')+
            ''.join(f'{n},{cat}'+(',exact' if scoped else '')+'\n' for n,cat in sorted(keys))).encode()


def operational_gate(decisions, report):
    """Conservative V1.2 recipe gate; no signing or publication authority."""
    return (bool(decisions)
            and all(x.get('operational_status_v12')=='reviewed_source_candidate' for x in decisions)
            and all(report['gates'].get(k) is True for k in ('no_conflicts','no_critical_fp','comparison_available','current_positive_labels','no_positive_regression'))
            and report['gates']['representativeness_attested'] is True
            and report['gates']['independence_candidate'] is True
            and not any(report['overlap'].values())
            and report['confusion']['tp']>0 and report['confusion']['tn']>0
            and report['confusion']['fp']==0)


def produce(db, family, selection, validation, development, policy, psl, psl_hash, at, previous=None, *, operational=False):
    """Reassess explicit selection, or select all current C3 Security claims (None)."""
    r.stamp(at)
    snapshot=sqlite3.connect(':memory:',isolation_level=None); snapshot.row_factory=sqlite3.Row
    try:
        db.backup(snapshot)
        return _produce_snapshot(snapshot,family,selection,validation,development,policy,psl,psl_hash,at,previous,operational)
    finally:
        snapshot.close()


def _produce_snapshot(db,family,selection,validation,development,policy,psl,psl_hash,at,previous,operational):
    limit=q.Q.limit_for_family(family)
    automatic=selection is None
    review=None
    if automatic:
        if family!='security' or operational:
            raise ValueError('automatic selection is limited to C3 Security suffixes')
        # Never choose a truncated prefix when capacity is exceeded. The
        # complete distinct evidence population is assessed on this snapshot.
        rows=db.execute("SELECT DISTINCT domain,category FROM rule_evidence WHERE family=? ORDER BY domain,category LIMIT ?",
                        (family,limit+1)).fetchall()
        if len(rows)>limit:
            raise ValueError('automatic selection capacity exceeded')
        keys=set()
        decisions=[]
        levels={k:0 for k in ('C0','C1','C2','C3','R')}
        for row in rows:
            name=c.domain(row['domain']); category=row['category']; c.category_check(family,category)
            decision=c.assess(db,name,family,category,at,scope='suffix')
            levels[decision['level']]+=1
            if decision['level']=='C3':
                keys.add((name,category)); decisions.append(decision)
        scoped=False
        prior=set()
        if previous is not None:
            _,typed=q.parse_candidate(family,previous)
            prior={name.decode('ascii') for _,name in typed}
        chosen={name for name,_ in keys}
        review={'mode':'all-current-c3-security','assessed':len(rows),'levels':levels,
                'selected_domain_count':len(chosen),'previous_removed':len(prior-chosen),
                'previous_added':len(chosen-prior),'operational_approval':False}
    else:
        if len(selection)>q.Q.MAX_BYTES: raise ValueError('selection byte limit')
        reader=csv.reader(io.StringIO(selection.decode('utf-8'),newline=''),strict=True)
        header=next(reader,None)
        scoped=header==['domain','category','scope']
        if header!=['domain','category'] and not (scoped and family=='advertising'): raise ValueError('invalid selection header')
        keys=set()
        for row in reader:
            if len(row)!=(3 if scoped else 2) or (scoped and row[2]!='exact'): raise ValueError('invalid selection row')
            name=c.domain(row[0]); c.category_check(family,row[1]); keys.add((name,row[1]))
            if len(keys)>limit*len(r.FAMILIES[family]): raise ValueError('selection limit')
        decisions=[c.assess(db,name,family,cat,at,scope='exact' if scoped else 'suffix') for name,cat in sorted(keys)]
    names=sorted({name for name,_ in keys})
    if len(names)>limit or (not names and not automatic): raise ValueError('domain capacity or empty selection')
    body=(q.SCOPED_HEADER+b''.join(b'e:'+n.encode('ascii')+b'\n' for n in names) if scoped else
          b''.join(n.encode('ascii')+b'\n' for n in names))
    if names: q.parse_candidate(family,body)
    rejected=[{'domain':x['domain'],'category':x['category'],'level':x['level']} for x in decisions if x['level']!='C3']
    report=(q.evaluate(family,body,validation,development,policy,psl,psl_hash,at,previous) if names else
            {'family':family,'as_of':at,'quality_candidate':False,'reason':'no_current_c3_security'})
    if operational:
        if family!='advertising' or not scoped:
            raise ValueError('V1.2 recipe initially supports exact Ads only')
        rejected=[{'domain':x['domain'],'category':x['category'],'level':x['level']} for x in decisions
                  if x.get('operational_status_v12')!='reviewed_source_candidate']
        ready=operational_gate(decisions,report)
    else:
        ready=bool(names) and not rejected and report['quality_candidate'] is True
        # The automatic Security route additionally refuses any observed false
        # positive, even if statistical bounds permit it.
        if automatic and ready: ready=report['confusion']['fp']==0
    evidence=(r.canonical(decisions)+'\n').encode(); quality=(r.canonical(report)+'\n').encode()
    manifest=dict(schema='pepouz.filterlab.production.candidate.v1',family=family,as_of=at,domains=len(names),
        body_sha256=r.digest(body),body_bytes=len(body),evidence_sha256=r.digest(evidence),quality_sha256=r.digest(quality),
        selection_sha256=r.digest(selection_bytes(keys,scoped)),
        rejected=rejected,quality_candidate=report['quality_candidate'],candidate_ready=ready,
        admissible=False,approval='not_granted',signature='forbidden',publication='forbidden')
    if automatic: manifest['selection_review']=review
    if operational:
        manifest.update(schema='pepouz.filterlab.production.operational-recipe.v12',
                        operational_recipe_ready=ready,candidate_ready=False)
    files={'manifest.json':(r.canonical(manifest)+'\n').encode(),'evidence.json':evidence,'quality.json':quality}
    if ready: files['operational-recipe.txt' if operational else 'candidate.txt']=body
    out=io.BytesIO()
    with zipfile.ZipFile(out,'w',compression=zipfile.ZIP_STORED) as z:
        for name,data in sorted(files.items()):
            info=zipfile.ZipInfo(name); info.create_system=3; info.external_attr=0o600<<16; z.writestr(info,data)
    return manifest,out.getvalue()


def write_private_bundle(path, bundle):
    """Durably publish a complete private local ZIP, with no overwrite."""
    path=Path(path)
    if os.path.lexists(path) or not path.parent.is_dir():
        raise ValueError('unused private output path required')
    fd,name=tempfile.mkstemp(prefix='.filterlab-',suffix='.tmp',dir=path.parent)
    temporary=Path(name)
    try:
        with os.fdopen(fd,'wb') as stream:
            stream.write(bundle)
            stream.flush()
            os.fsync(stream.fileno())
        # Atomic no-clobber publication of the local file. Refuse filesystems
        # without hard-link support rather than fall back to a partial write.
        os.link(temporary,path)
        if os.name!='nt':
            directory=os.open(path.parent,os.O_RDONLY)
            try:os.fsync(directory)
            finally:os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def aggregate(manifest,bundle):
    """No candidate names, evidence, raw hashes per domain or review text."""
    result={k:manifest[k] for k in ('family','as_of','domains','body_sha256',
            'candidate_ready','quality_candidate','admissible','approval','signature','publication')}
    result['schema']='pepouz.filterlab.production-cli.v1'
    result['bundle_sha256']=r.digest(bundle)
    result['rejected_count']=len(manifest['rejected'])
    if 'operational_recipe_ready' in manifest:
        result['operational_recipe_ready']=manifest['operational_recipe_ready']
    if 'selection_review' in manifest:
        result['selection_review']=manifest['selection_review']
    return result


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('family',choices=q.LIMITS); p.add_argument('--db',type=Path,required=True); p.add_argument('--output',type=Path,required=True)
    for n in ('validation','development','policy','psl','previous'):
        p.add_argument('--'+n,type=Path,required=n!='previous'); p.add_argument('--'+n+'-sha256',required=n!='previous')
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--selection',type=Path)
    mode.add_argument('--auto-security',action='store_true',help='select all current C3 Security suffixes from the private registry')
    p.add_argument('--selection-sha256')
    p.add_argument('--operational-recipe',action='store_true')
    a=p.parse_args(argv)
    try:
        if (not a.db.is_file() or a.db.is_symlink() or bool(a.previous)!=bool(a.previous_sha256)
                or bool(a.selection)!=bool(a.selection_sha256)
                or (a.auto_security and (a.family!='security' or a.operational_recipe))):
            raise ValueError('missing or incompatible input')
        if os.path.lexists(a.output) or not a.output.parent.is_dir():
            raise ValueError('unused private output path required')
        def unique(pairs):
            d={}
            for k,v in pairs:
                if k in d: raise ValueError('duplicate key')
                d[k]=v
            return d
        data={n:q.checked(getattr(a,n),getattr(a,n+'_sha256'),limit) for n,limit in [('validation',64*1024*1024),('development',64*1024*1024),('policy',65536)]}
        selection=None if a.auto_security else q.checked(a.selection,a.selection_sha256,q.Q.MAX_BYTES)
        # Bind the previous generation whenever the policy says this is not
        # the first candidate; never silently treat an update as initial.
        policy=json.loads(data['policy'],object_pairs_hook=unique)
        if a.auto_security and (not isinstance(policy,dict) or type(policy.get('initial_candidate')) is not bool
                or policy['initial_candidate']==bool(a.previous)):
            raise ValueError('automatic generation requires consistent predecessor policy')
        db=sqlite3.connect(a.db.resolve().as_uri()+'?mode=ro',uri=True)
        try: manifest,bundle=produce(db,a.family,selection,data['validation'],data['development'],policy,a.psl,a.psl_sha256,r.now_stamp(),q.checked(a.previous,a.previous_sha256,q.Q.MAX_BYTES) if a.previous else None,operational=a.operational_recipe)
        finally: db.close()
        write_private_bundle(a.output,bundle)
    except (ValueError,OSError,TypeError,KeyError,csv.Error,sqlite3.Error,RecursionError): p.exit(2,'Production refused; no approval granted.\n')
    print(r.canonical(aggregate(manifest,bundle))); return 0 if manifest.get('operational_recipe_ready',manifest['candidate_ready']) else 1

if __name__=='__main__': raise SystemExit(main())
