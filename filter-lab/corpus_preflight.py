#!/usr/bin/env python3
"""Candidate-blind corpus preflight. Aggregate only; never attests or admits."""
import argparse
import csv
import json
from pathlib import Path
import quality as q

def preflight(family, validation, development, psl, psl_hash, at):
    namespace=q.S.load(psl,psl_hash,conservative=False)
    val=q.rows(validation,family,at,namespace)
    dev=q.rows(development,family,at,namespace)
    overlaps, repeats = q.provenance_conflicts(val, dev)
    positives=sum(x['label']=='positive' for x in val)
    negatives=len(val)-positives
    plan=q.sample_plan(family,dict(tp=positives,fp=0,tn=negatives,fn=0))
    fresh=q.freshness(val,at)
    checks=dict(group_disjoint=not any(overlaps.values()) and not any(repeats.values()),
                current_positive_labels=not any(x['stale'] or x['unknown_interval'] for x in fresh.values()),
                best_case_sample_sufficient=not any(plan['minimum_shortfall'].values()))
    return dict(schema='pepouz.filterlab.corpus-preflight.v1',family=family,as_of=at,
                validation_sha256=q.r.digest(validation),development_sha256=q.r.digest(development),
                psl_sha256=psl_hash,validation_rows=len(val),development_rows=len(dev),
                positives=positives,negatives=negatives,overlap=overlaps,repeated_groups=repeats,
                freshness=fresh,best_case_shortfall=plan['minimum_shortfall'],checks=checks,
                structural_preflight_passed=all(checks.values()),independence_attested=False,
                representativeness_attested=False,qualified=False,admissible=False,
                limitations='Optimistic counts, not measured performance. No candidate read; no real-world provenance or rights attested.')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('family',choices=q.LIMITS)
    for n in ('validation','development','psl'):
        p.add_argument('--'+n,type=Path,required=True)
        p.add_argument('--'+n+'-sha256',required=True)
    a=p.parse_args()
    try:
        v=q.checked(a.validation,a.validation_sha256,64*1024*1024)
        d=q.checked(a.development,a.development_sha256,64*1024*1024)
        result=preflight(a.family,v,d,a.psl,a.psl_sha256,q.r.now_stamp())
    except (ValueError,OSError,TypeError,KeyError,csv.Error,RecursionError):
        p.exit(2,'Corpus preflight refused; no approval granted.\n')
    print(json.dumps(result,sort_keys=True))
    return 0 if result['structural_preflight_passed'] else 1

if __name__=='__main__': raise SystemExit(main())
