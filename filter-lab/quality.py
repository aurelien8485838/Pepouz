#!/usr/bin/env python3
"""Offline statistical gate; never grants admission or publishes."""
import argparse
import csv
import io
import json
import math
from pathlib import Path
import confidence as c
import registry as r

LIMITS={'advertising':(.99,.001,.90),'security':(.999,.0001,.95)}
MAX_ROWS=200_000
FIELDS=['domain','label','operator_group','source_group','category','observed_at','critical']
Q=r.stage.review.qualify
S=r.stage.review.suffixes


def checked(path,digest,limit):
    with Path(path).open('rb') as f: data=f.read(limit+1)
    if len(data)>limit or not r.valid_hash(digest) or r.digest(data)!=digest:
        raise ValueError('input size or digest mismatch')
    return data


def tail(k,n,p):
    if k==0 or p==1: return 1.0
    if p==0: return 0.0
    lp,lq=math.log(p),math.log1p(-p)
    term=math.lgamma(n+1)-math.lgamma(k+1)-math.lgamma(n-k+1)+k*lp+(n-k)*lq
    peak,scaled=term,1.0
    for j in range(k,n):
        term+=math.log(n-j)-math.log(j+1)+lp-lq
        if term>peak: scaled=scaled*math.exp(peak-term)+1; peak=term
        else: scaled+=math.exp(term-peak)
    return min(1.0,math.exp(peak+math.log(scaled)))


def lower(k,n):
    """One-sided Clopper-Pearson 95% lower bound, numerical inversion."""
    if not 0<=k<=n<=MAX_ROWS: raise ValueError('invalid counts')
    if n==0: return None
    if k==0: return 0.0
    if k==n: return max(0.,math.exp(math.log(.05)/n)-1e-12)
    lo,hi=0.,1.
    for _ in range(40):
        mid=(lo+hi)/2
        if tail(k,n,mid)<.05: lo=mid
        else: hi=mid
    return max(0.,lo-1e-12)


def metric(k,n,threshold,upper=False):
    bound=None if not n else (1-lower(n-k,n) if upper else lower(k,n))
    return dict(numerator=k,denominator=n,estimate=k/n if n else None,bound95=bound,
                direction='upper' if upper else 'lower',threshold=threshold,
                passed=bound is not None and (bound<=threshold if upper else bound>=threshold))


def zero_error_minimum(threshold, upper=False):
    """Minimum independent denominator meeting the actual numerical gate with zero errors."""
    lo, hi = 1, MAX_ROWS
    def passes(n):
        return metric(0 if upper else n, n, threshold, upper)['passed']
    if not passes(hi):
        raise ValueError('threshold exceeds supported sample capacity')
    while lo < hi:
        mid = (lo + hi) // 2
        if passes(mid): hi = mid
        else: lo = mid + 1
    return lo


def sample_plan(family, counts):
    """Best-case minima, not a sampling prescription or permission to reuse observations."""
    p, f, t = LIMITS[family]
    tp, fp, tn, fn = (counts[k] for k in ('tp','fp','tn','fn'))
    positive, negative = tp + fn, tn + fp
    minima = {'precision': zero_error_minimum(p), 'fpr': zero_error_minimum(f, True),
              'recall': zero_error_minimum(t)}
    denominators = {'precision': tp + fp, 'fpr': negative, 'recall': positive}
    return dict(zero_error_minimum=minima, observed_denominators=denominators,
                minimum_shortfall={k: max(0, minima[k]-denominators[k]) for k in minima},
                observed_positive_fraction=positive/(positive+negative) if positive+negative else None,
                limitations='Best-case independent counts only; errors may require more observations. '
                            'No claim of independence, representativeness or real-traffic precision.')


def chain(d):
    while True:
        yield d
        if b'.' not in d: break
        d=d.split(b'.',1)[1]


def group(name,rules):
    return S.registrable(name,rules)


def rows(data,family,at,rules):
    reader=csv.DictReader(io.StringIO(data.decode('utf-8'),newline=''),strict=True)
    if reader.fieldnames!=FIELDS: raise ValueError('invalid corpus columns')
    out=[]; seen=set(); now=r.stamp(at)
    for x in reader:
        if len(out)>=MAX_ROWS or set(x)!=set(FIELDS) or any(v is None for v in x.values()): raise ValueError('invalid row')
        name=c.domain(x['domain'])
        # Public suffixes are namespace boundaries, not independent site observations.
        domain_group=group(name,rules)
        if domain_group is None: raise ValueError('public suffix in corpus')
        if name in seen or x['label'] not in ('positive','negative') or x['critical'] not in ('0','1'): raise ValueError('invalid label or duplicate')
        if x['critical']=='1' and x['label']!='negative': raise ValueError('critical positive')
        if not all(r.ID.fullmatch(x[k]) for k in ('operator_group','source_group')): raise ValueError('invalid provenance')
        if r.stamp(x['observed_at'])>now: raise ValueError('future evidence')
        if x['label']=='positive': c.category_check(family,x['category'])
        elif x['category']!='legitimate': raise ValueError('invalid negative category')
        seen.add(name); out.append(dict(x,domain=name,domain_group=domain_group))
    if not out: raise ValueError('empty corpus')
    return out


def freshness(observations, at):
    """Positive label freshness is conservative; historical metrics remain descriptive.

    Negative labels have no contractual TTL; report their dates without inventing one.
    Unknown positive category intervals cannot establish current qualification.
    """
    now=r.stamp(at)
    categories={}
    for x in observations:
        category=x['category']
        summary=categories.setdefault(category,dict(count=0,stale=0,unknown_interval=0,
            review_hours=c.HOURS.get(category),oldest=x['observed_at'],newest=x['observed_at']))
        summary['count']+=1
        summary['oldest']=min(summary['oldest'],x['observed_at'])
        summary['newest']=max(summary['newest'],x['observed_at'])
        if x['label']=='positive':
            hours=c.HOURS.get(category)
            if hours is None: summary['unknown_interval']+=1
            elif (now-r.stamp(x['observed_at'])).total_seconds()>=hours*3600: summary['stale']+=1
    return categories


SCOPED_HEADER=Q.SCOPED_HEADER


def parse_candidate(family, body):
    report, typed = Q.parse_feed(body, family)
    if report['duplicate_rows']: raise ValueError('duplicate candidate')
    return report, typed


def matcher(typed):
    exact={d for scope,d in typed if scope==b'e'}
    suffix={d for scope,d in typed if scope==b's'}
    return lambda d: d in exact or r.stage.review.covered(d,suffix)


def provenance_conflicts(val, dev):
    """Shared candidate-blind independence checks; no attestation implied."""
    overlap={}; repeats={}
    for key in ('domain','domain_group','operator_group','source_group'):
        a={x[key] for x in val}; b={x[key] for x in dev}
        overlap[key]=len(a&b); repeats[key]=len(val)-len(a)
    # Reject exact ancestor/descendant overlap even when PSL grouping differs.
    vnames={x['domain'].encode() for x in val}; dnames={x['domain'].encode() for x in dev}
    overlap['suffix']=len(vnames&{a for d in dnames for a in chain(d)})+len(dnames&{a for d in vnames for a in chain(d)})
    repeats['suffix']=sum(any(a in vnames for a in list(chain(d))[1:]) for d in vnames)
    return overlap, repeats


def evaluate(family,candidate,validation,development,policy,psl,psl_hash,at,previous=None):
    if family not in LIMITS: raise ValueError('invalid family')
    namespace=S.load(psl,psl_hash,conservative=False)
    rules=S.conservative_rules(namespace)
    report,typed=parse_candidate(family,candidate)
    deny={d for _,d in typed}
    blocks=matcher(typed)
    flags=('independence_attested','representativeness_attested','initial_candidate')
    if not isinstance(policy,dict) or set(policy)!=set(flags)|{'protected','shared','exceptions','review_reference'}: raise ValueError('invalid policy')
    if any(type(policy[k]) is not bool for k in flags) or not r.valid_text(policy['review_reference']): raise ValueError('invalid attestation')
    if not isinstance(policy['exceptions'],dict) or set(policy['exceptions'])!=set(LIMITS): raise ValueError('separate exceptions required')
    def names(values):
        if not isinstance(values,list) or len(values)>MAX_ROWS: raise ValueError('invalid domain list')
        result={c.domain(x).encode() for x in values}
        if len(result)!=len(values): raise ValueError('duplicate domain')
        return result
    protected=names(policy['protected']); shared=names(policy['shared']); exceptions={f:names(v) for f,v in policy['exceptions'].items()}
    covered=r.stage.review.covered
    def ancestors(items): return {d for x in items for d in chain(x)}
    def intersects(items):
        a=ancestors(items)
        return sorted(x.decode() for x in deny if x in a or covered(x,items))
    shared_a=ancestors(shared)
    conflicts={'psl':sorted(x.decode() for x in deny if S.blocked(x.decode(),rules)),
               'protected':intersects(protected),'shared_roots':sorted(x.decode() for x in deny if x in shared_a),
               'family_exceptions':intersects(exceptions[family])}
    val=rows(validation,family,at,namespace); dev=rows(development,family,at,namespace)
    freshness_report=freshness(val,at)
    current_labels=not any(x['stale'] or x['unknown_interval'] for x in freshness_report.values())
    overlap, repeats = provenance_conflicts(val, dev)
    independent=policy['independence_attested'] and not any(overlap.values()) and not any(repeats.values())
    counts=dict(tp=0,fp=0,tn=0,fn=0); categories={}; critical=[]; changes=[]; old=None
    if previous is not None:
        oldreport,old=parse_candidate(family,previous)
        oldblocks=matcher(old)
        if policy['initial_candidate']: raise ValueError('inconsistent initial flag')
    for x in val:
        d=x['domain'].encode(); blocked=blocks(d); positive=x['label']=='positive'
        key=('tp' if blocked else 'fn') if positive else ('fp' if blocked else 'tn')
        counts[key]+=1; categories.setdefault(x['category'],dict(tp=0,fp=0,tn=0,fn=0))[key]+=1
        if key=='fp' and x['critical']=='1': critical.append(x['domain'])
        if old is not None and oldblocks(d)!=blocked: changes.append(dict(domain=x['domain'],label=x['label'],before=not blocked,after=blocked))
    tp,fp,tn,fn=(counts[k] for k in ('tp','fp','tn','fn')); p,f,t=LIMITS[family]
    metrics={'precision':metric(tp,tp+fp,p),'fpr':metric(fp,fp+tn,f,True),'recall':metric(tp,tp+fn,t)}
    if not independent:
        for m in metrics.values(): m.update(bound95=None,passed=False)
    plan=sample_plan(family,counts)
    # Raw denominators are descriptive only. Never imply that correlated rows
    # have met the independent sampling target.
    plan['independence_candidate']=independent
    plan['independent_minimum_shortfall']=plan['minimum_shortfall'].copy() if independent else None
    comparison=None if old is None else dict(previous_sha256=oldreport['sha256'],added_exact=len(typed-old),removed_exact=len(old-typed),changes=changes)
    # A previously blocked, still-current positive label must not become
    # unblocked silently, even when aggregate statistical targets still pass.
    positive_regressions=sum(x['label']=='positive' and x['before'] and not x['after'] for x in changes)
    gates=dict(no_positive_regression=positive_regressions==0,no_conflicts=not any(conflicts.values()),no_critical_fp=not critical,independence_candidate=independent,
               representativeness_attested=policy['representativeness_attested'],comparison_available=old is not None or policy['initial_candidate'],
               statistical_bounds=all(m['passed'] for m in metrics.values()),
               current_positive_labels=current_labels)
    return dict(schema='pepouz.filterlab.quality.v1',family=family,as_of=at,candidate=report,psl_sha256=psl_hash,
                validation_sha256=r.digest(validation),development_sha256=r.digest(development),policy_sha256=r.digest(r.canonical(policy).encode()),
                review_reference=policy['review_reference'],confusion=counts,categories=categories,metrics=metrics,overlap=overlap,repeated_groups=repeats,
                validation_rows=len(val),development_rows=len(dev),observation_range=[min(x['observed_at'] for x in val),max(x['observed_at'] for x in val)],
                validation_freshness=freshness_report,sample_plan=plan,conflicts=conflicts,critical_false_positives=critical,comparison=comparison,positive_regressions=positive_regressions,gates=gates,quality_candidate=all(gates.values()),
                protocol='provisional_one_sided_exact_95_independent_only',approval='not_granted',admissible=False,publication='forbidden')


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('family',choices=LIMITS)
    for name in ('candidate','validation','development','policy','psl','previous'):
        p.add_argument('--'+name,type=Path,required=name!='previous'); p.add_argument('--'+name+'-sha256',required=name!='previous')
    a=p.parse_args()
    try:
        if bool(a.previous)!=bool(a.previous_sha256): raise ValueError('previous digest required')
        data={n:checked(getattr(a,n),getattr(a,n+'_sha256'),limit) for n,limit in [('candidate',Q.MAX_BYTES),('validation',64*1024*1024),('development',64*1024*1024),('policy',65536)]}
        def unique(pairs):
            out={}
            for k,v in pairs:
                if k in out: raise ValueError('duplicate key')
                out[k]=v
            return out
        result=evaluate(a.family,data['candidate'],data['validation'],data['development'],json.loads(data['policy'],object_pairs_hook=unique),a.psl,a.psl_sha256,r.now_stamp(),checked(a.previous,a.previous_sha256,Q.MAX_BYTES) if a.previous else None)
        result['policy_input_sha256']=r.digest(data['policy'])
    except (ValueError,OSError,TypeError,KeyError,csv.Error,RecursionError): p.exit(2,'Quality assessment refused; no approval granted.\n')
    print(r.canonical(result)); return 0 if result['quality_candidate'] else 1

if __name__=='__main__': raise SystemExit(main())
