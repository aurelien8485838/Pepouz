"""Aggregate, source-aware Security research. Never imports/admits a domain.

Each source is category-bound; a cross-category overlap cannot corroborate a
claim. Derived feeds do not establish original label freshness or independence.
No raw names, per-domain hashes, candidate list or credentials leave this gate.
"""
import registry as r
import quality as q

# Independently reviewed provider references are listed in README, not licenses.
QUALIFICATION_CYCLE_MINUTES=360
SOURCES={
    'cert-polska':{'category':'phishing','lineage':'cert-polska-warning-list',
                   'provider':'cert-polska','kind':'direct-provider','cadence_minutes':5},
    'phishing-filter':{'category':'phishing','lineage':'phishtank-openphish-derived-unresolved',
                       'provider':'curben','kind':'derived','cadence_minutes':None},
    'urlhaus-online':{'category':'malware','lineage':'urlhaus-derived-unresolved',
                      'provider':'curben','kind':'derived','cadence_minutes':None},
}


def header_freshness(clock,at):
    """Describe a declared upstream publication clock, not a label timestamp."""
    now=r.stamp(at)
    status=clock.get('state')
    if status!='DECLARED':
        return {'state':status if status in ('UNKNOWN','INVALID') else 'INVALID','age_seconds':None,
                'published_utc':None,'label_freshness_attested':False}
    published=clock.get('published_utc')
    try:age=int((now-r.stamp(published)).total_seconds())
    except (ValueError,TypeError,OverflowError):
        return {'state':'INVALID','age_seconds':None,'published_utc':None,'label_freshness_attested':False}
    return {'state':'FUTURE' if age<0 else 'STALE_DECLARATION' if age>=86400 else 'RECENT_DECLARATION',
            'age_seconds':age,'published_utc':published,'label_freshness_attested':False}


def screen(populations, psl, psl_hash, at):
    """Compare exact names, never collapse parent/child to new blockable names."""
    r.stamp(at)
    if type(populations) is not dict or not set(populations)<=set(SOURCES):
        raise ValueError('invalid Security source inventory')
    for sid,names in populations.items():
        if type(names) is not set or not 0<len(names)<=200000 or any(
                type(name) is not bytes or q.Q.normalized_domain(name)!=name for name in names):
            raise ValueError('invalid source population')
    rules=q.S.load(psl,psl_hash,conservative=False)
    guard=q.S.conservative_rules(rules)
    protected_roots=q.S.ROOTS
    def classify(name):
        text=name.decode('ascii')
        if q.S.blocked(text,guard):return 'protected_or_suffix'
        if any(text.endswith('.'+root) for root in protected_roots):return 'shared_service_descendant'
        if q.S.registrable(text,rules) is None:return 'unknown_registrable'
        return 'not_vetoed'
    # Never use a source in a positive-control corpus just because it is observed.
    public={}
    safe={}
    for sid,names in populations.items():
        counts={'protected_or_suffix':0,'shared_service_descendant':0,'unknown_registrable':0,'not_vetoed':0}
        good=set()
        for name in names:
            status=classify(name);counts[status]+=1
            if status=='not_vetoed':good.add(name)
        safe[sid]=good
        groups={q.S.registrable(name.decode('ascii'),rules) for name in good}
        public[sid]={'category':SOURCES[sid]['category'],'observed':len(names),'screen':counts,
                     'registrable_groups_not_vetoed':len(groups),'eligible_for_c3':0,
                     'cadence_compatible':None if SOURCES[sid]['cadence_minutes'] is None else
                     QUALIFICATION_CYCLE_MINUTES<=SOURCES[sid]['cadence_minutes']}
    minima=q.sample_plan('security',dict(tp=0,fp=0,tn=0,fn=0))['zero_error_minimum']
    pairs=[]
    keys=sorted(populations)
    for i,left in enumerate(keys):
        for right in keys[i+1:]:
            a,b=SOURCES[left],SOURCES[right]
            overlap=populations[left]&populations[right]
            usable=safe[left]&safe[right]
            same=a['category']==b['category']
            shared_provider=a['provider']==b['provider']
            queue=usable if same and not shared_provider else set()
            queue_groups={q.S.registrable(name.decode('ascii'),rules) for name in queue}
            # Best case only: registrable groups can share an operator or upstream and
            # belong to a development corpus, not independent validation evidence.
            group_count=len(queue_groups)
            pairs.append({'left':left,'right':right,'same_category':same,'shared_provider':shared_provider,
                'exact_overlap':len(overlap),'exact_overlap_not_vetoed':len(usable),
                'same_category_review_queue':len(queue),
                'review_queue_registrable_groups':group_count,
                'optimistic_precision_group_shortfall':max(0,minima['precision']-group_count) if same and not shared_provider else None,
                'independence_attested':False,'qualified_pairs':0})
    return {'schema':'pepouz.security.source-screen.v1','as_of':at,'psl_sha256':psl_hash,
            'sources':public,'pairs':pairs,'quality_zero_error_minimum':minima,
            'qualification_cycle_minutes':QUALIFICATION_CYCLE_MINUTES,
            'independent_validation_rows_attested':0,'c3_qualified':0,
            'source_rights_attested':False,'admissible':False,'publication_authorized':False}
