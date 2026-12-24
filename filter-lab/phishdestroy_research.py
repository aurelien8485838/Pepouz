"""Read-only comparison of provider-curated content feed with CERT.
No raw domains, auto-admission, label independence or redistribution approval.
"""
import datetime as dt
import json
import re
import registry as r
import quality as q

BASE='https://raw.githubusercontent.com/phishdestroy/destroylist/dist/'
CONTENT='dns/content_active.txt'
ALLOW='allow/allowlist.json'
LIMIT=4*1024*1024
META_LIMIT=256*1024


def unique(pairs):
    out={}
    for k,v in pairs:
        if k in out:raise ValueError('duplicate provider metadata field')
        out[k]=v
    return out


def metadata(raw,at):
    if type(raw) is not bytes or not 0<len(raw)<=META_LIMIT:
        raise ValueError('metadata bounds')
    m=json.loads(raw,object_pairs_hook=unique)
    if type(m) is not dict or type(m.get('schema')) is not int or m['schema']!=1 or not re.fullmatch(r'[0-9a-f]{40}',m['source_commit']):
        raise ValueError('metadata schema')
    if not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\+00:00|Z)',m['built_at']):
        raise ValueError('metadata time')
    built=dt.datetime.fromisoformat(m['built_at'].replace('Z','+00:00'))
    age=int((r.stamp(at)-built).total_seconds())
    if not 0<=age<86400:
        raise ValueError('metadata freshness')
    for name in (CONTENT,ALLOW):
        spec=m['files'][name]
        if type(spec) is not dict or not r.valid_hash(spec['sha256']) or type(spec['size']) is not int or not 0<spec['size']<=LIMIT:
            raise ValueError('metadata member bounds')
    return m,age


def member(raw,m,name):
    if type(raw) is not bytes or len(raw)!=m['files'][name]['size'] or r.digest(raw)!=m['files'][name]['sha256']:
        raise ValueError('provider member digest')


def allow_names(raw):
    values=json.loads(raw)
    if type(values) is not list or not 0<len(values)<=200000:
        raise ValueError('allowlist roster')
    result=set()
    for value in values:
        if type(value) is not str:raise ValueError('allowlist row')
        name=value.removeprefix('.').lower().encode('ascii')
        if len(name)>253 or not all(q.Q.LABEL.fullmatch(x) for x in name.split(b'.')):
            raise ValueError('allowlist domain')
        result.add(name)
    return result


def compare(fetch,cert,psl,psl_hash,at):
    # Provider metadata is a consistency check, not an independent signature.
    first=fetch('meta.json');m,age=metadata(first,at)
    content=fetch(CONTENT);allow=fetch(ALLOW)
    member(content,m,CONTENT);member(allow,m,ALLOW)
    if fetch('meta.json')!=first:raise ValueError('provider generation changed')
    evidence,names=q.Q.parse_domains(content,max_domains=200000)
    if evidence['duplicate_rows']:raise ValueError('duplicate source rows')
    allowed=allow_names(allow)
    ancestors={a for name in allowed for a in q.chain(name)}
    namespace=q.S.load(psl,psl_hash,conservative=False)
    guard=q.S.conservative_rules(namespace)
    eligible=set()
    veto={'allowlist':0,'protected_or_suffix':0,'shared_descendant':0,'unknown_registrable':0}
    for name in names:
        text=name.decode('ascii')
        if name in ancestors or any(x in allowed for x in q.chain(name)):
            veto['allowlist']+=1
        elif q.S.blocked(text,guard):veto['protected_or_suffix']+=1
        elif any(text.endswith('.'+root) for root in q.S.ROOTS):veto['shared_descendant']+=1
        elif q.S.registrable(text,namespace) is None:veto['unknown_registrable']+=1
        else:eligible.add(name)
    overlap=eligible&cert
    groups={q.S.registrable(n.decode('ascii'),namespace) for n in overlap}
    return {'schema':'pepouz-phishdestroy-research-v1','status':'OBSERVED',
            'provider_metadata_age_seconds':age,'provider_claims_content_checked':True,
            'provider_declared_dataset_license':'CC0-1.0','provider_commit':m['source_commit'],
            'observed':len(names),'allowlist_count':len(allowed),'veto':veto,
            'not_vetoed':len(eligible),'cert_exact_overlap':len(names&cert),
            'cert_overlap_not_vetoed':len(overlap),'cert_overlap_registrable_groups':len(groups),
            'mixed_category_source':True,'category_attested':False,'label_freshness_attested':False,
            'independence_attested':False,'rights_attested':False,'c3_qualified':0,
            'admissible':False,'publication_authorized':False}
