#!/usr/bin/env python3
"""Verify actual resolved graph evidence, including detached tools, then audit OSV."""
import argparse
import hashlib
import pathlib
import json
import re
import importlib.util
import datetime

def load(name):
    spec=importlib.util.spec_from_file_location(name,pathlib.Path(__file__).with_name(name+'.py'))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
osv=load('audit-maven')
checks=load('check-maven-checksums')
MAX_GRAPH_BYTES=16*1024*1024
LINT_PINS={
    'org.apache.httpcomponents:httpclient':'4.5.14',
    'com.google.guava:guava':'33.7.2-jre',
    'org.apache.commons:commons-compress':'1.28.0',
    'org.bouncycastle:bcpkix-jdk18on':'1.87',
    'org.bouncycastle:bcprov-jdk18on':'1.87',
}

def evidence(raw, inventory, metadata, *, private_production=False):
    if not raw or len(raw)>MAX_GRAPH_BYTES: raise ValueError('Invalid graph evidence size')
    root,_,_=checks._validated_bytes(metadata)
    metadata_coords={(c.get('group')+':'+c.get('name'),c.get('version')) for c in root[1]}
    expected=osv.inventory(osv.strict_json(inventory), private_production=private_production)
    modules={}; lint_graphs=set(); paths=set()
    for line in raw.splitlines():
        row=osv.strict_json(line)
        if not isinstance(row,dict) or set(row)!={'path','unresolved','modules'} or type(row['unresolved']) is not int or row['unresolved']!=0:
            raise ValueError('Unresolved or malformed graph')
        path=row['path']; rows=row['modules']
        if not isinstance(path,str) or not re.fullmatch(r'[:A-Za-z0-9_.-]{1,250}',path) or not isinstance(rows,list) or len(rows)>osv.MAX_MODULES:
            raise ValueError('Malformed graph identity')
        paths.add(path); seen=set()
        for item in rows:
            if not isinstance(item,dict) or set(item)!={'group','name','version'}:raise ValueError('Malformed module')
            g,n,v=(item[k] for k in ('group','name','version'))
            if not all(isinstance(s,str) for s in (g,n,v)) or not osv.PART.fullmatch(g) or not osv.PART.fullmatch(n) or not osv.VERSION.fullmatch(v):raise ValueError('Malformed coordinate')
            key=(g+':'+n,v)
            if key in seen:raise ValueError('Duplicate graph coordinate')
            seen.add(key)
            # BOMs and variant redirect modules may be descriptor-only. Gradle
            # verifies actual binary downloads strictly; OSV audits every selected
            # coordinate including these descriptor-only modules.
            if key not in metadata_coords:raise ValueError('Observed coordinate outside restricted metadata: '+':'.join(key))
            modules.setdefault(key,set()).add(path)
        if path.startswith(':app:detachedConfiguration') and set(LINT_PINS.items())<=seen:
            lint_graphs.add(path)
    if not set(expected)<=set(modules):raise ValueError('Selected inventory not fully observed')
    if private_production and (':app:releaseRuntimeClasspath' not in paths or ':app:debugRuntimeClasspath' in paths):
        raise ValueError('Private production runtime graph not observed or Debug present')
    if not lint_graphs:raise ValueError('Patched detached Lint graph not observed')
    if len(modules)>osv.MAX_MODULES:raise ValueError('Too many observed modules')
    return {k:sorted(v) for k,v in sorted(modules.items())}, sorted(lint_graphs), len(paths)

def bounded(path,limit):
    with pathlib.Path(path).open('rb') as f:raw=f.read(limit+1)
    if not raw or len(raw)>limit:raise ValueError('Invalid input length')
    return raw

def run(graph,inventory,metadata,destination,query=osv.query_batch, *, private_production=False):
    report={'schema':1,'approval':'UNREVIEWED','status':'incomplete','checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'source':osv.ENDPOINT}
    try:
        g=bounded(graph,MAX_GRAPH_BYTES); i=bounded(inventory,osv.MAX_RESPONSE); m=bounded(metadata,checks.MAX_METADATA_BYTES)
        report.update(graph_sha256=hashlib.sha256(g).hexdigest(),inventory_sha256=hashlib.sha256(i).hexdigest(),metadata_sha256=hashlib.sha256(m).hexdigest())
        modules,lint,paths=evidence(g,i,m,private_production=private_production)
        rows=osv.audit(modules,query)
        count=sum(bool(r['advisories']) for r in rows)
        report.update(package_count=len(rows),affected_package_count=count,packages=rows,patched_detached_graphs=lint,graph_count=paths,status='findings' if count else 'clear')
    except (ValueError,TypeError,OSError,KeyError,osv.http.client.HTTPException,checks.ET.ParseError) as exc:
        report['error_type']=type(exc).__name__
        if type(exc) is ValueError:report['error']=str(exc)
    with pathlib.Path(destination).open('x',encoding='utf-8') as f:json.dump(report,f,indent=2);f.write('\n')
    print('Observed Maven audit:',report['status'],report.get('package_count','unknown'),report.get('error',''))
    return {'clear':0,'findings':1,'incomplete':2}[report['status']]
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('graph','inventory','metadata','report'):p.add_argument(n)
    p.add_argument('--private-production',action='store_true')
    a=p.parse_args();raise SystemExit(run(a.graph,a.inventory,a.metadata,a.report,private_production=a.private_production))
