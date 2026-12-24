#!/usr/bin/env python3
"""Audit all candidate XML coordinates, without approving checksums."""
import argparse
import importlib.util
import pathlib
import hashlib
import json
import datetime
import http.client
import xml.etree.ElementTree as ET

def load(name):
    spec = importlib.util.spec_from_file_location(name, pathlib.Path(__file__).with_name(name+'.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

osv = load('audit-maven')
checks = load('check-maven-checksums')

def expanded(inventory, metadata):
    with pathlib.Path(metadata).open("rb") as f:
        raw = f.read(checks.MAX_METADATA_BYTES + 1)
    return expanded_bytes(inventory, raw)

def expanded_bytes(inventory, raw):
    modules = osv.inventory(inventory)
    root, _, _ = checks._validated_bytes(raw)
    seen = set()
    for c in root.find(checks.NS+'components'):
        g,n,v = (c.get(k) for k in ('group','name','version'))
        if not osv.PART.fullmatch(g) or not osv.PART.fullmatch(n) or not osv.VERSION.fullmatch(v):
            raise ValueError('Invalid metadata coordinate')
        key = (g+':'+n,v)
        seen.add(key)
    if not set(modules) <= seen:
        raise ValueError('Metadata missing selected coordinate')
    if len(seen) > osv.MAX_MODULES:
        raise ValueError('Too many candidate coordinates')
    return {k: sorted(set(modules.get(k, [])) | {'verificationMetadata'}) for k in sorted(seen)}

def run(inventory, metadata, destination, query=osv.query_batch):
    report = {'schema':1,'status':'incomplete','source':osv.ENDPOINT,'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat()}
    try:
        with pathlib.Path(inventory).open('rb') as f:
            raw=f.read(osv.MAX_RESPONSE+1)
        if len(raw)>osv.MAX_RESPONSE: raise ValueError('Inventory too large')
        report['inventory_sha256']=hashlib.sha256(raw).hexdigest()
        with pathlib.Path(metadata).open("rb") as f:
            candidate=f.read(checks.MAX_METADATA_BYTES+1)
        if len(candidate)>checks.MAX_METADATA_BYTES: raise ValueError("Metadata too large")
        report["metadata_sha256"]=hashlib.sha256(candidate).hexdigest()
        modules=expanded_bytes(osv.strict_json(raw),candidate)
        rows=osv.audit(modules,query)
        report.update(packages=rows,package_count=len(rows),affected_package_count=sum(bool(r['advisories']) for r in rows))
        report['status']='findings' if report['affected_package_count'] else 'clear'
    except (ValueError,TypeError,OSError,http.client.HTTPException,ET.ParseError) as exc:
        report['error_type']=type(exc).__name__
    with pathlib.Path(destination).open('x',encoding='utf-8') as f:
        json.dump(report,f,indent=2); f.write('\n')
    print('Expanded Maven audit:',report['status'],report.get('package_count','unknown'))
    return {'clear':0,'findings':1,'incomplete':2}[report['status']]

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory');p.add_argument('metadata');p.add_argument('report')
    a=p.parse_args();raise SystemExit(run(a.inventory,a.metadata,a.report))
