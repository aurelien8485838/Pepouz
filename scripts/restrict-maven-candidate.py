#!/usr/bin/env python3
"""Drop executable artifacts of affected unselected coordinates; never admit metadata."""
import argparse
import hashlib
import pathlib
import xml.etree.ElementTree as ET
import importlib.util

def load(name):
    spec = importlib.util.spec_from_file_location(name, pathlib.Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

expanded = load('audit-maven-expanded')
checks = expanded.checks
osv = expanded.osv

def bounded(path, limit):
    with pathlib.Path(path).open('rb') as f:
        raw = f.read(limit+1)
    if not raw or len(raw)>limit: raise ValueError('Invalid input length')
    return raw

def restrict(inventory, metadata, report):
    raw = bounded(metadata, checks.MAX_METADATA_BYTES)
    inv = bounded(inventory, osv.MAX_RESPONSE)
    data = osv.strict_json(bounded(report, osv.MAX_RESPONSE))
    if (data.get('schema') != 1 or data.get('source') != osv.ENDPOINT or data.get('status') != 'findings'
            or data.get('inventory_sha256') != hashlib.sha256(inv).hexdigest()
            or data.get('metadata_sha256') != hashlib.sha256(raw).hexdigest()):
        raise ValueError('Report does not match candidate')
    inventory_data = osv.strict_json(inv)
    modules = expanded.expanded_bytes(inventory_data, raw)
    rows = data.get('packages')
    if not isinstance(rows,list) or len(rows)!=len(modules) or data.get('package_count')!=len(modules):
        raise ValueError('Incomplete expanded report')
    seen=set()
    affected=set()
    for r in rows:
        key=(r['package'],r['version'])
        if key in seen or key not in modules or r['scopes']!=modules[key]:
            raise ValueError('Wrong audit scope or duplicate coordinate')
        seen.add(key)
        advisories=r['advisories']
        if not isinstance(advisories,list) or any(not isinstance(a,str) or not osv.ADVISORY.fullmatch(a) for a in advisories):
            raise ValueError('Malformed advisories')
        if advisories:
            if modules[key]!=['verificationMetadata']:
                raise ValueError('Affected selected component: update dependency first')
            affected.add(key)
    if not affected or data.get('affected_package_count')!=len(affected): raise ValueError('Wrong finding count')
    root,_,_=checks._validated_bytes(raw)
    components=root.find(checks.NS+'components')
    removed=[]
    for c in list(components):
        key=(c.get('group')+':'+c.get('name'),c.get('version'))
        if key not in affected: continue
        for a in list(c):
            # Keep only Maven/Gradle dependency descriptors; never allow any other
            # artifact (JAR, AAR, native executable, ZIP, unknown extension).
            if not a.get('name').endswith(('.pom','.module')):
                removed.append((key,a.get('name')))
                c.remove(a)
        if not len(c): components.remove(c)
    if not removed: raise ValueError('No affected binary to remove')
    ET.register_namespace('', checks.NS[1:-1])
    output=ET.tostring(root, encoding='utf-8', xml_declaration=True)
    checks._validated_bytes(output)
    expanded.expanded_bytes(inventory_data,output)
    return output, removed

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for x in ('inventory','metadata','report','output'): p.add_argument(x)
    a=p.parse_args()
    out, removed=restrict(a.inventory,a.metadata,a.report)
    with pathlib.Path(a.output).open('xb') as f: f.write(out)
    print(f'UNREVIEWED restricted trial: {len(removed)} artifact checksums removed; no hash added or changed')
