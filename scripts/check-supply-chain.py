#!/usr/bin/env python3
"""Static source-policy checks, not a vulnerability scanner. Python 3.11+."""
import json
import pathlib
import re
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]
REGISTRY = 'registry+https://github.com/rust-lang/crates.io-index'

def check_lock(data):
    packages = data['package']
    local = [p for p in packages if 'source' not in p]
    if len(local) != 1 or local[0]['name'] != 'pepouz-tcp':
        raise ValueError('Unexpected local package')
    for p in packages:
        if p in local:
            continue
        if p.get('source') != REGISTRY or not re.fullmatch('[a-f0-9]{64}', p.get('checksum', '')):
            raise ValueError('Unapproved source or missing checksum: ' + p['name'])
    return len(packages)-1

def check_workflow(text, pins):
    seen = set()
    count = 0
    for line in text.splitlines():
        if not re.match(r'^\s*(?:-\s*)?uses\s*:', line):
            continue
        match = re.fullmatch(r'\s*(?:-\s*)?uses:\s*([\w./-]+)@([a-f0-9]{40})(?:\s+#.*)?\s*', line)
        if not match:
            raise ValueError('Unpinned or unsupported action: '+line)
        name, sha = match.groups()
        if name not in pins or pins[name]['sha'] != sha or pins[name]['runtime'] != 'node24':
            raise ValueError('Unapproved action: '+name)
        seen.add(name)
        count += 1
    if seen != set(pins):
        raise ValueError('Action inventory differs from workflow')
    return count

def main():
    pins = json.loads((ROOT/'scripts/action-pins.json').read_text())
    workflow = (ROOT/'.github/workflows/android.yml').read_text()
    count = check_workflow(workflow, pins)
    crates = check_lock(tomllib.loads((ROOT/'experimental/smoltcp/Cargo.lock').read_text()))
    print(f'Supply-chain source policy OK: {count} action references, {len(pins)} pinned actions, {crates} registry packages')

if __name__ == '__main__':
    main()
