#!/usr/bin/env python3
"""Check selected buildscript versions against reviewed candidate overrides.
Does not replace OSV or verify artifact bytes. No application runtime dependencies.
"""
import importlib.util
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('maven_audit', ROOT / 'audit-maven.py')
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


def check(data, pins):
    modules = audit.inventory(data)
    if not isinstance(pins, dict) or not pins:
        raise ValueError('Missing candidate security pins')
    for name, version in pins.items():
        if (not isinstance(name, str) or len(name.split(':')) != 2
                or not all(audit.PART.fullmatch(x) for x in name.split(':'))
                or not isinstance(version, str) or not audit.VERSION.fullmatch(version)):
            raise ValueError('Invalid security pin')
        selected = [(v, scopes) for (n, v), scopes in modules.items() if n == name]
        if not selected or not any('rootBuildscript' in scopes for _, scopes in selected):
            raise ValueError('Pinned component missing from root buildscript: ' + name)
        if any(v != version for v, _ in selected):
            raise ValueError('Selected version differs from candidate pin: ' + name)
    return len(pins)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('Usage: check-maven-pins.py INVENTORY.json')
    with pathlib.Path(sys.argv[1]).open('rb') as f:
        raw = f.read(audit.MAX_RESPONSE + 1)
    if len(raw) > audit.MAX_RESPONSE:
        raise ValueError('Inventory too large')
    count = check(audit.strict_json(raw), audit.strict_json((ROOT / 'maven-build-pins.json').read_bytes()))
    print(f'Maven buildscript pins OK: {count} coordinates; OSV audit still required')
