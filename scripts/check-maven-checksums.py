#!/usr/bin/env python3
"""Conservative SHA-256-only Gradle metadata policy; NOT provenance approval."""
import argparse
import hashlib
import pathlib
import re
import xml.etree.ElementTree as ET

NS = '{https://schema.gradle.org/dependency-verification}'
MAX_METADATA_BYTES = 16 * 1024 * 1024
# Build-only admission: CI733 independent provenance + CI734 cold strict replay
# and observed graph OSV audit. Update only after a new documented review.
ADMITTED_SHA256 = 'adc6abd7aaed20b188358515dd2aa4ae086322eac1a87e7b2a9a928042032c81'
ADMITTED_COUNTS = (310, 519)

def _validated_metadata(path):
    # Enforce the limit before decoding or parsing untrusted metadata.
    with pathlib.Path(path).open('rb') as source:
        raw = source.read(MAX_METADATA_BYTES + 1)
    return _validated_bytes(raw)

def _validated_bytes(raw):
    if len(raw) > MAX_METADATA_BYTES:
        raise ValueError('Oversized metadata')
    raw.decode('utf-8-sig')
    if b'\x00' in raw:
        raise ValueError('Non-UTF-8 XML')
    if b'<!' in raw.replace(b'<!--', b''):
        raise ValueError('Oversized metadata or unsupported XML declaration')
    root = ET.fromstring(raw)
    if root.tag != NS+'verification-metadata':
        raise ValueError('Unexpected root or namespace')
    if [x.tag for x in root] != [NS+'configuration', NS+'components']:
        raise ValueError('Unexpected metadata sections')
    cfg, components = root
    # Only the two configuration leaves may contain non-whitespace text.
    for node in root.iter():
        if (node.tail or '').strip() or (node not in cfg and (node.text or '').strip()):
            raise ValueError('Unexpected metadata text')
    if len(cfg) != 2 or {x.tag: x.text for x in cfg} != {
        NS+'verify-metadata': 'true', NS+'verify-signatures': 'false'} or any(len(x) or x.attrib for x in cfg):
        raise ValueError('Expected strict checksum-only configuration; no exemptions')
    if cfg.attrib or components.attrib:
        raise ValueError('Unexpected section attributes')
    seen = set()
    count = 0
    for component in components:
        if component.tag != NS+'component' or set(component.attrib) != {'group','name','version'} or not all(component.attrib.values()) or not len(component):
            raise ValueError('Invalid component')
        key = tuple(component.get(k) for k in ('group','name','version'))
        if key in seen:
            raise ValueError('Duplicate component')
        seen.add(key)
        names = set()
        for artifact in component:
            name = artifact.get('name')
            if artifact.tag != NS+'artifact' or set(artifact.attrib) != {'name'} or not name or '/' in name or '\\' in name or name in names or len(artifact) != 1:
                raise ValueError('Invalid or ambiguous artifact')
            names.add(name)
            digest = artifact[0]
            if digest.tag != NS+'sha256' or len(digest) or set(digest.attrib)-{'value','origin','reason'} or not re.fullmatch('[a-f0-9]{64}', digest.get('value','')):
                raise ValueError('Expected one SHA-256 per artifact, no alternatives')
            count += 1
    if not count:
        raise ValueError('Empty metadata')
    return root, len(seen), count

def check(path):
    _, components, artifacts = _validated_metadata(path)
    return components, artifacts

def check_admitted(path):
    with pathlib.Path(path).open('rb') as source:
        raw = source.read(MAX_METADATA_BYTES + 1)
    if hashlib.sha256(raw).hexdigest() != ADMITTED_SHA256:
        raise ValueError('Metadata does not match admitted build checksum')
    _, components, artifacts = _validated_bytes(raw)
    if (components, artifacts) != ADMITTED_COUNTS:
        raise ValueError('Unexpected admitted metadata counts')
    return components, artifacts

def make_negative_copy(source, destination):
    """Change the expected checksum of AGP's JAR, never its downloaded bytes."""
    root, _, _ = _validated_metadata(source)
    if pathlib.Path(source).resolve() == pathlib.Path(destination).resolve():
        raise ValueError('Negative copy must not overwrite original')
    tree = ET.ElementTree(root)
    matches = [a[0] for c in tree.getroot().find(NS+'components')
               if (c.get('group'), c.get('name'), c.get('version')) == ('com.android.tools.build', 'gradle', '8.13.2')
               for a in c if a.get('name') == 'gradle-8.13.2.jar']
    if len(matches) != 1:
        raise ValueError('Expected exactly one AGP JAR checksum for negative test')
    digest = matches[0]
    value = digest.get('value')
    digest.set('value', ('1' if value[0] == '0' else '0') + value[1:])
    ET.register_namespace('', NS[1:-1])
    # Exclusive creation also rejects existing symlinks and hard links.
    with pathlib.Path(destination).open('xb') as output:
        tree.write(output, encoding='utf-8', xml_declaration=True)
    check(destination)

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('file', type=pathlib.Path)
    parser.add_argument('--negative-copy', type=pathlib.Path)
    parser.add_argument('--require-admitted', action='store_true')
    args = parser.parse_args()
    try:
        components, artifacts = (check_admitted if args.require_admitted else check)(args.file)
        if args.negative_copy:
            make_negative_copy(args.file, args.negative_copy)
    except (ValueError, ET.ParseError, OSError) as exc:
        parser.exit(1, f'Metadata rejected: {exc}\n')
    verdict = 'pinned build-only admission' if args.require_admitted else 'provenance not established'
    print(f'SHA-256 metadata structure OK: {components} components, {artifacts} artifacts; {verdict}')
