#!/usr/bin/env python3
"""Collect review evidence, not a licence approval or proof of final linkage.
Python 3.11+. Archive bytes are checked against the committed Cargo.lock.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import tarfile
import tomllib
import subprocess
import tempfile
import os

TARGETS = ('aarch64-linux-android', 'armv7-linux-androideabi',
           'i686-linux-android', 'x86_64-linux-android')
REGISTRY = 'registry+https://github.com/rust-lang/crates.io-index'
ROOT_NAME = 'pepouz-tcp'
MAX_FILE = 2 * 1024 * 1024
MAX_TOTAL = 16 * 1024 * 1024
# Only these verified gap identities may request external evidence. Never take
# a fetch URL from an archive; the lock checksum is part of the allowlist.
UPSTREAM_GAPS = {
    ('defmt', '0.3.101', '4deef977660e373c458df605a913d4ab121db0ccd18d1ad6976dff7d37cddb53'):
        'https://github.com/knurling-rs/defmt',
    ('jni-sys-macros', '0.4.1', '38c0b942f458fe50cdac086d2f946512305e5631e720728f2a61aabcd47a6264'):
        'https://github.com/jni-rs/jni-sys',
}
# Reviewed documentary evidence from CI 47173198844; no legal approval.
REVIEWED_UPSTREAM = {('defmt', '0.3.101', '4deef977660e373c458df605a913d4ab121db0ccd18d1ad6976dff7d37cddb53'): {'repository': 'https://github.com/knurling-rs/defmt',
                                                                                            'source_revision': {'commit': '719491ca3529abd07205165b9b10e4d988552bc2',
                                                                                                                'path_in_vcs': 'defmt-03'},
                                                                                            'manifest_sha256': '608a6297bfaae9d75da619f9fe16731ed202cb232723966f49647465960fdba1',
                                                                                            'license': 'MIT '
                                                                                                       'OR '
                                                                                                       'Apache-2.0',
                                                                                            'files': {'LICENSE-APACHE': '8173d5c29b4f956d532781d2b86e4e30f83e6b7878dce18c919451d6ba707c90',
                                                                                                      'LICENSE-MIT': '2710a622a896bba67356913d4d0492cab5465f61b2ecce6d880aeb483834fb50',
                                                                                                      'defmt-03/Cargo.toml': 'ff924d68bb45e8fa203bdc955894aa59c1faeb42669ccca411cd5f20871eb080'}},
 ('jni-sys-macros', '0.4.1', '38c0b942f458fe50cdac086d2f946512305e5631e720728f2a61aabcd47a6264'): {'repository': 'https://github.com/jni-rs/jni-sys',
                                                                                                   'source_revision': {'commit': '64d77b7a5f119d7b55b4e2c169a4668067ff59e6',
                                                                                                                       'path_in_vcs': 'jni-sys-macros'},
                                                                                                   'manifest_sha256': 'b5a9f66e6501e17d0e790fecffa657df060b1bc41ac4d5f8cb5d7388098326a4',
                                                                                                   'license': 'MIT '
                                                                                                              'OR '
                                                                                                              'Apache-2.0',
                                                                                                   'files': {'LICENSE-APACHE': 'c6596eb7be8581c18be736c846fb9173b69eccf6ef94c5135893ec56bd92ba08',
                                                                                                             'LICENSE-MIT': '1d85bd754b04ceec93e98e890edd1fa3c6a22e81bcb32135806beeccefa51cd1',
                                                                                                             'jni-sys-macros/Cargo.toml': '6501ef93eff9b37ab65ec846bd06992d79cc28d8ef1f02f13b0488ff441ed90a'}}}
NOTICE = re.compile(r'^(?:licen[cs]e|copying|copyright|notice|unlicense|authors)(?:$|[._-])', re.I)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def lock_entries(lock):
    entries = {}
    local = []
    for p in lock['package']:
        name, version = p['name'], p['version']
        if not re.fullmatch(r'[A-Za-z0-9_-]+', name) or not re.fullmatch(r'[A-Za-z0-9.+-]+', version):
            raise ValueError('Unsafe package name/version')
        if 'source' not in p:
            local.append((name, version))
            continue
        key = (name, version)
        if key in entries or p['source'] != REGISTRY or not re.fullmatch(r'[a-f0-9]{64}', p.get('checksum', '')):
            raise ValueError(f'Unapproved or ambiguous lock entry: {key}')
        entries[key] = p['checksum']
    if len(local) != 1 or local[0][0] != ROOT_NAME or not entries:
        raise ValueError('Unexpected workspace')
    return entries, local[0]


def graph_members(meta, entries, local):
    """All reachable resolve edges, deliberately including build/dev edges.
    Cargo metadata is not a linker map; never infer that every node ships.
    """
    packages = {}
    seen_keys = set()
    for p in meta['packages']:
        key = (p['name'], p['version'])
        if p['id'] in packages or key in seen_keys or (key != local and (key not in entries or p.get('source') != REGISTRY)):
            raise ValueError(f'Unknown or ambiguous metadata package: {key}')
        if key == local and p.get('source') is not None:
            raise ValueError('Local root has unexpected source')
        packages[p['id']] = key
        seen_keys.add(key)
    graph = meta['resolve']
    root = graph['root']
    if packages.get(root) != local or meta['workspace_members'] != [root]:
        raise ValueError('Unexpected graph root/workspace')
    nodes = {}
    for n in graph['nodes']:
        if n['id'] in nodes or n['id'] not in packages:
            raise ValueError('Unknown or duplicate graph node')
        nodes[n['id']] = n['dependencies']
    todo, seen = [root], set()
    while todo:
        node = todo.pop()
        if node in seen:
            continue
        if node not in nodes:
            raise ValueError('Missing graph node')
        seen.add(node)
        todo.extend(nodes[node])
    result = {packages[n] for n in seen} - {local}
    if not {n for n, _ in result}.issuperset({'jni', 'smoltcp'}):
        raise ValueError('Incomplete engine graph')
    return result


def safe_relative(name):
    p = PurePosixPath(name)
    if not name or '\\' in name or p.is_absolute() or '..' in p.parts or ':' in name or not p.parts:
        raise ValueError(f'Unsafe archive path: {name}')
    return p.as_posix()


def provenance(raw):
    """Only a clean Git revision and a relative package path can identify a source."""
    value = json.loads(raw)
    git = value.get('git', {})
    sha = git.get('sha1')
    path = value.get('path_in_vcs')
    if not isinstance(sha, str) or not re.fullmatch(r'[0-9a-f]{40}', sha) or git.get('dirty', False) is not False:
        raise ValueError('Unusable source revision')
    if not isinstance(path, str) or any(ord(c) < 32 or ord(c) > 126 for c in path) or (path and safe_relative(path) != path):
        raise ValueError('Unusable source path')
    return {'commit': sha, 'path_in_vcs': path}


def git_evidence(repo, revision, package_path):
    """Fetch one immutable revision into a bare temporary repo; never checkout or run code."""
    with tempfile.TemporaryDirectory(prefix='pepouz-licence-') as tmp:
        def git(*args, check=True):
            return subprocess.run(['git', '--literal-pathspecs', '-C', tmp, '-c', 'http.followRedirects=false',
                                   '-c', 'credential.helper=', '-c', 'core.hooksPath=/dev/null',
                                   *args], check=check, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=60,
                                  env={**os.environ, 'GIT_TERMINAL_PROMPT': '0'})
        git('init', '--bare', '--quiet')
        git('fetch', '--no-tags', '--depth=1', '--no-recurse-submodules', repo, revision)
        if git('rev-parse', 'FETCH_HEAD').stdout.decode().strip() != revision:
            raise ValueError('Upstream revision mismatch')
        result = {}
        paths = {name for name in ('LICENSE-MIT', 'LICENSE-APACHE', 'LICENSE', 'COPYING', 'NOTICE')}
        if package_path:
            paths.update(package_path + '/' + name for name in tuple(paths))
        paths.add((package_path + '/' if package_path else '') + 'Cargo.toml')
        for path in sorted(paths):
            # Exact path only, regular blob, no symlinks or submodules.
            listing = git('ls-tree', revision, '--', path).stdout.decode().strip()
            if not listing:
                continue
            mode, kind, rest = listing.split(' ', 2)
            oid, found = rest.split('\t', 1)
            if mode not in ('100644', '100755') or kind != 'blob' or found != path:
                raise ValueError('Nonregular upstream evidence')
            size = int(git('cat-file', '-s', oid).stdout)
            if not 0 < size <= MAX_FILE:
                raise ValueError('Invalid upstream evidence size')
            data = git('cat-file', 'blob', oid).stdout
            if len(data) != size:
                raise ValueError('Truncated upstream blob')
            result[path] = data
        return result


def reviewed_upstream(record, data):
    """Accept only the exact reviewed archive identity, provenance and documents."""
    key = (record['name'], record['version'], record['lock_sha256'])
    expected = REVIEWED_UPSTREAM.get(key)
    if not expected or any(record.get(field) != expected[field] for field in
                           ('repository', 'source_revision', 'manifest_sha256', 'license')):
        return False
    if {path: digest(blob) for path, blob in data.items()} != expected['files']:
        return False
    path = expected['source_revision']['path_in_vcs'] + '/Cargo.toml'
    try:
        package = tomllib.loads(data[path].decode('utf-8'))['package']
        return all(package.get(field) == record.get(field) for field in
                   ('name', 'version', 'license', 'repository'))
    except (KeyError, ValueError, UnicodeError, AttributeError):
        return False


def supplement(record, destination, fetch):
    key = (record['name'], record['version'], record['lock_sha256'])
    repo = UPSTREAM_GAPS.get(key)
    origin = record.get('source_revision')
    if not repo or record.get('repository') != repo or not origin:
        return
    try:
        data = fetch(repo, origin['commit'], origin['path_in_vcs'])
        folder = destination / 'upstream'
        folder.mkdir()
        files = []
        for i, (path, blob) in enumerate(sorted(data.items())):
            filename = f'{i:04d}.txt'
            (folder / filename).write_bytes(blob)
            files.append({'source_path': path, 'evidence_file': 'upstream/' + filename,
                          'sha256': digest(blob), 'bytes': len(blob)})
        record['upstream_evidence'] = {'repository': repo, **origin, 'files': files,
                                       'status': 'human_review_required'}
        if reviewed_upstream(record, data):
            record['upstream_evidence']['status'] = 'documentary_match'
            record['evidence_status'] = 'review_required'
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        record['upstream_evidence'] = {'repository': repo, **origin,
                                       'status': 'fetch_failed', 'error_type': type(exc).__name__}
    # Only an exact reviewed match clears the documentary gap; legal approval
    # remains false in the report, and publication remains locked.


def inspect_archive(archive, key, expected, destination):
    if file_digest(archive) != expected:
        raise ValueError(f'Archive checksum mismatch: {key}')
    prefix = '-'.join(key) + '/'
    with tarfile.open(archive, 'r:gz') as t:
        members = {}
        for member in t:
            name = safe_relative(member.name)
            if name == prefix[:-1] and member.isdir():
                continue
            if not name.startswith(prefix):
                raise ValueError('Archive outside package root')
            relative = safe_relative(name[len(prefix):])
            if relative in members:
                raise ValueError('Duplicate archive path')
            members[relative] = member
        def read(name):
            m = members[name]
            if not m.isfile() or not 0 < m.size <= MAX_FILE:
                raise ValueError(f'Nonregular, empty or oversized evidence: {name}')
            with t.extractfile(m) as stream:
                b = stream.read(MAX_FILE + 1)
            if len(b) != m.size:
                raise ValueError('Truncated evidence')
            return b
        manifest = read('Cargo.toml')
        p = tomllib.loads(manifest.decode('utf-8'))['package']
        if (p['name'], p['version']) != key:
            raise ValueError('Manifest identity mismatch')
        licence = p.get('license')
        licence_file = p.get('license-file')
        if licence is not None and (not isinstance(licence, str) or not licence.strip()):
            raise ValueError('Malformed licence expression')
        explicit = safe_relative(licence_file) if licence_file else None
        if explicit and explicit not in members:
            raise ValueError('Declared licence file absent')
        # Never extract arbitrary tar paths. Store evidence under numbered names.
        selected = sorted(n for n, m in members.items() if not m.isdir() and
                          (NOTICE.match(PurePosixPath(n).name) or n == explicit))
        files = []
        total = 0
        destination.mkdir(parents=True, exist_ok=False)
        for i, name in enumerate(selected):
            b = read(name)
            total += len(b)
            if total > MAX_TOTAL:
                raise ValueError('Evidence exceeds per-package budget')
            saved = f'{i:04d}.txt'
            (destination / saved).write_bytes(b)
            files.append({'archive_path': name, 'evidence_file': saved, 'sha256': digest(b), 'bytes': len(b)})
        (destination / 'Cargo.toml').write_bytes(manifest)
        extra = {}
        if '.cargo_vcs_info.json' in members:
            raw = read('.cargo_vcs_info.json')
            (destination / 'cargo-vcs-info.json').write_bytes(raw)
            extra['source_metadata_sha256'] = digest(raw)
            try:
                extra['source_revision'] = provenance(raw)
            except (ValueError, TypeError, AttributeError):
                extra['source_revision_status'] = 'unusable'
        if p.get('repository') is not None:
            extra['repository'] = p['repository']
        if not files and isinstance(p.get('readme'), str):
            name = safe_relative(p['readme'])
            if name in members:
                raw = read(name)
                (destination / 'package-readme.txt').write_bytes(raw)
                extra['readme_evidence'] = {'archive_path': name, 'sha256': digest(raw),
                                            'bytes': len(raw), 'evidence_file': 'package-readme.txt'}
        return {**extra, 'license': licence, 'license_file': licence_file,
                'manifest_sha256': digest(manifest), 'files': files,
                'evidence_status': 'review_required' if (licence or explicit) and files else 'missing_declaration_or_text'}


def collect(lock_path, metadata_dir, cache, out, fetch_upstream=None):
    lock_bytes = lock_path.read_bytes()
    entries, local = lock_entries(tomllib.loads(lock_bytes.decode('utf-8')))
    if out.exists():
        raise ValueError('Output directory must not already exist')
    graphs = {target: graph_members(json.loads((metadata_dir / (target + '.json')).read_text()), entries, local)
              for target in TARGETS}
    out.mkdir(parents=True)
    records = []
    for key, sha in sorted(entries.items()):
        filename = '-'.join(key) + '.crate'
        targets = [target for target in TARGETS if key in graphs[target]]
        # Cargo registry cache has one subdirectory per source. Only consider regular files.
        archives = sorted(p for p in cache.glob('*/' + filename) if p.is_file() and not p.is_symlink())
        record = {'name': key[0], 'version': key[1], 'lock_sha256': sha, 'resolved_targets': targets}
        if not archives:
            record['evidence_status'] = 'archive_unavailable'
        else:
            for archive in archives:
                if file_digest(archive) != sha:
                    raise ValueError(f'Archive checksum mismatch: {key}')
            record.update(inspect_archive(archives[0], key, sha, out / '-'.join(key)))
        if fetch_upstream and targets and record['evidence_status'] == 'missing_declaration_or_text':
            supplement(record, out / '-'.join(key), fetch_upstream)
        records.append(record)
    report = {'schema': 1, 'cargo_lock_sha256': digest(lock_bytes),
              'scope': 'Reachable Cargo resolve graph per target, includes build/dev edges; not final binary linkage.',
              'legal_approval': False, 'targets': list(TARGETS), 'packages': records}
    (out / 'inventory.json').write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    gaps = [r for r in records if r['resolved_targets'] and r['evidence_status'] != 'review_required']
    print(f'Rust licence evidence: {len(records)} locked packages, {len(gaps)} reachable evidence gaps; legal review pending')
    return not gaps


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ('lock', 'metadata', 'cache', 'out'):
        parser.add_argument(field, type=Path)
    parser.add_argument('--fetch-upstream', action='store_true', help='Collect exact-revision supplementary evidence for the two known gaps')
    args = parser.parse_args()
    if not collect(args.lock, args.metadata, args.cache, args.out, git_evidence if args.fetch_upstream else None):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
