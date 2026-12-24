#!/usr/bin/env python3
"""One read-only qualification campaign; never admits sources or publishes artifacts."""
import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SOURCES = {
    'cert-polska-domains.txt': 'https://hole.cert.pl/domains/v2/domains.txt',
    'cert-polska-conditions.html': 'https://cert.pl/en/warning-list/',
    'adaway-hosts.txt': 'https://raw.githubusercontent.com/AdAway/adaway.github.io/master/hosts.txt',
    'public-suffix-list.dat': 'https://publicsuffix.org/list/public_suffix_list.dat',
}
LIMIT = 16 * 1024 * 1024
# Explicit host suites (no external acquisition or device required).
HOST_SCRIPTS = (
    'test-check-checksum-benchmark.py',
    'test-ci-checks.py',
    'test-compare-endurance.py',
    'test-experimental-privacy.py',
    'test-gradle-reports.py',
    'test-maven-audit.py',
    'test-maven-checksums.py',
    'test-maven-expanded.py',
    'test-maven-origins.py',
    'test-maven-pins.py',
    'test-prepare-advertising-candidate.py',
    'test-private-filter-tls.py',
    'test-probe-security-host.py',
    'test-qualify-security-feed.py',
    'test-review-filter-candidate.py',
    'test-review-h4-probe.py',
    'test-review-h5-evaluation.py',
    'test-rust-licences.py',
    'test-sign-security-feed.py',
    'test-supply-chain.py',
    'test-ui-policy.py',
    'test-verify-filter-bundle.py',
    'test-verify-security-distribution.py',
    'check-branding.py',
    'check-supply-chain.py',
)


def utc():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def candidate_id():
    value = (ROOT / "CANDIDATE-ID").read_text(encoding="ascii").strip()
    if not re.fullmatch(r"21f[0-9]+", value):
        raise ValueError("invalid candidate identity")
    return value


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def run(name, args, folder, timeout=600):
    log = folder / (name + '.log')
    result = dict(name=name, command=list(map(str, args)), utc=utc(), status='failed')
    with log.open('wb') as out:
        try:
            p = subprocess.run(args, cwd=ROOT, stdout=out, stderr=subprocess.STDOUT, timeout=timeout, check=False)
            result.update(exit=p.returncode, status='executed_ok' if p.returncode == 0 else 'failed')
        except (OSError, subprocess.TimeoutExpired) as exc:
            result['error'] = type(exc).__name__
    result.update(log=log.name, log_bytes=log.stat().st_size, log_sha256=digest(log))
    return result


def acquire(name, url, folder):
    part = folder / (name + '.part')
    result = run('download-' + name, ['curl', '--disable', '--fail', '--silent', '--show-error', '--proto', '=https', '--max-time', '120', '--max-filesize', str(LIMIT), '--output', str(part), '--write-out', '%{http_code}', url], folder, 135)
    result['url'] = url
    result['artifact'] = name
    if result['status'] == 'executed_ok' and (folder / ('download-' + name + '.log')).read_bytes().strip() == b'200' and part.is_file() and 0 < part.stat().st_size <= LIMIT:
        target = folder / name
        part.rename(target)
        result.update(status='candidate_only', bytes=target.stat().st_size, sha256=digest(target), acquired_at=utc())
    else:
        result['status'] = 'failed'
    part.unlink(missing_ok=True)
    return result


def bash_executable():
    if os.name != 'nt':
        return shutil.which('bash') or 'bash'
    # WSL bash is not interchangeable with native Windows Java/Python paths.
    for key in ('ProgramFiles', 'ProgramFiles(x86)', 'LOCALAPPDATA'):
        if os.environ.get(key):
            base = Path(os.environ[key])
            for path in (base/'Git/bin/bash.exe', base/'Programs/Git/bin/bash.exe'):
                if path.is_file():
                    return str(path)
    return 'git-bash-not-found'


def campaign(folder, network, network_only=False):
    if network_only and not network:
        raise ValueError('network-only requires explicit network consent')
    identity = candidate_id()
    validator_path = Path(__file__)
    validator_hash = digest(validator_path)
    results = []
    if not network_only:
        # The candidate suite inherits the historical policy and overrides only
        # contracts intentionally superseded by the approved experimental architecture.
        results.append(dict(name='historical-production-privacy', status='not_applicable',
                            reason='historical non-boot manifest and pre-candidate runtime; covered by test-experimental-privacy.py'))
        for script in HOST_SCRIPTS:
            results.append(run(script, [sys.executable, 'scripts/' + script], folder))
        results.append(run('filter-lab', [sys.executable, '-m', 'unittest', 'discover', '-s', 'filter-lab/tests'], folder, 900))
        results.append(run('jvm', [bash_executable(), 'scripts/test.sh'], folder, 900))
        results.append(run('experimental-feed', [bash_executable(), 'scripts/test-experimental-feed.sh'], folder, 900))
        results.append(run('validation-tool', [sys.executable, 'scripts/test-validate-j1.py'], folder))
        results.append(run('historical-acquisition-tool', [sys.executable, 'scripts/test-review-j1-acquisition.py'], folder))
    if network:
        acquisitions = [acquire(n, u, folder) for n, u in SOURCES.items()]
        results.extend(acquisitions)
        # Shared input format for the existing offline acquisition reviewer.
        # Failed downloads stay in report.json; never create evidence for them.
        manifest = [dict(name=r['artifact'], url=r['url'], utc=r['acquired_at'],
                         bytes=r['bytes'], sha256=r['sha256'], status='candidate_only')
                    for r in acquisitions if r['status'] == 'candidate_only']
        (folder/'acquisition.json').write_text(json.dumps(manifest, indent=2), encoding='utf-8')
        # Compile from the actual candidate, not an absent prebuilt JAR.
        with tempfile.TemporaryDirectory() as temp:
            src = ROOT / 'app/src/main/java/fr/pepouz/app'
            args = ['javac', '--release', '17', '-encoding', 'UTF-8', '-d', temp, str(src/'Dns.java'), str(src/'Net.java'), str(ROOT/'tests/DnsProviderQualification.java')]
            compilation = run('h4-compile', args, folder)
            results.append(compilation)
            if compilation['status'] == 'executed_ok':
                results.append(run('h4-probe', ['java', '-cp', temp, 'fr.pepouz.app.DnsProviderQualification', '--consent-public-tests', '--edns'], folder, 420))
            else:
                results.append(dict(name='h4-probe', status='failed', error='compilation_failed'))
    else:
        results.append(dict(name='network', status='not_requested'))
    if digest(validator_path) != validator_hash or candidate_id() != identity:
        results.append(dict(name='campaign-identity', status='failed', error='identity_changed'))
    (folder/'report.json').write_text(json.dumps(dict(utc=utc(), candidate=identity, mode='network_only' if network_only else 'full', validator_sha256=validator_hash, admission=False, closure=False, results=results), indent=2), encoding='utf-8')
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--network', action='store_true', help='Authorize fixed public source downloads and H4 laboratory queries')
    parser.add_argument('--network-only', action='store_true', help='Skip host regression suites; requires --network')
    parser.add_argument('--output', type=Path, default=Path.home()/'Downloads')
    args = parser.parse_args()
    if args.network_only and not args.network:
        parser.error('--network-only requires --network')
    args.output.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='Pepouz-J1-', dir=args.output.resolve()))
    results = campaign(folder, args.network, args.network_only)
    archive = folder.with_suffix('.zip')
    with zipfile.ZipFile(archive, 'x', zipfile.ZIP_DEFLATED) as z:
        for path in sorted(folder.iterdir()):
            if path.is_file():
                z.write(path, path.name)
    print(archive)
    return int(any(r['status'] == 'failed' for r in results))


if __name__ == '__main__':
    sys.exit(main())
