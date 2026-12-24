#!/usr/bin/env python3
"""Offline signing of an already approved feed; no provider approval is implied."""
import argparse
import getpass
import sys
import tempfile
import importlib.util
import re
import subprocess
import time
from pathlib import Path

spec = importlib.util.spec_from_file_location('qualify', Path(__file__).with_name('qualify-security-feed.py'))
qualify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qualify)


suffix_spec = importlib.util.spec_from_file_location("suffixes", Path(__file__).with_name("security-feed-suffixes.py"))
suffixes = importlib.util.module_from_spec(suffix_spec)
suffix_spec.loader.exec_module(suffixes)


def sign_bytes(key, canonical, *, passphrase_reader=None):
    key = Path(key).resolve()
    with key.open('rb') as f:
        header = f.read(4096)
    encrypted = b'ENCRYPTED PRIVATE KEY' in header or b'Proc-Type: 4,ENCRYPTED' in header
    command = ['openssl', 'dgst', '-sha256', '-sign', str(key), '-sigopt', 'rsa_padding_mode:pkcs1']
    if not encrypted:
        return subprocess.run(command, input=canonical, stdout=subprocess.PIPE,
                              check=True, timeout=60).stdout
    # The message is public metadata. Store only that message in a temporary
    # file so OpenSSL's stdin can carry the passphrase on Windows and Linux.
    # No passphrase in argv, environment, disk or logs.
    if passphrase_reader is None:
        if not sys.stdin.isatty():
            raise ValueError('encrypted signing requires an interactive operator terminal')
        passphrase_reader = getpass.getpass
    phrase = passphrase_reader('Ads/signing key passphrase: ')
    if not phrase or any(c in phrase for c in ('\n','\r','\x00')):
        raise ValueError('invalid passphrase')
    with tempfile.TemporaryDirectory() as work:
        message = Path(work)/'manifest-message'
        message.write_bytes(canonical)
        return subprocess.run(command+['-passin','stdin',str(message)],
                              input=(phrase+'\n').encode('utf-8'), stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=True, timeout=60).stdout


def sign(feed, key, source, sequence, expires, now, approved_sha256, psl, psl_sha256, family='security'):
    if family not in ('security', 'advertising'):
        raise ValueError('invalid feed family')
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}', source) or not 0 < sequence <= 2**63-1 or not 0 <= now < expires <= 2**63-1 or expires-now > (2592000000 if family == 'advertising' else 604800000):
        raise ValueError('invalid manifest fields')
    if not isinstance(approved_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", approved_sha256):
        raise ValueError("invalid reviewed digest")
    rules = suffixes.load(psl, psl_sha256)
    result = qualify.inspect(feed, lambda domain: suffixes.blocked(domain, rules), family=family)
    if result["sha256"] != approved_sha256:
        raise ValueError("feed differs from reviewed bytes")
    canonical = f"pepouze.{family}-feed.v1\n{source}\n{sequence}\n{expires}\n{result['bytes']}\n{result['sha256']}\n".encode('ascii')
    signature = sign_bytes(key, canonical)
    if not 256 <= len(signature) <= 512:
        raise ValueError('unsupported signature length')
    return canonical + signature.hex().encode('ascii') + b'\n'


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--family', choices=('security', 'advertising'), default='security')
    p.add_argument('--feed', required=True, type=Path)
    p.add_argument('--approved-sha256', required=True, help='SHA-256 recorded during independent review of the exact feed bytes')
    p.add_argument('--psl', required=True, type=Path, help='Reviewed official PSL UTF-8 text or OpenJDK ZIP')
    p.add_argument('--psl-sha256', required=True, help='Independently reviewed SHA-256 of suffix reference')
    p.add_argument('--key', required=True, type=Path)
    p.add_argument('--source', required=True)
    p.add_argument('--sequence', required=True, type=int)
    p.add_argument('--expires-ms', required=True, type=int)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    try:
        data = sign(a.feed, a.key, a.source, a.sequence, a.expires_ms, time.time_ns()//1000000, a.approved_sha256, a.psl, a.psl_sha256, a.family)
        with a.output.open('xb') as f:
            f.write(data)
    except (ValueError, OSError, subprocess.SubprocessError):
        p.exit(1, 'Signing failed; no approved release produced.\n')


if __name__ == '__main__':
    main()
