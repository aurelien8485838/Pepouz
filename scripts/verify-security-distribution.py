#!/usr/bin/env python3
"""Read-only prepublication check of a signed DNS feed pair; no network or private key."""
import argparse
import hashlib
import importlib.util
import re
import subprocess
import tempfile
import time
from pathlib import Path


_spec = importlib.util.spec_from_file_location("qualify", Path(__file__).with_name("qualify-security-feed.py"))
qualify = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(qualify)


def bounded(path, limit):
    with Path(path).open('rb') as f:
        data = f.read(limit + 1)
    if not data or len(data) > limit:
        raise ValueError('invalid size')
    return data


def verify(manifest, feed, public_key, expected_source, floor, now, key_digest, family='security'):
    if family not in ('security', 'advertising'):
        raise ValueError('invalid feed family')
    if not 0 <= floor < 2**63 or not 0 <= now < 2**63:
        raise ValueError('invalid local policy')
    wire = bounded(manifest, 2048)
    fields = wire.split(b'\n')
    if len(fields) != 8 or fields[0] != f'pepouze.{family}-feed.v1'.encode('ascii') or fields[-1]:
        raise ValueError('invalid envelope')
    _, source, seq, expiry, length, digest, signature, _ = fields
    if not re.fullmatch(rb'[a-z0-9][a-z0-9-]{0,63}', source) or source.decode('ascii') != expected_source:
        raise ValueError('invalid source')
    if any(not re.fullmatch(rb'[1-9][0-9]{0,18}', x) for x in (seq, expiry, length)):
        raise ValueError('invalid number')
    seq, expiry, length = map(int, (seq, expiry, length))
    if not floor < seq < 2**63 or not now < expiry < 2**63 or expiry-now > (2592000000 if family == 'advertising' else 604800000) or not 0 < length <= 4194304:
        raise ValueError('invalid sequence, expiry or length')
    if not re.fullmatch(rb'[0-9a-f]{64}', digest) or not re.fullmatch(rb'[0-9a-f]{512,1024}', signature) or len(signature)%2:
        raise ValueError('invalid hex')
    body = bounded(feed, 4194304)
    if len(body) != length or hashlib.sha256(body).hexdigest().encode() != digest:
        raise ValueError('feed mismatch')
    key = bounded(public_key, 16384)
    if not re.fullmatch(r'[0-9a-f]{64}', key_digest) or hashlib.sha256(key).hexdigest() != key_digest:
        raise ValueError('unapproved public key bytes')
    # The independent SHA-256 pin binds the exact bytes (including line endings).
    # Windows OpenSSL writes CRLF; do not normalize the pinned bytes.
    if not key.startswith((b'-----BEGIN PUBLIC KEY-----\n', b'-----BEGIN PUBLIC KEY-----\r\n')):
        raise ValueError('expected PEM public key')
    with tempfile.TemporaryDirectory() as directory:
        p = Path(directory)
        (p/'public.pem').write_bytes(key)
        modulus = subprocess.run(['openssl','rsa','-pubin','-in',str(p/'public.pem'),'-modulus','-noout'], check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15).stdout
        match = re.fullmatch(rb'Modulus=([0-9A-Fa-f]+)\r?\n', modulus)
        if not match or not 2048 <= int(match[1],16).bit_length() <= 4096:
            raise ValueError('unsupported RSA key')
        (p/'signature').write_bytes(bytes.fromhex(signature.decode()))
        subprocess.run(['openssl','dgst','-sha256','-verify',str(p/'public.pem'),'-signature',str(p/'signature'),'-sigopt','rsa_padding_mode:pkcs1'], input=b'\n'.join(fields[:6])+b'\n', check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    # Apply the same family-specific admission bound to the exact authenticated bytes.
    qualify.parse_feed(body, family)
    return seq, expiry, length


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ('manifest','feed','public-key'):
        p.add_argument('--'+arg, required=True,type=Path)
    p.add_argument('--family',choices=('security','advertising'),default='security')
    p.add_argument('--source',required=True)
    p.add_argument('--floor',required=True,type=int)
    p.add_argument('--public-key-sha256',required=True)
    a=p.parse_args()
    try:
        seq, expiry, length=verify(a.manifest,a.feed,a.public_key,a.source,a.floor,time.time_ns()//1000000,a.public_key_sha256,a.family)
        print(f'Pair verified: sequence={seq}, expires_ms={expiry}, bytes={length}; no publication performed.')
    except (ValueError,OSError,subprocess.SubprocessError):
        p.exit(1,'Distribution pair rejected. Do not publish.\n')

if __name__=='__main__':
    main()
