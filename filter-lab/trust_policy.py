"""Offline rehearsal trust policy. External root and checkpoint are mandatory.
No official key management, publication or implicit trust-on-first-use.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import recovery

FAMILIES = set(recovery.FAMILIES)
MAX = 2**63 - 1


def digest(data):
    return hashlib.sha256(data).hexdigest()


def hexhash(value):
    return isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def number(value, minimum=0):
    return type(value) is int and minimum <= value <= MAX


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')


def identity(key, pin):
    if type(key) is not bytes or not 0 < len(key) <= 16384 or not hexhash(pin) or digest(key) != pin:
        raise ValueError('invalid public key pin')
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)/'public'
        path.write_bytes(key)
        mod, der = recovery.crypto.verifier.key_identity(path, pin)
    if mod.bit_length() < 2048:
        raise ValueError('RSA modulus too small')
    # Modulus identity prevents reusing the same RSA key with changed encoding/exponent.
    return digest(str(mod).encode('ascii')), der


def verify(document, signature, root_key, root_pin, checkpoint, family_keys, now_ms):
    """Authenticate a rehearsal snapshot against a separately supplied exact checkpoint.

    Checkpoint = (epoch, SHA-256 of canonical document). Never derived from the
    untrusted snapshot or from the retained SQLite database.
    """
    if type(document) is not bytes or not 0 < len(document) <= 65536 or type(signature) is not bytes or not 0 < len(signature) <= 2048:
        raise ValueError('invalid policy size')
    if not isinstance(checkpoint, tuple) or len(checkpoint) != 2 or not number(checkpoint[0],1) or not hexhash(checkpoint[1]) or digest(document) != checkpoint[1]:
        raise ValueError('independent checkpoint mismatch')
    root_id, _ = identity(root_key, root_pin)
    with tempfile.TemporaryDirectory() as tmp:
        root, sig, doc = (Path(tmp)/n for n in ('root','signature','document'))
        for path,data in ((root,root_key),(sig,signature),(doc,document)):
            path.write_bytes(data)
        result = subprocess.run(['openssl','dgst','-sha256','-verify',str(root),'-signature',str(sig),str(doc)],capture_output=True,timeout=15)
        if result.returncode:
            raise ValueError('policy signature rejected')
    p = json.loads(document)
    if canonical(p) != document or type(p) is not dict or set(p) != {'schema','epoch','issued_ms','expires_ms','previous_sha256','families','revoked'}:
        raise ValueError('invalid canonical policy')
    if p['schema'] != 'pepouz.filterlab.trust.rehearsal.v1' or not number(p['epoch'],1) or p['epoch'] != checkpoint[0]:
        raise ValueError('invalid policy epoch')
    if not number(now_ms) or not number(p['issued_ms']) or not number(p['expires_ms']) or not p['issued_ms'] <= now_ms < p['expires_ms']:
        raise ValueError('policy expired or not yet valid')
    if (p['epoch'] == 1 and p['previous_sha256'] is not None) or (p['epoch'] > 1 and not hexhash(p['previous_sha256'])):
        raise ValueError('invalid predecessor')
    revoked = p['revoked']
    if type(revoked) is not list or any(not hexhash(x) for x in revoked) or revoked != sorted(set(revoked)):
        raise ValueError('invalid revocation set')
    if root_id in revoked:
        raise ValueError('revoked root key; independent root replacement required')
    if type(p['families']) is not dict or set(p['families']) != FAMILIES or set(family_keys) != FAMILIES:
        raise ValueError('both family anchors required')
    identities = {root_id}
    for family, entry in p['families'].items():
        if type(entry) is not dict or set(entry) != {'key_sha256','modulus_id','floor','source'} or not number(entry['floor']) or not isinstance(entry['source'], str) or not entry['source'] or len(entry['source']) > 128 or not entry['source'].isascii() or not entry['source'].isprintable():
            raise ValueError('invalid family policy')
        mod, _ = identity(family_keys[family],entry['key_sha256'])
        if mod != entry['modulus_id'] or mod in identities or mod in revoked:
            raise ValueError('shared, revoked or substituted key')
        identities.add(mod)
    return p


def transition(previous, current):
    """Compare two already independently verified snapshots before checkpoint update.

    The offline operator must separately persist/authenticate the new checkpoint.
    No local automatic checkpoint advancement is provided.
    """
    if current['epoch'] != previous['epoch'] + 1 or current['previous_sha256'] != digest(canonical(previous)) or current['issued_ms'] < previous['issued_ms']:
        raise ValueError('policy chain mismatch')
    revoked = set(current['revoked'])
    if not set(previous['revoked']) <= revoked:
        raise ValueError('revocation rollback')
    for f in FAMILIES:
        old, new = previous['families'][f], current['families'][f]
        if new['floor'] < old['floor'] or new['source'] != old['source']:
            raise ValueError('floor rollback or source substitution')
        if old['modulus_id'] != new['modulus_id'] and old['modulus_id'] not in revoked:
            raise ValueError('rotated key not revoked')
    return True


def apply(operation, db, family, snapshot, signature, root_key, root_pin, checkpoint, keys, reviewed, psl, psl_hash, now_ms, pair=None):
    """Rehearsal retention/recovery with authenticated floors and key anchors.
    Independent body review hashes remain required; policy cannot grant admission.
    """
    p = verify(snapshot,signature,root_key,root_pin,checkpoint,keys,now_ms)
    if family not in FAMILIES or set(reviewed) != FAMILIES or any(not hexhash(x) for x in reviewed.values()):
        raise ValueError('missing independent body review')
    policy = {f:(keys[f],e['source'],e['key_sha256'],reviewed[f]) for f,e in p['families'].items()}
    floor = p['families'][family]['floor']
    if operation == 'retain' and pair is not None:
        return recovery.retain_family(db,family,pair,policy,psl,psl_hash,now_ms,floor)
    if operation == 'recover' and pair is None:
        return recovery.recover_family(db,family,policy,psl,psl_hash,now_ms,floor)
    raise ValueError('invalid rehearsal operation')


def signing_preflight(document, signature, root_key, root_pin, checkpoint,
                      family_keys, now_ms, *, family, source, sequence, expires_ms,
                      external_floor, body, reviewed_body_sha256):
    """Authenticate a proposed signing request; never sign or grant admission.

    The caller supplies independent root/checkpoint, last accepted sequence and
    reviewed body digest. The policy lifetime also bounds the feed lifetime.
    This remains a rehearsal contract, not an Android trust transition.
    """
    import re
    p = verify(document, signature, root_key, root_pin, checkpoint, family_keys, now_ms)
    if family not in FAMILIES:
        raise ValueError('invalid signing family')
    entry = p['families'][family]
    if not isinstance(source, str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}', source) or source != entry['source']:
        raise ValueError('signing source outside delegation')
    if not number(external_floor) or not number(sequence, 1) or sequence <= max(external_floor, entry['floor']):
        raise ValueError('signing sequence rollback')
    duration = 30*86400000 if family == 'advertising' else 7*86400000
    if not number(expires_ms) or not now_ms < expires_ms <= min(p['expires_ms'], now_ms+duration):
        raise ValueError('signing expiry outside delegation')
    if type(body) is not bytes or not 0 < len(body) <= 4194304 or not hexhash(reviewed_body_sha256) or digest(body) != reviewed_body_sha256:
        raise ValueError('signing body differs from independent review')
    message = f"pepouze.{family}-feed.v1\n{source}\n{sequence}\n{expires_ms}\n{len(body)}\n{reviewed_body_sha256}\n".encode('ascii')
    return {'schema':'pepouz.filterlab.signing.preflight.v1',
            'family':family,'source':source,'sequence':sequence,'expires_ms':expires_ms,
            'policy_epoch':p['epoch'],'policy_sha256':checkpoint[1],
            'key_sha256':entry['key_sha256'],'body_sha256':reviewed_body_sha256,
            'canonical_sha256':digest(message),'signature':'forbidden',
            'publication':'forbidden','operational_approval':False}


def android_delegation_message(document, signature, root_key, root_pin, checkpoint,
                               family_keys, now_ms, family):
    """Project an authenticated rehearsal policy to the Android canonical wire.
    No signature or checkpoint approval is created by this conversion.
    The offline root operator must sign the exact returned bytes separately.
    """
    import re
    p=verify(document,signature,root_key,root_pin,checkpoint,family_keys,now_ms)
    if family not in FAMILIES:
        raise ValueError('invalid delegation family')
    entry=p['families'][family]
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}',entry['source']):
        raise ValueError('invalid Android source')
    # Android pins canonical SubjectPublicKeyInfo DER, not PEM file bytes.
    with tempfile.TemporaryDirectory() as tmp:
        key=Path(tmp)/'public.pem'
        key.write_bytes(family_keys[family])
        der=subprocess.run(['openssl','pkey','-pubin','-in',str(key),'-outform','DER'],
                           check=True,capture_output=True,timeout=15).stdout
    return (f"pepouze.feed-delegation.v1\npepouze.{family}-feed.v1\n"
            f"{entry['source']}\n{p['epoch']}\n{entry['floor']}\n"
            f"{p['issued_ms']}\n{p['expires_ms']}\n{digest(der)}\n").encode('ascii')


def android_public_assets(document, signature, root_key, root_pin, checkpoint,
                          family_keys, now_ms, delegation_signatures, delegation_pins):
    """Assemble verified public APK resources, never private keys or approval.

    Delegation pins must have been separately reviewed. The returned bytes are
    suitable for the existing Android asset loader, not a hosting deployment.
    """
    policy = verify(document, signature, root_key, root_pin, checkpoint, family_keys, now_ms)
    if set(delegation_signatures) != FAMILIES or set(delegation_pins) != FAMILIES:
        raise ValueError('both delegation signatures and pins required')
    def public_der(key):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)/'public.pem'
            path.write_bytes(key)
            der = subprocess.run(['openssl','pkey','-pubin','-in',str(path),'-outform','DER'],
                                 check=True,capture_output=True,timeout=15).stdout
        if not 0 < len(der) <= 1024:
            raise ValueError('Android public key size')
        return der
    assets = {'signed-root-public.der':public_der(root_key)}
    profiles = {}
    for family in sorted(FAMILIES):
        message = android_delegation_message(document,signature,root_key,root_pin,
                                             checkpoint,family_keys,now_ms,family)
        sig = delegation_signatures[family]
        if not hexhash(delegation_pins[family]) or digest(message)!=delegation_pins[family]:
            raise ValueError('independent Android delegation pin mismatch')
        if type(sig) is not bytes or not 256 <= len(sig) <= 512:
            raise ValueError('invalid delegation signature size')
        with tempfile.TemporaryDirectory() as work:
            root, msg, detached = (Path(work)/name for name in ('root','message','signature'))
            root.write_bytes(root_key)
            msg.write_bytes(message)
            detached.write_bytes(sig)
            result = subprocess.run(['openssl','dgst','-sha256','-verify',str(root),
                                     '-signature',str(detached),str(msg)],
                                    capture_output=True,timeout=15)
            if result.returncode:
                raise ValueError('Android delegation signature rejected')
        prefix = 'signed-'+family
        der = public_der(family_keys[family])
        assets[prefix+'-public.der'] = der
        assets[prefix+'-delegation.txt'] = message
        assets[prefix+'-delegation.sig'] = sig
        profiles[family] = {'source':policy['families'][family]['source'],
                            'public_key_sha256':digest(der),
                            'delegation_sha256':delegation_pins[family]}
    return assets, {'schema':'pepouz.android.delegation.assets.v1',
                    'epoch':policy['epoch'],'expires_ms':policy['expires_ms'],
                    'root_der_sha256':digest(assets['signed-root-public.der']),
                    'families':profiles,'assets':{name:digest(data) for name,data in assets.items()},
                    'operational_approval':False,'publication_authorized':False}


def sign_reviewed_family(document, signature, root_key, root_pin, checkpoint,
                         family_keys, now_ms, *, family, body, reviewed_body_sha256,
                         sequence, expires_ms, external_floor, private_key, psl, psl_hash):
    """Sign one independently reviewed candidate with its delegated key.
    No publication, scheduling, rights approval or automatic sequence allocation.
    Only return a manifest after checking it against the authorized public key.
    """
    policy = verify(document, signature, root_key, root_pin, checkpoint, family_keys, now_ms)
    if family not in FAMILIES:
        raise ValueError('invalid family')
    entry = policy['families'][family]
    plan = signing_preflight(document, signature, root_key, root_pin, checkpoint,
        family_keys, now_ms, family=family, source=entry['source'], sequence=sequence,
        expires_ms=expires_ms, external_floor=external_floor, body=body,
        reviewed_body_sha256=reviewed_body_sha256)
    crypto = recovery.crypto
    with tempfile.TemporaryDirectory(prefix='pepouz-reviewed-sign-') as work:
        base = Path(work)
        feed, manifest, public, peer = (base/n for n in ('body','manifest','public','peer'))
        feed.write_bytes(body)
        public.write_bytes(family_keys[family])
        other = next(f for f in FAMILIES if f != family)
        peer.write_bytes(family_keys[other])
        # Signer repeats domain, size, PSL and exact body checks before key access.
        wire = crypto.signer.sign(feed,private_key,entry['source'],sequence,expires_ms,
                                  now_ms,reviewed_body_sha256,psl,psl_hash,family)
        if digest(b'\n'.join(wire.split(b'\n')[:6])+b'\n') != plan['canonical_sha256']:
            raise ValueError('signed manifest differs from authorized request')
        manifest.write_bytes(wire)
        checked = crypto.verifier.verify_family(family,
            (manifest,feed,public,entry['source'],max(external_floor,entry['floor']),
             entry['key_sha256'],reviewed_body_sha256),
            peer,policy['families'][other]['key_sha256'],psl,psl_hash,now_ms)
        if checked['sequence'] != sequence or checked['expires_ms'] != expires_ms:
            raise ValueError('signed identity differs from authorized request')
    return wire, {'schema':'pepouz.reviewed.delegated.signing.v1',
                  'family':family,'policy_sha256':checkpoint[1],
                  'manifest_sha256':digest(wire),'verified':checked,
                  'operational_approval':False,'publication_authorized':False}


def prepare_reviewed_distribution(document, signature, root_key, root_pin, checkpoint,
                                  family_keys, now_ms, delegation_signatures, delegation_pins,
                                  candidates, psl, psl_hash, *, rights_reviewed):
    """Produce a private build handoff and a separate static-hosting payload.
    Inputs per family are exact reviewed bytes, sequence, expiry, independent floor,
    local signing key and attribution bytes with independent digest.
    No upload, automatic rights admission or deployment authorization.
    """
    if rights_reviewed is not True or set(candidates) != FAMILIES:
        raise ValueError('independent rights review and both candidates required')
    assets, trust_report = android_public_assets(document, signature, root_key, root_pin,
        checkpoint, family_keys, now_ms, delegation_signatures, delegation_pins)
    # Validate both requests before any signing operation.
    required = {'body','reviewed_body_sha256','sequence','expires_ms','external_floor',
                'private_key','attribution','attribution_sha256'}
    for family in sorted(FAMILIES):
        c = candidates[family]
        if set(c) != required:
            raise ValueError('invalid candidate fields')
        notice = c['attribution']
        if type(notice) is not bytes or not 0 < len(notice) <= 65536 or not hexhash(c['attribution_sha256']) or digest(notice) != c['attribution_sha256']:
            raise ValueError('attribution differs from independent review')
        signing_preflight(document, signature, root_key, root_pin, checkpoint, family_keys,
            now_ms, family=family, source=trust_report['families'][family]['source'],
            **{k:c[k] for k in ('body','reviewed_body_sha256','sequence','expires_ms','external_floor')})
    public = {}
    reports = {}
    for family in sorted(FAMILIES):
        c = candidates[family]
        wire, report = sign_reviewed_family(document, signature, root_key, root_pin, checkpoint,
            family_keys, now_ms, family=family, psl=psl, psl_hash=psl_hash,
            **{k:c[k] for k in ('body','reviewed_body_sha256','sequence','expires_ms','external_floor','private_key')})
        prefix = 'signed-'+family
        public[prefix+'-domains.txt'] = c['body']
        public[prefix+'-manifest.txt'] = wire
        public[prefix+'-ATTRIBUTION.txt'] = c['attribution']
        assets[prefix+'-domains.txt'] = c['body']
        assets[prefix+'-manifest.txt'] = wire
        reports[family] = report
    public['_headers'] = b'/*\n  Cache-Control: no-store\n  X-Content-Type-Options: nosniff\n'
    return assets, public, {
        'schema':'pepouz.reviewed.distribution.v1',
        'trust':trust_report,'families':reports,
        'apk_assets_sha256':{name:digest(data) for name,data in assets.items()},
        'hosting_files_sha256':{name:digest(data) for name,data in public.items()},
        'operational_approval':False,'publication_authorized':False,
        'independent_manifest_review':False}


def export_reviewed_distribution(output, document, signature, root_key, root_pin, checkpoint,
                                 family_keys, now_ms, delegation_signatures, delegation_pins,
                                 candidates, psl, psl_hash, *, rights_reviewed):
    """Write a new local handoff outside the checkout; never upload or overwrite."""
    import shutil
    import os
    output = Path(output).resolve()
    checkout = Path(__file__).resolve().parents[1]
    if output.exists() or output == checkout or checkout in output.parents or output in checkout.parents:
        raise ValueError('new independent output outside checkout required')
    for item in [Path(psl), *(Path(c['private_key']) for c in candidates.values())]:
        item = item.resolve()
        if output == item or output in item.parents or item in output.parents:
            raise ValueError('output overlaps signing input')
    assets, hosting, report = prepare_reviewed_distribution(document, signature, root_key,
        root_pin, checkpoint, family_keys, now_ms, delegation_signatures, delegation_pins,
        candidates, psl, psl_hash, rights_reviewed=rights_reviewed)
    # Exclusive destination creation prevents overwriting an earlier handoff.
    # A completion report is written last. An interrupted handoff without it is unusable.
    output.mkdir(mode=0o700)
    try:
        for directory, files in (('apk-assets', assets), ('public', hosting)):
            target = output/directory
            target.mkdir(mode=0o700)
            for name, data in files.items():
                with (target/name).open('xb') as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
                if digest((target/name).read_bytes()) != digest(data):
                    raise ValueError('handoff write differs from verified bytes')
        with (output/'distribution-review.json').open('xb') as handle:
            handle.write(canonical(report)+b'\n')
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        shutil.rmtree(output)
        raise
    return report


def verify_reviewed_handoff(output, expected_assets, expected_hosting, expected_report_sha256):
    """Recheck exact files against independently retained digests, without signing.
    This checks a local handoff, not source rights, network publication or rollback state.
    """
    output = Path(output)
    if output.is_symlink() or not output.is_dir():
        raise ValueError('invalid handoff directory')
    if set(x.name for x in output.iterdir()) != {'apk-assets','public','distribution-review.json'}:
        raise ValueError('unexpected handoff entries')
    def read(path, limit):
        if path.is_symlink() or not path.is_file():
            raise ValueError('nonregular handoff file')
        with path.open('rb') as handle:
            data = handle.read(limit+1)
        if not 0 < len(data) <= limit:
            raise ValueError('handoff file size')
        return data
    raw = read(output/'distribution-review.json',65536)
    if not hexhash(expected_report_sha256) or digest(raw) != expected_report_sha256:
        raise ValueError('handoff report differs from independent pin')
    report = json.loads(raw)
    if (report.get('schema') != 'pepouz.reviewed.distribution.v1'
        or report.get('operational_approval') is not False
        or report.get('publication_authorized') is not False
        or report.get('independent_manifest_review') is not False):
        raise ValueError('invalid handoff report')
    apk_names = {'signed-root-public.der'}
    hosting_names = {'_headers'}
    for family in FAMILIES:
        prefix = 'signed-'+family
        apk_names.update(prefix+s for s in ('-public.der','-delegation.txt','-delegation.sig','-domains.txt','-manifest.txt'))
        hosting_names.update(prefix+s for s in ('-domains.txt','-manifest.txt','-ATTRIBUTION.txt'))
    for dirname, expected, names, report_key in (
            ('apk-assets',expected_assets,apk_names,'apk_assets_sha256'),
            ('public',expected_hosting,hosting_names,'hosting_files_sha256')):
        directory = output/dirname
        if directory.is_symlink() or not directory.is_dir() or set(expected) != names:
            raise ValueError('invalid handoff file set')
        if {p.name for p in directory.iterdir()} != names or report.get(report_key) != expected:
            raise ValueError('handoff inventory differs')
        for name in sorted(names):
            if not hexhash(expected[name]) or digest(read(directory/name,4194304)) != expected[name]:
                raise ValueError('handoff file differs from independent pin')
    for family in FAMILIES:
        for suffix in ('-domains.txt','-manifest.txt'):
            name = 'signed-'+family+suffix
            if expected_assets[name] != expected_hosting[name]:
                raise ValueError('APK and hosting generations differ')
    return {'technical_checks':'passed','publication_authorized':False,
            'operational_approval':False,'report_sha256':expected_report_sha256}
