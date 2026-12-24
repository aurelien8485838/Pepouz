"""Four-route distribution receipt, with an explicit opt-in to network access.

No keys, routes or source rights are approved here. Receipt comparisons do not
prove independent networks; the operator must establish that separately.
No deployment, upload, signature or admission is possible through this module.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time
import http.client

ROOT = Path(__file__).resolve().parents[1]
FAMILIES = ('advertising', 'security')


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


probe = load('probe-security-host')
verifier = load('verify-filter-bundle')


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def valid_hash(s):
    return isinstance(s, str) and re.fullmatch('[0-9a-f]{64}', s) is not None


def label(s):
    if not isinstance(s, str) or not re.fullmatch('[a-z0-9][a-z0-9._-]{0,63}', s):
        raise ValueError('invalid receipt label')
    return s


def checked(path, expected, limit=65536):
    if not valid_hash(expected):
        raise ValueError('independent pin required')
    data = verifier.v.bounded(path, limit)
    if digest(data) != expected:
        raise ValueError('input digest mismatch')
    return data


def parse_json(data):
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError('duplicate JSON key')
            obj[key] = value
        return obj
    return json.loads(data, object_pairs_hook=unique)


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False) + '\n').encode('ascii')


def routes(profiles):
    if type(profiles) is not dict or set(profiles) != set(FAMILIES):
        raise ValueError('both profiles required')
    seen = set()
    for family in FAMILIES:
        p = profiles[family]
        if type(p) is not dict or set(p) != {'manifest_url','body_url','key','key_sha256','body_sha256','source','floor'}:
            raise ValueError('invalid profile')
        if (not isinstance(p['source'], str) or not re.fullmatch('[a-z0-9][a-z0-9-]{0,63}', p['source'])
                or type(p['floor']) is not int or not 0 <= p['floor'] < 2**63
                or not valid_hash(p['key_sha256']) or not valid_hash(p['body_sha256'])):
            raise ValueError('invalid independent profile pins')
        for field in ('manifest_url','body_url'):
            if not isinstance(p[field], str):
                raise ValueError('invalid route')
            route = probe.endpoint(p[field])
            if route in seen:
                raise ValueError('four distinct routes required')
            seen.add(route)


def capture(profiles, psl, psl_hash, network_label, wave, clock, fetcher):
    """Fetch only four configured routes using the supplied transport. No listed domain is contacted."""
    routes(profiles)
    label(network_label); label(wave)
    started = clock()
    if type(started) is not int or not 0 < started < 2**63:
        raise ValueError('invalid timestamp')
    if not valid_hash(psl_hash):
        raise ValueError('PSL pin required')
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        # Freeze independent trust inputs before any network action.
        psl_copy = root / 'psl'; psl_copy.write_bytes(checked(psl, psl_hash, 8*1024*1024))
        verifier.s.load(psl_copy, psl_hash)
        keys = {}
        for family in FAMILIES:
            p = profiles[family]; key = root / (family+'-key')
            key.write_bytes(checked(p['key'], p['key_sha256'], 16384)); keys[family] = key
        a, b = [verifier.key_identity(keys[f], profiles[f]['key_sha256'])[0] for f in FAMILIES]
        if a == b:
            raise ValueError('independent keys required')
        args = {}; facts = {}
        for family in FAMILIES:
            p = profiles[family]
            m = root / (family+'-manifest'); body = root / (family+'-body')
            m.write_bytes(fetcher(p['manifest_url'],2048)); body.write_bytes(fetcher(p['body_url'],4194304))
            args[family] = (m,body,keys[family],p['source'],p['floor'],p['key_sha256'],p['body_sha256'])
            facts[family] = {k:p[k] for k in ('manifest_url','body_url','source','floor','key_sha256')}
            facts[family]['manifest_sha256'] = digest(m.read_bytes())
        now = clock()
        if type(now) is not int or not started <= now < 2**63:
            raise ValueError('clock rollback')
        verified = verifier.verify_bundle(args['security'],args['advertising'],psl_copy,psl_hash,now)
        finished = clock()
        if type(finished) is not int or not now <= finished < min(x['expires_ms'] for x in verified.values()):
            raise ValueError('clock rollback or expiration during verification')
        for family in FAMILIES:
            facts[family].update(verified[family])
    return {'schema':'pepouz.distribution.receipt.v1','network_label':network_label,'wave':wave,
            'observed_ms':finished,'psl_sha256':psl_hash,'families':facts,
            'operational_approval':False,'publication':'forbidden'}


def compare(receipts, pins):
    """Two named networks per wave, two waves, no claimed proof of network identity.
    Renewal of both families is required for this complete rehearsal; they can
    be collected at different times in operation. Pin each receipt independently.
    """
    if len(receipts) != 4 or len(pins) != 4:
        raise ValueError('four independently pinned receipts required')
    entries = []
    for blob, pin in zip(receipts, pins):
        if type(blob) is not bytes or len(blob)>65536 or not valid_hash(pin) or digest(blob)!=pin:
            raise ValueError('receipt pin mismatch')
        entry = parse_json(blob)
        if type(entry) is not dict or set(entry) != {'schema','network_label','wave','observed_ms','psl_sha256','families','operational_approval','publication'} or canonical(entry)!=blob or entry['schema']!='pepouz.distribution.receipt.v1' or entry['operational_approval'] is not False or entry['publication']!='forbidden':
            raise ValueError('invalid receipt')
        label(entry['network_label']); label(entry['wave'])
        if not valid_hash(entry['psl_sha256']) or type(entry['observed_ms']) is not int or not 0 < entry['observed_ms'] < 2**63 or type(entry['families']) is not dict or set(entry['families']) != set(FAMILIES):
            raise ValueError('invalid receipt fields')
        # Strictly check the receipt schema; comparisons are not signature verification.
        profiles = {}
        for family in FAMILIES:
            f = entry['families'][family]
            fields={'manifest_url','body_url','source','floor','key_sha256','manifest_sha256','sequence','expires_ms','bytes','domains','body_sha256','der_sha256'}
            if type(f) is not dict or set(f)!=fields or any(not valid_hash(f[k]) for k in ('manifest_sha256','body_sha256','der_sha256','key_sha256')):
                raise ValueError('invalid family receipt')
            if any(type(f[k]) is not int for k in ('floor','sequence','expires_ms','bytes','domains')) or not 0<=f['floor']<f['sequence']<2**63 or not entry['observed_ms']<f['expires_ms']<=entry['observed_ms']+ (2592000000 if family=='advertising' else 604800000) or not 0<f['bytes']<=4194304 or not 0<f['domains']<=(150000 if family=='security' else 100000):
                raise ValueError('invalid family bounds')
            profiles[family]={k:f[k] for k in ('manifest_url','body_url','source','floor','key_sha256','body_sha256')}; profiles[family]['key']='unused'
        routes(profiles)
        if entry['families']['advertising']['der_sha256']==entry['families']['security']['der_sha256']:
            raise ValueError('shared key identity')
        entries.append(entry)
    groups={}
    for e in entries:
        groups.setdefault(e['wave'],[]).append(e)
    if len(groups)!=2 or any(len(g)!=2 or len({e['network_label'] for e in g})!=2 for g in groups.values()):
        raise ValueError('two networks in each wave required')
    old,new=sorted(groups.values(),key=lambda g:min(e['observed_ms'] for e in g))
    if max(e['observed_ms'] for e in old)>=min(e['observed_ms'] for e in new) or {e['network_label'] for e in old}!={e['network_label'] for e in new}:
        raise ValueError('overlapping waves or different network labels')
    for g in (old,new):
        if g[0]['families']!=g[1]['families'] or g[0]['psl_sha256']!=g[1]['psl_sha256']:
            raise ValueError('networks did not observe identical reviewed generations')
    if old[0]['psl_sha256']!=new[0]['psl_sha256']:
        raise ValueError('PSL changed; review separately')
    for family in FAMILIES:
        a,b=old[0]['families'][family],new[0]['families'][family]
        if any(a[k]!=b[k] for k in ('source','manifest_url','body_url','key_sha256','der_sha256')) or not a['sequence']<=b['floor']<b['sequence']:
            raise ValueError('identity changed or renewal not monotonic')
    return {'technical_receipt_comparison':'passed','receipt_sha256':list(pins),
            'waves':[old[0]['wave'],new[0]['wave']],'network_labels':sorted({e['network_label'] for e in old}),
            'network_independence_verified':False,'operational_approval':False,'publication':'forbidden'}


def main():
    ap=argparse.ArgumentParser(description=__doc__); sub=ap.add_subparsers(dest='operation',required=True)
    cp=sub.add_parser('capture'); cp.add_argument('--config',type=Path,required=True); cp.add_argument('--config-sha256',required=True); cp.add_argument('--network-label',required=True); cp.add_argument('--wave',required=True); cp.add_argument('--allow-network',action='store_true',required=True)
    co=sub.add_parser('compare'); co.add_argument('--receipt',type=Path,action='append',required=True); co.add_argument('--sha256',action='append',required=True)
    for p in (cp,co): p.add_argument('--output',type=Path,required=True)
    a=ap.parse_args()
    try:
        if a.operation=='capture':
            cfg=parse_json(checked(a.config,a.config_sha256)); root=a.config.resolve().parent
            if type(cfg) is not dict or set(cfg)!={'profiles','psl','psl_sha256'}: raise ValueError('invalid configuration')
            routes(cfg['profiles'])
            for p in cfg['profiles'].values(): p['key']=root/p['key']
            result=capture(cfg['profiles'],root/cfg['psl'],cfg['psl_sha256'],a.network_label,a.wave,lambda:time.time_ns()//1000000,probe.fetch)
        else:
            if len(a.receipt)!=4 or len(a.sha256)!=4: raise ValueError('four receipts required')
            result=compare([checked(p,h) for p,h in zip(a.receipt,a.sha256)],a.sha256)
        with a.output.open('xb') as f: f.write(canonical(result))
        print('Local receipt written; no operational approval or publication.')
    except (ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError,http.client.HTTPException): ap.exit(2,'Distribution check refused. No publication authorized.\n')


if __name__=='__main__': main()
