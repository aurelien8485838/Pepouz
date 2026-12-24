"""Local cryptographic rehearsal; generates disposable keys, exports no signed feed.

This is not the operator signing path and cannot accept an operator key.
"""
import importlib.util
import io
from pathlib import Path
import subprocess
import tempfile
import zipfile
import signing_plan as s
import registry as r

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'

def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

signer = load('sign-security-feed')
verifier = load('verify-filter-bundle')


def rehearse(inputs, psl, psl_hash, now):
    """Inputs per family: (bundle, reserved plan, current registry, external floor).

    Return only public verification metadata; keys and signed bodies are temporary.
    Caller must supply the independently obtained expected sequence floors.
    """
    if set(inputs) != {'security', 'advertising'}:
        raise ValueError('both families required')
    now_ms = int(r.stamp(now).timestamp()) * 1000
    pairs = {}
    with tempfile.TemporaryDirectory(prefix='pepouz-rehearsal-') as tmp:
        for family in ('security', 'advertising'):
            bundle, plan, db, floor = inputs[family]
            if (plan['schema'] != 'pepouz.filterlab.signing.rehearsal.v1' or
                plan['family'] != family or plan['signature'] != 'forbidden' or
                plan['publication'] != 'forbidden' or plan['admissible'] is not False):
                raise ValueError('not a rehearsal plan')
            seq = plan['sequence']
            if type(floor) is not int or type(seq) is not int or not 0 <= floor < seq <= s.MAX_SEQUENCE:
                raise ValueError('sequence floor')
            if db.in_transaction or not r.stamp(plan['prepared_at']) <= r.stamp(now):
                raise ValueError('registry or preparation time')
            expiry = plan['expires_at']
            m = s.inspect(bundle, plan['bundle_sha256'], family, now, expiry)
            if plan['qualified_at'] != m['as_of'] or s.recheck(db,bundle,family,now,expiry) != m['selection_sha256']:
                raise ValueError('current selection binding')
            with zipfile.ZipFile(io.BytesIO(bundle)) as z:
                body = z.read('candidate.txt')
            expiry_ms = int(r.stamp(expiry).timestamp()) * 1000
            canonical = f"pepouze.{family}-feed.v1\n{plan['source']}\n{seq}\n{expiry_ms}\n{len(body)}\n{r.digest(body)}\n".encode('ascii')
            if r.digest(canonical) != plan['canonical_sha256']:
                raise ValueError('canonical plan mismatch')
            # Never accept private keys from outside the rehearsal.
            root = Path(tmp)/family
            root.mkdir(mode=0o700)
            key, pub, feed, manifest = (root/n for n in ('private','public','body','manifest'))
            subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(key)],check=True,capture_output=True,timeout=60)
            key.chmod(0o600)
            subprocess.run(['openssl','pkey','-in',str(key),'-pubout','-out',str(pub)],check=True,capture_output=True,timeout=15)
            feed.write_bytes(body)
            wire = signer.sign(feed,key,plan['source'],seq,expiry_ms,now_ms,m['body_sha256'],psl,psl_hash,family)
            if b'\n'.join(wire.split(b'\n')[:6])+b'\n' != canonical:
                raise ValueError('historical signer differs from plan')
            manifest.write_bytes(wire)
            key.unlink()
            pairs[family]=(manifest,feed,pub,plan['source'],floor,r.digest(pub.read_bytes()),m['body_sha256'])
        verified = verifier.verify_bundle(pairs['security'],pairs['advertising'],psl,psl_hash,now_ms)
    return {'schema':'pepouz.filterlab.crypto.rehearsal.v1','technical_checks':'passed','families':verified,
            'operational_approval':False,'publication':'forbidden','temporary_keys':True}


def rehearse_delegated(bodies, reviewed, sources, floors, psl, psl_hash, now_ms, expires_ms):
    """Exercise root -> family delegation -> signed feed -> retention.
    All keys generated here are disposable. No caller-supplied signing key,
    exported signature, production approval or publication.
    """
    import trust_policy as trust
    import recovery
    families=set(recovery.FAMILIES)
    if any(set(x)!=families for x in (bodies,reviewed,sources,floors,expires_ms)):
        raise ValueError('both families required')
    if not trust.number(now_ms) or any(not trust.number(floors[f]) or floors[f]>=trust.MAX for f in families):
        raise ValueError('invalid time or sequence')
    if any(not trust.number(expires_ms[f]) for f in families):
        raise ValueError('invalid expiry')
    with tempfile.TemporaryDirectory(prefix='pepouz-delegated-rehearsal-') as tmp:
        root=Path(tmp)
        private,public={},{}
        for name in ('root','security','advertising'):
            private[name]=root/(name+'.key')
            pub=root/(name+'.pub')
            subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(private[name])],check=True,capture_output=True,timeout=60)
            private[name].chmod(0o600)
            subprocess.run(['openssl','pkey','-in',str(private[name]),'-pubout','-out',str(pub)],check=True,capture_output=True,timeout=15)
            public[name]=pub.read_bytes()
        policy={'schema':'pepouz.filterlab.trust.rehearsal.v1','epoch':1,
                'issued_ms':now_ms,'expires_ms':max(expires_ms.values()),
                'previous_sha256':None,'families':{},'revoked':[]}
        for f in families:
            pin=trust.digest(public[f])
            policy['families'][f]={'key_sha256':pin,'modulus_id':trust.identity(public[f],pin)[0],
                                  'floor':floors[f],'source':sources[f]}
        doc=trust.canonical(policy)
        sig=signer.sign_bytes(private['root'],doc)
        private['root'].unlink()
        checkpoint=(1,trust.digest(doc))
        keys={f:public[f] for f in families}
        root_pin=trust.digest(public['root'])
        plans={}
        # Check both requests before any feed is signed.
        for f in sorted(families):
            plans[f]=trust.signing_preflight(doc,sig,public['root'],root_pin,checkpoint,keys,now_ms,
                family=f,source=sources[f],sequence=floors[f]+1,expires_ms=expires_ms[f],
                external_floor=floors[f],body=bodies[f],reviewed_body_sha256=reviewed[f])
        db=recovery.connect(':memory:')
        try:
            verified={}
            for f in sorted(families):
                feed=root/(f+'.body')
                feed.write_bytes(bodies[f])
                wire=signer.sign(feed,private[f],sources[f],floors[f]+1,expires_ms[f],now_ms,
                                 reviewed[f],psl,psl_hash,f)
                private[f].unlink()
                canonical=b'\n'.join(wire.split(b'\n')[:6])+b'\n'
                if trust.digest(canonical)!=plans[f]['canonical_sha256']:
                    raise ValueError('signed request differs from delegation preflight')
                trust.apply('retain',db,f,doc,sig,public['root'],root_pin,checkpoint,keys,
                            reviewed,psl,psl_hash,now_ms,(wire,bodies[f]))
                verified[f]=trust.apply('recover',db,f,doc,sig,public['root'],root_pin,
                    checkpoint,keys,reviewed,psl,psl_hash,now_ms)['families'][f]
                if verified[f]['sequence']!=plans[f]['sequence'] or verified[f]['expires_ms']!=expires_ms[f]:
                    raise ValueError('retained identity differs')
        finally:
            db.close()
    return {'schema':'pepouz.filterlab.delegated.crypto.rehearsal.v1',
            'technical_checks':'passed','families':verified,'temporary_keys':True,
            'operational_approval':False,'publication':'forbidden'}
