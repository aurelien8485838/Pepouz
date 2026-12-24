"""Offline initial Ads trust transition; no private key, network or publication.

Authenticate the actual direct predecessor before creating an exact delegated
seed request. Only a separately signed successor can produce Android assets
and the worker checkpoint; the old direct key never signs on the worker.
"""
from pathlib import Path
import subprocess
import tempfile

import ads_delegate_scope as scoped
import ads_pages_layout as layout
import ads_pages_worker as worker
import recovery
import renewal_authorization as renewal
import trust_policy as trust


def public_der(pem):
    with tempfile.TemporaryDirectory() as work:
        path=Path(work)/"public.pem";path.write_bytes(pem)
        der=subprocess.run(["openssl","pkey","-pubin","-in",str(path),"-outform","DER"],
                           check=True,capture_output=True,timeout=15).stdout
    if not 0<len(der)<=1024:raise ValueError("public DER bounds")
    return der


def prepare(record, inputs, previous, direct_public, direct_pin, expiry, *, now_ms):
    """Return canonical seed bytes plus exact public review receipt."""
    prior=worker.record_identity(record)
    if (layout.identity(previous)!=record["snapshot_sha256"] or
        layout.generation(previous)!=record["accepted_sequence"]):
        raise ValueError("independently reviewed predecessor mismatch")
    if (inputs["root_pin"]!=record["root_sha256"] or
        inputs["checkpoint"]!=(record["policy_epoch"],record["policy_sha256"]) or
        inputs["authorization_pin"]!=record["authorization_sha256"] or
        inputs["scope_sha256"]!=record["scope_sha256"] or inputs["psl_hash"]!=record["psl_sha256"]):
        raise ValueError("review differs from independent record")
    base={k:inputs[k] for k in worker.SCOPE_FIELDS}
    policy=trust.verify(inputs["policy_document"],inputs["policy_signature"],inputs["root_key"],
                        inputs["root_pin"],inputs["checkpoint"],inputs["family_keys"],now_ms)
    approval=renewal._verify_authorization(inputs["authorization"],inputs["authorization_signature"],
        inputs["authorization_pin"],inputs["root_key"],inputs["root_pin"],policy,inputs["checkpoint"],now_ms)
    assets,scope=scoped.verify_public_scope(inputs["scope_signature"],inputs["scope_sha256"],**dict(base,now_ms=now_ms))
    direct_id,_=trust.identity(direct_public,direct_pin)
    if direct_id in {trust.identity(inputs["root_key"],inputs["root_pin"])[0],
                     *(f["modulus_id"] for f in policy["families"].values())}:
        raise ValueError("direct key must be distinct from root and delegates")
    direct_der=public_der(direct_public)
    body=previous[layout.BODY]
    if (trust.digest(body)!=approval["body_sha256"] or
        trust.digest(previous[layout.ATTR])!=approval["attribution_sha256"] or
        inputs["psl_hash"]!=approval["psl_sha256"]):
        raise ValueError("corpus, attribution or PSL not root reviewed")
    # Verify the old signed wire under the independent direct key. The peer
    # public key is only checked for distinct identity; no Security feed used.
    peer=policy["families"]["security"]
    pins={"advertising":(direct_public,"adaway",direct_pin,approval["body_sha256"]),
          "security":(inputs["family_keys"]["security"],peer["source"],peer["key_sha256"],approval["body_sha256"])}
    old=recovery._single("advertising",(previous[layout.MANIFEST],body),pins,
                         inputs["psl"],inputs["psl_hash"],now_ms,record["accepted_sequence"]-1)
    floor=policy["families"]["advertising"]["floor"]
    seq=scope["minimum_sequence"]
    if (old["sequence"]!=record["accepted_sequence"] or floor<old["sequence"] or
        seq!=floor+1 or not trust.number(expiry) or expiry<=old["expires_ms"]):
        raise ValueError("initial delegation does not advance authenticated predecessor")
    scoped.require_scope(scope,body_sha256=approval["body_sha256"],sequence=seq,expires_ms=expiry,now_ms=now_ms)
    plan=trust.signing_preflight(inputs["policy_document"],inputs["policy_signature"],inputs["root_key"],
        inputs["root_pin"],inputs["checkpoint"],inputs["family_keys"],now_ms,family="advertising",
        source="adaway",sequence=seq,expires_ms=expiry,external_floor=old["sequence"],
        body=body,reviewed_body_sha256=approval["body_sha256"])
    message=(f"pepouze.advertising-feed.v1\nadaway\n{seq}\n{expiry}\n{len(body)}\n{approval['body_sha256']}\n").encode("ascii")
    if trust.digest(message)!=plan["canonical_sha256"]:raise ValueError("seed request differs")
    review={"schema":"pepouz.initial-ads-transition-request.v1","previous_checkpoint_sha256":prior,
            "previous_direct_der_sha256":trust.digest(direct_der),"previous_direct_sequence":old["sequence"],
            "scope_sha256":record["scope_sha256"],"sequence":seq,"expires_ms":expiry,
            "message_sha256":trust.digest(message),"publication_authorized":False,"operational_approval":False}
    return message,review,assets,direct_der


def assemble(record, inputs, previous, direct_public, direct_pin, expiry, signed_wire, request_pin, *, now_ms):
    message,review,assets,direct_der=prepare(record,inputs,previous,direct_public,direct_pin,expiry,now_ms=now_ms)
    if trust.digest(trust.canonical(review))!=request_pin:
        raise ValueError("independently reviewed transition request required")
    if (type(signed_wire) is not bytes or not 0<len(signed_wire)<=2048 or
        b"\n".join(signed_wire.split(b"\n")[:6])+b"\n"!=message):
        raise ValueError("delegated seed differs from reviewed request")
    public=dict(previous)
    public[layout.MANIFEST]=signed_wire
    seq=review["sequence"]
    public[layout.NOTICE]=layout.exporter.transformation_notice("adaway",seq,trust.digest(public[layout.BODY]))
    successor=dict(record,accepted_sequence=seq,snapshot_sha256=layout.identity(public))
    # Verify cryptographic signature, exact scope, sequence, and all notices under
    # the delegate. Feed the local verified snapshot; no claim of live hosting.
    worker.inspect(successor,inputs,clock_ms=lambda:now_ms,fetcher=lambda n,l:public.get(n))
    assets=dict(assets,**{"signed-advertising-previous-direct.der":direct_der,
        layout.MANIFEST:signed_wire,layout.BODY:public[layout.BODY],
        "ADS-ATTRIBUTION.txt":public[layout.ATTR]+b"\n"+public[layout.NOTICE]})
    report={"schema":"pepouz.initial-ads-transition-handoff.v1","request_sha256":request_pin,
            "root_der_sha256":trust.digest(assets["signed-root-public.der"]),
            "scope_sha256":record["scope_sha256"],"delegate_der_sha256":trust.digest(assets["signed-advertising-public.der"]),
            "previous_direct_der_sha256":trust.digest(direct_der),"assets_sha256":{n:trust.digest(b) for n,b in assets.items()},
            "hosting_sha256":successor["snapshot_sha256"],"checkpoint_sha256":worker.record_identity(successor),
            "sequence":seq,"expires_ms":expiry,"local_seed_verified":True,
            "host_readback_verified":False,"publication_authorized":False,"operational_approval":False}
    return assets,public,successor,report
