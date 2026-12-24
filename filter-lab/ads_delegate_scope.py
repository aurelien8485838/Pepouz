"""Client-verifiable Ads delegation draft for an unchanged reviewed corpus.

Version 2 is intentionally distinct from the existing Android v1 wire.
It is NOT accepted by the current app until Android implements verification.
No root private key, online signing, publication or implicit approval.
"""
from pathlib import Path
import subprocess
import tempfile

import renewal_authorization as renewal
import trust_policy as trust

HEADER="pepouze.feed-delegation.v2"
FAMILY="advertising"
MAX_SCOPE_MS=90*renewal.DAY
MAX_GENERATIONS=8


def prepare(*, policy_document, policy_signature, root_key, root_pin,
            checkpoint, family_keys, authorization, authorization_signature,
            authorization_pin, now_ms):
    """Build the exact scope bytes for independent offline root review."""
    policy=trust.verify(policy_document,policy_signature,root_key,root_pin,
                        checkpoint,family_keys,now_ms)
    approval=renewal._verify_authorization(authorization,authorization_signature,
        authorization_pin,root_key,root_pin,policy,checkpoint,now_ms)
    if approval["family"]!=FAMILY or approval["source"]!="adaway":
        raise ValueError("only reviewed AdAway renewal is supported")
    entry=policy["families"][FAMILY]
    # The direct key is not a root and never passed to this tool. The scope
    # requires the same public delegate as the authenticated policy.
    with tempfile.TemporaryDirectory() as work:
        pem=Path(work)/"ads.pem"
        pem.write_bytes(family_keys[FAMILY])
        der=subprocess.run(["openssl","pkey","-pubin","-in",str(pem),"-outform","DER"],
                           check=True,capture_output=True,timeout=15).stdout
    if not 0<len(der)<=1024:
        raise ValueError("delegate DER bound")
    first=max(entry["floor"]+1,approval["minimum_sequence"])
    last=approval["maximum_sequence"]
    issued=max(policy["issued_ms"],approval["issued_ms"])
    expires=min(policy["expires_ms"],approval["expires_ms"])
    if (not trust.number(first,1) or not first<=last or last-first+1>MAX_GENERATIONS
        or not issued<=now_ms<expires or expires-issued>MAX_SCOPE_MS):
        raise ValueError("invalid scope bounds")
    fields=[HEADER,"pepouze.advertising-feed.v1","adaway",str(policy["epoch"]),
            str(entry["floor"]),str(issued),str(expires),trust.digest(der),
            approval["body_sha256"],str(first),str(last)]
    message=("\n".join(fields)+"\n").encode("ascii")
    return message,der,{"schema":"pepouz.filterlab.ads-delegate-scope-draft.v1",
                        "scope_sha256":trust.digest(message),"delegate_der_sha256":trust.digest(der),
                        "body_sha256":approval["body_sha256"],"minimum_sequence":first,
                        "maximum_sequence":last,"issued_ms":issued,"expires_ms":expires,
                        "authorization_sha256":authorization_pin,"policy_sha256":checkpoint[1],
                        "root_signature_required":True,"android_v2_support_required":True,
                        "operational_approval":False,"publication_authorized":False}


def verify_public_scope(signature, independent_scope_pin, **inputs):
    """Verify an independently signed scope before producing public assets."""
    message,der,report=prepare(**inputs)
    if (not trust.hexhash(independent_scope_pin) or trust.digest(message)!=independent_scope_pin
        or type(signature) is not bytes or not 256<=len(signature)<=512):
        raise ValueError("scope approval pin or signature")
    with tempfile.TemporaryDirectory() as work:
        root,msg,sig=(Path(work)/n for n in ("root","message","signature"))
        root.write_bytes(inputs["root_key"]);msg.write_bytes(message);sig.write_bytes(signature)
        check=subprocess.run(["openssl","dgst","-sha256","-verify",str(root),
                              "-signature",str(sig),str(msg)],capture_output=True,timeout=15)
        if check.returncode:
            raise ValueError("root scope signature refused")
        root_der=subprocess.run(["openssl","pkey","-pubin","-in",str(root),"-outform","DER"],
                               check=True,capture_output=True,timeout=15).stdout
    if not 0<len(root_der)<=1024:
        raise ValueError("root DER bound")
    assets={"signed-root-public.der":root_der,"signed-advertising-public.der":der,
            "signed-advertising-delegation-v2.txt":message,
            "signed-advertising-delegation-v2.sig":signature}
    # No v1-named envelope: an old client must never silently use a less
    # restrictive scope. Root and delegate are public keys only.
    report=dict(report,schema="pepouz.filterlab.ads-delegate-scope-verified.v1",
                root_signature_required=False,root_signature_verified=True,
                assets_sha256={n:trust.digest(b) for n,b in assets.items()})
    return assets,report


def mandate_wire(message, signature):
    """Public single-file mandate read by Android: scope, then one hex signature line."""
    if (type(message) is not bytes or not 0 < len(message) <= 1024 or not message.endswith(b"\n")
            or type(signature) is not bytes or not 256 <= len(signature) <= 512):
        raise ValueError("mandate wire bounds")
    return message + signature.hex().encode("ascii") + b"\n"


def require_scope(report, *, body_sha256, sequence, expires_ms, now_ms):
    """Reference bounds check for tests; caller must use a verified scope."""
    if (report.get("schema")!="pepouz.filterlab.ads-delegate-scope-verified.v1"
        or report.get("root_signature_verified") is not True
        or not all(trust.number(n) for n in (sequence,expires_ms,now_ms))
        or report["body_sha256"]!=body_sha256
        or not report["minimum_sequence"]<=sequence<=report["maximum_sequence"]
        or not report["issued_ms"]<=now_ms<expires_ms<=report["expires_ms"]
        or expires_ms-now_ms>renewal.MAX_DURATION[FAMILY]):
        raise ValueError("feed exceeds signed Ads scope")
    return True
