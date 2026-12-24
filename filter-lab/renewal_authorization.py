"""Bounded unchanged-feed renewal reservation, no signing or deployment.

An offline root signs a separate, independently pinned finite authorization.
The online worker can only prepare the exact reviewed body and notice under
the currently authenticated family delegation. No production authorization
is inferred by this module; every result remains qualification-only.
"""
import json
import os
import stat
from pathlib import Path
import subprocess
import tempfile

import recovery
import sequence_journal as journal
import trust_policy as trust

DAY = 86400000
WINDOW = {"advertising": 7*DAY, "security": DAY}
MAX_DURATION = {"advertising": 30*DAY, "security": 7*DAY}
FIELDS = {"schema","family","policy_sha256","source","key_sha256","body_sha256",
          "attribution_sha256","psl_sha256","issued_ms","expires_ms","minimum_sequence","maximum_sequence","rights_reviewed"}


def _verify_authorization(document, signature, pin, root_key, root_pin, policy,
                         checkpoint, now_ms):
    """Authenticate exact authorization bytes, independent of the worker."""
    if (type(document) is not bytes or not 0<len(document)<=8192
            or not trust.hexhash(pin) or trust.digest(document)!=pin
            or type(signature) is not bytes or not 256<=len(signature)<=512):
        raise ValueError("authorization identity")
    trust.identity(root_key,root_pin)
    with tempfile.TemporaryDirectory(prefix="pepouz-renewal-auth-") as work:
        root,sig,msg=(Path(work)/name for name in ("public","signature","document"))
        root.write_bytes(root_key);sig.write_bytes(signature);msg.write_bytes(document)
        if subprocess.run(["openssl","dgst","-sha256","-verify",str(root),"-signature",str(sig),str(msg)],
                          capture_output=True,timeout=15).returncode:
            raise ValueError("authorization signature")
    a=json.loads(document)
    if type(a) is not dict or set(a)!=FIELDS or trust.canonical(a)!=document:
        raise ValueError("authorization schema")
    family=a["family"]
    if (a["schema"]!="pepouz.filterlab.unchanged-renewal.authorization.v1"
            or not isinstance(family,str) or family not in WINDOW or a["policy_sha256"]!=checkpoint[1]
            or a["rights_reviewed"] is not True):
        raise ValueError("authorization policy")
    entry=policy["families"][family]
    if a["source"]!=entry["source"] or a["key_sha256"]!=entry["key_sha256"]:
        raise ValueError("authorization family key or source")
    if any(not trust.hexhash(a[k]) for k in ("body_sha256","attribution_sha256","psl_sha256")):
        raise ValueError("authorization review pins")
    if (not all(trust.number(a[k]) for k in ("issued_ms","expires_ms","minimum_sequence","maximum_sequence"))
            or not trust.number(now_ms)
            or not policy["issued_ms"]<=a["issued_ms"]<=now_ms<a["expires_ms"]<=policy["expires_ms"]
            or not entry["floor"]<a["minimum_sequence"]<=a["maximum_sequence"]):
        raise ValueError("authorization bounds or expiry")
    return a


def reserve(db, *, policy_document, policy_signature, root_key, root_pin,
            checkpoint, family_keys, authorization, authorization_signature,
            authorization_pin, predecessor, predecessor_pin, accepted_sequence,
            body, attribution, psl, psl_hash, now_ms, _expected_plan=None):
    """Reserve an immutable next-generation plan after authenticating the predecessor.

    The independent accepted sequence and manifest pin must come from an external
    trusted record. The local journal can only raise, never lower, the floor.
    A retry of the identical request returns the same reservation; a conflicting
    request for the same predecessor refuses rather than producing a competing
    signature. A changed/expired body or authorization requires new review.
    """
    if db.in_transaction or not trust.number(accepted_sequence,1) or accepted_sequence>=trust.MAX:
        raise ValueError("invalid accepted floor or journal")
    journal.schema(db)
    policy=trust.verify(policy_document,policy_signature,root_key,root_pin,checkpoint,family_keys,now_ms)
    a=_verify_authorization(authorization,authorization_signature,authorization_pin,
                           root_key,root_pin,policy,checkpoint,now_ms)
    family=a["family"]
    if family=="security":
        # An unchanged body does not imply fresh, independent threat evidence.
        # All Security generations use the candidate route, even byte-identical.
        raise ValueError("Security renewal requires a freshly qualified candidate")
    if (type(body) is not bytes or not 0<len(body)<=4194304 or trust.digest(body)!=a["body_sha256"]
            or type(attribution) is not bytes or not 0<len(attribution)<=65536
            or trust.digest(attribution)!=a["attribution_sha256"] or psl_hash!=a["psl_sha256"]):
        raise ValueError("changed review inputs")
    if (type(predecessor) is not bytes or not 0<len(predecessor)<=2048
            or not trust.hexhash(predecessor_pin) or trust.digest(predecessor)!=predecessor_pin):
        raise ValueError("predecessor identity")
    # Verify both the actual signed predecessor and body against independently
    # pinned trust. Only the selected family is read; the peer need not be fresh.
    pins={f:(family_keys[f],e["source"],e["key_sha256"],a["body_sha256"])
          for f,e in policy["families"].items()}
    old=recovery._single(family,(predecessor,body),pins,psl,psl_hash,now_ms,accepted_sequence-1)
    if old["sequence"]!=accepted_sequence or old["sequence"]<=policy["families"][family]["floor"]:
        raise ValueError("predecessor sequence")
    if old["expires_ms"]-now_ms>WINDOW[family]:
        raise ValueError("renewal not due")
    # Deterministic expiry: identical authenticated predecessor + authorization
    # produce identical canonical bytes even if a worker retries at a later time.
    # Subtract the entire renewal window so the maximum lifetime holds at its start.
    expires_ms=min(old["expires_ms"]+MAX_DURATION[family]-WINDOW[family],
                   a["expires_ms"],policy["expires_ms"])
    if (not trust.number(expires_ms) or not old["expires_ms"]<expires_ms
            <=now_ms+MAX_DURATION[family]):
        raise ValueError("renewal expiry")
    db.execute("BEGIN IMMEDIATE")
    try:
        journal.prepare(db)
        high=journal.switch_route(db,family,'renewal',accepted_sequence,now_ms,
                                  expected=_expected_plan is not None)
        _,_,_,row,existing=journal.state(db,family)
        if _expected_plan is not None and (not existing or existing!=_expected_plan):
            raise ValueError("missing immutable reservation")
        if existing and accepted_sequence<existing["predecessor_sequence"]:
            raise ValueError("reservation rollback")
        retry=existing and accepted_sequence<high
        sequence=high if retry else max(accepted_sequence,high)+1
        if not a["minimum_sequence"]<=sequence<=a["maximum_sequence"]:
            raise ValueError("authorization sequence exhausted")
        requested=trust.signing_preflight(policy_document,policy_signature,root_key,root_pin,
            checkpoint,family_keys,now_ms,family=family,source=a["source"],sequence=sequence,
            expires_ms=expires_ms,external_floor=accepted_sequence,body=body,
            reviewed_body_sha256=a["body_sha256"])
        plan={"schema":"pepouz.filterlab.unchanged-renewal.plan.v1","family":family,
              "source":a["source"],"sequence":sequence,"expires_ms":expires_ms,
              "predecessor_sequence":accepted_sequence,"predecessor_sha256":predecessor_pin,
              "policy_sha256":checkpoint[1],"authorization_sha256":authorization_pin,
              "body_sha256":a["body_sha256"],"attribution_sha256":a["attribution_sha256"],
              "psl_sha256":psl_hash,"canonical_sha256":requested["canonical_sha256"],
              "signature":"forbidden","publication":"forbidden","operational_approval":False}
        encoded=trust.canonical(plan)
        if retry:
            if row[1]!=encoded:
                raise ValueError("conflicting reservation")
            db.commit()
            return plan
        if _expected_plan is not None:
            raise ValueError("reservation no longer pending")
        journal.advance(db,family,sequence)
        db.execute("INSERT INTO unchanged_renewal VALUES (?,?,?) ON CONFLICT(family) DO UPDATE SET sequence=excluded.sequence,plan=excluded.plan",
                   (family,sequence,encoded))
        db.commit()
    except BaseException:
        db.rollback()
        raise
    return plan


def review_signed(db, plan, signed_manifest, **inputs):
    """Review a worker's signed response against the prior immutable reservation.

    No private signing input is accepted and nothing is published. Only a
    verified response yields a static-file digest receipt. The predecessor
    and authorization must still be valid at the time of this check.
    """
    if type(plan) is not dict or plan.get("family") not in WINDOW:
        raise ValueError("invalid reservation")
    if plan["family"]=="security":
        raise ValueError("Security renewal requires a freshly qualified candidate")
    encoded=trust.canonical(plan)
    row=db.execute("SELECT sequence,plan FROM unchanged_renewal WHERE family=?",
                   (plan["family"],)).fetchone()
    if not row or row[0]!=plan.get("sequence") or row[1]!=encoded:
        raise ValueError("missing immutable reservation")
    if (inputs.get("authorization_pin")!=plan.get("authorization_sha256")
            or inputs.get("predecessor_pin")!=plan.get("predecessor_sha256")
            or inputs.get("accepted_sequence")!=plan.get("predecessor_sequence")):
        raise ValueError("reservation inputs changed")
    if reserve(db,**inputs,_expected_plan=plan)!=plan:
        raise ValueError("reservation inputs changed")
    if (type(signed_manifest) is not bytes or not 0<len(signed_manifest)<=2048
            or trust.digest(b"\n".join(signed_manifest.split(b"\n")[:6])+b"\n")!=plan["canonical_sha256"]):
        raise ValueError("signed response differs from plan")
    policy=trust.verify(inputs["policy_document"],inputs["policy_signature"],inputs["root_key"],
                        inputs["root_pin"],inputs["checkpoint"],inputs["family_keys"],inputs["now_ms"])
    pins={f:(inputs["family_keys"][f],e["source"],e["key_sha256"],plan["body_sha256"])
          for f,e in policy["families"].items()}
    family=plan["family"]
    result=recovery._single(family,(signed_manifest,inputs["body"]),pins,inputs["psl"],
                            inputs["psl_hash"],inputs["now_ms"],plan["predecessor_sequence"])
    if (result["sequence"],result["expires_ms"])!=(plan["sequence"],plan["expires_ms"]):
        raise ValueError("response generation differs")
    prefix="signed-"+family
    return {"schema":"pepouz.filterlab.unchanged-renewal.receipt.v1","family":family,
            "reservation_sha256":trust.digest(encoded),"verified":result,
            "hosting_files_sha256":{prefix+"-domains.txt":plan["body_sha256"],
                prefix+"-manifest.txt":trust.digest(signed_manifest),
                prefix+"-ATTRIBUTION.txt":plan["attribution_sha256"]},
            "operational_approval":False,"publication_authorized":False}


def protected_key(supplied, expected_der):
    """Check a protected unattended key against its authorized public identity."""
    key=Path(supplied).resolve(strict=True)
    identity=key.stat()
    if (not stat.S_ISREG(identity.st_mode) or not 0<identity.st_size<=16384
            or (os.name!="nt" and identity.st_mode & 0o077)):
        raise ValueError("delegated key must be a protected regular file")
    # Refuse wrong/peer/root keys before producing any signature. Empty
    # passphrase mode is deliberately noninteractive; encrypted keys need a
    # different operator-approved adapter rather than a secret in argv/env.
    with key.open("rb") as stream:
        header=stream.read(4096)
    if (not header.startswith((b"-----BEGIN PRIVATE KEY-----",b"-----BEGIN RSA PRIVATE KEY-----"))
            or b"ENCRYPTED" in header):
        raise ValueError("unattended delegated PEM required")
    del header
    try:
        derived=subprocess.run(["openssl","pkey","-in",str(key),"-passin","pass:",
                                "-pubout","-outform","DER"],check=True,capture_output=True,timeout=15).stdout
    except (OSError,subprocess.SubprocessError):
        raise ValueError("delegated key unavailable or not unattended") from None
    if not 0<len(derived)<=1024 or trust.digest(derived)!=expected_der:
        raise ValueError("delegated key identity mismatch")
    return key,identity


def assert_key_unchanged(key, identity):
    def file_id(s):
        return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    if file_id(key.stat())!=file_id(identity):
        raise ValueError("delegated key changed before signing")


def sign_reserved(db, plan, key_supplier, *, clock_ms, **inputs):
    """Sign only an existing authenticated unchanged-content reservation.

    The caller supplies one protected, unattended delegated key path, never a
    root secret. A key supplier is not called before all public checks pass.
    The key must be immutable for the operation and isolated from other writers.
    No publication or operational approval follows from this local signature.
    """
    if not callable(key_supplier) or not callable(clock_ms):
        raise ValueError("delegated key supplier and clock required")
    if type(plan) is not dict or not isinstance(plan.get("family"),str) or plan["family"] not in WINDOW:
        raise ValueError("invalid signing reservation")
    family=plan["family"]
    if family=="security":
        raise ValueError("Security renewal requires a freshly qualified candidate")
    row=db.execute("SELECT sequence,plan FROM unchanged_renewal WHERE family=?",(family,)).fetchone()
    if not row or row[0]!=plan.get("sequence") or row[1]!=trust.canonical(plan):
        raise ValueError("missing immutable signing reservation")
    latest=inputs.get("now_ms")
    if not trust.number(latest):
        raise ValueError("invalid observation time")
    def fresh():
        nonlocal latest
        now=clock_ms()
        if not trust.number(now) or now<latest:
            raise ValueError("invalid or backwards signing clock")
        latest=now
        checked=dict(inputs,now_ms=now)
        if reserve(db,**checked,_expected_plan=plan)!=plan:
            raise ValueError("signing reservation changed")
        return checked
    checked=fresh()
    expected_der=trust.identity(checked["family_keys"][family],
                                trust.digest(checked["family_keys"][family]))[1]
    # The supplier receives only the authenticated family and expected public
    # fingerprint, not arbitrary signing bytes or the offline root key.
    supplied=key_supplier(family,expected_der)
    checked=fresh()  # A slow secret provider may have consumed the authorization window.
    key,identity=protected_key(supplied,expected_der)
    checked=fresh()
    assert_key_unchanged(key,identity)
    wire,_=trust.sign_reviewed_family(checked["policy_document"],checked["policy_signature"],
        checked["root_key"],checked["root_pin"],checked["checkpoint"],checked["family_keys"],
        checked["now_ms"],family=family,body=checked["body"],reviewed_body_sha256=plan["body_sha256"],
        sequence=plan["sequence"],expires_ms=plan["expires_ms"],external_floor=plan["predecessor_sequence"],
        private_key=key,psl=checked["psl"],psl_hash=checked["psl_hash"])
    # The signature is never returned if authority expired or changed during signing.
    receipt=review_signed(db,plan,wire,**fresh())
    return wire,receipt


def stage_snapshot(db, plan, signed_manifest, previous_files, previous_pins, **inputs):
    """Assemble a complete future static snapshot; never write/upload anything.

    All existing files must match independent pins. Only the selected manifest
    may change in this unchanged-content route. The peer is preserved exactly,
    but its signature freshness is not asserted by this function.
    """
    if type(previous_files) is not dict or type(previous_pins) is not dict:
        raise ValueError("invalid static inventory")
    family=plan.get("family") if type(plan) is dict else None
    if not isinstance(family,str) or family not in WINDOW:
        raise ValueError("invalid staging family")
    headers=b"/*\n  Cache-Control: no-store\n  X-Content-Type-Options: nosniff\n"
    def names(f):
        return {"signed-"+f+"-"+suffix:limit for suffix,limit in
                (("manifest.txt",2048),("domains.txt",4194304),("ATTRIBUTION.txt",65536))}
    required={"_headers":len(headers),**names(family)}
    peer=next(f for f in WINDOW if f!=family)
    # Both families are expected when both delegated local profiles are active.
    # An Ads-only snapshot may omit Security, never the other way around.
    if family=="security" or set(previous_files)&set(names(peer)):
        required.update(names(peer))
    if set(previous_files)!=set(required) or set(previous_pins)!=set(required):
        raise ValueError("unexpected or incomplete hosting inventory")
    for name,limit in required.items():
        data=previous_files[name]
        if (type(data) is not bytes or not 0<len(data)<=limit
                or not trust.hexhash(previous_pins[name]) or trust.digest(data)!=previous_pins[name]):
            raise ValueError("static predecessor differs from independent pins")
    if previous_files["_headers"]!=headers:
        raise ValueError("unexpected hosting headers")
    prefix="signed-"+family
    if (previous_files[prefix+"-manifest.txt"]!=inputs.get("predecessor")
            or previous_files[prefix+"-domains.txt"]!=inputs.get("body")
            or previous_files[prefix+"-ATTRIBUTION.txt"]!=inputs.get("attribution")):
        raise ValueError("static predecessor differs from renewal inputs")
    receipt=review_signed(db,plan,signed_manifest,**inputs)
    updated=dict(previous_files)
    updated[prefix+"-manifest.txt"]=signed_manifest
    if any(trust.digest(updated[name])!=pin for name,pin in receipt["hosting_files_sha256"].items()):
        raise ValueError("staged generation differs from receipt")
    return updated,{"schema":"pepouz.filterlab.unchanged-renewal.static-snapshot.v1",
        "family":family,"receipt_sha256":trust.digest(trust.canonical(receipt)),
        "previous_files_sha256":dict(previous_pins),"files_sha256":{n:trust.digest(b) for n,b in updated.items()},
        "peer_present":set(names(peer))<=set(updated),
        "peer_preserved":all(updated[n]==previous_files[n] for n in names(peer)) if set(names(peer))<=set(updated) else None,
        "peer_freshness_verified":False,"operational_approval":False,"publication_authorized":False}
