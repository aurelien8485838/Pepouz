"""Ads-only bridge between delegated renewal and the existing Pages layout.

The published AdAway attribution and transformation notice are part of the
independently pinned inventory. No credential, upload, or trust transition.
"""
import importlib.util
from pathlib import Path
import re

import ads_delegate_scope as scoped
import host_readback
import renewal_authorization as renewal
import renewal_cycle as host
import renewal_package as package
import trust_policy as trust

MANIFEST = "signed-advertising-manifest.txt"
BODY = "signed-advertising-domains.txt"
ATTR = "ATTRIBUTION.txt"
NOTICE = "PEPOUZE-CHANGES.txt"
LOGICAL_ATTR = "signed-advertising-ATTRIBUTION.txt"
LIMITS = {"_headers":len(host.HEADERS),MANIFEST:2048,BODY:4194304,
          ATTR:65536,NOTICE:65536}
# Hosted from the second root mandate onwards; the first one ships inside the APK.
MANDATE = "signed-advertising-mandate.txt"
ALL_LIMITS = {**LIMITS,MANDATE:2049}
spec=importlib.util.spec_from_file_location("ads_static_export",
    Path(__file__).resolve().parents[1]/"scripts/export-j3-static-hosting.py")
exporter=importlib.util.module_from_spec(spec)
spec.loader.exec_module(exporter)


def limits(names):
    """Exact inventory with or without the hosted mandate, never anything else."""
    names=set(names)
    if names not in (set(LIMITS),set(ALL_LIMITS)):
        raise ValueError("exact existing Ads Pages layout required")
    return {n:ALL_LIMITS[n] for n in names}


def identity(files):
    if type(files) is not dict:
        raise ValueError("exact existing Ads Pages layout required")
    bounds=limits(files)
    if any(type(data) is not bytes or not 0<len(data)<=bounds[name] for name,data in files.items()):
        raise ValueError("public file size")
    if files["_headers"]!=host.HEADERS:
        raise ValueError("public headers mismatch")
    return {name:trust.digest(data) for name,data in files.items()}


def validate_pins(pins):
    if (type(pins) is not dict or set(pins) not in (set(LIMITS),set(ALL_LIMITS))
        or any(not trust.hexhash(v) for v in pins.values())
        or pins["_headers"]!=trust.digest(host.HEADERS)):
        raise ValueError("independently pinned Ads Pages inventory required")


def generation(files):
    """Check layout coherence only; signature validation belongs to renewal."""
    identity(files)
    lines=files[MANIFEST].split(b"\n")
    if (len(lines)!=8 or lines[-1]!=b"" or lines[0]!=b"pepouze.advertising-feed.v1"
        or lines[1]!=b"adaway" or not re.fullmatch(rb"[1-9][0-9]{0,18}",lines[2])
        or not re.fullmatch(rb"[1-9][0-9]{0,18}",lines[3])
        or not trust.number(int(lines[2]),1) or not trust.number(int(lines[3]),1)
        or lines[4]!=str(len(files[BODY])).encode("ascii")
        or lines[5]!=trust.digest(files[BODY]).encode("ascii")
        or len(lines[6])%2 or not re.fullmatch(rb"[0-9a-f]{512,1024}",lines[6])):
        raise ValueError("invalid AdAway manifest layout")
    sequence=int(lines[2])
    if files[NOTICE]!=exporter.transformation_notice("adaway",sequence,trust.digest(files[BODY])):
        raise ValueError("missing or changed transformation notice")
    return sequence


def logical_snapshot(public, independent_pins):
    validate_pins(independent_pins)
    if identity(public)!=independent_pins:
        raise ValueError("hosted inventory differs from independent pins")
    generation(public)
    return {"_headers":public["_headers"],MANIFEST:public[MANIFEST],
            BODY:public[BODY],LOGICAL_ATTR:public[ATTR]}


def stage_snapshot(journal, plan, signed_manifest, previous_public, previous_public_pins, **inputs):
    """Validate the actual-layout predecessor and project a verified renewal.

    A direct-key predecessor cannot be used here: the delegated renewal
    verifier still requires its authenticated delegated signature. The initial
    trust transition is a separate operator-approved operation.
    """
    public=dict(previous_public)
    pins=dict(previous_public_pins)
    logical=logical_snapshot(public,pins)
    if (type(plan) is not dict or plan.get("family")!="advertising"
        or plan.get("source")!="adaway" or plan.get("predecessor_sequence")!=generation(public)):
        raise ValueError("Ads Pages renewal plan mismatch")
    updated, receipt=renewal.stage_snapshot(journal,plan,signed_manifest,logical,
                                           host._inventory(logical),**inputs)
    sequence=plan["sequence"]
    if (set(updated)!=host.ADS_ONLY or updated[BODY]!=public[BODY]
        or updated[LOGICAL_ATTR]!=public[ATTR] or updated["_headers"]!=public["_headers"]):
        raise ValueError("unexpected renewal modification")
    result={"_headers":updated["_headers"],MANIFEST:updated[MANIFEST],BODY:updated[BODY],
            ATTR:updated[LOGICAL_ATTR],NOTICE:exporter.transformation_notice("adaway",sequence,trust.digest(updated[BODY]))}
    if MANDATE in public:result[MANDATE]=public[MANDATE]
    if generation(result)!=sequence:
        raise ValueError("projected generation mismatch")
    return result,{"schema":"pepouz.filterlab.ads-pages-renewal.v1",
                   "sequence":sequence,"previous_files_sha256":pins,
                   "target_files_sha256":identity(result),
                   "renewal_receipt_sha256":trust.digest(trust.canonical(receipt)),
                   "signature_verified":True,"attribution_preserved":True,
                   "publication_authorized":False,"operational_approval":False}

def stage_package(journal, output, previous_public, previous_public_pins,
                  key_supplier, *, clock_ms, scope_signature, scope_sha256, **inputs):
    """Sign or reopen the private handoff; return the real Pages payload.

    No key may be requested until the independently pinned live layout and
    the notices are checked. Retry of an existing package does not sign again.
    The underlying package remains private and cannot be uploaded as-is.
    """
    public=dict(previous_public)
    pins=dict(previous_public_pins)
    logical=logical_snapshot(public,pins)
    clock=package._clock(clock_ms,inputs.get("now_ms"))
    scope_inputs={k:inputs[k] for k in ("policy_document","policy_signature","root_key","root_pin",
        "checkpoint","family_keys","authorization","authorization_signature","authorization_pin")}
    _,scope_report=scoped.verify_public_scope(scope_signature,scope_sha256,
                                              **dict(scope_inputs,now_ms=clock()))
    plan=renewal.reserve(journal,**dict(inputs,now_ms=clock()))
    scoped.require_scope(scope_report,body_sha256=plan["body_sha256"],sequence=plan["sequence"],
                         expires_ms=plan["expires_ms"],now_ms=clock())
    report=package.stage(journal,output,logical,host._inventory(logical),
                         key_supplier,clock_ms=clock,**inputs)
    if report["plan"]!=plan:
        raise ValueError("private package reservation changed")

    archive=package._read_archive(Path(output),logical)
    result,receipt=stage_snapshot(journal,plan,archive[MANIFEST],public,pins,
                                  **dict(inputs,now_ms=clock()))
    if clock()>=int(public[MANIFEST].split(b"\n")[3]):
        raise ValueError("predecessor expired before Pages handoff")
    return result,receipt


def observe(independent_pins, *, allow_network=False, fetcher=None):
    """Read the real four public Ads routes, including both license notices.

    Effective headers are checked by the live transport; _headers itself is
    not fetched. The supplied snapshot pin is not obtained from the host.
    """
    validate_pins(independent_pins)
    if fetcher is None:
        if allow_network is not True:
            raise ValueError("explicit network consent required")
        fetcher=host_readback.fetch
    public={"_headers":host.HEADERS}
    def read(name):
        data=fetcher(name,ALL_LIMITS[name])
        if (type(data) is not bytes or not 0<len(data)<=ALL_LIMITS[name]
            or trust.digest(data)!=independent_pins[name]):
            raise ValueError("public Ads route differs from independent pin")
        return data
    public[MANIFEST]=read(MANIFEST)
    for name in (BODY,ATTR,NOTICE)+((MANDATE,) if MANDATE in independent_pins else ()):
        public[name]=read(name)
    # Do not let an Ads-only deployment erase a newly activated Security
    # family or an alternative attribution layout. This is limited to known
    # routes, not an enumeration of every possible Pages asset.
    absent=sorted(set(host.LIMITS)-set(LIMITS))
    def check_absent():
        for name in absent:
            if fetcher(name,host.LIMITS[name]) is not None:
                raise ValueError("unexpected hosted family or layout")
        if MANDATE not in independent_pins and fetcher(MANDATE,ALL_LIMITS[MANDATE]) is not None:
            raise ValueError("unexpected hosted mandate")
    check_absent()
    if public[MANIFEST]!=read(MANIFEST):
        raise ValueError("hosted generation changed")
    check_absent()
    logical_snapshot(public,independent_pins)
    return public
