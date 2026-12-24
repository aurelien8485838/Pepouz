"""Private Ads Pages worker, no publication or production secret installation.

The independently pinned record provides the accepted snapshot, not the host.
Only public review inputs are loaded. The opt-in signer accepts an existing
private sequence journal and protected delegated key, never the root key.
"""
import argparse
from contextlib import closing
import json
import http.client
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import tempfile
import time
import zipfile

import ads_delegate_scope as scoped
import ads_pages_layout as layout
import recovery
import renewal_authorization as renewal
import renewal_package as package
import sequence_journal
import trust_policy as trust

SCHEMA="pepouz.filterlab.ads-pages-worker-input.v1"
FIELDS={"schema","root_sha256","policy_epoch","policy_sha256","authorization_sha256",
        "scope_sha256","psl_sha256","accepted_sequence","snapshot_sha256"}
PUBLIC_INPUTS={"root-public.pem":16384,"policy.json":65536,"policy.sig":2048,
               "advertising-public.pem":16384,"security-public.pem":16384,
               "authorization.json":8192,"authorization.sig":512,
               "scope-v2.sig":512,"public_suffix_list.dat":4194304}
SCOPE_FIELDS=("policy_document","policy_signature","root_key","root_pin","checkpoint",
              "family_keys","authorization","authorization_signature","authorization_pin")
RECEIPT="qualification.json"
RECEIPT_LIMIT=16384
ARCHIVE_LIMIT=sum(layout.ALL_LIMITS.values())+RECEIPT_LIMIT+8192


def bounded(path,limit):
    path=Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("regular public input required")
    with path.open("rb") as f:
        data=f.read(limit+1)
    if not 0<len(data)<=limit:
        raise ValueError("public input size")
    return data


def record_identity(record):
    if (type(record) is not dict or set(record)!=FIELDS or record["schema"]!=SCHEMA
        or not trust.number(record["policy_epoch"],1) or not trust.number(record["accepted_sequence"],1)
        or any(not trust.hexhash(record[k]) for k in ("root_sha256","policy_sha256",
                                                      "authorization_sha256","scope_sha256","psl_sha256"))):
        raise ValueError("invalid independent worker record")
    layout.validate_pins(record["snapshot_sha256"])
    return trust.digest(trust.canonical(record))


def load_request(review_dir,record_path,record_pin):
    raw=bounded(record_path,RECEIPT_LIMIT)
    record=json.loads(raw)
    if raw!=trust.canonical(record) or record_identity(record)!=record_pin:
        raise ValueError("independent worker record pin mismatch")
    review_dir=Path(review_dir)
    if review_dir.is_symlink() or not review_dir.is_dir() or {p.name for p in review_dir.iterdir()}!=set(PUBLIC_INPUTS):
        raise ValueError("exact public review inventory required")
    files={n:bounded(review_dir/n,k) for n,k in PUBLIC_INPUTS.items()}
    for n,k in (("root-public.pem","root_sha256"),("policy.json","policy_sha256"),
                ("authorization.json","authorization_sha256"),("public_suffix_list.dat","psl_sha256")):
        if trust.digest(files[n])!=record[k]:
            raise ValueError("public review input differs from pin")
    inputs=dict(policy_document=files["policy.json"],policy_signature=files["policy.sig"],
        root_key=files["root-public.pem"],root_pin=record["root_sha256"],
        checkpoint=(record["policy_epoch"],record["policy_sha256"]),
        family_keys={f:files[f+"-public.pem"] for f in renewal.WINDOW},
        authorization=files["authorization.json"],authorization_signature=files["authorization.sig"],
        authorization_pin=record["authorization_sha256"],psl=review_dir/"public_suffix_list.dat",
        psl_hash=record["psl_sha256"],scope_signature=files["scope-v2.sig"],scope_sha256=record["scope_sha256"])
    return record,inputs


def _verify_hosted(record,inputs,scope,public,now,mandate):
    seq=layout.generation(public)
    expiry=int(public[layout.MANIFEST].split(b"\n")[3])
    if (record["accepted_sequence"]!=seq or layout.identity(public)!=record["snapshot_sha256"]):
        raise ValueError("hosted generation differs from checkpoint")
    if public.get(layout.MANDATE)!=(mandate if record["policy_epoch"]>1 else None):
        raise ValueError("hosted mandate differs from root review")
    policy=trust.verify(inputs["policy_document"],inputs["policy_signature"],inputs["root_key"],
                        inputs["root_pin"],inputs["checkpoint"],inputs["family_keys"],now)
    auth=renewal._verify_authorization(inputs["authorization"],inputs["authorization_signature"],
        inputs["authorization_pin"],inputs["root_key"],inputs["root_pin"],policy,inputs["checkpoint"],now)
    if (trust.digest(public[layout.BODY])!=auth["body_sha256"]
        or trust.digest(public[layout.ATTR])!=auth["attribution_sha256"]
        or inputs["psl_hash"]!=auth["psl_sha256"]):
        raise ValueError("hosted content differs from root review")
    scoped.require_scope(scope,body_sha256=auth["body_sha256"],sequence=seq,expires_ms=expiry,now_ms=now)
    pins={f:(inputs["family_keys"][f],p["source"],p["key_sha256"],auth["body_sha256"])
          for f,p in policy["families"].items()}
    verified=recovery._single("advertising",(public[layout.MANIFEST],public[layout.BODY]),
                              pins,inputs["psl"],inputs["psl_hash"],now,seq-1)
    if (verified["sequence"],verified["expires_ms"])!=(seq,expiry):
        raise ValueError("hosted signature identity")
    return seq,expiry


def inspect(record,inputs,*,clock_ms,allow_network=False,fetcher=None):
    """Read-only preflight: authenticate scope, host and actual delegated signature."""
    record_identity(record)
    now=clock_ms()
    if not trust.number(now):
        raise ValueError("trusted clock required")
    clock=package._clock(clock_ms,now)
    if (inputs["root_pin"]!=record["root_sha256"] or inputs["checkpoint"]!=(record["policy_epoch"],record["policy_sha256"])
        or inputs["authorization_pin"]!=record["authorization_sha256"]
        or inputs["scope_sha256"]!=record["scope_sha256"] or inputs["psl_hash"]!=record["psl_sha256"]):
        raise ValueError("review differs from independent record")
    assets,scope=scoped.verify_public_scope(inputs["scope_signature"],inputs["scope_sha256"],
                 **dict({k:inputs[k] for k in SCOPE_FIELDS},now_ms=clock()))
    mandate=scoped.mandate_wire(assets["signed-advertising-delegation-v2.txt"],inputs["scope_signature"])
    public=layout.observe(record["snapshot_sha256"],allow_network=allow_network,fetcher=fetcher)
    now=clock()
    seq,expiry=_verify_hosted(record,inputs,scope,public,now,mandate)
    now=clock()
    if now>=expiry:
        raise ValueError("predecessor expired during inspection")
    next_expiry=min(expiry+renewal.MAX_DURATION["advertising"]-renewal.WINDOW["advertising"],scope["expires_ms"])
    status=("MANDATE_EXHAUSTED" if seq>=scope["maximum_sequence"] or next_expiry<=expiry
            else "NOT_DUE" if expiry-now>renewal.WINDOW["advertising"] else "READY_PRIVATE")
    return public,{"schema":"pepouz.filterlab.ads-pages-worker-preflight.v1","status":status,
                   "accepted_sequence":seq,"expires_ms":expiry,"scope_sha256":record["scope_sha256"],
                   "checkpoint_sha256":record_identity(record),"signature_verified":True,
                   "publication_authorized":False,"operational_approval":False}


def _handoff(path,files,receipt,before_commit):
    """Immutable ZIP with only the exact existing Pages assets and receipt."""
    path=Path(path)
    if path.suffix!=".zip" or not path.parent.is_dir():
        raise ValueError("private ZIP destination required")
    expected=dict(files,**{RECEIPT:trust.canonical(receipt)})
    limits={**layout.limits(files),RECEIPT:RECEIPT_LIMIT}
    def check(p):
        if p.is_symlink() or not p.is_file() or not 0<p.stat().st_size<=ARCHIVE_LIMIT:
            raise ValueError("invalid Pages handoff")
        with zipfile.ZipFile(p) as z:
            entries=z.infolist()
            if len(entries)!=len(limits) or {i.filename for i in entries}!=set(limits):
                raise ValueError("unexpected handoff members")
            for i in entries:
                if (i.compress_type!=zipfile.ZIP_STORED or i.flag_bits&1
                    or not 0<i.file_size<=limits[i.filename] or i.compress_size!=i.file_size
                    or z.read(i)!=expected[i.filename]):
                    raise ValueError("handoff differs from verified payload")
    if os.path.lexists(path):
        check(path)
        before_commit()
        return
    fd,tmp=tempfile.mkstemp(prefix=".ads-pages-",suffix=".tmp",dir=path.parent)
    temporary=Path(tmp)
    try:
        with os.fdopen(fd,"w+b") as f:
            with zipfile.ZipFile(f,"w",compression=zipfile.ZIP_STORED) as z:
                for name,data in sorted(expected.items()):
                    entry=zipfile.ZipInfo(name);entry.external_attr=0o600<<16
                    z.writestr(entry,data)
            f.flush();os.fsync(f.fileno())
        check(temporary)
        before_commit()
        os.link(temporary,path)
        if os.name!="nt":
            fd=os.open(path.parent,os.O_RDONLY)
            try:os.fsync(fd)
            finally:os.close(fd)
    finally:
        temporary.unlink(missing_ok=True)


def stage(record,inputs,journal,private_package,pages_package,key_supplier,*,clock_ms,
          allow_network=False,fetcher=None):
    """Prepare a verified private handoff; no upload or checkpoint advance."""
    start=clock_ms()
    clock=package._clock(clock_ms,start)
    public,pre=inspect(record,inputs,clock_ms=clock,allow_network=allow_network,fetcher=fetcher)
    if pre["status"]!="READY_PRIVATE":
        return pre
    if journal.in_transaction:
        raise ValueError("dedicated sequence journal required")
    sequence_journal.schema(journal)
    if Path(private_package).resolve()==Path(pages_package).resolve():
        raise ValueError("distinct handoffs required")
    if os.path.lexists(pages_package) and not os.path.lexists(private_package):
        raise ValueError("orphan Pages handoff; reconcile before signing")
    actual=dict(inputs,now_ms=clock(),predecessor=public[layout.MANIFEST],
                predecessor_pin=record["snapshot_sha256"][layout.MANIFEST],
                accepted_sequence=pre["accepted_sequence"],body=public[layout.BODY],attribution=public[layout.ATTR])
    files,receipt=layout.stage_package(journal,private_package,public,record["snapshot_sha256"],
                                      key_supplier,clock_ms=clock,**actual)
    # A host mutation during signing must not reach the deployment handoff.
    if layout.observe(record["snapshot_sha256"],allow_network=allow_network,fetcher=fetcher)!=public:
        raise ValueError("predecessor changed before handoff")
    if clock()>=pre["expires_ms"]:
        raise ValueError("predecessor expired before handoff")
    report={"schema":"pepouz.filterlab.ads-pages-worker-handoff.v1","status":"STAGED_PRIVATE",
            "previous_checkpoint_sha256":pre["checkpoint_sha256"],"scope_sha256":pre["scope_sha256"],
            "sequence":receipt["sequence"],"previous_expires_ms":pre["expires_ms"],
            "target_files_sha256":receipt["target_files_sha256"],
            "renewal_receipt_sha256":trust.digest(trust.canonical(receipt)),
            "publication_authorized":False,"operational_approval":False}
    def before_commit():
        if clock()>=pre["expires_ms"]:
            raise ValueError("predecessor expired during handoff")
    _handoff(pages_package,files,report,before_commit)
    return report


def confirm(record,inputs,receipt,receipt_pin,*,clock_ms,allow_network=False,fetcher=None):
    """Only acknowledge the independently pinned, previously staged target.

    The next record is returned, never installed automatically. The caller must
    persist it by CAS against the old independent checkpoint, not a host value.
    Recovery is possible after predecessor expiry while the intended target
    remains fresh, without reopening the old signing reservation.
    """
    prior=record_identity(record)
    fields={"schema","status","previous_checkpoint_sha256","scope_sha256",
            "sequence","previous_expires_ms","target_files_sha256","renewal_receipt_sha256",
            "publication_authorized","operational_approval"}
    if (type(receipt) is not dict or set(receipt)!=fields
        or receipt["schema"]!="pepouz.filterlab.ads-pages-worker-handoff.v1"
        or receipt["status"]!="STAGED_PRIVATE" or receipt["previous_checkpoint_sha256"]!=prior
        or receipt["scope_sha256"]!=record["scope_sha256"]
        or receipt["publication_authorized"] is not False or receipt["operational_approval"] is not False
        or not trust.hexhash(receipt["renewal_receipt_sha256"])
        or not trust.hexhash(receipt_pin) or trust.digest(trust.canonical(receipt))!=receipt_pin
        or not trust.number(receipt["previous_expires_ms"],1)
        or not trust.number(receipt["sequence"],record["accepted_sequence"]+1)):
        raise ValueError("independently pinned staged receipt required")
    target=receipt["target_files_sha256"];layout.validate_pins(target)
    prior_pins=record["snapshot_sha256"]
    if (set(target)!=set(prior_pins)
        or any(target[n]!=prior_pins[n] for n in set(target)-{layout.MANIFEST,layout.NOTICE})
        or any(target[n]==prior_pins[n] for n in (layout.MANIFEST,layout.NOTICE))):
        raise ValueError("target differs from unchanged-corpus transition")
    successor=dict(record,accepted_sequence=receipt["sequence"],snapshot_sha256=dict(target))
    start=clock_ms();clock=package._clock(clock_ms,start)
    public,verified=inspect(successor,inputs,clock_ms=clock,allow_network=allow_network,fetcher=fetcher)
    _,scope=scoped.verify_public_scope(inputs["scope_signature"],inputs["scope_sha256"],
                     **dict({k:inputs[k] for k in SCOPE_FIELDS},now_ms=clock()))
    expiry=int(public[layout.MANIFEST].split(b"\n")[3])
    prior_expiry=receipt["previous_expires_ms"]
    expected=min(prior_expiry+renewal.MAX_DURATION["advertising"]-renewal.WINDOW["advertising"],scope["expires_ms"])
    if not prior_expiry<expiry==expected or clock()>=expiry:
        raise ValueError("unexpected successor expiry")
    return {"schema":"pepouz.filterlab.ads-pages-worker-confirmation.v1",
            "status":"TARGET_READBACK_VERIFIED","prior_checkpoint_sha256":prior,
            "staged_receipt_sha256":receipt_pin,"next_record":successor,
            "next_checkpoint_sha256":record_identity(successor),
            "checkpoint_advanced":False,"publication_authorized":False,"operational_approval":False}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--review-dir",type=Path,required=True)
    p.add_argument("--record",type=Path,required=True)
    p.add_argument("--record-sha256",required=True)
    p.add_argument("--allow-network",action="store_true",required=True)
    mode=p.add_mutually_exclusive_group()
    mode.add_argument("--stage-private",action="store_true")
    mode.add_argument("--confirm-receipt",type=Path)
    p.add_argument("--receipt-sha256")
    for name in ("journal","private-package","pages-package","delegated-key"):
        p.add_argument("--"+name,type=Path)
    a=p.parse_args(argv)
    try:
        record,inputs=load_request(a.review_dir,a.record,a.record_sha256)
        clock=lambda:time.time_ns()//1000000
        paths=(a.journal,a.private_package,a.pages_package,a.delegated_key)
        if a.confirm_receipt:
            if any(x is not None for x in paths) or not a.receipt_sha256:
                raise ValueError("confirmation needs only public inputs and receipt pin")
            raw=bounded(a.confirm_receipt,RECEIPT_LIMIT)
            receipt=json.loads(raw)
            if raw!=trust.canonical(receipt):
                raise ValueError("noncanonical receipt")
            report=confirm(record,inputs,receipt,a.receipt_sha256,clock_ms=clock,allow_network=True)
        elif a.stage_private:
            if a.receipt_sha256 is not None:
                raise ValueError("unexpected receipt pin")
            if any(x is None for x in paths) or len({x.resolve() for x in paths})!=len(paths):
                raise ValueError("distinct private inputs and outputs required")
            # Deliberately refuse to recreate a missing sequence journal.
            if a.journal.is_symlink() or not a.journal.is_file():
                raise ValueError("existing protected journal required")
            mode=a.journal.stat().st_mode
            if not stat.S_ISREG(mode) or (os.name!="nt" and mode&0o077):
                raise ValueError("protected private journal required")
            with closing(sqlite3.connect(a.journal,isolation_level=None)) as db:
                report=stage(record,inputs,db,a.private_package,a.pages_package,
                             lambda *_:a.delegated_key,clock_ms=clock,allow_network=True)
        else:
            if any(x is not None for x in paths) or a.receipt_sha256 is not None:
                raise ValueError("inspection does not accept private paths or receipt pin")
            _,report=inspect(record,inputs,clock_ms=clock,allow_network=True)
        print(trust.canonical(report).decode("ascii"))
        return 0
    except (ValueError,TypeError,KeyError,OSError,http.client.HTTPException,sqlite3.Error,zipfile.BadZipFile,subprocess.SubprocessError):
        print("Ads worker refused; no publication.")
        return 1


if __name__=="__main__":
    raise SystemExit(main())
