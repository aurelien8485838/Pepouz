"""Explicit, exact staged Ads publication adapter; never invoked by CI.

Qualification works without credentials. A deployment is only attempted with
separate consent, an independently pinned receipt and a durable checkpoint.
Cloudflare does not offer a host CAS: all writers must be serialized externally.
"""
import importlib.util
from pathlib import Path
import zipfile

import ads_pages_checkpoint as checkpoint
import ads_pages_layout as layout
import ads_pages_worker as worker
import renewal_authorization as renewal
import trust_policy as trust

spec=importlib.util.spec_from_file_location("pages_transport",
    Path(__file__).resolve().parents[1]/"scripts/deploy-g4-reviewed.py")
transport=importlib.util.module_from_spec(spec);spec.loader.exec_module(transport)


def _archive(path, receipt):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or not 0<path.stat().st_size<=worker.ARCHIVE_LIMIT:
        raise ValueError("invalid private handoff")
    with zipfile.ZipFile(path) as z:
        names=layout.limits(receipt["target_files_sha256"])
        limits={**names,worker.RECEIPT:worker.RECEIPT_LIMIT}
        entries=z.infolist()
        if len(entries)!=len(limits) or {e.filename for e in entries}!=set(limits):
            raise ValueError("unexpected handoff members")
        for e in entries:
            if (e.compress_type!=zipfile.ZIP_STORED or e.flag_bits&1 or
                not 0<e.file_size<=limits[e.filename] or e.compress_size!=e.file_size):
                raise ValueError("invalid handoff member")
        if z.read(worker.RECEIPT)!=trust.canonical(receipt):
            raise ValueError("handoff receipt differs from checkpoint")
        files={name:z.read(name) for name in names}
    if layout.identity(files)!=receipt["target_files_sha256"]:
        raise ValueError("handoff inventory mismatch")
    return files


def publish(db, expected_pin, expected_receipt_pin, inputs, pages_package, attempt,
            token_supplier, *, clock_ms, consent=False, allow_network=False, fetcher=None,
            call=transport.api, key=transport.asset_key, sleep=transport.time.sleep,
            persist_attempt=None, claim_retry=None):
    """Validate -> confirm if already present -> one POST -> authenticated CAS.

    The staged receipt is internal state, never recomputed from public host
    data. On uncertain outcome a later call performs only readback. A failed
    readback requires operator reconciliation, not another deployment.
    """
    record,pin,receipt,rp,attempted=checkpoint._read(db)
    if pin!=expected_pin or not receipt or rp!=expected_receipt_pin:
        raise ValueError("independent pending checkpoint required")
    files=_archive(pages_package,receipt)
    target=receipt["target_files_sha256"]
    # Validate the exact candidate signature and scope locally, not merely ZIP hashes.
    worker.confirm(record,inputs,receipt,rp,clock_ms=clock_ms,
                   fetcher=lambda n,l:files.get(n))
    actual=dict(clock_ms=clock_ms,allow_network=allow_network,fetcher=fetcher)
    def observe():
        # Verify the exact staged live target first, then the exact predecessor.
        # Neither an unrelated generation nor partial deployment is accepted.
        try:
            worker.confirm(record,inputs,receipt,rp,**actual)
        except ValueError:
            _,pre=worker.inspect(record,inputs,**actual)
            if pre["status"]!="READY_PRIVATE":
                raise ValueError("predecessor not eligible for publication")
            status="READY_FOR_SEPARATE_REVIEW"
        else:
            status="ALREADY_PRESENT"
        return files,{"status":status,"target_files_sha256":target,
                      "observed_files_sha256":record["snapshot_sha256"],"signature_verified":True}
    _,observed=observe()
    if observed["status"]=="ALREADY_PRESENT":
        result=checkpoint.confirm(db,pin,rp,inputs,**actual) if consent is True else None
        return {"status":"ALREADY_PRESENT","checkpoint_advanced":result is not None,
                "deployment_performed":False,"confirmation":result}
    if consent is not True:
        return {"status":"QUALIFICATION_ONLY","checkpoint_advanced":False,"deployment_performed":False}
    # The exact predecessor is still live and nothing newer can exist before this
    # target is confirmed: re-sending identical bytes cannot roll anything back.
    if attempted and claim_retry is None:
        raise ValueError("prior deployment attempt; reconcile without POST")
    def check_window():
        now=clock_ms()
        expiry=receipt["previous_expires_ms"]
        if not trust.number(now) or not expiry-renewal.WINDOW["advertising"]<=now<expiry:
            raise ValueError("activation window closed before deployment")
    check_window()
    if attempted:
        claim_retry()
    else:
        checkpoint.reserve_attempt(db,pin,rp,consent=True)
    if not attempted and persist_attempt is not None:
        # Remote CAS acknowledgement must precede even token acquisition.
        persist_attempt()
    result=transport._promotion(observe,transport.inventory_id(target),
        consent=True,token_supplier=token_supplier,attempt=attempt,check_window=check_window,
        call=call,key=key,sleep=sleep)
    confirmed=checkpoint.confirm(db,pin,rp,inputs,**actual)
    return dict(result,checkpoint_advanced=True,confirmation=confirmed)
