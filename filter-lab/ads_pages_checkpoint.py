"""Private, restartable checkpoint for Ads Pages renewal.

Separate from the signing journal. No cloud API or credentials. A deployment
adapter must use a single writer and call confirm after actual public readback.
A pending attempt is never silently discarded or retried.
"""
import json

import ads_pages_worker as worker
import trust_policy as trust

TABLE = "ads_pages_checkpoint"


def _decode(raw, pin, validator):
    if type(raw) is not bytes or not 0 < len(raw) <= worker.RECEIPT_LIMIT:
        raise ValueError("invalid private checkpoint bytes")
    value = json.loads(raw)
    if raw != trust.canonical(value) or validator(value) != pin:
        raise ValueError("private checkpoint integrity")
    return value


def _receipt_pin(receipt):
    return trust.digest(trust.canonical(receipt))


def _tables(db):
    return {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _begin(db):
    if db.in_transaction:
        raise ValueError("dedicated checkpoint transaction required")
    # For a persistent DB, commit acknowledgement must follow durable storage.
    db.execute("PRAGMA synchronous=FULL")
    db.execute("BEGIN IMMEDIATE")


def initialize(db, record, independent_pin):
    """Provision once from an independently reviewed initial record, never host data."""
    if worker.record_identity(record) != independent_pin:
        raise ValueError("independent initial checkpoint pin required")
    _begin(db)
    try:
        if _tables(db):
            raise ValueError("checkpoint already initialized or wrong database")
        db.execute("""CREATE TABLE ads_pages_checkpoint (
            id INTEGER PRIMARY KEY CHECK(id=1),
            record BLOB NOT NULL, record_pin TEXT NOT NULL,
            pending BLOB, pending_pin TEXT,
            attempted INTEGER NOT NULL CHECK(attempted IN (0,1)),
            CHECK ((pending IS NULL AND pending_pin IS NULL AND attempted=0)
                  OR (pending IS NOT NULL AND pending_pin IS NOT NULL)))""")
        db.execute("INSERT INTO ads_pages_checkpoint VALUES (1,?,?,NULL,NULL,0)",
                   (trust.canonical(record), independent_pin))
        db.commit()
    except BaseException:
        db.rollback()
        raise


def _read(db):
    if _tables(db) != {TABLE}:
        raise ValueError("existing dedicated checkpoint required")
    rows = db.execute("SELECT id,record,record_pin,pending,pending_pin,attempted FROM ads_pages_checkpoint").fetchall()
    if len(rows) != 1 or rows[0][0] != 1:
        raise ValueError("invalid checkpoint inventory")
    _, raw, pin, pending, pending_pin, attempted = rows[0]
    record = _decode(raw, pin, worker.record_identity)
    if attempted not in (0, 1):
        raise ValueError("invalid attempt state")
    if pending is None:
        if pending_pin is not None or attempted:
            raise ValueError("inconsistent empty checkpoint")
        receipt = None
    else:
        receipt = _decode(pending, pending_pin, _receipt_pin)
        if (receipt.get("status") != "STAGED_PRIVATE" or
                receipt.get("previous_checkpoint_sha256") != pin or
                not trust.number(receipt.get("sequence"), record["accepted_sequence"]+1)):
            raise ValueError("pending receipt not bound to checkpoint")
    return record, pin, receipt, pending_pin, bool(attempted)


def stage(db, expected_pin, inputs, journal, private_package, pages_package,
          key_supplier, **kwargs):
    """Persist the exact worker receipt before an adapter is allowed to deploy."""
    if db is journal:
        raise ValueError("separate signing and checkpoint databases required")
    _begin(db)
    try:
        record, pin, pending, pending_pin, attempted = _read(db)
        if pin != expected_pin:
            raise ValueError("checkpoint compare-and-swap conflict")
        if pending is not None:
            # Even an expired predecessor may already have been replaced. Only
            # readback reconciliation may advance this checkpoint.
            db.commit()
            return {"status": "RECONCILE_REQUIRED", "receipt_sha256": pending_pin,
                    "attempted": attempted, "sequence": pending["sequence"]}
        receipt = worker.stage(record, inputs, journal, private_package, pages_package,
                               key_supplier, **kwargs)
        if receipt["status"] == "STAGED_PRIVATE":
            receipt_pin = _receipt_pin(receipt)
            db.execute("UPDATE ads_pages_checkpoint SET pending=?,pending_pin=? WHERE id=1",
                       (trust.canonical(receipt), receipt_pin))
        db.commit()
        return receipt
    except BaseException:
        db.rollback()
        raise


def reserve_attempt(db, expected_pin, expected_receipt_pin, *, consent=False):
    """Burn the single deployment attempt before an external non-idempotent POST.

    Consent is deliberately separate from staging. A caller that loses its
    response must reconcile the public state, not call this again.
    """
    if consent is not True:
        raise ValueError("explicit publication consent required")
    _begin(db)
    try:
        _, pin, receipt, receipt_pin, attempted = _read(db)
        if pin != expected_pin or receipt is None or receipt_pin != expected_receipt_pin or attempted:
            raise ValueError("pending attempt conflict; reconcile before retry")
        db.execute("UPDATE ads_pages_checkpoint SET attempted=1 WHERE id=1")
        db.commit()
        return receipt
    except BaseException:
        db.rollback()
        raise


def confirm(db, expected_pin, expected_receipt_pin, inputs, **kwargs):
    """Compare-and-swap only after the actual worker authenticates readback."""
    _begin(db)
    try:
        record, pin, receipt, receipt_pin, attempted = _read(db)
        if pin != expected_pin or receipt is None or receipt_pin != expected_receipt_pin:
            raise ValueError("pending confirmation conflict")
        result = worker.confirm(record, inputs, receipt, receipt_pin, **kwargs)
        successor = result["next_record"]
        successor_pin = result["next_checkpoint_sha256"]
        if (worker.record_identity(successor) != successor_pin or
                successor["accepted_sequence"] != receipt["sequence"] or
                result["prior_checkpoint_sha256"] != pin):
            raise ValueError("confirmation identity mismatch")
        updated = db.execute("""UPDATE ads_pages_checkpoint
            SET record=?,record_pin=?,pending=NULL,pending_pin=NULL,attempted=0
            WHERE id=1 AND record_pin=? AND pending_pin=?""",
            (trust.canonical(successor), successor_pin, pin, receipt_pin))
        if updated.rowcount != 1:
            raise ValueError("checkpoint compare-and-swap conflict")
        db.commit()
        return dict(result,checkpoint_advanced=True)
    except BaseException:
        db.rollback()
        raise


def inspect(db):
    """Return only public identities and state, not journal contents or keys."""
    _, pin, receipt, receipt_pin, attempted = _read(db)
    return {"checkpoint_sha256":pin,"pending_receipt_sha256":receipt_pin,
            "attempted":attempted,"pending_sequence":None if receipt is None else receipt["sequence"]}
