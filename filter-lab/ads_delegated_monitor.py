"""Key-free public monitor for the delegated production Ads channel.

Trust comes from the committed seed record, whose digest is pinned here, and
from the root-signed mandate. The host never establishes trust: an unseen
generation must carry the delegated signature, stay inside the signed scope,
keep the reviewed corpus and land on the only expiry the worker can produce.
Read-only; no credential, signature, admission or publication.
"""
import http.client
from pathlib import Path
import subprocess

import ads_delegate_scope as scoped
import ads_mandate_succession as succession
import ads_pages_layout as layout
import ads_pages_worker as worker
import host_readback
import renewal_authorization as renewal
import trust_policy as trust

PRODUCTION = Path(__file__).resolve().parent / "production-ads"
SEED_SHA256 = "0382e0fc9f5b6f589a7254e02e498264029ca36ad2f36765c987d6e78ef273f3"
WINDOW = renewal.WINDOW["advertising"]
STEP = renewal.MAX_DURATION["advertising"] - WINDOW
# A six-hour schedule has had eight chances before the renewal counts as late.
OVERDUE_MS = 2 * renewal.DAY
MANDATE_NOTICE_MS = 30 * renewal.DAY


def load_production(directory=PRODUCTION, pin=SEED_SHA256):
    """The pinned first mandate followed by every root-signed successor."""
    return succession.load_chain(directory, pin)


def expected_expiry(sequence, seed_sequence, seed_expiry, scope_expiry):
    """Deterministic unchanged-corpus chain, identical to renewal.reserve()."""
    expiry = seed_expiry
    for _ in range(sequence - seed_sequence):
        successor = min(expiry + STEP, scope_expiry)
        if successor <= expiry:
            raise ValueError("generation beyond signed mandate")
        expiry = successor
    return expiry


def authenticate(seed, inputs, seed_expiry, *, clock_ms, fetcher):
    """Return the hosted generation only after full delegated verification."""
    public = {"_headers": layout.host.HEADERS}
    for name in sorted(set(seed["snapshot_sha256"]) - {"_headers"}):
        data = fetcher(name, layout.ALL_LIMITS[name])
        if type(data) is not bytes or not 0 < len(data) <= layout.ALL_LIMITS[name]:
            raise ValueError("public Ads route unavailable")
        public[name] = data
    sequence = layout.generation(public)
    record = dict(seed, accepted_sequence=sequence, snapshot_sha256=layout.identity(public))
    if sequence < seed["accepted_sequence"]:
        raise ValueError("hosted generation below reviewed seed")
    if sequence == seed["accepted_sequence"] and record != seed:
        raise ValueError("hosted seed differs from independent record")
    if any(record["snapshot_sha256"][n] != seed["snapshot_sha256"][n]
           for n in set(seed["snapshot_sha256"]) - {layout.MANIFEST, layout.NOTICE}):
        raise ValueError("hosted corpus differs from reviewed seed")
    # Re-reads every route, then checks mandate, scope and delegated signature.
    _, report = worker.inspect(record, inputs, clock_ms=clock_ms, fetcher=fetcher)
    _, scope = scoped.verify_public_scope(inputs["scope_signature"], inputs["scope_sha256"],
        **dict({k: inputs[k] for k in worker.SCOPE_FIELDS}, now_ms=clock_ms()))
    if report["expires_ms"] != expected_expiry(sequence, seed["accepted_sequence"],
                                               seed_expiry, scope["expires_ms"]):
        raise ValueError("unexpected generation expiry")
    return record, report, scope


def renewal_status(preflight, remaining):
    if preflight == "MANDATE_EXHAUSTED":
        return "MANDATE_EXHAUSTED"
    if remaining > WINDOW:
        return "NOT_DUE"
    # Also exposes a rollback: an older generation reappears with little life left.
    return "RENEWAL_DUE" if remaining > WINDOW - OVERDUE_MS else "RENEWAL_OVERDUE"


def monitor(seed, inputs, *, clock_ms, seed_expiry, allow_network=False, fetcher=None):
    """Always return an explicit report, including for a refusal."""
    if fetcher is None:
        if allow_network is not True:
            raise ValueError("explicit network consent required")
        fetcher = host_readback.fetch
    now = clock_ms()
    if not trust.number(now):
        raise ValueError("trusted clock required")
    result = {"schema": "pepouz.filterlab.ads-delegated-monitor.v1", "checked_ms": now,
              "seed_sequence": seed["accepted_sequence"], "scope_sha256": seed["scope_sha256"],
              "hosting_status": "UNVERIFIED", "renewal_status": "UNKNOWN",
              "mandate_status": "UNKNOWN", "failure_category": None,
              "signing_performed": False, "publication_authorized": False,
              "operational_approval": False}
    try:
        record, report, scope = authenticate(seed, inputs, seed_expiry,
                                             clock_ms=clock_ms, fetcher=fetcher)
    except (OSError, http.client.HTTPException):
        return dict(result, failure_category="HOST_UNREACHABLE")
    except (ValueError, TypeError, KeyError, subprocess.SubprocessError):
        return dict(result, failure_category="HOST_QUALIFICATION_REFUSED")
    now = max(now, clock_ms())
    remaining = report["expires_ms"] - now
    if remaining <= 0:
        return dict(result, failure_category="HOST_QUALIFICATION_REFUSED")
    left = scope["expires_ms"] - now
    final = report["status"] == "MANDATE_EXHAUSTED"
    return dict(result, checked_ms=now, hosting_status="VERIFIED", signature_verified=True,
                sequence=report["accepted_sequence"], expires_ms=report["expires_ms"],
                remaining_ms=remaining, observed_files_sha256=record["snapshot_sha256"],
                renewal_status=renewal_status(report["status"], remaining),
                mandate_status="RENEWAL_REQUIRED" if final or left <= MANDATE_NOTICE_MS else "VALID",
                mandate_expires_ms=scope["expires_ms"],
                mandate_generations_left=scope["maximum_sequence"] - report["accepted_sequence"])


def monitor_chain(chain, **options):
    """Report the newest mandate that authenticates the host, or the refusal."""
    for epoch in reversed(chain):
        result = monitor(epoch.seed, epoch.inputs, seed_expiry=epoch.expiry, **options)
        if result["hosting_status"] == "VERIFIED" or result["failure_category"] == "HOST_UNREACHABLE":
            break
    return dict(result, policy_epoch=epoch.seed["policy_epoch"], succession_pending=epoch is not chain[-1],
                body_sha256=epoch.seed["snapshot_sha256"][layout.BODY],
                attribution_sha256=epoch.seed["snapshot_sha256"][layout.ATTR])


def healthy(result):
    return result["hosting_status"] == "VERIFIED" and result["renewal_status"] != "RENEWAL_OVERDUE"
