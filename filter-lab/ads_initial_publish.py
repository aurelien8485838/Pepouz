"""Reviewed first delegated Ads activation, with no signing or implicit publication."""
import json
from pathlib import Path

import ads_initial_transition as transition
import ads_pages_layout as layout
import ads_pages_worker as worker
from ads_pages_publish import transport
import trust_policy as trust


def load_handoff(directory, pin, record, inputs, previous, direct_public, direct_pin, *, now_ms):
    """Reconstruct the exact offline handoff, including the Android profile."""
    directory = Path(directory)
    expected = {"android", "hosting", "handoff.json", "next-worker-record.json",
                "request.json", "seed-message.txt"}
    if directory.is_symlink() or not directory.is_dir() or {p.name for p in directory.iterdir()} != expected:
        raise ValueError("exact transition handoff required")
    raw = worker.bounded(directory / "handoff.json", worker.RECEIPT_LIMIT)
    report = json.loads(raw)
    if raw != trust.canonical(report) or trust.digest(raw) != pin:
        raise ValueError("independent handoff pin required")
    hosting = directory / "hosting"
    if hosting.is_symlink() or not hosting.is_dir() or {p.name for p in hosting.iterdir()} != set(layout.LIMITS):
        raise ValueError("exact public inventory required")
    files = {n: worker.bounded(hosting / n, limit) for n, limit in layout.LIMITS.items()}
    msg, review, _, _ = transition.prepare(record, inputs, previous, direct_public, direct_pin,
                                           report["expires_ms"], now_ms=now_ms)
    if (worker.bounded(directory / "request.json", worker.RECEIPT_LIMIT) != trust.canonical(review)
            or worker.bounded(directory / "seed-message.txt", 2048) != msg):
        raise ValueError("offline request differs")
    assets, public, successor, rebuilt = transition.assemble(
        record, inputs, previous, direct_public, direct_pin, report["expires_ms"],
        files[layout.MANIFEST], report["request_sha256"], now_ms=now_ms)
    android = directory / "android"
    if android.is_symlink() or not android.is_dir() or {p.name for p in android.iterdir()} != set(assets):
        raise ValueError("exact Android inventory required")
    if (rebuilt != report or public != files
            or worker.bounded(directory / "next-worker-record.json", worker.RECEIPT_LIMIT) != trust.canonical(successor)
            or any(worker.bounded(android / n, len(data)) != data for n, data in assets.items())):
        raise ValueError("transition inventory differs from signed reconstruction")
    return public, successor, report


def activate(directory, pin, record, inputs, previous, direct_public, direct_pin, attempt,
             token_supplier, *, clock_ms, allow_network=False, fetcher=None, consent=False,
             migration_reviewed=False, call=transport.api, key=transport.asset_key,
             sleep=transport.time.sleep):
    """Read-only by default; exact target/predecessor, single durable POST attempt.

    The caller must serialize all Pages writers and separately approve migration
    of old direct-only Android clients. Never signs or acquires key material.
    """
    if consent is True and (migration_reviewed is not True or allow_network is not True):
        raise ValueError("explicit migration and network approval required")
    now = clock_ms()
    if not trust.number(now):
        raise ValueError("trusted clock required")
    # A late readback may authenticate the historical predecessor as it was
    # immediately before expiry, but the live target must verify at real time.
    # This never permits a new deployment against an expired predecessor.
    layout.generation(previous)
    previous_expiry = int(previous[layout.MANIFEST].split(b"\n")[3])
    files, successor, report = load_handoff(directory, pin, record, inputs, previous,
                                            direct_public, direct_pin,
                                            now_ms=min(now, previous_expiry - 1))
    actual = dict(allow_network=allow_network, fetcher=fetcher)
    def observe():
        # First authenticate the exact delegate target. Otherwise accept only the
        # exact direct predecessor that the root and independent record reviewed.
        try:
            worker.inspect(successor, inputs, clock_ms=clock_ms, **actual)
        except ValueError:
            live = layout.observe(record["snapshot_sha256"], **actual)
            if live != previous:
                raise ValueError("predecessor changed")
            transition.prepare(record, inputs, live, direct_public, direct_pin,
                               report["expires_ms"], now_ms=clock_ms())
            status = "READY_FOR_SEPARATE_REVIEW"
        else:
            status = "ALREADY_PRESENT"
        return files, {"status": status, "target_files_sha256": successor["snapshot_sha256"],
                       "observed_files_sha256": record["snapshot_sha256"], "signature_verified": True}

    def check_window():
        # Seed is an explicit trust migration, not an ordinary periodic renewal.
        # Both signed generations must still be valid at the instant of POST.
        transition.prepare(record, inputs, previous, direct_public, direct_pin,
                           report["expires_ms"], now_ms=clock_ms())

    result = transport._promotion(observe, transport.inventory_id(successor["snapshot_sha256"]),
        consent=consent, token_supplier=token_supplier, attempt=attempt, check_window=check_window,
        call=call, key=key, sleep=sleep)
    verified = result.get("public_readback_verified") is True
    if verified:
        worker.inspect(successor, inputs, clock_ms=clock_ms, **actual)
    return dict(result, handoff_sha256=pin, checkpoint_sha256=report["checkpoint_sha256"],
                sequence=report["sequence"], worker_initialization_eligible=verified,
                operational_approval=False)
