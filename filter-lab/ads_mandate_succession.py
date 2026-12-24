"""Successive root-signed Ads mandates: offline creation, public chain, activation.

The first seed is pinned by the operator. Every later epoch is trusted only
because the same offline root signed it on top of the previous one, so a new
mandate needs no new pin. A mandate may keep the corpus or replace it; both need
the root. Sequences start above everything the previous mandate could sign, so
an ordinary renewal may happen at any time before the switch.

A mandate may also replace the delegated key. The root then revokes the old key in
the same signed policy. An installed app only knows the key it was built with, so a
rotation reaches phones through an app update, never silently.
"""
import json
from pathlib import Path
import tempfile

import ads_delegate_scope as scoped
import ads_pages_checkpoint as checkpoint
import ads_pages_layout as layout
import ads_pages_publish as publisher
import ads_pages_worker as worker
import ads_remote_state as remote
import recovery
import renewal_authorization as renewal
import sequence_journal
import trust_policy as trust

DAYS = 80
GENERATIONS = 8
# One day below the client limit, for phones whose clock runs slightly late.
SEED_MS = renewal.MAX_DURATION["advertising"] - renewal.DAY


class Epoch:
    def __init__(self, seed, inputs, hosting):
        self.seed, self.inputs, self.hosting = seed, inputs, hosting
        self.pin = worker.record_identity(seed)
        self.expiry = int(hosting[layout.MANIFEST].split(b"\n")[3])


def _scope(inputs):
    """Timeless verification, so an expired mandate can still be succeeded."""
    issued = json.loads(inputs["authorization"])["issued_ms"]
    return scoped.verify_public_scope(inputs["scope_signature"], inputs["scope_sha256"],
        **dict({k: inputs[k] for k in worker.SCOPE_FIELDS}, now_ms=issued))


def _verify_epoch(epoch):
    """The committed seed image must be exactly what its own mandate authorizes."""
    if layout.identity(epoch.hosting) != epoch.seed["snapshot_sha256"]:
        raise ValueError("seed image differs from its record")
    issued = json.loads(epoch.inputs["authorization"])["issued_ms"]
    worker.inspect(epoch.seed, epoch.inputs, clock_ms=lambda: max(issued, epoch.expiry - SEED_MS),
                   fetcher=lambda n, _: epoch.hosting.get(n))


def _successor(old, new):
    policy, prior = (json.loads(e.inputs["policy_document"]) for e in (new, old))
    _, scope = _scope(old.inputs)
    # Chain, clock, floors, sources, cumulative revocations and revocation of a replaced key.
    trust.transition(prior, policy)
    replaced = {prior["families"]["advertising"]["modulus_id"]} - {policy["families"]["advertising"]["modulus_id"]}
    if (new.seed["root_sha256"] != old.seed["root_sha256"]
            or new.inputs["family_keys"]["security"] != old.inputs["family_keys"]["security"]
            or (new.inputs["family_keys"]["advertising"] != old.inputs["family_keys"]["advertising"]) != bool(replaced)
            or set(policy["revoked"]) != set(prior["revoked"]) | replaced
            or policy["families"]["advertising"]["floor"] != scope["maximum_sequence"]
            or new.seed["accepted_sequence"] != scope["maximum_sequence"] + 1):
        raise ValueError("mandate does not succeed the previous epoch")


def load_epoch(directory, pin=None):
    directory = Path(directory)
    if pin is None:
        pin = trust.digest(worker.bounded(directory / "seed-record.json", worker.RECEIPT_LIMIT))
    seed, inputs = worker.load_request(directory / "review", directory / "seed-record.json", pin)
    hosting = directory / "seed-hosting"
    if hosting.is_symlink() or not hosting.is_dir():
        raise ValueError("seed image required")
    names = layout.limits(p.name for p in hosting.iterdir())
    epoch = Epoch(seed, inputs, {n: worker.bounded(hosting / n, limit) for n, limit in names.items()})
    _verify_epoch(epoch)
    return epoch


def load_chain(directory, pin):
    """Pinned first epoch, then a gapless root-signed sequence of epochs/N."""
    directory = Path(directory)
    chain = [load_epoch(directory, pin)]
    later = directory / "epochs"
    names = {p.name for p in later.iterdir()} if later.is_dir() else set()
    for number in range(2, len(names) + 2):
        if str(number) not in names:
            raise ValueError("gap in mandate epochs")
        epoch = load_epoch(later / str(number))
        _successor(chain[-1], epoch)
        chain.append(epoch)
    return chain


def create(old, body, attribution, sign_root, sign_delegate, now_ms, *, days=DAYS,
           generations=GENERATIONS, rights_reviewed=False, new_key=None):
    """Offline only. Returns the public files of one complete epoch directory.

    new_key is the public PEM of a replacement delegated key; sign_delegate must then
    use its private half. The replaced key is revoked in the same root signature.
    """
    if rights_reviewed is not True:
        raise ValueError("explicit corpus and rights review required")
    _, previous = _scope(old.inputs)
    prior = json.loads(old.inputs["policy_document"])
    if (not trust.number(now_ms) or now_ms < prior["issued_ms"] or type(days) is not int or not 30 < days <= 90
            or type(generations) is not int or not 2 <= generations <= scoped.MAX_GENERATIONS):
        raise ValueError("finite mandate bounds")
    floor, expires = previous["maximum_sequence"], now_ms + days * renewal.DAY
    root, root_pin, keys = (old.inputs[k] for k in ("root_key", "root_pin", "family_keys"))
    families = {f: dict(e) for f, e in prior["families"].items()}
    families["advertising"]["floor"] = floor
    revoked = prior["revoked"]
    if new_key is not None:
        pin = trust.digest(new_key)
        modulus = trust.identity(new_key, pin)[0]
        if modulus == families["advertising"]["modulus_id"]:
            raise ValueError("replacement key must be new")
        revoked = sorted({*revoked, families["advertising"]["modulus_id"]})
        families["advertising"].update(key_sha256=pin, modulus_id=modulus)
        keys = dict(keys, advertising=new_key)
    policy = trust.canonical(dict(prior, epoch=prior["epoch"] + 1, issued_ms=now_ms, expires_ms=expires,
                                  previous_sha256=old.seed["policy_sha256"], families=families, revoked=revoked))
    point = (prior["epoch"] + 1, trust.digest(policy))
    authorization = trust.canonical({"schema": "pepouz.filterlab.unchanged-renewal.authorization.v1",
        "family": "advertising", "policy_sha256": point[1], "source": "adaway",
        "key_sha256": families["advertising"]["key_sha256"], "body_sha256": trust.digest(body),
        "attribution_sha256": trust.digest(attribution), "psl_sha256": old.seed["psl_sha256"],
        "issued_ms": now_ms, "expires_ms": expires, "minimum_sequence": floor + 1,
        "maximum_sequence": floor + generations, "rights_reviewed": True})
    inputs = dict(policy_document=policy, policy_signature=sign_root(policy), root_key=root, root_pin=root_pin,
                  checkpoint=point, family_keys=keys, authorization=authorization,
                  authorization_signature=sign_root(authorization), authorization_pin=trust.digest(authorization))
    scope, _, _ = scoped.prepare(**inputs, now_ms=now_ms)
    inputs.update(scope_signature=sign_root(scope), scope_sha256=trust.digest(scope),
                  psl=old.inputs["psl"], psl_hash=old.seed["psl_sha256"])
    sequence, expiry = floor + 1, min(now_ms + SEED_MS, expires)
    message = (f"pepouze.advertising-feed.v1\nadaway\n{sequence}\n{expiry}\n{len(body)}\n"
               f"{trust.digest(body)}\n").encode("ascii")
    hosting = {"_headers": layout.host.HEADERS, layout.BODY: body, layout.ATTR: attribution,
               layout.MANIFEST: message + sign_delegate(message).hex().encode("ascii") + b"\n",
               layout.NOTICE: layout.exporter.transformation_notice("adaway", sequence, trust.digest(body)),
               layout.MANDATE: scoped.mandate_wire(scope, inputs["scope_signature"])}
    seed = dict(old.seed, policy_epoch=point[0], policy_sha256=point[1], scope_sha256=inputs["scope_sha256"],
                authorization_sha256=inputs["authorization_pin"], accepted_sequence=sequence,
                snapshot_sha256=layout.identity(hosting))
    new = Epoch(seed, inputs, hosting)
    _verify_epoch(new)
    _successor(old, new)
    files = {"root-public.pem": root, "policy.json": policy, "policy.sig": inputs["policy_signature"],
             "advertising-public.pem": keys["advertising"], "security-public.pem": keys["security"],
             "authorization.json": authorization, "authorization.sig": inputs["authorization_signature"],
             "scope-v2.sig": inputs["scope_signature"],
             "public_suffix_list.dat": worker.bounded(old.inputs["psl"], worker.PUBLIC_INPUTS["public_suffix_list.dat"])}
    return {"seed-record.json": trust.canonical(seed), **{"review/" + n: b for n, b in files.items()},
            **{"seed-hosting/" + n: b for n, b in hosting.items()}}


def rotations(chain):
    """Numbers of the epochs that introduced a new delegated key, oldest first."""
    keys = [e.inputs["family_keys"]["advertising"] for e in chain]
    return [n + 1 for n in range(1, len(keys)) if keys[n] != keys[n - 1]]


def android_handoff(epoch, direct_public):
    """Public files one application build embeds for this epoch, with their report.

    Same contract as the first transition: the build verifies it again from an
    independently supplied digest. No approval, signature or publication.
    """
    import ads_initial_transition as initial
    assets, _ = _scope(epoch.inputs)
    hosting = {n: b for n, b in epoch.hosting.items() if n != layout.MANDATE}
    direct = initial.public_der(direct_public)
    if direct in (assets["signed-root-public.der"], assets["signed-advertising-public.der"]):
        raise ValueError("independent key roles required")
    assets = dict(assets, **{"signed-advertising-previous-direct.der": direct,
        layout.MANIFEST: hosting[layout.MANIFEST], layout.BODY: hosting[layout.BODY],
        "ADS-ATTRIBUTION.txt": hosting[layout.ATTR] + b"\n" + hosting[layout.NOTICE]})
    message = b"\n".join(hosting[layout.MANIFEST].split(b"\n")[:6]) + b"\n"
    report = {"schema": "pepouz.initial-ads-transition-handoff.v1", "request_sha256": trust.digest(message),
              "root_der_sha256": trust.digest(assets["signed-root-public.der"]),
              "scope_sha256": epoch.seed["scope_sha256"],
              "delegate_der_sha256": trust.digest(assets["signed-advertising-public.der"]),
              "previous_direct_der_sha256": trust.digest(direct),
              "assets_sha256": {n: trust.digest(b) for n, b in assets.items()},
              "hosting_sha256": layout.identity(hosting), "checkpoint_sha256": epoch.pin,
              "sequence": epoch.seed["accepted_sequence"], "expires_ms": epoch.expiry,
              "local_seed_verified": True, "host_readback_verified": False,
              "publication_authorized": False, "operational_approval": False}
    return assets, report


def active(chain, raw):
    """The state names its own epoch; an unknown one is never adopted."""
    pin = json.loads(raw).get("seed_sha256")
    for epoch in chain:
        if epoch.pin == pin:
            return epoch
    raise ValueError("remote state belongs to no known mandate")


def _connections():
    from contextlib import closing
    import sqlite3
    return [closing(sqlite3.connect(":memory:", isolation_level=None)) for _ in range(2)]


def _fresh_state(epoch, directory):
    first, second = _connections()
    with first as db, second as journal:
        checkpoint.initialize(db, epoch.seed, epoch.pin)
        journal.execute("BEGIN IMMEDIATE"); sequence_journal.prepare(journal); journal.commit()
        return remote.snapshot(db, journal, Path(directory) / "none.zip", epoch.seed)


def succeed(store, chain, token_supplier, *, clock_ms, allow_network=False, fetcher=None, consent=False,
            transport_options=None):
    """Replace the hosted generation by the latest epoch's seed, then move the state.

    Never signs. Works even if the old mandate expired or a renewal is stuck: the
    host must show exactly the generation, or the staged one, that the state knows.
    """
    head, raw = store.load()
    old, new = active(chain, raw), chain[-1]
    network = dict(allow_network=allow_network, fetcher=fetcher)
    with tempfile.TemporaryDirectory() as work:
        first, second = _connections()
        with first as db, second as journal:
            remote.restore(raw, db, journal, Path(work) / "pages.zip", old.seed)
            record, _, pending, _, _ = checkpoint._read(db)
        known = [record["snapshot_sha256"]] + ([pending["target_files_sha256"]] if pending else [])

        def observe():
            try:
                worker.inspect(new.seed, new.inputs, clock_ms=clock_ms, **network)
                status, observed = "ALREADY_PRESENT", new.seed["snapshot_sha256"]
            except ValueError:
                for pins in known:
                    try:
                        layout.observe(pins, **network)
                    except ValueError:
                        continue
                    status, observed = "READY_FOR_SEPARATE_REVIEW", pins
                    break
                else:
                    raise ValueError("hosted generation unknown to private state")
            return new.hosting, {"status": status, "target_files_sha256": new.seed["snapshot_sha256"],
                                 "observed_files_sha256": observed, "signature_verified": True}

        def window():
            # Authenticates the seed image itself at the real time of publication.
            worker.inspect(new.seed, new.inputs, clock_ms=clock_ms, fetcher=lambda n, _: new.hosting.get(n))

        window()
        _, seen = observe()
        if consent is not True:
            return {"status": "SUCCESSION_QUALIFIED", "sequence": new.seed["accepted_sequence"],
                    "policy_epoch": new.seed["policy_epoch"], "state_commit": head, "deployment_performed": False}
        result = {"status": "ALREADY_PRESENT", "deployment_performed": False}
        if seen["status"] != "ALREADY_PRESENT":
            store.claim_succession(head, new.seed["accepted_sequence"])
            result = publisher.transport._promotion(observe,
                publisher.transport.inventory_id(new.seed["snapshot_sha256"]), consent=True,
                token_supplier=token_supplier, attempt=Path(work) / "attempt.json", check_window=window,
                **{"call": publisher.transport.api, "key": publisher.transport.asset_key,
                   "sleep": publisher.transport.time.sleep, **(transport_options or {})})
        head = store.save(head, _fresh_state(new, work))
    return dict(result, status="MANDATE_SUCCEEDED", sequence=new.seed["accepted_sequence"],
                policy_epoch=new.seed["policy_epoch"], state_commit=head)


def cycle(store, chain, key_supplier, token_supplier, **options):
    """One bounded run: succession first when a later mandate exists, else renewal."""
    _, raw = store.load()
    epoch = active(chain, raw)
    if epoch is not chain[-1]:
        return succeed(store, chain, token_supplier, **options)
    return remote.cycle(store, epoch.seed, epoch.inputs, key_supplier, token_supplier, **options)
