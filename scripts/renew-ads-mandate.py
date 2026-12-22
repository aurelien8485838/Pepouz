#!/usr/bin/env python3
"""Renouveler le mandat Ads : candidate (liste), sign (PC hors ligne), install (dépôt).

Seul le mode sign utilise des clés privées, jamais copiées ni exportées. Le ZIP
produit est entièrement public. Aucun mode ne publie quoi que ce soit.
"""
import argparse
import getpass
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "filter-lab"))
import ads_delegated_monitor as monitor
import ads_mandate_succession as succession
import ads_pages_layout as layout
import ads_pages_worker as worker
import recovery
import trust_policy as trust

WORKSPACE = Path.home() / "Pepouz-Ads-Transition"
LIMITS = {"seed-record.json": worker.RECEIPT_LIMIT,
          **{"review/" + n: k for n, k in worker.PUBLIC_INPUTS.items()},
          **{"seed-hosting/" + n: k for n, k in layout.ALL_LIMITS.items()}}


def acquisition():
    spec = importlib.util.spec_from_file_location("acquire", ROOT / "scripts/acquire-j3-adaway.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def signer(path, public, label, read=getpass.getpass):
    """Encrypted local key, checked against its reviewed public half before use."""
    path = Path(path)
    if (path.is_symlink() or ROOT in path.resolve().parents
            or not worker.bounded(path, 16384).startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
            or (os.name != "nt" and path.stat().st_mode & 0o077)):
        raise ValueError("clé chiffrée locale requise : " + label)
    phrase = read("Phrase secrète " + label + " : ")
    if not phrase or any(c in phrase for c in "\r\n\x00"):
        raise ValueError("phrase secrète invalide")
    derived = subprocess.run(["openssl", "pkey", "-in", str(path.resolve()), "-passin", "stdin", "-pubout",
                              "-outform", "DER"], input=(phrase + "\n").encode("utf-8"), stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, check=True, timeout=30).stdout
    if trust.digest(derived) != trust.identity(public, trust.digest(public))[1]:
        raise ValueError("clé différente de la clé approuvée : " + label)
    return lambda message: recovery.crypto.signer.sign_bytes(path.resolve(), message, passphrase_reader=lambda _: phrase)


def rules(body):
    return set(body.split(b"\n")[1:-1])


def corpus(chain, candidate):
    current = chain[-1].hosting
    if candidate is None:
        return current[layout.BODY], current[layout.ATTR]
    tool = acquisition()
    tool.verify_acquired(candidate, chain[-1].inputs["psl"], chain[-1].seed["psl_sha256"])
    return worker.bounded(Path(candidate) / "candidate.txt", 4194304), worker.bounded(Path(candidate) / "ATTRIBUTION.txt", 65536)


def difference(chain, body):
    old, new = rules(chain[-1].hosting[layout.BODY]), rules(body)
    return {"domains": len(new), "added": len(new - old), "removed": len(old - new)}


def pack(files, output):
    with Path(output).open("xb") as f, zipfile.ZipFile(f, "w", zipfile.ZIP_DEFLATED) as z:
        for name in sorted(files):
            z.writestr(name, files[name])


def install(archive, production):
    """Verify the public ZIP against the committed chain, then add its epoch."""
    production = Path(production)
    chain = succession.load_chain(production, monitor.SEED_SHA256 if production == monitor.PRODUCTION else None)
    with zipfile.ZipFile(archive) as z:
        entries = z.infolist()
        if len(entries) != len(LIMITS) or {e.filename for e in entries} != set(LIMITS) or any(
                e.flag_bits & 1 or not 0 < e.file_size <= LIMITS[e.filename] for e in entries):
            raise ValueError("contenu du ZIP inattendu")
        files = {n: z.read(n) for n in LIMITS}
    if any(b"PRIVATE KEY" in data for data in files.values()):
        raise ValueError("clé privée détectée")
    target = production / "epochs" / str(len(chain) + 1)
    with tempfile.TemporaryDirectory(dir=production.parent) as work:
        stage = Path(work) / "epoch"
        for name, data in files.items():
            path = stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        succession._successor(chain[-1], succession.load_epoch(stage))
        target.parent.mkdir(exist_ok=True)
        stage.rename(target)
    return target


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("candidate", "sign", "install"))
    p.add_argument("--candidate", type=Path, help="dossier de liste ; absent : liste actuelle conservée")
    p.add_argument("--workspace", type=Path, default=WORKSPACE)
    p.add_argument("--archive", type=Path)
    a = p.parse_args()
    try:
        chain = monitor.load_production()
        if a.mode == "install":
            if a.archive is None:
                raise ValueError("--archive requis")
            print("Mandat vérifié et ajouté :", install(a.archive, monitor.PRODUCTION))
            return 0
        if a.mode == "candidate":
            if a.candidate is None:
                raise ValueError("--candidate requis (nouveau dossier)")
            acquisition().acquire(chain[-1].inputs["psl"], chain[-1].seed["psl_sha256"], a.candidate)
            print(json.dumps(difference(chain, worker.bounded(a.candidate / "candidate.txt", 4194304))))
            return 0
        if not sys.stdin.isatty():
            raise ValueError("terminal interactif requis")
        body, notice = corpus(chain, a.candidate)
        change = difference(chain, body)
        number = len(chain) + 1
        print(f"Mandat n° {number} : {change['domains']} domaines, {change['added']} ajoutés, {change['removed']} retirés.")
        print("Validité 80 jours, 8 générations. PC déconnecté d'Internet recommandé.")
        if input("Vous approuvez cette liste et ses droits de diffusion (OUI) : ").strip() != "OUI":
            raise ValueError("signature annulée")
        keys = chain[-1].inputs
        root = signer(a.workspace / "private/root/ads-private.pem", keys["root_key"], "RACINE")
        delegate = signer(a.workspace / "private/delegate/ads-private.pem", keys["family_keys"]["advertising"], "ADS DÉLÉGUÉE")
        files = succession.create(chain[-1], body, notice, root, delegate, time.time_ns() // 1000000, rights_reviewed=True)
        output = a.workspace / f"Mandat-Ads-{number}-public-{time.strftime('%Y%m%d-%H%M%S')}.zip"
        pack(files, output)
        print("ZIP PUBLIC à transmettre :", output)
        print("SHA256 :", trust.digest(output.read_bytes()))
        print("À mettre en ligne dans les 21 jours. Ne transmettez jamais le dossier private.")
        return 0
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError, zipfile.BadZipFile) as refused:
        print("Refusé, rien n'est modifié ni publié :", refused if type(refused) is ValueError else type(refused).__name__)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
