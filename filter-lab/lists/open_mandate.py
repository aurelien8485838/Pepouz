#!/usr/bin/env python3
"""Offline, on the owner's computer: the root allows the advertising key to publish by itself, within the limits every phone checks.

This is the last advertising signature asked of the owner for three years. The root key itself never leaves that computer."""
import argparse
import getpass
import hashlib
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DAY = 86400000


def openssl(*args, secret=""):
    # Through the standard input, encoded like the tool that created these keys: accents included.
    done = subprocess.run(["openssl", *map(str, args)], input=(secret + "\n").encode("utf-8"), capture_output=True, timeout=60)
    if done.returncode: raise ValueError("OpenSSL a refusé : " + args[0])
    return done.stdout


def message(delegate_der, epoch, floor, last, now, days):
    if not (0 < days <= 1095 and epoch > 0 and 0 <= floor < last and last - floor <= 5000): raise ValueError("limites du mandat")
    return "\n".join(["pepouze.feed-delegation.v3", "pepouze.advertising-feed.v1", "adaway", str(epoch), str(floor), str(now), str(now + days * DAY),
                      hashlib.sha256(delegate_der).hexdigest(), "0" * 64, str(floor + 1), str(last), ""]).encode("ascii")


def sign(root_key, secret, expected_root, text, out):
    """Refuses any other key than the root known to the phones, and an existing result."""
    if hashlib.sha256(openssl("pkey", "-in", root_key, "-passin", "stdin", "-pubout", "-outform", "DER", secret=secret)).hexdigest() != expected_root: raise ValueError("ce n'est pas la clé racine")
    with tempfile.TemporaryDirectory() as tmp:
        wanted = Path(tmp) / "mandat"; wanted.write_bytes(text)
        signature = openssl("dgst", "-sha256", "-sign", root_key, "-passin", "stdin", wanted, secret=secret)
    if not 256 <= len(signature) <= 512: raise ValueError("signature inattendue")
    with open(out, "xb") as f: f.write(text + signature.hex().encode() + b"\n")


def main():
    p = argparse.ArgumentParser(); [p.add_argument("--" + n, type=Path, required=True) for n in ("root-key", "delegate-public", "out")]
    p.add_argument("--root-sha256", required=True); [p.add_argument("--" + n, type=int, required=True) for n in ("epoch", "floor", "last")]; p.add_argument("--days", type=int, default=1095); a = p.parse_args()
    text = message(a.delegate_public.read_bytes(), a.epoch, a.floor, a.last, time.time_ns() // 1000000, a.days)
    print(f"Mandat n° {a.epoch} : la clé publicitaire pourra publier seule, générations {a.floor + 1} à {a.last}, pendant {a.days} jours.\nChaque téléphone continue de refuser une liste dangereuse, même signée.")
    if input("Tapez OUI pour signer : ") != "OUI": sys.exit("Rien n'a été signé.")
    try: sign(a.root_key, getpass.getpass("Phrase secrète de la RACINE : "), a.root_sha256, text, a.out)
    except (ValueError, OSError, subprocess.SubprocessError) as e: sys.exit("Rien n'a été signé : " + str(e))
    print(f"À envoyer à Claude : {a.out}")


if __name__ == "__main__": main()
