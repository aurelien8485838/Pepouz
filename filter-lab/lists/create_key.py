#!/usr/bin/env python3
"""Create the threat-list key on the owner's own computer. The private half never leaves it unencrypted."""
import getpass
import hashlib
import os
import subprocess
import sys
from pathlib import Path


def run(*args, secret, data=None):
    # The passphrase goes through the environment of this one process: never an argument, a file or a message.
    done = subprocess.run(["openssl", *map(str, args)], input=data, capture_output=True, timeout=120, env=dict(os.environ, PEPOUZ_P=secret))
    if done.returncode: raise ValueError("OpenSSL a refusé : " + args[0])
    return done.stdout


def create(folder, secret):
    folder = Path(folder)
    if len(secret) < 16 or any(c in secret for c in "\r\n\0") or not secret.isascii(): raise ValueError("16 caractères au moins, sans accent")
    folder.mkdir(mode=0o700)      # refuses an existing folder: a key is never replaced by accident
    private, public = folder / "PRIVE-ne-pas-envoyer.pem", folder / "Pepouz-menaces-public.der"
    run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", "-aes-256-cbc", "-pass", "env:PEPOUZ_P", "-out", private, secret=secret)
    if os.name != "nt": private.chmod(0o600)
    if not private.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"): raise ValueError("clé non chiffrée")
    run("pkey", "-in", private, "-passin", "env:PEPOUZ_P", "-pubout", "-outform", "DER", "-out", public, secret=secret)
    # The pair really works together, and the passphrase typed is the right one.
    signed, half = folder / "essai", folder / "moitie"
    try:
        signed.write_bytes(run("dgst", "-sha256", "-sign", private, "-passin", "env:PEPOUZ_P", secret=secret, data=b"pepouz"))
        half.write_bytes(run("pkey", "-pubin", "-inform", "DER", "-in", public, secret=""))
        run("dgst", "-sha256", "-verify", half, "-signature", signed, secret="", data=b"pepouz")
    finally: signed.unlink(missing_ok=True); half.unlink(missing_ok=True)
    if len(public.read_bytes()) != 422: raise ValueError("clé publique inattendue")
    return private, public, hashlib.sha256(public.read_bytes()).hexdigest()


def main():
    folder = Path.home() / "Pepouz-Cle-Menaces"
    if folder.exists(): sys.exit(f"Le dossier {folder} existe déjà. Rien n'a été changé.")
    print("Choisissez une NOUVELLE phrase secrète, jamais utilisée ailleurs : 16 caractères au moins, sans accent.\nRien ne s'affiche pendant la frappe, c'est normal.")
    secret = getpass.getpass("Phrase secrète : ")
    if secret != getpass.getpass("La même, une seconde fois : "): sys.exit("Les deux phrases sont différentes. Rien n'a été créé.")
    try: private, public, pin = create(folder, secret)
    except (ValueError, OSError, subprocess.SubprocessError) as e: sys.exit("Clé non créée : " + str(e))
    print(f"\nClé créée dans {folder}\nEmpreinte publique : {pin}\n\nÀ envoyer à Claude : SEULEMENT {public.name}")


if __name__ == "__main__": main()
