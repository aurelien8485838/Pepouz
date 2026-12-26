#!/usr/bin/env python3
"""The owner's single appointment with his keys: one signature of the root, one new key for threats. Offline."""
import getpass
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import create_key
import open_mandate

HERE = Path(__file__).resolve().parent
ROOT_SHA256 = "7bdf5b7809f5c3f5f1b1852f6efc7d4f5b42edd394ea9186219fd34a08667702"
DELEGATE_SHA256 = "a9cea9b2b1801ff78bd94a7a424c503a74f84b211d9db106865a7cc5d7743155"
# Far above every generation of the former route, so that a phone can cross over whatever it holds today.
EPOCH, FLOOR, LAST, DAYS = 1000, 1000, 6000, 1095


def three(read, prompt, use):
    """Three tries for a mistyped phrase; the reason never quotes it."""
    for left in (2, 1, 0):
        try: return use(read(prompt))
        except ValueError as e:
            if not left: raise
            print(f"   Non accepté ({e}). Encore {left} essai(s).")


def main(home=None, read=getpass.getpass, ask=input):
    home = Path(home or Path.home()); root = home / "Pepouz-Ads-Transition" / "private" / "root" / "ads-private.pem"
    folder, work = home / "Pepouz-Cle-Menaces", home / "Pepouz-Listes-Automatiques"
    delegate = (HERE / "pubs-public.der").read_bytes()
    if open_mandate.hashlib.sha256(delegate).hexdigest() != DELEGATE_SHA256: raise ValueError("kit abîmé")
    if not root.is_file(): raise ValueError("dossier Pepouz-Ads-Transition introuvable : utilisez le PC des signatures précédentes")
    work.mkdir(exist_ok=True); mandate = work / "pubs-mandat.txt"
    print("ÉTAPE 1 sur 2 : l'autorisation de trois ans pour la liste anti-pub.\n")
    if mandate.exists(): print("   Déjà signée.\n")
    else:
        if ask("   Tapez OUI pour autoriser la publication automatique, dans les limites vérifiées par chaque téléphone : ").strip().upper() != "OUI": raise ValueError("annulé")
        text = open_mandate.message(delegate, EPOCH, FLOOR, LAST, time.time_ns() // 1000000, DAYS)
        three(read, "   Phrase secrète de la RACINE : ", lambda s: open_mandate.sign(root, s, ROOT_SHA256, text, mandate)); print("   Signée.\n")
    print("ÉTAPE 2 sur 2 : la nouvelle clé des menaces.\n")
    if folder.exists():
        if not (folder / "Pepouz-menaces-public.der").is_file() or not (folder / "PRIVE-ne-pas-envoyer.pem").is_file(): raise ValueError(f"dossier {folder} incomplet : envoyez une photo à Claude")
        print("   Déjà créée.\n")
    else:
        print("   Choisissez une NOUVELLE phrase secrète, jamais utilisée ailleurs : 16 caractères au moins, sans accent.\n   Notez-la : elle servira dans GitHub.")
        def make(secret):
            if secret != read("   La même, une seconde fois : "): raise ValueError("les deux phrases sont différentes")
            return create_key.create(folder, secret)
        three(read, "   Nouvelle phrase secrète : ", make); print("   Créée.\n")
    out = work / "A-ENVOYER-A-CLAUDE.zip"; out.unlink(missing_ok=True)
    with zipfile.ZipFile(out, "x", zipfile.ZIP_DEFLATED) as z:
        z.write(mandate, "pubs-mandat.txt"); z.write(folder / "Pepouz-menaces-public.der", "Pepouz-menaces-public.der")
    print(f"TERMINÉ.\n\nÀ envoyer à Claude : {out}\nÀ copier dans GitHub : {folder / 'PRIVE-ne-pas-envoyer.pem'}"); return out


if __name__ == "__main__":
    try: main()
    except (ValueError, OSError, subprocess.SubprocessError) as e: sys.exit(f"\nArrêté : {e if type(e) is ValueError else type(e).__name__}. Rien n'a été publié.")
