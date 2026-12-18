#!/usr/bin/env python3
"""Explicit debug-only official G1 -> G2 or G2 -> G3 Android recipe. No install or data reset."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import time
import secrets

PACKAGE = "fr.bloquepub.app.experimental"
FILES = {
    "signed-advertising-public.der": "416af051202d96d7da8be16de5dd25597696297ebfd20a0d0640aa5fedef7c10",
    "signed-advertising-manifest.txt": "1b6f38e196295dc7ba4f0150537165790e18103c4d0f2298cc9c8f0cc13ee234",
    "signed-advertising-domains.txt": "89884d23414c56418ebc2701b2503fa3875d808ccd68aa72831a456c57c7fb3c",
}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--from-generation", type=int, choices=(1, 2), default=1)
    p.add_argument("--seed", type=Path, required=True)
    p.add_argument("--report", type=Path, required=True)
    p.add_argument("--serial", required=True)
    p.add_argument("--consent-network", action="store_true", required=True)
    a = p.parse_args()
    if a.report.exists() or not a.report.parent.is_dir():
        p.error("new report path required")
    snapshots = {}
    pins = dict(FILES)
    if a.from_generation == 2:
        pins["signed-advertising-manifest.txt"] = "555608541e15e1a386f3edb828596c9d06fef73a9d4be0a4d6260b802486ab49"
    for name, pin in pins.items():
        path = a.seed / name
        with path.open("rb") as f:
            data = f.read(4194305)
        if not data or len(data) > 4194304 or hashlib.sha256(data).hexdigest() != pin:
            p.error("reviewed seed identity mismatch: " + name)
        snapshots[name] = data
    adb = ["adb", "-s", a.serial]
    def run(*args, **kw):
        return subprocess.run(adb+list(args), check=True, timeout=30, **kw)
    # No installation, uninstall, force-stop, clearing app data or VPN action.
    nonce = secrets.token_hex(16)
    directory = "files/official-g1-input"
    # Exclusive ownership: refuse rather than overwrite any existing campaign.
    run("shell", "run-as", PACKAGE, "mkdir", directory)
    try:
        for name, data in snapshots.items():
            run("shell", "-T", "run-as "+PACKAGE+" sh -c 'cat > files/official-g1-input/"+name+"'", input=data)
        run("shell", "-T", "run-as "+PACKAGE+" sh -c 'cat > "+directory+"/nonce'", input=nonce.encode("ascii"))
        run("shell", "am", "start", "-W", "-n", PACKAGE+"/fr.bloquepub.app.DohRecipeActivity",
            "--ez", "official_ads_renewal", "true", "--es", "official_recipe_nonce", nonce)
        deadline = time.monotonic()+120
        while time.monotonic()<deadline:
            result = subprocess.run(adb+["exec-out","run-as",PACKAGE,"cat","files/official-ads-renewal.txt"],
                                    capture_output=True, timeout=10)
            if result.returncode==0 and result.stdout.startswith(("nonce="+nonce+"\n").encode("ascii")):
                report=result.stdout
                with a.report.open("xb") as f:
                    f.write(report)
                if b"PEPOUZ_OFFICIAL_ADS_RENEWAL_PASS\n" not in report or b"RECIPE_ERROR" in report or (f"PASS official G{a.from_generation} -> G{a.from_generation+1} HTTPS maintenance; persisted floor {a.from_generation+1}; reopened runtime; rollback rejected\n".encode("ascii") not in report):
                    raise SystemExit("Official renewal failed; see report.")
                print("Official isolated renewal verified; no production admission.")
                return
            time.sleep(2)
        raise SystemExit("Official renewal report unavailable; no pass.")
    finally:
        run("shell","run-as",PACKAGE,"rm","-f",*[directory+"/"+name for name in (*FILES, "nonce")])
        run("shell","run-as",PACKAGE,"rmdir",directory)

if __name__=="__main__":
    main()
