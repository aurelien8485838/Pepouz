#!/usr/bin/env python3
"""CI-only signed Ads fixture, independently generated per build; no private key in APK."""
import argparse
import hashlib
import pathlib
import subprocess
import tempfile
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--phone-preview", action="store_true")
parser.add_argument("--synthetic-scale", type=int, default=0, help="Local synthetic preview rules; never imports a third-party corpus")
args = parser.parse_args()
if args.synthetic_scale and (not args.phone_preview or not 4 <= args.synthetic_scale <= 100000):
    parser.error("--synthetic-scale requires --phone-preview and 4..100000 rules")
out = pathlib.Path("app/src/debug/assets")
out.mkdir(parents=True, exist_ok=True)
# Two independently chosen controls; not a redistribution of the AdAway list.
body = b"pepouz:ads:scope:v1\ne:googleads.g.doubleclick.net\ne:pepouz-recipe-ads.invalid\n"
# Independent small demonstration set, not the unapproved third-party corpus.
marker = out / "recipe-ads-phone-preview.txt"
marker.unlink(missing_ok=True)
source = "j2-recipe-ads"
if args.phone_preview:
    source = "j3-phone-preview"
    body = b"pepouz:ads:scope:v1\ne:ad.doubleclick.net\ne:googleads.g.doubleclick.net\ne:pagead2.googlesyndication.com\ne:securepubads.g.doubleclick.net\n"
if args.synthetic_scale:
    # Reserved .invalid namespace: exercise full-size signed bootstrap without redistribution.
    body += b"".join(f"e:scale-{i:06d}.invalid\n".encode("ascii") for i in range(args.synthetic_scale - 4))
with tempfile.TemporaryDirectory() as tmp:
    key = pathlib.Path(tmp) / "key.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(key)], check=True, capture_output=True)
    public = subprocess.check_output(["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"])
    expires = int(time.time() * 1000) + (14 if args.phone_preview else 2) * 86400000
    message = f"pepouze.advertising-feed.v1\n{source}\n1\n{expires}\n{len(body)}\n{hashlib.sha256(body).hexdigest()}\n".encode("ascii")
    signature = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", str(key)], input=message)
    (out / "signed-advertising-public.der").write_bytes(public)
    (out / "signed-advertising-domains.txt").write_bytes(body)
    (out / "signed-advertising-manifest.txt").write_bytes(message + signature.hex().encode("ascii") + b"\n")
    (out / "recipe-ads-pin.txt").write_text(hashlib.sha256(public).hexdigest(), encoding="ascii")
    if args.phone_preview:
        # Preview must not depend on the technical recipe having run first.
        (out / "recipe-ads-revision.txt").unlink(missing_ok=True)
        # Keep the separate technical manifest outside APK assets for CI artifact upload.
        marker.write_text("j3-phone-preview", encoding="ascii")
        (out / "recipe-ads-next-body.txt").unlink(missing_ok=True)
        (out / "recipe-ads-next-manifest.txt").unlink(missing_ok=True)
        print(f"Phone preview: {args.synthetic_scale or 4} exact demonstration rules, no automatic renewal")
        raise SystemExit(0)
    # Keep both original rules and add a resolvable neutral domain solely for recipe proof.
    next_body = pathlib.Path("tests/fixtures/j3-ads-renewal.txt").read_bytes()
    if next_body != body + b"e:example.net\n":
        raise ValueError("Unexpected synthetic remote body")
    revision = subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip()
    if len(revision)!=40 or any(c not in "0123456789abcdef" for c in revision):
        raise ValueError("Invalid checkout revision")
    (out / "recipe-ads-revision.txt").write_text(revision,encoding="ascii")
    next_message = f"pepouze.advertising-feed.v1\nj2-recipe-ads\n2\n{expires}\n{len(next_body)}\n{hashlib.sha256(next_body).hexdigest()}\n".encode("ascii")
    next_signature = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", str(key)], input=next_message)
    (out / "recipe-ads-next-body.txt").write_bytes(next_body)
    # The next manifest is distributed to the CI server, never packaged in the APK.
    (out / "recipe-ads-next-manifest.txt").unlink(missing_ok=True)
    pathlib.Path("recipe-ads-next-manifest.txt").write_bytes(next_message + next_signature.hex().encode("ascii") + b"\n")
print("J2 debug-only signed advertising fixture generated")
