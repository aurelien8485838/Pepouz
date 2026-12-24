#!/usr/bin/env bash
set -euo pipefail
if [[ $# -lt 1 || $# -gt 2 || "$1" != --consent-public-tests || ( $# -eq 2 && "$2" != --edns ) ]]; then echo 'Usage: probe-dns-providers.sh --consent-public-tests [--edns]' >&2; exit 2; fi
root=$(cd "$(dirname "$0")/.." && pwd)
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
src="$root/app/src/main/java/fr/pepouz/app"
javac --release 17 -encoding UTF-8 -d "$out" "$src/Dns.java" "$src/Net.java" "$root/tests/DnsProviderQualification.java"
java -cp "$out" fr.pepouz.app.DnsProviderQualification "$@"
