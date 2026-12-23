#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
src=app/src/main/java/fr/bloquepub/app
# Pass a pristine DnsCache.java from lot 2 to compare, otherwise measure current.
cache=${1:-$src/DnsCache.java}
javac --release 17 -d "$out" "$cache" "$src"/{Dns,Net,Resolver,NetworkDiagnostics,AdvertisingCounter,DayCounts,FilterIndex,PacketReason,Packet}.java tests/{NetworkTest,CacheHitBenchmark}.java
java -Xms128m -Xmx128m -cp "$out" fr.bloquepub.app.CacheHitBenchmark
