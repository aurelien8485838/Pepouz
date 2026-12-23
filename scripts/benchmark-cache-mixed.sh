#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
src=app/src/main/java/fr/bloquepub/app
cache=${1:-$src/DnsCache.java}
javac --release 17 -d "$out" "$cache" "$src"/{Dns,Net,Resolver,NetworkDiagnostics,AdvertisingCounter,DayCounts,FilterIndex,PacketReason,Packet}.java tests/{NetworkTest,CacheMixedTest,CacheMixedBenchmark}.java
for workers in 1 4; do
  for telemetry in false true; do
    java -Xms128m -Xmx128m -cp "$out" fr.bloquepub.app.CacheMixedBenchmark "$workers" "$telemetry"
  done
done
