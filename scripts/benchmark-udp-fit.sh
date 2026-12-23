#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
src=app/src/main/java/fr/bloquepub/app
javac --release 17 -d "$out" "${1:-$src/Dns.java}" "$src"/{DnsCache,Net,Resolver,NetworkDiagnostics,AdvertisingCounter,DayCounts,FilterIndex,PacketReason,Packet}.java tests/{NetworkTest,UdpFitBenchmark}.java
java -Xms128m -Xmx128m -cp "$out" fr.bloquepub.app.UdpFitBenchmark
