#!/usr/bin/env bash
# Compare complete source trees, including Dns.java, not just DnsCache.java.
set -euo pipefail
if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo 'Usage: bash scripts/benchmark-cache-compare.sh BASE CANDIDATE [ROUNDS]' >&2; exit 2
fi
base=$(cd "$1" && pwd); candidate=$(cd "$2" && pwd); rounds=${3:-3}
[[ $rounds =~ ^[1-9][0-9]*$ && $rounds -le 20 ]] || { echo 'ROUNDS must be 1..20' >&2; exit 2; }
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
for variant in base candidate; do
  root=$base; [[ $variant == base ]] || root=$candidate
  mkdir "$out/$variant"
  src="$root/app/src/main/java/fr/bloquepub/app"
  javac --release 17 -encoding UTF-8 -d "$out/$variant" "$src"/{DnsCache,Dns,Net,Resolver,NetworkDiagnostics,AdvertisingCounter,DayCounts,FilterIndex,PacketReason,Packet}.java "$root"/tests/{NetworkTest,CacheMixedTest,CacheMixedBenchmark}.java
  printf '%s source=%s\n' "$variant" "$root"
done
java -version 2>&1
for ((i=1;i<=rounds;i++)); do
  order=(base candidate); if ((i%2==0)); then order=(candidate base); fi
  for workers in 1 4; do
    for counters in false true; do
      for variant in "${order[@]}"; do
        printf 'round=%s variant=%s ' "$i" "$variant"
        java -Xms128m -Xmx128m -cp "$out/$variant" fr.bloquepub.app.CacheMixedBenchmark "$workers" "$counters"
      done
    done
  done
done
