#!/usr/bin/env bash
# Host-only comparison; do not run concurrently with other benchmarks or tests.
set -euo pipefail
if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo 'Usage: bash scripts/benchmark-checksum-compare.sh BASE CANDIDATE [ROUNDS]' >&2; exit 2
fi
base=$(cd "$1" && pwd); candidate=$(cd "$2" && pwd); rounds=${3:-3}
[[ $rounds =~ ^[1-9][0-9]*$ && $rounds -le 20 ]] || { echo 'ROUNDS must be 1..20' >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
for variant in base candidate; do
  tree=$base; [[ $variant == base ]] || tree=$candidate
  mkdir "$out/$variant"
  src="$tree/app/src/main/java/fr/pepouz/app"
  javac --release 17 -encoding UTF-8 -d "$out/$variant" "$src"/{Dns,Packet}.java "$root/tests/PacketChecksumBenchmark.java"
  printf '%s source=%s\n' "$variant" "$tree" >&2
done
java -version >&2
for ((i=1;i<=rounds;i++)); do
  order=(base candidate); if ((i%2==0)); then order=(candidate base); fi
  for variant in "${order[@]}"; do
    java -Xms128m -Xmx128m -cp "$out/$variant" fr.pepouz.app.PacketChecksumBenchmark > "$out/result-$variant"
    while IFS= read -r line; do printf 'round=%s variant=%s %s\n' "$i" "$variant" "$line"; done < "$out/result-$variant"
  done
  for variant in base candidate; do
    # Require exactly the expected four records, with positive finite timing.
    python3 "$root/scripts/check-checksum-benchmark.py" "$out/result-$variant" > "$out/check-$variant"
  done
  cmp "$out/check-base" "$out/check-candidate" || { echo 'Checksum mismatch; comparison invalid' >&2; exit 1; }
  if ((i==1)); then cp "$out/check-base" "$out/reference"; fi
  cmp "$out/reference" "$out/check-base" || { echo 'Non-deterministic checksum; comparison invalid' >&2; exit 1; }
done
echo 'All checksum aggregates match; timings are host-only.' >&2
