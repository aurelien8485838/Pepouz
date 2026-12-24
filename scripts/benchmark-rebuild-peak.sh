#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
base=$(cd "${1:?checkout baseline required}" && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
src=app/src/main/java/fr/pepouz/app
if [[ $# -ge 2 ]]; then input=$(realpath "$2"); else
 input="$work/mixed.txt"
 python3 - "$input" <<'PY'
import sys
with open(sys.argv[1], 'w') as f:
 for i in range(198577):
  d=f'tracker{i}.example.net'
  f.write([d, '||'+d+'^', '0.0.0.0 '+d, '127.0.0.1 '+d+' # comment'][i%4]+'\n')
 for i in range(11): f.write(f'@@||safe.tracker{i}.example.net^\n')
PY
fi
sha256sum "$input" app/src/main/assets/domains.txt
for variant in old new; do
 root=.; [[ $variant != old ]] || root=$base
 mkdir "$work/$variant"
 javac --release 17 -d "$work/$variant" "$root/$src/RuleParser.java" "$root/$src/FilterIndex.java" tests/RebuildPeakBenchmark.java
done
for variant in old new new old; do
 echo "variant=$variant"
 /usr/bin/time -f 'max_rss_kib=%M' java -Xms16m -Xmx128m -XX:+UseSerialGC -cp "$work/$variant" fr.pepouz.app.RebuildPeakBenchmark "$input" app/src/main/assets/domains.txt
done
