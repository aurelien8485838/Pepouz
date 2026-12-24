#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
src=app/src/main/java/fr/pepouz/app
python3 - "$work/list.txt" <<'PY'
import sys
with open(sys.argv[1],'w',encoding='ascii') as f:
    for i in range(198577): f.write(f'||tracker{i}.example.net^\n')
    for i in range(11): f.write(f'@@||safe.tracker{i}.example.net^\n')
PY
javac --release 17 -encoding UTF-8 -d "$work" "$src/RuleParser.java" "$src/FilterIndex.java" tests/ReferenceRuleParser.java tests/AuditParserBenchmark.java
wc -c "$work/list.txt"
for variant in old new new old; do
    /usr/bin/time -f 'max_rss_kib=%M elapsed_s=%e' java -Xms16m -Xmx128m -XX:+UseSerialGC -cp "$work" fr.pepouz.app.AuditParserBenchmark "$work/list.txt" "$variant"
done
