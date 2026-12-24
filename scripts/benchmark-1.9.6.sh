#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
base=$(cd "${1:?checkout 1.9.5 requis}" && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
src=app/src/main/java/fr/pepouz/app
mkdir "$work/old" "$work/new"
javac --release 17 -d "$work/old" "$base/$src/FilterIndex.java" "$base/$src/RuleParser.java" tests/Perf.java
javac --release 17 -d "$work/new" "$src/FilterIndex.java" "$src/RuleParser.java" tests/Perf.java
for variant in old new new old; do
 echo "variant=$variant"
 java -Xms64m -Xmx256m -XX:+UseSerialGC -cp "$work/$variant" fr.pepouz.app.Perf
done
