#!/usr/bin/env bash
# JDK 17. Pass an unmodified 1.5.2 checkout. No real network or Android power measurement.
set -euo pipefail
cd "$(dirname "$0")/.."
old=$(cd "${1:?Usage: benchmark-idle.sh /path/to/1.5.2}" && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
src=app/src/main/java
for variant in old new; do
  root=.; if [ "$variant" = old ]; then root="$old"; fi
  mkdir "$work/$variant"
  javac --release 17 -encoding UTF-8 -d "$work/$variant" -sourcepath "$root/$src" \
    "$root/$src/fr/pepouz/app/TcpVpnWorker.java" "$root/tests/MultiTcpTest.java" tests/IdlePollBenchmark.java
done
for i in 1 2 3; do
  for variant in old new; do
    echo "run=$i variant=$variant"
    java -cp "$work/$variant" fr.pepouz.app.IdlePollBenchmark
  done
done
