#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
old=$(cd "${1:?Usage: benchmark-idle-backoff.sh /path/to/lot3}" && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
src=app/src/main/java
for variant in old new; do
  root=.; if [ "$variant" = old ]; then root="$old"; fi
  mkdir "$work/$variant"
  javac --release 17 -encoding UTF-8 -d "$work/$variant" -sourcepath "$root/$src" \
    "$root/$src/fr/pepouz/app/TcpVpnWorker.java" "$root/tests/MultiTcpTest.java" tests/IdleBackoffBenchmark.java
done
for variant in old new new old; do
  echo "variant=$variant"
  java -cp "$work/$variant" fr.pepouz.app.IdleBackoffBenchmark
done
