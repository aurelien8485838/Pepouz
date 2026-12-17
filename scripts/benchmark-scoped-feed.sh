#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
base=$(cd "${1:?checkout pre-optimisation requis}" && pwd)
root="$PWD"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
src=app/src/main/java/fr/bloquepub/app
for variant in old new; do
    checkout="$base"
    if [[ "$variant" = new ]]; then checkout="$root"; fi
    mkdir "$work/$variant"
    javac --release 17 -encoding UTF-8 -d "$work/$variant" \
        "$checkout/$src/"{RuleParser,FilterIndex,SecurityDomainFeed,ScopedAdvertisingFeed}.java \
        tests/ScopedFeedPerf.java
done
for rules in 6538 100000; do
    for variant in old new new old; do
        echo "variant=$variant"
        java -Xms128m -Xmx256m -cp "$work/$variant" fr.bloquepub.app.ScopedFeedPerf "$rules"
    done
done
