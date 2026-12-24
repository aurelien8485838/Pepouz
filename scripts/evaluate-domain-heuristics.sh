#!/usr/bin/env bash
set -euo pipefail
# Host-only: labelled research corpus or descriptive source inventory; never private DNS/navigation history.
if [[ $# -ne 1 && ( $# -ne 2 || "$1" != --inventory ) && ( $# -ne 3 || ( "$1" != --holdout && "$1" != --grouped-holdout ) ) ]]; then echo 'Usage: evaluate-domain-heuristics.sh [--inventory] CORPUS | --holdout DEVELOPMENT EVALUATION | --grouped-holdout DEVELOPMENT EVALUATION' >&2; exit 2; fi
root=$(cd "$(dirname "$0")/.." && pwd)
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
javac --release 17 -encoding UTF-8 -d "$out" \
  "$root/app/src/main/java/fr/pepouz/app/DomainHeuristics.java" \
  "$root/tests/DomainHeuristicEvaluation.java"
java -cp "$out" fr.pepouz.app.DomainHeuristicEvaluation "$@"
