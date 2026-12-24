#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
src=app/src/main/java/fr/pepouz/app
mapfile -t doubles < <(find tests/host-crash -type f -name '*.java' | sort)
javac --release 17 -encoding UTF-8 -d "$out" "${doubles[@]}" tests/retired-crash/{AndroidCrashHistory,CrashReports,CrashExitWindow,CrashRecovery,CrashRecoveryOwner,CrashMaintenance}.java "$src/RefreshPlan.java" tests/AndroidCrashHistoryTest.java tests/CrashMaintenanceTest.java
java -cp "$out" fr.pepouz.app.AndroidCrashHistoryTest
java -cp "$out" fr.pepouz.app.CrashMaintenanceTest
