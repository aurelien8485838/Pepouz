#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
src=app/src/main/java/fr/bloquepub/app
javac --release 17 -d "$out" "$src"/{ExperimentalFeedBootstrap,SignedFeedBootstrap,RefreshPlan,RuleRuntime,SecurityFeedCoordinator,DelegatedFeedTrust,SecurityFeedStore,ScopedAdvertisingFeed,SecurityRulePublication,SecurityFeedManifest,SecurityManifestWire,SecurityDomainFeed,SecurityFeedTransport,SecurityFeedRefresh,FilterIndex,RuleParser,DnsPolicy,Dns,DnsCache,Resolver,Net,H4Admission,Packet,NetworkDiagnostics,AdvertisingCounter,DayCounts,PacketReason}.java tests/ExperimentalFeedBootstrapTest.java tests/SignedFeedBootstrapTest.java tests/SecurityRenewalTest.java tests/SecurityFeedTransportTest.java
java -cp "$out" fr.bloquepub.app.ExperimentalFeedBootstrapTest app/src/main/assets
java -cp "$out" fr.bloquepub.app.SignedFeedBootstrapTest

java -cp "$out" fr.bloquepub.app.SecurityRenewalTest

javac --release 17 -d "$out" "$src/SecurityChoiceCommand.java" tests/SecurityChoiceCommandTest.java
java -cp "$out" fr.bloquepub.app.SecurityChoiceCommandTest

# Host tests must never enable the debug-only Android recipe.
mkdir -p "$out/generated/fr/bloquepub/app"
cat > "$out/generated/fr/bloquepub/app/BuildConfig.java" <<'JAVA'
package fr.bloquepub.app;
final class BuildConfig {
    static final boolean DEBUG = false;
    static final boolean VPN_RECIPE_ROUTE = false;
    static final boolean LEAN_QUALIFICATION = false;
}
JAVA
javac --release 17 -d "$out" "$out/generated/fr/bloquepub/app/BuildConfig.java"
# Compile Android-facing Rules against deliberately minimal host test doubles.
# This checks integration logic, not Android SharedPreferences or crash durability.
javac --release 17 -cp "$out" -d "$out" tests/host-android/android/content/*.java tests/host-android/android/content/res/*.java tests/host-android/android/util/*.java "$src"/{Rules,RuleStaging,ExceptionInput,AppExclusionFile,ProtectionPreferenceFile}.java tests/RulesPrestartTest.java tests/RulesSignedMaintenanceTest.java
java -cp "$out" fr.bloquepub.app.RulesSignedMaintenanceTest
java -cp "$out" fr.bloquepub.app.RulesPrestartTest app/src/main/assets cold-maintenance
java -cp "$out" fr.bloquepub.app.RulesPrestartTest app/src/main/assets signed-reload
for path in load refresh; do
    for security in false true; do
        for ads in false true; do
            java -cp "$out" fr.bloquepub.app.RulesPrestartTest app/src/main/assets "$path" "$security" "$ads"
        done
    done
done

for variant in valid invalid type; do
    java -cp "$out" fr.bloquepub.app.RulesPrestartTest app/src/main/assets persisted "$variant"
done

# The application counter adapter must store only one confirmed private aggregate.
javac --release 17 -cp "$out" -d "$out" "$src/LocalAdvertisingCounter.java" tests/LocalAdvertisingCounterTest.java
java -cp "$out" fr.bloquepub.app.LocalAdvertisingCounterTest

# Isolated Android API doubles: compile the actual boot receiver and preference adapter.
mkdir "$out/boot"
javac --release 17 -d "$out/boot" tests/host-boot/android/content/*.java tests/host-boot/android/net/*.java tests/host-boot/android/os/*.java \
    tests/host-android/android/content/SharedPreferences.java tests/host-boot/fr/bloquepub/app/*.java \
    "$src"/{AutoStart,BootReceiver,PauseText}.java tests/{BootReceiverTest,PauseTextTest}.java
java -cp "$out/boot" fr.bloquepub.app.BootReceiverTest
java -cp "$out/boot" fr.bloquepub.app.PauseTextTest

# Isolated Android/transport doubles: no actual installer or network use.
mkdir "$out/updates"
mapfile -t update_doubles < <(find tests/host-updates -type f -name '*.java' | sort)
javac --release 17 -d "$out/updates" "${update_doubles[@]}" "$src"/{UpdatePolicy,Updates,UpdateText,ApkProvider}.java tests/UpdateHandoffTest.java
java -cp "$out/updates" fr.bloquepub.app.UpdateHandoffTest

# Private crash-report storage candidate. No capture, endpoint or runtime registration.
javac --release 17 -cp "$out" -d "$out" tests/retired-crash/{CrashReports,LocalCrashReportStore}.java tests/LocalCrashReportStoreTest.java
java -cp "$out" fr.bloquepub.app.LocalCrashReportStoreTest

javac --release 17 -cp "$out" -d "$out" "tests/retired-crash/CrashExitWindow.java" tests/CrashExitWindowTest.java
java -cp "$out" fr.bloquepub.app.CrashExitWindowTest
