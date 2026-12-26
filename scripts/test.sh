#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
src=app/src/main/java/fr/pepouz/app
javac --release 17 -encoding UTF-8 -d "$out" "$src/Dns.java" "$src/Packet.java" "$src/RuleParser.java" "$src/Net.java" "$src/DnsCache.java" "$src/Resolver.java" "$src/LocalNames.java" tests/CoreTest.java tests/NetworkTest.java tests/RecoveryTest.java tests/DnsProfileTest.java tests/ContinuityTest.java tests/HttpClientTest.java tests/LanesTest.java tests/WireTest.java tests/BoundaryTest.java "$src/H4Admission.java" tests/H4AdmissionTest.java tests/DnsProviderQualification.java tests/DnsProviderQualificationTest.java "$src/TcpDnsFraming.java" tests/TcpFramingTest.java "$src/TcpSessions.java" tests/TcpSessionsTest.java "$src/TcpTransportAdapter.java" tests/TcpTransportTest.java "$src/MultiTcp.java" "$src/MultiTcpTransport.java" "$src/TcpIpPacket.java" "$src/TcpVpnWorker.java" tests/MultiTcpTest.java "$src/NetworkDiagnostics.java" "$src/AdvertisingCounter.java" "$src/DayCounts.java" tests/AdvertisingCounterTest.java "$src/PacketReason.java" tests/DiagnosticsTest.java tests/PipelineTest.java "$src/FilterIndex.java" tests/FilterTest.java "$src/TcpHealth.java" tests/TcpHealthTest.java "$src/DnsPolicy.java" tests/DnsPolicyTest.java "$src/SelfTest.java" "$src/AuditExport.java" tests/AuditExportTest.java "$src/AuditComparison.java" "$src/AuditMetrics.java" "$src/AuditCampaignFile.java" tests/AuditCampaignFileTest.java "$src/AuditPortableComparison.java" tests/AuditPortableComparisonTest.java "$src/AuditComparisonText.java" tests/AuditComparisonTextTest.java tests/AuditMetricsTest.java tests/AuditComparisonTest.java "$src/AuditCampaign.java" tests/AuditCampaignTest.java "$src/UnifiedAudit.java" tests/UnifiedAuditTest.java "$src/MemoryAudit.java" tests/MemoryAuditTest.java "$src/StabilityAudit.java" tests/StabilityAuditTest.java "$src/SecurityAudit.java" tests/SecurityAuditTest.java "$src/NativeSelfTest.java" tests/SelfTestTest.java tests/CompactIndexTest.java "$src/RuleStaging.java" tests/RuleStagingTest.java "$src/UiRefresh.java" "$src/WorkerWake.java" "$src/ProbeGate.java" "$src/RefreshQueue.java" "$src/RefreshPlan.java" "$src/JobRuns.java" tests/JobRunsTest.java tests/RefreshPlanTest.java tests/ResourceLifecycleTest.java tests/IdleBackoffTest.java tests/CacheTelemetryTest.java tests/CacheHitAllocationTest.java tests/CacheMixedTest.java tests/Ipv6ExtensionTest.java "$src/EnduranceLog.java" tests/EnduranceTest.java tests/SecurityTest.java tests/UdpPacketValidationTest.java tests/PacketRobustnessTest.java tests/DeepSecurityTest.java "$src/UpdatePolicy.java" tests/UpdatePolicyTest.java "$src/HomeUiState.java" tests/HomeUiStateTest.java "$src/MainTab.java" tests/MainTabTest.java tests/BetaMeasurementTest.java tests/AuditDnsEnvelopeTest.java tests/AuditHttpBodyTest.java "$src/ReportIo.java" tests/AuditReportIoTest.java tests/AuditCancellationTest.java "$src/ExceptionInput.java" tests/AuditExceptionInputTest.java "$src/AppExclusionList.java" tests/AuditAppExclusionTest.java "$src/AppExclusionStore.java" tests/AppExclusionStoreTest.java "$src/AppExclusionFile.java" tests/AppExclusionFileTest.java tests/AuditParserBlockTest.java tests/ReferenceRuleParser.java "$src/TunnelRecovery.java" tests/TunnelRecoveryTest.java "$src/SecurityDomainFeed.java" "$src/ThreatLimits.java" tests/SecurityDomainFeedTest.java "$src/SecurityFeedRefresh.java" tests/SecurityFeedRefreshTest.java "$src/SecurityFeedManifest.java" tests/SecurityFeedManifestTest.java "$src/SecurityManifestWire.java" tests/SecurityManifestWireTest.java "$src/SecurityFeedTransport.java" tests/SecurityFeedTransportTest.java "$src/ScopedAdvertisingFeed.java" "$src/DelegatedFeedTrust.java" "$src/SecurityFeedStore.java" tests/SecurityFeedStoreTest.java "$src/SecurityFeedCoordinator.java" tests/SecurityFeedCoordinatorTest.java "$src/SecurityRulePublication.java" tests/SecurityRulePublicationTest.java tests/RuleCacheGenerationTest.java "$src/RuleRuntime.java" tests/RuleRuntimeTest.java "$src/DeviceSecurityCheck.java" tests/DeviceSecurityCheckTest.java "$src/AppPermissionCheck.java" tests/AppPermissionCheckTest.java "$src/CyberSelfTest.java" tests/CyberSelfTestTest.java
javac --release 17 -encoding UTF-8 -cp "$out" -d "$out" tests/ExactAdvertisingIndexTest.java
java -cp "$out" fr.pepouz.app.ExactAdvertisingIndexTest
javac --release 17 -encoding UTF-8 -cp "$out" -d "$out" "$src/ScopedAdvertisingFeed.java" tests/ScopedAdvertisingFeedTest.java
java -cp "$out" fr.pepouz.app.ScopedAdvertisingFeedTest
javac --release 17 -encoding UTF-8 -d "$out" "tests/retired-crash/CrashReports.java" "tests/retired-crash/CrashReportTransport.java" tests/CrashReportsTest.java tests/CrashReportTransportTest.java -cp "$out"
javac --release 17 -encoding UTF-8 -d "$out" "$src/HomeFit.java" tests/HomeFitTest.java
java -cp "$out" fr.pepouz.app.HomeFitTest
java -cp "$out" fr.pepouz.app.CrashReportsTest
java -cp "$out" fr.pepouz.app.CrashReportTransportTest
javac --release 17 -encoding UTF-8 -cp "$out" -d "$out" "tests/retired-crash/CrashExitWindow.java" "tests/retired-crash/CrashRecovery.java" "tests/retired-crash/CrashRecoveryFile.java" "tests/retired-crash/CrashRecoveryLockedStore.java" "tests/retired-crash/CrashRecoveryOwner.java" tests/CrashRecoveryOwnerTest.java tests/CrashRecoveryLockedStoreTest.java tests/CrashExitWindowTest.java tests/CrashRecoveryTest.java tests/CrashRecoveryFileTest.java
java -cp "$out" fr.pepouz.app.CrashExitWindowTest
java -cp "$out" fr.pepouz.app.CrashRecoveryTest
java -cp "$out" fr.pepouz.app.CrashRecoveryFileTest
java -cp "$out" fr.pepouz.app.CrashRecoveryLockedStoreTest
java -cp "$out" fr.pepouz.app.CrashRecoveryOwnerTest
javac --release 17 -encoding UTF-8 -d "$out" "$src/DomainHeuristics.java" tests/DomainHeuristicsTest.java tests/DomainHeuristicEvaluation.java tests/DomainHeuristicEvaluationTest.java
java -cp "$out" fr.pepouz.app.DomainHeuristicsTest
java -cp "$out" fr.pepouz.app.DomainHeuristicEvaluationTest
java -cp "$out" CoreTest

java -cp "$out" fr.pepouz.app.NetworkTest

java -cp "$out" fr.pepouz.app.RecoveryTest
java -cp "$out" fr.pepouz.app.DnsProfileTest
java -cp "$out" fr.pepouz.app.ContinuityTest
java -cp "$out" fr.pepouz.app.HttpClientTest
java -cp "$out" fr.pepouz.app.LanesTest
java -cp "$out" fr.pepouz.app.WireTest
java -cp "$out" fr.pepouz.app.BoundaryTest
java -cp "$out" fr.pepouz.app.H4AdmissionTest
java -cp "$out" fr.pepouz.app.DnsProviderQualificationTest

java -cp "$out" fr.pepouz.app.TcpFramingTest

java -cp "$out" fr.pepouz.app.TcpSessionsTest

java -cp "$out" fr.pepouz.app.TcpTransportTest

java -cp "$out" fr.pepouz.app.MultiTcpTest

java -cp "$out" fr.pepouz.app.DiagnosticsTest

java -cp "$out" fr.pepouz.app.PipelineTest

java -cp "$out" fr.pepouz.app.FilterTest

java -cp "$out" fr.pepouz.app.TcpHealthTest

java -cp "$out" fr.pepouz.app.DnsPolicyTest

java -cp "$out" fr.pepouz.app.SelfTestTest

java -cp "$out" fr.pepouz.app.CompactIndexTest

java -cp "$out" fr.pepouz.app.RuleStagingTest

java -cp "$out" fr.pepouz.app.ResourceLifecycleTest
java -cp "$out" fr.pepouz.app.RefreshPlanTest
java -cp "$out" fr.pepouz.app.JobRunsTest
java -cp "$out" fr.pepouz.app.IdleBackoffTest

java -cp "$out" fr.pepouz.app.CacheTelemetryTest
java -cp "$out" fr.pepouz.app.CacheHitAllocationTest
java -cp "$out" fr.pepouz.app.CacheMixedTest

java -cp "$out" fr.pepouz.app.Ipv6ExtensionTest

java -cp "$out" fr.pepouz.app.EnduranceTest

java -cp "$out" fr.pepouz.app.SecurityTest

java -cp "$out" fr.pepouz.app.UdpPacketValidationTest

java -cp "$out" fr.pepouz.app.PacketRobustnessTest

java -cp "$out" fr.pepouz.app.DeepSecurityTest

java -cp "$out" fr.pepouz.app.UpdatePolicyTest

java -cp "$out" fr.pepouz.app.HomeUiStateTest
javac --release 17 -encoding UTF-8 -cp "$out" -d "$out" "$src/CounterDisplay.java" tests/CounterDisplayTest.java
java -cp "$out" fr.pepouz.app.CounterDisplayTest
java -cp "$out" fr.pepouz.app.MainTabTest
javac --release 17 -encoding UTF-8 -cp "$out" -d "$out" "$src/DayCounts.java" "$src/UpdateText.java" tests/DayCountsTest.java tests/UpdateTextTest.java
java -cp "$out" fr.pepouz.app.DayCountsTest
java -cp "$out" fr.pepouz.app.UpdateTextTest
javac --release 17 -encoding UTF-8 -cp "$out" -d "$out" tests/AppExclusionNameTest.java
java -cp "$out" fr.pepouz.app.AppExclusionNameTest

java -cp "$out" fr.pepouz.app.BetaMeasurementTest

java -cp "$out" fr.pepouz.app.AuditDnsEnvelopeTest

java -cp "$out" fr.pepouz.app.AuditHttpBodyTest

java -cp "$out" fr.pepouz.app.AuditCancellationTest
java -cp "$out" fr.pepouz.app.AuditReportIoTest

java -cp "$out" fr.pepouz.app.AuditExceptionInputTest
java -cp "$out" fr.pepouz.app.AuditAppExclusionTest
java -cp "$out" fr.pepouz.app.AppExclusionStoreTest
java -cp "$out" fr.pepouz.app.AppExclusionFileTest
javac --release 17 -encoding UTF-8 -cp "$out" -d "$out" "$src/ProtectionPreferenceFile.java" tests/ProtectionPreferenceFileTest.java
java -cp "$out" fr.pepouz.app.ProtectionPreferenceFileTest

java -cp "$out" fr.pepouz.app.AuditParserBlockTest

java -cp "$out" fr.pepouz.app.TunnelRecoveryTest

java -cp "$out" fr.pepouz.app.MemoryAuditTest

java -cp "$out" fr.pepouz.app.StabilityAuditTest

java -cp "$out" fr.pepouz.app.SecurityAuditTest

java -cp "$out" fr.pepouz.app.AuditCampaignTest
java -cp "$out" fr.pepouz.app.UnifiedAuditTest

java -cp "$out" fr.pepouz.app.AuditExportTest

java -cp "$out" fr.pepouz.app.AuditComparisonTest

java -cp "$out" fr.pepouz.app.AuditMetricsTest
java -cp "$out" fr.pepouz.app.AuditCampaignFileTest
java -cp "$out" fr.pepouz.app.AuditPortableComparisonTest

java -cp "$out" fr.pepouz.app.AuditComparisonTextTest

java -cp "$out" fr.pepouz.app.SecurityDomainFeedTest

java -cp "$out" fr.pepouz.app.SecurityFeedRefreshTest

java -cp "$out" fr.pepouz.app.SecurityFeedManifestTest
javac --release 17 -encoding UTF-8 -cp "$out" -d "$out" tests/DelegatedFeedTrustTest.java
java -cp "$out" fr.pepouz.app.DelegatedFeedTrustTest
javac --release 17 -encoding UTF-8 -cp "$out" -d "$out" "$src/ExperimentalFeedBootstrap.java" "$src/SignedFeedBootstrap.java" tests/AdsDelegationV2Test.java
java -cp "$out" fr.pepouz.app.AdsDelegationV2Test
javac --release 17 -encoding UTF-8 -cp "$out" -d "$out" tests/AdsMandateRenewalTest.java
java -cp "$out" fr.pepouz.app.AdsMandateRenewalTest
javac --release 17 -encoding UTF-8 -cp "$out" -d "$out" tests/ThreatListTest.java
java -cp "$out" fr.pepouz.app.ThreatListTest
java -cp "$out" fr.pepouz.app.SecurityManifestWireTest

java -cp "$out" fr.pepouz.app.SecurityFeedTransportTest

java -cp "$out" fr.pepouz.app.SecurityFeedStoreTest

java -cp "$out" fr.pepouz.app.SecurityFeedCoordinatorTest

java -cp "$out" fr.pepouz.app.SecurityRulePublicationTest

java -cp "$out" fr.pepouz.app.RuleCacheGenerationTest
java -cp "$out" fr.pepouz.app.RuleRuntimeTest

java -cp "$out" fr.pepouz.app.DeviceSecurityCheckTest

java -cp "$out" fr.pepouz.app.AppPermissionCheckTest

java -cp "$out" fr.pepouz.app.CyberSelfTestTest

java -cp "$out" fr.pepouz.app.AdvertisingCounterTest

# Android crash history adapter, tested against isolated host doubles.
bash scripts/test-android-crash-history.sh
# Seeded fuzzing, short in every run; the long campaigns use the same program with more rounds.
javac --release 17 -encoding UTF-8 -cp "$out" -d "$out" -sourcepath "app/src/main/java:tests" -implicit:class tests/FuzzCampaign.java
java -cp "$out" fr.pepouz.app.FuzzCampaign 30000 1
