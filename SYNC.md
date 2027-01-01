# Sync policy

This repository **mirrors** source from the private RoamSwitch app repository. The app is the
source of truth. This copy exists so the MCP server and detection logic can be read and audited
independently; it is not developed here.

## Why a copy and not a package dependency

The alternative — extracting these files into a SwiftPM package that the app also consumes — would
couple the shipping app's build to this public repository (a force-push, bad tag, or GitHub outage
would break app builds) and would require turning app-internal code into a stable public API. A
mirror keeps the app independent and lets each publish be reviewed as a snapshot. The tradeoff is
drift, mitigated by the rules below.

## File map

All files live in `Sources/roamswitch-mcp/`.

| This repo | RoamSwitch app repo |
| --- | --- |
| `main.swift` | `RoamSwitchMCPServer/main.swift` |
| `AgentCheckCommand.swift` | `RoamSwitchMCPServer/AgentCheckCommand.swift` (the `agent-check` subcommand that `main.swift` calls first) |
| `AgentCheckUsage.swift` | `RoamSwitchMCPServer/AgentCheckUsage.swift` |
| `ProcessWait.swift` | `RoamSwitch/ProcessWait.swift` |
| `AppLanguage.swift` | `RoamSwitch/AppLanguage.swift` |
| `TrustedNetwork.swift` | `RoamSwitch/TrustedNetwork.swift` |
| `GatewayFingerprint.swift` | `RoamSwitch/GatewayFingerprint.swift` |
| `TailnetRouteOverlap.swift` | `RoamSwitch/TailnetRouteOverlap.swift` |
| `WiFiSecurityMonitor.swift` | `RoamSwitch/WiFiSecurityMonitor.swift` |
| `ARPSpoofMonitor.swift` | `RoamSwitch/ARPSpoofMonitor.swift` |
| `ListeningPortMonitor.swift` | `RoamSwitch/ListeningPortMonitor.swift` |
| `PortSecurityAuditor.swift` | `RoamSwitch/PortSecurityAuditor.swift` |
| `ServiceSignatures.swift` | `RoamSwitch/ServiceSignatures.swift` |
| `ActiveVulnScan.swift` | `RoamSwitch/ActiveVulnScan.swift` |
| `NmapNSE.swift` | `RoamSwitch/NmapNSE.swift` |
| `ActiveVulnCveMapData.swift` | `RoamSwitch/ActiveVulnCveMapData.swift` |
| `SecurityHealthChecker.swift` | `RoamSwitch/SecurityHealthChecker.swift` |
| `LinkSafetyAuditor.swift` | `RoamSwitch/LinkSafetyAuditor.swift` |
| `RoamSwitchKnowledgeBase.swift` | `RoamSwitch/RoamSwitchKnowledgeBase.swift` |
| `RoamSwitchKnowledgeBaseContent_ja.swift` | `RoamSwitch/RoamSwitchKnowledgeBaseContent_ja.swift` |
| `RoamSwitchKnowledgeBaseContent_en.swift` | `RoamSwitch/RoamSwitchKnowledgeBaseContent_en.swift` |
| `RoamSwitchKnowledgeBaseContent_zhHans.swift` | `RoamSwitch/RoamSwitchKnowledgeBaseContent_zhHans.swift` |
| `RoamSwitchKnowledgeBaseContent_zhHant.swift` | `RoamSwitch/RoamSwitchKnowledgeBaseContent_zhHant.swift` |
| `RoamSwitchKnowledgeBaseContent_ko.swift` | `RoamSwitch/RoamSwitchKnowledgeBaseContent_ko.swift` |
| `RoamSwitchKnowledgeBaseContent_de.swift` | `RoamSwitch/RoamSwitchKnowledgeBaseContent_de.swift` |
| `RoamSwitchKnowledgeBaseContent_fr.swift` | `RoamSwitch/RoamSwitchKnowledgeBaseContent_fr.swift` |
| `RoamSwitchKnowledgeBaseContent_es.swift` | `RoamSwitch/RoamSwitchKnowledgeBaseContent_es.swift` |
| `RoamSwitchKnowledgeBaseContent_it.swift` | `RoamSwitch/RoamSwitchKnowledgeBaseContent_it.swift` |
| `RoamSwitchKnowledgeBaseContent_ptPT.swift` | `RoamSwitch/RoamSwitchKnowledgeBaseContent_ptPT.swift` |
| `MCPResponseFormatting.swift` | `RoamSwitch/MCPResponseFormatting.swift` |
| `MCPProtocol.swift` | `RoamSwitch/MCPProtocol.swift` |
| `RoamSwitchMCPSkillsContent.swift` | `RoamSwitch/RoamSwitchMCPSkillsContent.swift` |
| `RoamSwitchThreatBriefsContent.swift` | `RoamSwitch/RoamSwitchThreatBriefsContent.swift` |
| `MCPToolCallLog.swift` | `RoamSwitch/MCPToolCallLog.swift` |
| `RansomwareEntropyStatusReader.swift` | `RoamSwitch/RansomwareEntropyStatusReader.swift` |
| `ForensicCaptureManager.swift` | `RoamSwitch/ForensicCaptureManager.swift` |
| `HoneytokenStatusReader.swift` | `RoamSwitch/HoneytokenStatusReader.swift` |
| `BrowserCredentialWatchStatusReader.swift` | `RoamSwitch/BrowserCredentialWatchStatusReader.swift` |
| `PackageCveScan.swift` | `RoamSwitch/PackageCveScan.swift` |
| `NodeRuntimeScan.swift` | `RoamSwitch/NodeRuntimeScan.swift` |
| `PhpRuntimeScan.swift` | `RoamSwitch/PhpRuntimeScan.swift` |
| `FirewallAllowList.swift` | `RoamSwitch/FirewallAllowList.swift` |
| `PackageCveMapData.swift` | `RoamSwitch/PackageCveMapData.swift` |
| `PackageCveScanLanguages.swift` | `RoamSwitch/PackageCveScanLanguages.swift` |
| `PackageCveMapLanguagesData.swift` | `RoamSwitch/PackageCveMapLanguagesData.swift` |
| `KevCatalog.swift` | `RoamSwitch/KevCatalog.swift` |
| `PackageCveExposure.swift` | `RoamSwitch/PackageCveExposure.swift` |
| `PhpEnvironment.swift` | `RoamSwitch/PhpEnvironment.swift` |
| `PhpEnvironmentAudit.swift` | `RoamSwitch/PhpEnvironmentAudit.swift` |
| `PackageCveScriptScan.swift` | `RoamSwitch/PackageCveScriptScan.swift` |
| `FolderTreeIndex.swift` | `RoamSwitch/FolderTreeIndex.swift` |
| `DirListingStore.swift` | `RoamSwitch/DirListingStore.swift` |
| `NpmAuditSignatures.swift` | `RoamSwitch/NpmAuditSignatures.swift` |
| `TyposquatGuard.swift` | `RoamSwitch/TyposquatGuard.swift` |
| `MCPConfigAuditor.swift` | `RoamSwitch/MCPConfigAuditor.swift` |
| `TOMLSubset.swift` | `RoamSwitch/TOMLSubset.swift` |
| `AgentSetupAuditor.swift` | `RoamSwitch/AgentSetupAuditor.swift` |
| `AgentSetupBaseline.swift` | `RoamSwitch/AgentSetupBaseline.swift` |
| `PromptInjectionSignals.swift` | `RoamSwitch/PromptInjectionSignals.swift` |
| `AgentSetupSarif.swift` | `RoamSwitch/AgentSetupSarif.swift` |
| `ActiveVulnScanSarif.swift` | `RoamSwitch/ActiveVulnScanSarif.swift` |
| `DetectionCoverage.swift` | `RoamSwitch/DetectionCoverage.swift` |
| `BackupRecency.swift` | `RoamSwitch/BackupRecency.swift` |
| `PackageCveEpss.swift` | `RoamSwitch/PackageCveEpss.swift` |
| `VulnerabilityAcceptance.swift` | `RoamSwitch/VulnerabilityAcceptance.swift` |
| `DependencySourceScan.swift` | `RoamSwitch/DependencySourceScan.swift` |
| `ProxyAutoDiscoveryCheck.swift` | `RoamSwitch/ProxyAutoDiscoveryCheck.swift` |
| `MCPServer.swift` | `RoamSwitch/MCPServer.swift` |
| `ContainerImageMapCheck.swift` | `RoamSwitch/ContainerImageMapCheck.swift` |
| `TrustedNetworkIdentityCheck.swift` | `RoamSwitch/TrustedNetworkIdentityCheck.swift` |
| `NetworkIdentity.swift` | `RoamSwitch/NetworkIdentity.swift` |
| `PackageCveScanDpkg.swift` | `RoamSwitch/PackageCveScanDpkg.swift` |
| `DpkgVersion.swift` | `Shared/DpkgVersion.swift` |
| `ApkVersion.swift` | `Shared/ApkVersion.swift` |
| `ContainerImageScan.swift` | `RoamSwitch/ContainerImageScan.swift` |
| `RansomwareProgramAllowlist.swift` | `Shared/RansomwareProgramAllowlist.swift` |
| `UpstreamAdvisory.swift` | `Shared/UpstreamAdvisory.swift` |
| `UpstreamAdvisoryEmbedded.swift` | `Shared/UpstreamAdvisoryEmbedded.swift` |
| `UpstreamAdvisoryEmbeddedPostgresql.swift` | `Shared/UpstreamAdvisoryEmbeddedPostgresql.swift` |
| `ContainerLayers.swift` | `Shared/ContainerLayers.swift` |
| `ContainerVersionCheck.swift` | `Shared/ContainerVersionCheck.swift` |
| `AgentCredentialFileCheck.swift` | `RoamSwitch/AgentCredentialFileCheck.swift` |
| `DecoyPlacement.swift` | `RoamSwitch/DecoyPlacement.swift` |
| `FeedUpdateStatus.swift` | `RoamSwitch/FeedUpdateStatus.swift` |
| `LinkGuardEnforcement.swift` | `RoamSwitch/LinkGuardEnforcement.swift` |
| `SecretLeakScanning.swift` | `RoamSwitch/SecretLeakScanning.swift` |
| `FrontendBundleScan.swift` | `RoamSwitch/FrontendBundleScan.swift` |
| `TrustAnchorCheck.swift` | `RoamSwitch/TrustAnchorCheck.swift` |
| `ReflectedXssProbe.swift` | `RoamSwitch/ReflectedXssProbe.swift` |
| `CryptoSecretDetection.swift` | `Shared/CryptoSecretDetection.swift` (from `Shared/`) |
| `SecurityLogAuditor.swift` | `RoamSwitch/SecurityLogAuditor.swift` |
| `LogTemplateAnalyzer.swift` | `RoamSwitch/LogTemplateAnalyzer.swift` |
| `QuarantineManager.swift` | `RoamSwitch/QuarantineManager.swift` |
| `CanaryStatusReader.swift` | `RoamSwitch/CanaryStatusReader.swift` |
| `PortAnomalyStatusReader.swift` | `RoamSwitch/PortAnomalyStatusReader.swift` |
| `RuntimeThreatStatusReader.swift` | `RoamSwitch/RuntimeThreatStatusReader.swift` |
| `NotificationHistory.swift` | `Shared/NotificationHistory.swift` |
| `NotificationText.swift` | `Shared/NotificationText.swift` |
| `WatchdogMessages.swift` | `Shared/WatchdogMessages.swift` |
| `NotificationTextLocalization.swift` | `RoamSwitch/NotificationTextLocalization.swift` |
| `ContainmentIncidentTimeline.swift` | `RoamSwitch/ContainmentIncidentTimeline.swift` |
| `NetworkHistoryGuard.swift` | `RoamSwitch/NetworkHistoryGuard.swift` |
| `MCPSensorAuditStatusReader.swift` | `RoamSwitch/MCPSensorAuditStatusReader.swift` |
| `RansomwareSnapshotStatusReader.swift` | `RoamSwitch/RansomwareSnapshotStatusReader.swift` |
| `RansomwareSnapshotLogic.swift` | `Shared/RansomwareSnapshotLogic.swift` (from `Shared/`, see below) |
| `MCPExecRecorderTools.swift` | `RoamSwitch/MCPExecRecorderTools.swift` |
| `ExecEventModel.swift` | `Shared/ExecEventModel.swift` (from `Shared/`) |
| `ExecLogStore.swift` | `Shared/ExecLogStore.swift` (from `Shared/`) |
| `ExecProcessTree.swift` | `Shared/ExecProcessTree.swift` (from `Shared/`) |
| `ExecReadAPI.swift` | `Shared/ExecReadAPI.swift` (from `Shared/`) |
| `SafeScanFS.swift` | `Shared/SafeScanFS.swift` (from `Shared/`) |
| `HeavyScanThrottle.swift` | `Shared/HeavyScanThrottle.swift` (from `Shared/`) |
| `ExecCommandMasker.swift` | `Shared/ExecCommandMasker.swift` (from `Shared/`) |
| `LinkFilterEngine.swift` | `Shared/LinkFilterEngine.swift` (from `Shared/`) |
| `LinkWarnHold.swift` | `Shared/LinkWarnHold.swift` (from `Shared/`) |
| `ProcArgsRead.swift` | `Shared/ProcArgsRead.swift` (from `Shared/`) |
| `UserPFConf.swift` | `Shared/UserPFConf.swift` (from `Shared/`) |
| `SSHGuardCore.swift` | `Shared/SSHGuardCore.swift` (from `Shared/`) |
| `GuardReaderHealth.swift` | `Shared/GuardReaderHealth.swift` (from `Shared/`) |
| `StrictJSON.swift` | `Shared/StrictJSON.swift` (from `Shared/`) |
| `WatchdogAgentState.swift` | `Shared/WatchdogAgentState.swift` (from `Shared/`) |
| `PFSystemAnchors.swift` | `Shared/PFSystemAnchors.swift` (from `Shared/`) |
| `SSHGuardStatusReader.swift` | `RoamSwitch/SSHGuardStatusReader.swift` |
| `StoredRecordRead.swift` | `Shared/StoredRecordRead.swift` (from `Shared/`) |
| `StoredRecordHealth.swift` | `RoamSwitch/StoredRecordHealth.swift` |
| `OverlayExposure.swift` | `RoamSwitch/OverlayExposure.swift` |
| `SensorFindingTexts.swift` | `RoamSwitch/SensorFindingTexts.swift` |
| `SensorFindingTextsData.swift` | `RoamSwitch/SensorFindingTextsData.swift` |
| `SensorFindingTextKeys.swift` | `Shared/SensorFindingTextKeys.swift` (from `Shared/`) |
| `MCPConfigAuditSarif.swift` | `RoamSwitch/MCPConfigAuditSarif.swift` |
| `PackageCveSarif.swift` | `RoamSwitch/PackageCveSarif.swift` |
| `AppActionJournal.swift` | `RoamSwitch/AppActionJournal.swift` |
| `IncidentChain.swift` | `RoamSwitch/IncidentChain.swift` |
| `SystemTimeline.swift` | `RoamSwitch/SystemTimeline.swift` |
| `AtomicFile.swift` | `Shared/AtomicFile.swift` (from `Shared/`) |
| `ProtectedSettingsFile.swift` | `Shared/ProtectedSettingsFile.swift` (from `Shared/`) |
| `ProgramIdentity.swift` | `Shared/ProgramIdentity.swift` (from `Shared/`) |
| `ActionJournal.swift` | `Shared/ActionJournal.swift` (from `Shared/`) |
| `AppendLine.swift` | `Shared/AppendLine.swift` (from `Shared/`) |
| `MCPCompanionTools.swift` | `RoamSwitch/MCPCompanionTools.swift` |
| `CriticalPathFimTargets.swift` | `Shared/CriticalPathFimTargets.swift` (from `Shared/`) |
| `LinkGuardHosts.swift` | `Shared/LinkGuardHosts.swift` (from `Shared/`) |
| `DebugPortRisk.swift` | `RoamSwitch/DebugPortRisk.swift` |
| `SNMPExposure.swift` | `RoamSwitch/SNMPExposure.swift` |
| `AgentCheck.swift` | `RoamSwitch/AgentCheck.swift` |
| `AgentCheckLog.swift` | `RoamSwitch/AgentCheckLog.swift` |
| `FwdEgressClassifier.swift` | `Shared/FwdEgressClassifier.swift` (from `Shared/`) |
| `ExecAgentExfil.swift` | `Shared/ExecAgentExfil.swift` (from `Shared/`) |
| `ESExtensionStatus.swift` | `Shared/ESExtensionStatus.swift` (from `Shared/`) |
| `ESGuardRouteState.swift` | `Shared/ESGuardRouteState.swift` (from `Shared/`) |
| `PacketPreroll.swift` | `Shared/PacketPreroll.swift` (from `Shared/`) |
| `ProtectionPresetText.swift` | `RoamSwitch/ProtectionPresetText.swift` |
| `PresetScore.swift` | `RoamSwitch/PresetScore.swift` |
| `ProtectionPreset.swift` | `RoamSwitch/ProtectionPreset.swift` |
| `LogAuditFindings.swift` | `RoamSwitch/LogAuditFindings.swift` |
| `LogAuditKind.swift` | `RoamSwitch/LogAuditKind.swift` |
| `SecureDNSReach.swift` | `RoamSwitch/SecureDNSReach.swift` |
| `LinkRedirectTrace.swift` | `RoamSwitch/LinkRedirectTrace.swift` |
| `FwdEgressGuard.swift` | `RoamSwitch/FwdEgressGuard.swift` |
| `EventForwardFormat.swift` | `RoamSwitch/EventForwardFormat.swift` |
| `ChildProcessTree.swift` | `Shared/ChildProcessTree.swift` (from `Shared/`) |
| `ESDropAccounting.swift` | `Shared/ESDropAccounting.swift` (from `Shared/`) |
| `FileActorModel.swift` | `Shared/FileActorModel.swift` (from `Shared/`) |
| `LinkEventsMirror.swift` | `Shared/LinkEventsMirror.swift` (from `Shared/`) |
| `TimedProcess.swift` | `Shared/TimedProcess.swift` (from `Shared/`) |
| `SensorStateMirror.swift` | `Shared/SensorStateMirror.swift` (from `Shared/`) |
| `GuardInputLoss.swift` | `Shared/GuardInputLoss.swift` (from `Shared/`) |
| `BeaconPeriodicity.swift` | `Shared/BeaconPeriodicity.swift` (from `Shared/`) |
| `OutboundScanTracker.swift` | `Shared/OutboundScanTracker.swift` (from `Shared/`) |
| `ClamFoundLine.swift` | `RoamSwitch/ClamFoundLine.swift` |
| `PortReach.swift` | `RoamSwitch/PortReach.swift` |
| `ConfigText.swift` | `Shared/ConfigText.swift` (from `Shared/`) |
| `InterfaceKind.swift` | `Shared/InterfaceKind.swift` (from `Shared/`) |
| `LinearPattern.swift` | `Shared/LinearPattern.swift` (from `Shared/`) |
| `MovedRecord.swift` | `Shared/MovedRecord.swift` (from `Shared/`) |
| `OutsideJSON.swift` | `Shared/OutsideJSON.swift` (from `Shared/`) |
| `PFDynamicAnchors.swift` | `Shared/PFDynamicAnchors.swift` (from `Shared/`) |
| `ProcessTableRead.swift` | `Shared/ProcessTableRead.swift` (from `Shared/`) |
| `PublicLogText.swift` | `Shared/PublicLogText.swift` (from `Shared/`) |
| `RegularFileOpen.swift` | `Shared/RegularFileOpen.swift` (from `Shared/`) |
| `SettingsWrite.swift` | `Shared/SettingsWrite.swift` (from `Shared/`) |
| `StorePaths.swift` | `Shared/StorePaths.swift` (from `Shared/`) |
| `VPNPathsRead.swift` | `Shared/VPNPathsRead.swift` (from `Shared/`) |

This is exactly the source set the app compiles into its `RoamSwitchMCPServer` target
(see `project.yml` in the app repo). 47 of the files come from the app's `Shared/` folder
(compiled into the app and the privileged helper too); the sync script keeps them in its `SHARED`
list, the three that only the `RoamSwitchMCPServer/` folder holds (`main`, `AgentCheckCommand`,
`AgentCheckUsage`) in its `SERVER_ONLY` list, and everything else in its `CORE` list. `Localizable.xcstrings` is also in that target but is
not mirrored (this package does not use it).

`MCPServer.swift` (the pure parse/dispatch) lives in `RoamSwitch/`, compiled into both
the app and the `RoamSwitchMCPServer` targets, so the app's own test suite can reach it
via `@testable import RoamSwitch`. Only `main.swift` (the stdin→stdout pump) and the `agent-check`
subcommand (`AgentCheckCommand.swift`, `AgentCheckUsage.swift`; `main.swift` calls it before anything
else, so a mirror without them does not compile) are `RoamSwitchMCPServer/`-only.

> Between RoamSwitch releases this mirror can be **ahead** of the last publicly
> distributed build — it follows the app's `main` and is tagged with the
> version in the source tree. The per-file header names that version.

### Tests

`Tests/roamswitch-mcpTests/` mirrors the app test files whose subjects live in this repo, with
`@testable import RoamSwitch` rewritten to `@testable import roamswitch_mcp`:

| This repo | RoamSwitch app repo |
| --- | --- |
| `LinkSafetyAuditorTests.swift` | `RoamSwitchTests/LinkSafetyAuditorTests.swift` |
| `CryptoSecretDetectionTests.swift` | `RoamSwitchTests/CryptoSecretDetectionTests.swift` |
| `MCPKnowledgeBaseTests.swift` | `RoamSwitchTests/MCPKnowledgeBaseTests.swift` |
| `MCPProtocolTests.swift` | `RoamSwitchTests/MCPProtocolTests.swift` |
| `MCPResponseFormattingTests.swift` | `RoamSwitchTests/MCPResponseFormattingTests.swift` |
| `ARPSpoofMonitorTests.swift` | `RoamSwitchTests/ARPSpoofMonitorTests.swift` |
| `MCPServerRobustnessTests.swift` | `RoamSwitchTests/MCPServerRobustnessTests.swift` |
| `ParserRobustnessTests.swift` | `RoamSwitchTests/ParserRobustnessTests.swift` |
| `TyposquatGuardTests.swift` | `RoamSwitchTests/TyposquatGuardTests.swift` |
| `RansomwareRecoveryMCPTests.swift` | `RoamSwitchTests/RansomwareRecoveryMCPTests.swift` |
| `RoamSwitchMCPSkillsContentTests.swift` | `RoamSwitchTests/RoamSwitchMCPSkillsContentTests.swift` |
| `ActiveVulnScanTests.swift` | `RoamSwitchTests/ActiveVulnScanTests.swift` (was previously not mirrored — added 2026-09, see this repo's history) |
| `MCPConfigAuditorTests.swift` | `RoamSwitchTests/MCPConfigAuditorTests.swift` |
| `PromptInjectionSignalsTests.swift` | `RoamSwitchTests/PromptInjectionSignalsTests.swift` |
| `AgentSetupSarifTests.swift` | `RoamSwitchTests/AgentSetupSarifTests.swift` |
| `ActiveVulnScanSarifTests.swift` | `RoamSwitchTests/ActiveVulnScanSarifTests.swift` |
| `SarifRuleIdStabilityTests.swift` | `RoamSwitchTests/SarifRuleIdStabilityTests.swift` |
| `IncidentReconciliationTests.swift` | `RoamSwitchTests/IncidentReconciliationTests.swift` |
| `DetectionCoverageTests.swift` | `RoamSwitchTests/DetectionCoverageTests.swift` |
| `LocalAIRuntimeTests.swift` | `RoamSwitchTests/LocalAIRuntimeTests.swift` |
| `GuardReaderHealthTests.swift` | `RoamSwitchTests/GuardReaderHealthTests.swift` |
| `StrictJSONTests.swift` | `RoamSwitchTests/StrictJSONTests.swift` |
| `TOMLSubsetTests.swift` | `RoamSwitchTests/TOMLSubsetTests.swift` |
| `AgentSetupAuditorTests.swift` | `RoamSwitchTests/AgentSetupAuditorTests.swift` |
| `AgentCredentialFileCheckTests.swift` | `RoamSwitchTests/AgentCredentialFileCheckTests.swift` |
| `BackupRecencyTests.swift` | `RoamSwitchTests/BackupRecencyTests.swift` |
| `DependencySourceScanTests.swift` | `RoamSwitchTests/DependencySourceScanTests.swift` |
| `PackageCveEpssTests.swift` | `RoamSwitchTests/PackageCveEpssTests.swift` |
| `ProbeCatalogTests.swift` | `RoamSwitchTests/ProbeCatalogTests.swift` |
| `MCPToolAnnotationsTests.swift` | `RoamSwitchTests/MCPToolAnnotationsTests.swift` |
| `FrontendBundleScanTests.swift` | `RoamSwitchTests/FrontendBundleScanTests.swift` |
| `ForensicChainTests.swift` | `RoamSwitchTests/ForensicChainTests.swift` |
| `TrustAnchorCheckTests.swift` | `RoamSwitchTests/TrustAnchorCheckTests.swift` |
| `ReflectedXssProbeTests.swift` | `RoamSwitchTests/ReflectedXssProbeTests.swift` |
| `MCPToolCallLogTests.swift` | `RoamSwitchTests/MCPToolCallLogTests.swift` |
| `OverlayExposureTestSupport.swift` | `RoamSwitchTests/OverlayExposureTestSupport.swift` |
| `IncidentChainTests.swift` | `RoamSwitchTests/IncidentChainTests.swift` |
| `SystemTimelineTests.swift` | `RoamSwitchTests/SystemTimelineTests.swift` |
| `PackageCveSarifTests.swift` | `RoamSwitchTests/PackageCveSarifTests.swift` |
| `AtomicFileTests.swift` | `RoamSwitchTests/AtomicFileTests.swift` |
| `DebugPortRiskTests.swift` | `RoamSwitchTests/DebugPortRiskTests.swift` |
| `AgentCheckTests.swift` | `RoamSwitchTests/AgentCheckTests.swift`; it reads `Fixtures/agent_check_vectors.json` next to itself, which the sync copies to `Tests/roamswitch-mcpTests/Fixtures/` (the `FIXTURES` list of the script) |
| `StdioSmokeTests.swift` | **not mirrored** — specific to this repo (drives the built binary over stdio) |
| `MutationFuzzTests.swift` | **not mirrored** — specific to this repo |

`GuardReaderHealthAppTests.swift` and `DetectionCoverageAppTests.swift` are **not mirrored**: it needs `ExecRuleID` (compiled into the app only) and the app's `Localizable.xcstrings`.

`ActionJournalTests.swift` is **not mirrored**: it needs `ActionGate` and `AutoActionLimits` (`Shared/ActionBudget.swift`, compiled into the app and the helper only).

`SNMPExposureTests.swift` is **not mirrored**: one of its tests reads the app's `Localizable.xcstrings`. `BrowserExtensionAuditTests.swift`, `ExecAgentRepeatTests.swift`, `OutboundScanNoticeTests.swift`, `OutboundScanTrackerTests.swift` and `LinkRedirectTraceTests.swift` are **not mirrored**: their subjects (`BrowserExtensionAudit`, `ExecAgentRepeat`, `OutboundScan*`, `LinkRedirectTrace`) are not in the `RoamSwitchMCPServer` target.

`VulnerabilityAcceptanceTests.swift` (needs `VulnerabilityAcceptanceWatcher`, `SecurityActivityLogCategory` and `VulnerabilityAcceptanceText`, app-only) and `DetectionMetadataLintTests.swift` (needs `ExecRuleID` and `ExecRecorderManager`, app-only) are **not mirrored**.

App tests for guards that are not in this repo (`PortAnomalyGuardTests`, `RansomwareCanaryGuardTests`,
`WebMailDownloadGuardTests`, `DNSThreatGuardTests`, `DangerousPortExposureTests`) are not mirrored.

## Rules

1. **Never hand-edit `Sources/roamswitch-mcp/*.swift`.** Change the app instead.
2. On each RoamSwitch release, run the sync and tag this repo with the same version:

   ```sh
   ./scripts/sync-from-roamswitch.sh /path/to/RoamSwitch
   swift build -c release            # must succeed
   git commit -am "Sync from RoamSwitch <version>"
   git tag v<version>
   ```
3. The per-file header must always name the RoamSwitch version it came from.
4. If the app's `RoamSwitchMCPServer` source set changes, update the list in
   `scripts/sync-from-roamswitch.sh` and the table above. To find what is missing, compare the
   `RoamSwitchMCPServer:` target's `- path:` lines in the app's `project.yml` with the `CORE`, `SHARED` and
   `SERVER_ONLY` lists (and the files in the app's `RoamSwitchMCPServer/` folder). Three files were once left
   out this way (`MCPCompanionTools`, `CriticalPathFimTargets`, `LinkGuardHosts`), and again in the 2026-11-13
   additions (`DebugPortRisk`, `SNMPExposure`, `AgentCheck`, `AgentCheckLog`, `FwdEgressClassifier`,
   `ExecAgentExfil`, `AgentCheckCommand`, `AgentCheckUsage`). A missing `RoamSwitchMCPServer/` file shows up as a compile error here (`cannot find 'AgentCheckCommand' in scope`); run `swift build` after every sync.
