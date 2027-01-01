#!/bin/bash
# Re-mirror the MCP server + detection logic from the RoamSwitch app repo.
#
# Usage: ./scripts/sync-from-roamswitch.sh [/path/to/RoamSwitch]
#   defaults to ../RoamSwitch
#
# See SYNC.md. After running: `swift build -c release` must succeed, then commit
# and tag this repo with the same version as the RoamSwitch release.
set -euo pipefail

SRC="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../RoamSwitch" && pwd)}"
DST="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/Sources/roamswitch-mcp"

[ -f "$SRC/RoamSwitch/Info.plist" ] || { echo "Not a RoamSwitch checkout: $SRC" >&2; exit 1; }

VER=$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "$SRC/RoamSwitch/Info.plist")
BUILD=$(/usr/libexec/PlistBuddy -c "Print :CFBundleVersion" "$SRC/RoamSwitch/Info.plist")

read -r -d '' HEADER <<EOF || true
// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch $VER (build $BUILD).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────

EOF

# The source set the app's RoamSwitchMCPServer target compiles (project.yml).
# `MCPServer.swift` lives in RoamSwitch/ (shared with the app target, so the
# in-app test suite can reach it) — only `main.swift` is MCPServer-target-only.
CORE=(ProcessWait AppLanguage TrustedNetwork GatewayFingerprint TailnetRouteOverlap WiFiSecurityMonitor \
      ARPSpoofMonitor ListeningPortMonitor PortSecurityAuditor ServiceSignatures \
      ActiveVulnScan NmapNSE ActiveVulnCveMapData SecurityHealthChecker \
      LinkSafetyAuditor RoamSwitchKnowledgeBase \
      RoamSwitchKnowledgeBaseContent_ja RoamSwitchKnowledgeBaseContent_en \
      RoamSwitchKnowledgeBaseContent_zhHans RoamSwitchKnowledgeBaseContent_zhHant \
      RoamSwitchKnowledgeBaseContent_ko RoamSwitchKnowledgeBaseContent_de \
      RoamSwitchKnowledgeBaseContent_fr RoamSwitchKnowledgeBaseContent_es \
      RoamSwitchKnowledgeBaseContent_it RoamSwitchKnowledgeBaseContent_ptPT \
      MCPResponseFormatting ProtectionPreset MCPProtocol MCPServer RoamSwitchMCPSkillsContent RoamSwitchThreatBriefsContent MCPToolCallLog \
      PackageCveScan NodeRuntimeScan PhpRuntimeScan FirewallAllowList PackageCveMapData PackageCveScanLanguages PackageCveMapLanguagesData \
      PackageCveScriptScan FolderTreeIndex DirListingStore NpmAuditSignatures TyposquatGuard MCPConfigAuditor \
      SecretLeakScanning FrontendBundleScan TrustAnchorCheck ReflectedXssProbe SecurityLogAuditor LogTemplateAnalyzer QuarantineManager CanaryStatusReader \
      RansomwareEntropyStatusReader ForensicCaptureManager HoneytokenStatusReader \
      BrowserCredentialWatchStatusReader \
      PortAnomalyStatusReader RuntimeThreatStatusReader NotificationTextLocalization \
      SensorFindingTexts SensorFindingTextsData StoredRecordHealth OverlayExposure \
      ContainmentIncidentTimeline NetworkHistoryGuard MCPSensorAuditStatusReader \
      RansomwareSnapshotStatusReader MCPExecRecorderTools TOMLSubset AgentSetupAuditor AgentSetupBaseline SSHGuardStatusReader PromptInjectionSignals AgentSetupSarif ActiveVulnScanSarif DetectionCoverage \
      BackupRecency PackageCveEpss VulnerabilityAcceptance DependencySourceScan \
      ProxyAutoDiscoveryCheck AgentCredentialFileCheck ContainerImageMapCheck TrustedNetworkIdentityCheck NetworkIdentity ContainerImageScan PackageCveScanDpkg \
      DecoyPlacement FeedUpdateStatus LinkGuardEnforcement \
      KevCatalog PackageCveExposure PhpEnvironment PhpEnvironmentAudit \
      MCPConfigAuditSarif PackageCveSarif AppActionJournal IncidentChain SystemTimeline MCPCompanionTools \
      DebugPortRisk SNMPExposure AgentCheck AgentCheckLog ProtectionPresetText PresetScore \
      LogAuditFindings LogAuditKind SecureDNSReach LinkRedirectTrace FwdEgressGuard EventForwardFormat ClamFoundLine PortReach)

# Sources that live in the app's Shared/ folder (also compiled into the helper).
SHARED=(RansomwareSnapshotLogic ExecEventModel ExecLogStore ExecProcessTree ExecReadAPI \
        CryptoSecretDetection SafeScanFS HeavyScanThrottle ExecCommandMasker LinkFilterEngine LinkWarnHold ProcArgsRead UserPFConf SSHGuardCore GuardReaderHealth StrictJSON WatchdogAgentState PFSystemAnchors \
        NotificationHistory NotificationText SensorFindingTextKeys StoredRecordRead WatchdogMessages \
        AtomicFile ProtectedSettingsFile ProgramIdentity ActionJournal AppendLine CriticalPathFimTargets LinkGuardHosts FwdEgressClassifier ExecAgentExfil \
        ESExtensionStatus ESGuardRouteState PacketPreroll \
        ChildProcessTree ESDropAccounting FileActorModel LinkEventsMirror TimedProcess \
        SensorStateMirror GuardInputLoss ContainerVersionCheck UpstreamAdvisory UpstreamAdvisoryEmbedded UpstreamAdvisoryEmbeddedPostgresql ContainerLayers DpkgVersion ApkVersion RansomwareProgramAllowlist BeaconPeriodicity OutboundScanTracker \
        ConfigText InterfaceKind LinearPattern MovedRecord OutsideJSON PFDynamicAnchors ProcessTableRead PublicLogText RegularFileOpen SettingsWrite StorePaths VPNPathsRead)

# App test files that only exercise types present in this repo. Their
# `@testable import RoamSwitch` is rewritten to this package's module name.
# (Tests for app-only guards — PortAnomalyGuard, RansomwareCanaryGuard, etc. —
# are intentionally not mirrored.) StdioSmokeTests.swift is specific to this
# repo and is not touched by the sync.
TESTS=(LinkSafetyAuditorTests CryptoSecretDetectionTests MCPKnowledgeBaseTests MCPProtocolTests \
       MCPResponseFormattingTests ARPSpoofMonitorTests MCPServerRobustnessTests ParserRobustnessTests \
       TyposquatGuardTests RansomwareRecoveryMCPTests RoamSwitchMCPSkillsContentTests \
       ActiveVulnScanTests MCPConfigAuditorTests TOMLSubsetTests AgentSetupAuditorTests PromptInjectionSignalsTests AgentSetupSarifTests ActiveVulnScanSarifTests SarifRuleIdStabilityTests IncidentReconciliationTests DetectionCoverageTests LocalAIRuntimeTests GuardReaderHealthTests StrictJSONTests MCPToolCallLogTests \
       AgentCredentialFileCheckTests BackupRecencyTests DependencySourceScanTests PackageCveEpssTests \
       ProbeCatalogTests MCPToolAnnotationsTests \
       FrontendBundleScanTests ForensicChainTests TrustAnchorCheckTests ReflectedXssProbeTests \
       OverlayExposureTestSupport IncidentChainTests SystemTimelineTests PackageCveSarifTests AtomicFileTests \
       DebugPortRiskTests AgentCheckTests SourceTree TestScratch LoopbackListener)

# Sources that only the app's `RoamSwitchMCPServer/` folder compiles into the MCP server target (not into the app):
# `main.swift` (the stdin->stdout pump) and the `agent-check` subcommand that `main.swift` calls first.
SERVER_ONLY=(main AgentCheckCommand AgentCheckUsage)

# Data files the mirrored tests read next to themselves (`#filePath`-relative), copied as they are.
FIXTURES=(agent_check_vectors.json)

# Guard 1: the arrays above must match the app's RoamSwitchMCPServer target in project.yml
# (a missing file otherwise shows up only as a build failure after the release).
PROJ="$SRC/project.yml"
if [ -f "$PROJ" ]; then
  WANT=$(awk '/^  RoamSwitchMCPServer:/{f=1;next} f&&/^  [A-Za-z]/{f=0} f&&/- path: (RoamSwitch|Shared)\/[A-Za-z0-9_]+\.swift/{sub(/.*\//,"");sub(/\.swift.*/,"");print}' "$PROJ" | sort -u)
  HAVE=$(printf '%s\n' "${CORE[@]}" "${SHARED[@]}" | sort -u)
  MISSING=$(comm -23 <(printf '%s\n' "$WANT") <(printf '%s\n' "$HAVE"))
  EXTRA=$(comm -13 <(printf '%s\n' "$WANT") <(printf '%s\n' "$HAVE"))
  if [ -n "$MISSING" ] || [ -n "$EXTRA" ]; then
    echo "The source arrays in this script do not match the RoamSwitchMCPServer target in $PROJ:" >&2
    [ -n "$MISSING" ] && { echo "  in project.yml but not in the script:" >&2; printf '    %s\n' $MISSING >&2; }
    [ -n "$EXTRA" ] && { echo "  in the script but not in project.yml:" >&2; printf '    %s\n' $EXTRA >&2; }
    exit 1
  fi
fi
# `CHECK_ONLY=1`: stop after Guard 1 (the app's release script runs this before it builds, so a source file added
# to the RoamSwitchMCPServer target without being listed here stops the release before the build, not after it).
if [ "${CHECK_ONLY:-0}" = "1" ]; then
  echo "The source arrays match the RoamSwitchMCPServer target."
  exit 0
fi

TDST="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/Tests/roamswitch-mcpTests"

for f in "${CORE[@]}"; do
  { printf '%s\n' "$HEADER"; cat "$SRC/RoamSwitch/$f.swift"; } > "$DST/$f.swift"
done
for f in "${SHARED[@]}"; do
  { printf '%s\n' "$HEADER"; cat "$SRC/Shared/$f.swift"; } > "$DST/$f.swift"
done
for f in "${SERVER_ONLY[@]}"; do
  { printf '%s\n' "$HEADER"; cat "$SRC/RoamSwitchMCPServer/$f.swift"; } > "$DST/$f.swift"
done
# Guard 2: remove mirrored sources that no longer exist in the app (stale files would otherwise be published).
KEEP=$(printf '%s\n' "${CORE[@]}" "${SHARED[@]}" "${SERVER_ONLY[@]}" | sort -u)
for existing in "$DST"/*.swift; do
  name=$(basename "$existing" .swift)
  if ! printf '%s\n' "$KEEP" | grep -qx "$name"; then
    echo "Removing stale mirrored file: $name.swift"
    git -C "$DST" rm -q -f "$existing" 2>/dev/null || rm -f "$existing"
  fi
done

mkdir -p "$TDST/Fixtures"
for f in "${FIXTURES[@]}"; do
  cp "$SRC/RoamSwitchTests/Fixtures/$f" "$TDST/Fixtures/$f"
done

for f in "${TESTS[@]}"; do
  { printf '// Mirrored from RoamSwitchTests/ — RoamSwitch %s (build %s). Do not edit here; see SYNC.md.\n\n' "$VER" "$BUILD"
    sed 's/@testable import RoamSwitch/@testable import roamswitch_mcp/' "$SRC/RoamSwitchTests/$f.swift"; } > "$TDST/$f.swift"
done

# Same for mirrored tests: drop a mirrored test whose app test no longer exists (own files such as StdioSmokeTests have no mirror header).
for existing in "$TDST"/*.swift; do
  name=$(basename "$existing" .swift)
  if head -1 "$existing" | grep -q '^// Mirrored from RoamSwitchTests/' && ! printf '%s\n' "${TESTS[@]}" | grep -qx "$name"; then
    echo "Removing stale mirrored test: $name.swift"
    git -C "$TDST" rm -q -f "$existing" 2>/dev/null || rm -f "$existing"
  fi
done

echo "Synced $((${#CORE[@]}+${#SHARED[@]}+${#SERVER_ONLY[@]})) source files and ${#TESTS[@]} test files from RoamSwitch $VER (build $BUILD)."
echo "Next: swift test && git commit -am 'Sync from RoamSwitch $VER' && git tag v$VER"
