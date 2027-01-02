// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.23 (build 263).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

// MARK: - Payload DTOs (serialized as JSON tool responses by RoamSwitchMCPServer)

public struct MCPSecurityAuditItemPayload: Codable, Equatable {
    public let category: String
    public let title: String
    public let isPassed: Bool
    public let statusText: String
    public let detail: String
    public let recommendation: String
    public let settingsURL: String?
    public let isApplicable: Bool
    public let checkId: String
    public let cisControl: String?
    public let nistCsf: [String]
    /// 任意。この項目の合否が信頼できない(測定できなかった・当てにならない)ときだけ入る、言語非依存の理由コード
    /// (helper_unavailable / gateway_unknown / no_baseline / location_unavailable / tool_failed / not_verifiable)。
    /// `verify_security_findings` が inconclusive と判定する根拠と同じ値で、nil のときは JSON にキー自体を出さない。
    /// 入っているとき `isPassed` / `statusText` は「正常」に見えても確認済みではない。
    public let inconclusiveReason: String?
}

public struct MCPSecurityReportPayload: Codable, Equatable {
    public let score: Int
    public let grade: String
    public let totalChecks: Int
    public let passedChecks: Int
    public let items: [MCPSecurityAuditItemPayload]
    public let caveats: [String]
    public let timestamp: String
}

/// `verify_security_findings` の1項目。`get_security_report` の項目(`MCPSecurityAuditItemPayload`)とは別の型で、
/// 既存のレポート出力・Kitのデコードには影響しない。Linux版と共通の契約。
public struct MCPVerifiedFindingPayload: Codable, Equatable {
    public let checkId: String
    public let title: String
    public let verdict: SecurityCheckVerification
    /// 言語に依存しない理由コード(failing / passing / not_applicable / helper_unavailable / gateway_unknown /
    /// no_baseline / location_unavailable / unknown_check_id / not_verifiable / tool_failed)。
    public let reason: String
    public let statusText: String
    public let detail: String
    /// How well the verdict is established: `verified`, `false_positive` (does not apply by design) or
    /// `unverified` (the probe could not be trusted). See `VerifyFindingDiscipline`.
    public let verificationStatus: String
    /// One sentence on why the verdict has that status, chosen by `reason`.
    public let rationale: String
    /// Only when the check still fails: the strongest reason it could be benign.
    public let counterEvidence: String?
    /// Only when the check still fails: what would raise or lower the concern.
    public let severityChangesIf: String?
    /// What changed since the check was last measured conclusively by the app's own diagnosis (`FindingHistory`):
    /// `fixed` (it failed then, it passes or does not apply now), `already_resolved` (it passed then too: not a fix),
    /// `still_present`, `newly_present` (it passed then and fails now) or `no_earlier_check` (nothing recorded).
    /// Absent when the verdict is `inconclusive`. Same codes on the Linux edition.
    public var change: String? = nil
    /// The earlier conclusive verdict `change` compares with, and when it was measured (ISO 8601, UTC). Absent when none is on record.
    public var previousVerdict: SecurityCheckVerification? = nil
    public var previousCheckedAt: String? = nil
}

public struct MCPVerifySecurityFindingsPayload: Codable, Equatable {
    public let results: [MCPVerifiedFindingPayload]
    public let caveats: [String]
    public let timestamp: String
}

public struct MCPPortFindingPayload: Codable, Equatable {
    public let title: String
    public let riskLevel: String
    public let description: String
    public let recommendation: String
}

public struct MCPPortPayload: Codable, Equatable {
    public let processName: String
    public let pid: Int
    public let port: Int
    public let isGloballyExposed: Bool
    public let executablePath: String?
    public let auditPerformed: Bool
    public let overallRisk: String?
    public let findings: [MCPPortFindingPayload]
    public let httpHeaders: [String: String]?
    /// Local AI runtimes recognised from the port and the response headers (absent when none was).
    public let aiRuntimes: [MCPAIRuntimePayload]?
}

/// `confidence` is `confirmed` (single-purpose default port, a marker the product itself sets, or a header
/// that agrees with its default port) or `likely` (shared default port or a header a fronting proxy could
/// add). `basis` lists what matched: `port`, `header`, `server-banner`. Same shape on the Linux edition.
public struct MCPAIRuntimePayload: Codable, Equatable {
    public let product: String
    public let confidence: String
    public let basis: [String]
}

public struct MCPActiveVulnScanFindingPayload: Codable, Equatable {
    public let port: Int
    public let processName: String
    public let title: String
    public let description: String
    public let recommendation: String
    /// Additive. The probe that produced the finding (see `probesRun`), and how strong the evidence is:
    /// `confirmed` (a request showed the weakness), `version_range_match` (only the version is in an affected
    /// range), `external_tool_report` (nmap's own output, not verified by RoamSwitch).
    public var probeName: String? = nil
    public var evidenceKind: String? = nil
    /// Additive. ISO 8601 time this probe on this port last reached a verdict before this run, present only when
    /// that verdict was `safe`. It does not say a fix was undone: the listener may be another program.
    public var previouslySafeAt: String? = nil
}

/// What one probe that ran declares it leaves on the machine (`ProbeSideEffect` raw values: `ioc_in_logs`,
/// `temporary_listener`, `many_requests`; an empty list means only one ordinary request) and what a positive
/// result from it means (`EvidenceKind`).
public struct MCPProbeDeclarationPayload: Codable, Equatable {
    public let probeName: String
    public let sideEffects: [String]
    public let evidenceKind: String
}

/// One probe that did NOT produce a finding — either the target was
/// actually confirmed safe, or the probe itself couldn't complete
/// (connection refused, timeout). Reported separately in
/// `MCPActiveVulnScanResultPayload` so a caller can't mistake "checked, and
/// it's fine" for "never actually got to check" — both used to collapse
/// into the same empty `findings` list (see the 2026-09 discussion of
/// `wait-for-it.sh` reporting success for a port that never opened —
/// https://dev.to/raknaos/my-wait-for-it-wrapper-reported-success-for-a-port-that-never-opened-ga3).
public struct MCPScanCheckOutcomePayload: Codable, Equatable {
    public let port: Int
    public let processName: String
    public let check: String
}

public struct MCPActiveVulnScanResultPayload: Codable, Equatable {
    public let enabled: Bool
    public let scannedTargetCount: Int
    public let findings: [MCPActiveVulnScanFindingPayload]
    /// Checks that ran to completion and found no issue.
    public var confirmedSafe: [MCPScanCheckOutcomePayload] = []
    /// Checks that could not complete (unreachable/timeout) — never
    /// evidence of safety.
    public var inconclusive: [MCPScanCheckOutcomePayload] = []
    /// Additive: the probes this run executed with their declared side effects.
    public var probesRun: [MCPProbeDeclarationPayload] = []
    public let message: String
}

public struct MCPPackageCveFindingPayload: Codable, Equatable {
    public let cveId: String
    public let package: String
    public let installedVersion: String
    public let cvssScore: Double
    public let fixedVersion: String
    public let summary: String
    public let confidence: String
    /// EPSS (0...1) from the signed feed, with the day it was taken. Absent when the feed carried none.
    /// A statistical estimate of exploitation activity within 30 days, not a record that one occurred.
    public var epss: Double? = nil
    public var epssDate: String? = nil
    /// `true` when CISA's Known Exploited Vulnerabilities catalog lists the CVE (exploitation in the wild is
    /// confirmed; a record of fact, unlike `epss`). Absent otherwise.
    public var kev: Bool? = nil
    /// `kev`, `epss_high` (EPSS >= 0.9) or `info` (`PackageCveEpss.tier`).
    public var tier: String = "info"
}

/// How many of a scan's findings a person has accepted (see `VulnerabilityAcceptance`). Counts only: the
/// accepted findings stay in `findings`, and no tool can accept one.
public struct MCPVulnerabilityAcceptancePayload: Codable, Equatable {
    /// Findings covered by an acceptance that has not expired.
    public let accepted: Int
    /// Of `accepted`, how many expire within 14 days.
    public let expiringWithin14Days: Int
    /// Findings whose acceptance has expired; they count as needing action again.
    public let expired: Int
    /// Findings not covered by an acceptance in force: `findings.count - accepted`.
    public let needsAttention: Int

    init(_ counts: VulnerabilityAcceptance.Counts) {
        accepted = counts.accepted
        expiringWithin14Days = counts.expiringSoon
        expired = counts.expired
        needsAttention = counts.needsAttention
    }
}

public struct MCPPackageCveScanResultPayload: Codable, Equatable {
    public let mapInstalled: Bool
    public let mapVersion: String
    public let findings: [MCPPackageCveFindingPayload]
    public let acceptance: MCPVulnerabilityAcceptancePayload
    /// `read` (Homebrew's package list was read), `brew_missing` (no Homebrew: nothing was checked) or `brew_failed`
    /// (`brew list` failed: nothing was checked). Empty `findings` means "nothing found" only for `read` with
    /// `packagesChecked` above 0.
    public var homebrewInventory: String? = nil
    public var packagesChecked: Int? = nil
    /// Present while the last update of the CVE data failed; the map used may be old.
    public var mapUpdateError: String? = nil
}

public struct MCPPackageCveLanguageFindingPayload: Codable, Equatable {
    /// Absolute path of the lockfile the package was found in (which project).
    public let lockfile: String
    public let ecosystem: String
    public let cveId: String
    public let package: String
    public let installedVersion: String
    public let cvssScore: Double
    public let fixedVersion: String
    public let summary: String
    public var epss: Double? = nil
    public var epssDate: String? = nil
    /// See `MCPPackageCveFindingPayload.kev`.
    public var kev: Bool? = nil
    /// `true` when no fixed version has been published (`fixedVersion` is empty): updating does not close it.
    public var unfixed: Bool? = nil
    /// See `MCPPackageCveFindingPayload.tier`.
    public var tier: String = "info"
}

public struct MCPPackageCveScanLanguagesResultPayload: Codable, Equatable, MCPUnreadableScanPayload {
    public let scannedFolderCount: Int
    public let findings: [MCPPackageCveLanguageFindingPayload]
    public let acceptance: MCPVulnerabilityAcceptancePayload
    /// Pinned dependencies read from the lockfiles, by ecosystem.
    public let dependencyCountByEcosystem: [String: Int]
    /// Ecosystems that have dependencies but no CVE map on this Mac. Those dependencies were not checked, so an
    /// empty `findings` says nothing about them.
    public let ecosystemsWithoutMap: [String]
    /// あるのに読めなかったフォルダーとファイルの数(なければ省く)。その中は調べていないので、`findings` が空でも「問題なし」ではない。
    public var unreadableCount: Int? = nil
    public var unreadableNote: String? = nil
    /// そのうち、許可ではなく中身の形(大きすぎる・入れ子が深すぎる・壊れている)のせいで読めなかったファイル。
    public var unreadableFiles: [String]? = nil
}

public struct MCPPackageLifecycleScriptFindingPayload: Codable, Equatable {
    public let packageName: String
    public let packageVersion: String
    public let scriptName: String
    public let scriptCommand: String
    public let relativePath: String
    /// Reference-only heuristic — see `PackageCveScriptScan`'s doc comment.
    /// Never a threat verdict.
    public let isDangerPattern: Bool
    /// Which heuristic pattern matched (e.g. "curl | sh"), or nil when
    /// `isDangerPattern` is false.
    public let dangerPatternLabel: String?
}

/// Install-time code that appeared in a package since the state a person accepted in the RoamSwitch window.
public struct MCPPackageInstallDriftPayload: Codable, Equatable {
    public let packageName: String
    public let oldVersion: String?
    public let newVersion: String
    /// `script_added`, `script_changed`, `native_added` or `new_package_with_install_code`.
    public let kind: String
    public let scriptName: String?
    /// `high` or `medium`.
    public let severity: String
    public let dangerPatternLabel: String?
}

public struct MCPPackageLifecycleScriptScanResultPayload: Codable, Equatable, MCPUnreadableScanPayload {
    public let scannedFolderCount: Int
    public let findings: [MCPPackageLifecycleScriptFindingPayload]
    /// When the state the `drift` list compares with was accepted (ISO 8601); nil if no state was ever accepted,
    /// in which case `drift` is empty. This tool never accepts one, so an agent cannot accept its own change.
    public let baselineAcceptedAt: String?
    public let drift: [MCPPackageInstallDriftPayload]
    /// `node_modules` folders found now that the accepted state does not cover. `drift` skips them, so an empty
    /// `drift` says nothing about them. Empty when no state was ever accepted.
    public let uncoveredFolders: [String]
    /// Number of scripts that run at install time (the entries of `findings` not in `usuallyNotRun`, and `implicitBuilds`).
    public var installTimeCount: Int? = nil
    /// The entries of `findings` npm does not run: `prepare` of packages installed from a registry.
    public var usuallyNotRun: [MCPPackageLifecycleScriptFindingPayload]? = nil
    /// Packages with a `binding.gyp` and no `install` / `preinstall` script: npm runs `node-gyp rebuild` for them.
    public var implicitBuilds: [MCPPackageLifecycleScriptFindingPayload]? = nil
    /// あるのに読めなかったフォルダーとファイルの数(なければ省く)。その中は調べていないので、`findings` が空でも「問題なし」ではない。
    public var unreadableCount: Int? = nil
    public var unreadableNote: String? = nil
    /// そのうち、許可ではなく中身の形(大きすぎる・入れ子が深すぎる・壊れている)のせいで読めなかったファイル。
    public var unreadableFiles: [String]? = nil
}

public struct MCPTyposquatFindingPayload: Codable, Equatable {
    /// The project folder whose `package.json` declares the dependency.
    public let projectDir: String
    public let dependencyName: String
    public let suspectedTarget: String
    public let distance: Int
}

/// Result payload for `run_typosquat_scan` — a reference-only heuristic
/// match, never a verdict. See `TyposquatGuard`'s doc comment.
public struct MCPTyposquatScanResultPayload: Codable, Equatable, MCPUnreadableScanPayload {
    public let scannedFolderCount: Int
    public let findings: [MCPTyposquatFindingPayload]
    /// あるのに読めなかったフォルダーとファイルの数(なければ省く)。その中は調べていないので、`findings` が空でも「問題なし」ではない。
    public var unreadableCount: Int? = nil
    public var unreadableNote: String? = nil
    /// そのうち、許可ではなく中身の形(大きすぎる・入れ子が深すぎる・壊れている)のせいで読めなかったファイル。
    public var unreadableFiles: [String]? = nil
}

public struct MCPDependencySourceFindingPayload: Codable, Equatable {
    /// `pip_extra_index_url`, `npm_scope_not_pinned` or `release_age_gate_missing`.
    public let kind: String
    public let file: String
    /// 1-based line (pip); absent for npm.
    public let line: Int?
    /// Host of the index or registry, never with credentials.
    public let host: String
    /// `@acme` (npm); absent for pip.
    public let scope: String?
    /// npm: how many packages of the scope the lockfile resolves from `host`; 0 for pip.
    public let packageCount: Int
    /// `release_age_gate_missing` only: "npm", "pnpm", "yarn", "bun" or "uv" (`host` is empty then).
    public var manager: String? = nil
    /// `release_age_gate_missing` only: the setting that would turn the wait on, for that manager.
    public var setting: String? = nil
    /// `release_age_gate_missing` only, and only when true: a setting exists and is switched off (0, false).
    public var explicitlyDisabled: Bool? = nil
}

/// Result payload for `run_dependency_source_scan` — settings that allow dependency confusion, found by reading
/// files. It never asks a registry whether a name could be claimed. See `DependencySourceScan`.
public struct MCPDependencySourceScanResultPayload: Codable, Equatable, MCPUnreadableScanPayload {
    public let scannedFolderCount: Int
    public let findings: [MCPDependencySourceFindingPayload]
    public let note: String
    /// あるのに読めなかったフォルダーとファイルの数(なければ省く)。その中は調べていないので、`findings` が空でも「問題なし」ではない。
    public var unreadableCount: Int? = nil
    public var unreadableNote: String? = nil
    /// そのうち、許可ではなく中身の形(大きすぎる・入れ子が深すぎる・壊れている)のせいで読めなかったファイル。
    public var unreadableFiles: [String]? = nil
}

/// Result payload for `run_npm_audit_signatures` — unlike every other
/// package/CVE payload in this file, `rawOutput` is npm's own verbatim
/// command output rather than a hand-parsed structure: npm's exact wording
/// isn't a contract this app controls, so it's surfaced directly instead of
/// being fitted into a rigid schema that could silently misparse a future
/// npm version's phrasing.
public struct MCPNpmAuditSignaturesResultPayload: Codable, Equatable {
    public let enabled: Bool
    public let directory: String?
    public let rawOutput: String?
    public let exitCode: Int32?
    public let hasIssues: Bool?
    public let message: String
}

public struct MCPExposedPortsPayload: Codable, Equatable {
    public let isFirewallShielded: Bool
    public let ports: [MCPPortPayload]
    /// isFirewallShielded は RoamSwitch の保護レベル(全受信ブロック)の状態で、macOS自体のファイアウォール設定ではない。
    public var note: String = loc("isFirewallShieldedは、RoamSwitchの保護レベルが全受信ブロックかどうかを示します。macOS自体のファイアウォールの設定値ではありません。")
}

public struct MCPSecretFindingPayload: Codable, Equatable {
    public let type: String
    public let lineNumber: Int
    public let masked: String
    public let entropy: Double
    public let filePath: String?
}

public struct MCPFrontendFindingPayload: Codable, Equatable {
    public let kind: String
    public let file: String
    public let line: Int
    public let detail: String
    public let masked: String
}

/// What the `include_build_output` option of `audit_secrets` adds: the build output a web front end publishes.
public struct MCPFrontendScanPayload: Codable, Equatable {
    public let scannedDirs: [String]
    public let scannedFiles: Int
    public let truncated: Bool
    public let findings: [MCPFrontendFindingPayload]
}

public struct MCPAuditSecretsResultPayload: Codable, Equatable, MCPUnreadableScanPayload {
    public let findings: [MCPSecretFindingPayload]
    /// Present only when the caller asked for the build output as well.
    public var buildOutput: MCPFrontendScanPayload? = nil
    /// あるのに読めなかったフォルダーとファイルの数(なければ省く)。その中は調べていないので、`findings` が空でも「問題なし」ではない。
    public var unreadableCount: Int? = nil
    public var unreadableNote: String? = nil
    /// そのうち、許可ではなく中身の形(大きすぎる・入れ子が深すぎる・壊れている)のせいで読めなかったファイル。
    public var unreadableFiles: [String]? = nil
}

public struct MCPSecurityLogEventPayload: Codable, Equatable {
    public let timestamp: String
    public let process: String
    public let category: String
    public let severity: String
    public let message: String
}

public struct MCPTemplateAnomalyPayload: Codable, Equatable {
    public let template: String
    public let example: String
    public let count: Int
    public let zScore: Double
    public let isNew: Bool
}

/// What the log read could not deliver (see `SecurityLogReadStatus`). `unreadable` means the audit says nothing.
public struct MCPLogReadStatusPayload: Codable, Equatable {
    public let hoursRequested: Int
    public let hoursQueried: Int
    public let unreadable: Bool
    public let limited: Bool
    public let timedOut: Bool
    public let outputTruncated: Bool
    public let failureReason: String?
    public let exitStatus: Int32?
    public let linesLossy: Int
    public let linesUnparsable: Int

    public init(_ s: SecurityLogReadStatus) {
        hoursRequested = s.hoursRequested
        hoursQueried = s.hoursQueried
        unreadable = s.unreadable
        limited = s.limited
        timedOut = s.timedOut
        outputTruncated = s.outputTruncated
        failureReason = s.failureReason
        exitStatus = s.exitStatus
        linesLossy = s.linesLossy
        linesUnparsable = s.linesUnparsable
    }
}

public struct MCPSecurityLogAuditPayload: Codable, Equatable {
    public let timeWindowHours: Int
    public let totalEvents: Int
    public let sudoFailures: Int
    public let sshAttempts: Int
    public let gatekeeperBlocks: Int
    public let xprotectDetections: Int
    /// False when the log could not be read: nothing found is then not the same as clean.
    public let isClean: Bool
    /// Present only when part of the log was not examined, or none could be read.
    public let coverageNote: String?
    public let readStatus: MCPLogReadStatusPayload
    public let events: [MCPSecurityLogEventPayload]
    public let templateAnomalies: [MCPTemplateAnomalyPayload]
}

public struct MCPQuarantinedFilePayload: Codable, Equatable {
    public let originalPath: String
    public let quarantinedPath: String
    public let threatName: String
    public let quarantinedAt: String
    public let fileSize: Int64
    /// recorded: the vault's record has the original place. journal: the vault's record has lost this file; `originalPath` comes from
    /// the action journal. unknown: neither has it, and `originalPath` is empty.
    public var origin: String = "recorded"
}

public struct MCPQuarantineStatusPayload: Codable, Equatable {
    public let quarantineDirectory: String
    public let files: [MCPQuarantinedFilePayload]
    /// true: the vault's record could not be read (damaged, no permission); `files` then lists what is in the folder now
    /// (each with its `origin`), and an empty `files` does NOT mean that
    /// nothing is quarantined. `unreadableReason` (corrupt | permission_denied | read_failed) and `unreadableMessage`
    /// (in the app's language) are present only then.
    public var unreadable: Bool = false
    public var unreadableReason: String? = nil
    public var unreadableMessage: String? = nil
}

/// An answer that carries a stored record: `unreadable` and `unreadableMessage` say when the record could not be read.
protocol MCPUnreadableRecordPayload {
    var unreadable: Bool { get set }
    var unreadableMessage: String? { get set }
}

extension MCPUnreadableRecordPayload {
    mutating func markUnreadable(_ records: [StoredRecord]) {
        unreadable = !records.isEmpty
        unreadableMessage = records.isEmpty ? nil : records.map(\.message).joined(separator: "\n")
    }

    mutating func markUnreadable(_ record: StoredRecord?) {
        markUnreadable(record.map { [$0] } ?? [])
    }
}

/// フォルダーを走査する検査の答え。読めなかったものを添える(`SafeScanFS.detailingUnreadable`)。
protocol MCPUnreadableScanPayload {
    var unreadableCount: Int? { get set }
    var unreadableNote: String? { get set }
    var unreadableFiles: [String]? { get set }
}

extension MCPUnreadableScanPayload {
    mutating func markUnreadable(_ items: SafeScanFS.Unread) {
        guard !items.isEmpty else { return }
        unreadableCount = items.count
        unreadableNote = mcpUnreadableScanNote(items)
        unreadableFiles = mcpUnreadableFiles(items)
    }
}

let mcpUnreadableFilesShown = 20

/// 中身の形のせいで読めなかったファイルの場所(多ければ先頭だけ。件数は文に書く)。
func mcpUnreadableFiles(_ items: SafeScanFS.Unread) -> [String]? {
    items.shape.isEmpty ? nil : items.shape.sorted().prefix(mcpUnreadableFilesShown).map { MCPUntrustedText.sanitize($0) }
}

func mcpUnreadableScanNote(_ items: SafeScanFS.Unread) -> String {
    var lines: [String] = []
    if !items.access.isEmpty {
        lines.append("\(items.access.count) folder(s) or file(s) exist but could not be read and were NOT examined, so an empty `findings` does not mean there is no problem in them. Tell the person, and check the access rights (Files and Folders / Full Disk Access in System Settings, or the owner and mode).")
    }
    if !items.shape.isEmpty {
        let shown = items.shape.count > mcpUnreadableFilesShown ? " (the first \(mcpUnreadableFilesShown) are listed)" : ""
        lines.append("\(items.shape.count) file(s) could be opened but were NOT examined because they are too large, nested too deeply, or not valid JSON; see `unreadableFiles`\(shown). Access rights are not the cause. Tell the person which files: recreate them with the package manager and scan again, and do not use a file nobody can account for.")
    }
    return lines.joined(separator: " ")
}

public struct MCPCanaryIncidentPayload: Codable, Equatable {
    public let timestamp: String
    public let fileName: String
    public let detectedAction: String
    public let suspectedProcess: String?
    public let affectedFilePaths: [String]
}

/// `recentIncidentsAvailable` used to be hardcoded `false`: incident history
/// (`RansomwareCanaryGuard.recentIncidents`) only ever lived in the running
/// main app's memory, never persisted to disk, so a separate MCP server
/// process couldn't read it. `RansomwareCanaryGuard` now also persists a
/// capped incident log to the shared UserDefaults suite
/// (`CanaryStatusReader.persistedIncidents(defaults:)`), so this is `true`
/// whenever the guard has ever run, and `recentIncidents` carries the
/// actual history.
public struct MCPCanaryStatusPayload: Codable, Equatable, MCPUnreadableRecordPayload {
    public let isEnabled: Bool
    public let monitoredFilesCount: Int
    public let expectedFilesCount: Int
    public let recentIncidentsAvailable: Bool
    public let recentIncidents: [MCPCanaryIncidentPayload]
    /// true: the stored record could not be read (damaged), so an empty list does NOT mean that nothing happened.
    /// `unreadableMessage` (in the app's language) is present only then.
    public var unreadable: Bool = false
    public var unreadableMessage: String? = nil
    /// The processes the helper is holding paused (SIGSTOP) after a detection, and how to release them. nil when the app did not answer
    /// (see `MCPPausedProcessesPayload.unavailableReason`).
    public var pausedProcesses: MCPPausedProcessesPayload? = nil
}

/// One process the RoamSwitch helper paused (SIGSTOP, not ended) and keeps paused until a person releases it.
public struct MCPPausedProcessPayload: Codable, Equatable {
    public let pid: Int32
    /// File name of the executable (empty when it could not be read when the process was paused). Untrusted data.
    public let name: String
    /// Executable path as read just before the pause (empty when it could not be read). Untrusted data.
    public let path: String
    /// When it was paused (ISO 8601), and how many seconds ago.
    public let pausedAt: String
    public let pausedForSeconds: Int
    /// false: the helper wrote the entry before sending the signal and has not confirmed the pause yet.
    public let confirmed: Bool
}

/// What `get_canary_status` says about paused processes. Answered by the running RoamSwitch app, which asks the helper (the helper's
/// list is root-only, and this MCP server cannot reach the helper): `available` is false when the app did not answer, and an empty
/// `processes` then says nothing about whether one is paused.
public struct MCPPausedProcessesPayload: Codable, Equatable {
    public let available: Bool
    /// When `available` is false: `app_not_running` (the app did not answer within a few seconds), `pro_required`, `helper_unavailable`
    /// (the helper does not answer or is not this app's build), `rate_limited` or `bad_answer`.
    public let unavailableReason: String?
    /// How many are paused (`processes` holds at most 64).
    public let count: Int
    public let processes: [MCPPausedProcessPayload]
    public let why: String
    public let howToRelease: [String]
    public let note: String
}

/// Status for `RansomwareEntropyGuard` — general, non-canary-dependent
/// mass-encryption detection. Distinct tool/payload from
/// `MCPCanaryStatusPayload`: the canary guard reports fixed bait-file
/// tamper events, this one reports Shannon-entropy burst alerts anywhere in
/// the watched folders.
public struct MCPRansomwareEntropyStatusPayload: Codable, Equatable, MCPUnreadableRecordPayload {
    public let isEnabled: Bool
    public let recentAlertsAvailable: Bool
    public let recentAlerts: [MCPRansomwareEntropyAlertPayload]
    /// true: the stored record could not be read (damaged), so an empty list does NOT mean that nothing happened.
    /// `unreadableMessage` (in the app's language) is present only then.
    public var unreadable: Bool = false
    public var unreadableMessage: String? = nil
    /// The programs the person keeps out of the pause (read only: nothing here can change the list; it is edited in the app with
    /// an administrator password).
    public var userAllowlist: MCPRansomwareUserAllowlistPayload? = nil
    /// The folders the person keeps out of the guard's count (read only; edited in the app with an administrator password).
    public var userExcludedFolders: MCPRansomwareExcludedFoldersPayload? = nil
}

/// The user's exclusion list for the ransomware guard (`RansomwareProgramAllowlist`, a root-owned file).
public struct MCPRansomwareUserAllowlistPayload: Codable, Equatable {
    public let count: Int
    public let programs: [MCPRansomwareAllowedProgramPayload]
    public let recentChanges: [MCPRansomwareAllowlistChangePayload]
    /// true: the list file exists but cannot be trusted (unreadable, damaged, or not root-owned). Nothing is excluded while it is.
    public let unreadable: Bool
    public let note: String

    static func make(_ read: RansomwareProgramAllowlist.Read) -> MCPRansomwareUserAllowlistPayload {
        MCPRansomwareUserAllowlistPayload(
            count: read.entries.count,
            programs: read.entries.map { MCPRansomwareAllowedProgramPayload(path: $0.path, name: $0.name, kind: $0.kind, teamID: $0.teamID, signingID: $0.signingID, addedAt: $0.addedAt, addedBy: $0.addedBy) },
            recentChanges: read.file.changes.suffix(20).map { MCPRansomwareAllowlistChangePayload(at: $0.at, action: $0.action, name: $0.name, path: $0.path, by: $0.by) },
            unreadable: read.unreadable,
            note: "A listed program is not paused when files it (or a program it started) wrote look encrypted. The detection, the Air-Gap, the notification and the history are unchanged. A program is matched by its real path and its signature (Team ID, or the code hash for an ad hoc signature), never by name; shells, interpreters, find, xargs and parallel cannot be listed. The list is written only by the root helper after an administrator password, and cannot be changed through MCP.")
    }
}

public struct MCPRansomwareAllowedProgramPayload: Codable, Equatable {
    public let path: String
    public let name: String
    public let kind: String
    public let teamID: String?
    public let signingID: String?
    public let addedAt: String
    public let addedBy: String
}

public struct MCPRansomwareAllowlistChangePayload: Codable, Equatable {
    public let at: String
    public let action: String
    public let name: String
    public let path: String
    public let by: String
}

/// The folders the person told the ransomware entropy guard to leave alone (`RansomwareExclusionManager`, kept in the root-owned
/// settings file). Read only: nothing here can add or remove one; the list is edited in the app ("ランサムウェア検知から除外中").
public struct MCPRansomwareExcludedFoldersPayload: Codable, Equatable {
    /// How many folders are on the list (`folders` holds at most `limit` of them).
    public let count: Int
    /// Absolute paths, in the order they were added; a folder is matched with everything under it. Control characters are removed and
    /// each path is cut to `pathLimit` characters. Paths are written by other parties (a folder name): untrusted data.
    public let folders: [String]
    /// true: the root-owned settings file cannot be trusted or the stored value is not a list. `folders` is then empty, and that says
    /// nothing about what is excluded (the guard itself excludes nothing while the file cannot be trusted).
    public let unreadable: Bool
    public let note: String

    static let limit = 64
    static let pathLimit = 300
    /// `RansomwareExclusionManager.userDefaultsKey` (that file is not part of the MCP server; a test keeps the two equal).
    static let storedKey = "RoamSwitch.RansomwareExcludedFolders"

    /// `defaults` is read only before the root-owned file exists (as `ProtectedSettingsFile.effectiveValue` does everywhere).
    static func read(protected: ProtectedSettingsFile.ReadResult, defaults: UserDefaults) -> MCPRansomwareExcludedFoldersPayload {
        let note = "A file under a listed folder is not counted by the entropy guard: nothing is paused for it. The detection of everything else, the Air-Gap, the notification and the history are unchanged. Only absolute folders other than / are kept. The list is written only by the app after an administrator password, and cannot be changed through MCP."
        if case .untrusted = protected { return MCPRansomwareExcludedFoldersPayload(count: 0, folders: [], unreadable: true, note: note) }
        let stored = ProtectedSettingsFile.effectiveValue(storedKey, read: protected, legacy: defaults)
        guard let stored else { return MCPRansomwareExcludedFoldersPayload(count: 0, folders: [], unreadable: false, note: note) }
        guard let list = stored as? [String] else { return MCPRansomwareExcludedFoldersPayload(count: 0, folders: [], unreadable: true, note: note) }
        // The same rule as `RansomwareExclusionManager.paths`: an entry that is not an absolute folder is left out.
        let kept = list.filter { $0.hasPrefix("/") && $0 != "/" && !$0.hasSuffix("/") }
        let shown = kept.prefix(limit).map { String(MCPUntrustedText.stripped($0).prefix(pathLimit)) }
        return MCPRansomwareExcludedFoldersPayload(count: kept.count, folders: shown, unreadable: false, note: note)
    }
}

public struct MCPRansomwareEntropyAlertPayload: Codable, Equatable {
    public let timestamp: String
    public let processLabel: String
    public let affectedFilePaths: [String]
    public let averageEntropy: Double
}

/// Wraps `ForensicBundleSummary` (see `ForensicCaptureManager.swift`) for
/// the `get_forensic_evidence_bundles` MCP tool.
public struct MCPForensicEvidenceBundlesPayload: Codable, Equatable {
    public let bundles: [ForensicBundleSummary]
    /// False when `chain.log` was edited or truncated: `chainBrokenAt` names the first bundle that no longer follows.
    public var chainOk: Bool = true
    public var chainBrokenAt: String? = nil
    /// Bundles the chain names that are no longer on disk.
    public var missingBundles: [String] = []
    /// The end of the chain now: `seq` (the number of lines) and the hash of the last one. Keep it outside this Mac;
    /// pass it back as `witness` (`SEQ:HASH`) later. Left out when the chain is empty or broken. Same name and shape
    /// as the Linux edition's `chainHead`.
    public var chainHead: MCPChainHeadPayload? = nil
    /// Only when `witness` was passed: `consistent`, `truncated` (the chain has fewer lines than the witness says),
    /// `diverged` (that line has another hash), `in_broken_log` (the head is from a log in `earlierBrokenLogs`),
    /// `invalid` (not `SEQ:HASH`) or `chain_broken`.
    public var chainWitness: String? = nil
    /// Logs that were found broken and kept under another name; a new log was started after each. Left out when there
    /// is none. `chainOk` is about the log in use now, so read this too.
    public var earlierBrokenLogs: [MCPBrokenEvidenceLogPayload]? = nil
    /// true: `chain.log` は在るが読めなかった。`chainOk` は false になるが、書き換えられたという意味ではない。
    public var chainUnreadable: Bool? = nil
    /// true: 証拠のフォルダーは在るが一覧を取れなかった。`bundles` が空でも、証拠がないという意味ではない。
    public var folderUnreadable: Bool? = nil
    /// manifest.json を読めず、`bundles` に出せなかったバンドルの名前(調べた範囲の中だけ)。
    public var unreadableBundles: [String]? = nil
}

/// One evidence log that stopped following on, kept beside the bundles.
public struct MCPBrokenEvidenceLogPayload: Codable, Equatable {
    public let file: String
    public let sha256: String
    /// `kept` (as it was when the new log began), `altered` (changed since), `missing` (gone) or `not_recorded` (the log
    /// in use does not name it).
    public let status: String
    /// The first line that does not follow.
    public let brokenAt: String?
}

/// The end of the evidence chain (`chain.log`): the number of lines and the hash of the last one.
public struct MCPChainHeadPayload: Codable, Equatable {
    public let seq: Int
    public let chain: String
}

/// Wraps `ActiveVulnScan.ProbeStatus` for the
/// `get_vulnerability_scan_history` MCP tool — same wire shape
/// (`{"probes": [...]}`) as the Linux edition's equivalent tool, so a
/// consumer reading both doesn't need platform-specific parsing.
public struct MCPVulnerabilityScanHistoryPayload: Codable, Equatable, MCPUnreadableRecordPayload {
    public let probes: [ActiveVulnScan.ProbeStatus]
    /// true: the stored record could not be read (damaged), so an empty list does NOT mean that nothing happened.
    /// `unreadableMessage` (in the app's language) is present only then.
    public var unreadable: Bool = false
    public var unreadableMessage: String? = nil
}

/// Wraps `PersistedHoneytokenEvent` for the `get_honeytoken_status` MCP tool.
public struct MCPHoneytokenStatusPayload: Codable, Equatable, MCPUnreadableRecordPayload {
    public let isEnabled: Bool
    public let recentEventsAvailable: Bool
    public let recentEvents: [MCPHoneytokenEventPayload]
    /// How many decoy files are really in place, and why the others are not. A guard that is on with `placed` 0 watches
    /// nothing. Absent until the app has placed once.
    public var placement: MCPDecoyPlacementPayload? = nil
    /// true: the stored record could not be read (damaged), so an empty list does NOT mean that nothing happened.
    /// `unreadableMessage` (in the app's language) is present only then.
    public var unreadable: Bool = false
    public var unreadableMessage: String? = nil
}

public struct MCPDecoyPlacementPayload: Codable, Equatable {
    public let placed: Int
    public let expected: Int
    /// Paths that hold a file that is not ours: left alone, not watched.
    public let realFilesKept: Int
    /// Paths that are a symbolic link or a special file: left alone.
    public let specialSkipped: Int
    public let writeFailed: Int
    public let at: String

    init(_ record: DecoyPlacementRecord) {
        placed = record.placed
        expected = record.expected
        realFilesKept = record.realFilesKept
        specialSkipped = record.specialSkipped
        writeFailed = record.writeFailed
        at = ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: record.at))
    }

    var record: DecoyPlacementRecord {
        DecoyPlacementRecord(placed: placed, expected: expected, realFilesKept: realFilesKept, specialSkipped: specialSkipped, writeFailed: writeFailed, at: 0)
    }
}

public struct MCPHoneytokenEventPayload: Codable, Equatable {
    public let timestamp: String
    public let path: String
    public let kind: String
    public let suspectedProcess: String
}

/// Wraps `PersistedBrowserCredentialEvent` for the
/// `get_browser_credential_watch_status` MCP tool.
public struct MCPBrowserCredentialWatchStatusPayload: Codable, Equatable, MCPUnreadableRecordPayload {
    public let isEnabled: Bool
    public let recentEventsAvailable: Bool
    public let recentEvents: [MCPBrowserCredentialEventPayload]
    /// true: the stored record could not be read (damaged), so an empty list does NOT mean that nothing happened.
    /// `unreadableMessage` (in the app's language) is present only then.
    public var unreadable: Bool = false
    public var unreadableMessage: String? = nil
}

public struct MCPBrowserCredentialEventPayload: Codable, Equatable {
    public let timestamp: String
    public let path: String
    public let suspectedProcess: String
}

/// The history of notifications RoamSwitch has sent over the past 7 days,
/// most recent first — `NotificationHistoryEntry` mirrors
/// `roamswitch_core::notification_history::NotificationHistoryEntry` in the
/// Linux edition, and this wrapper matches that edition's MCP tool response
/// shape (`{"notifications": [...]}`).
public struct MCPNotificationHistoryPayload: Codable, Equatable {
    public let notifications: [NotificationHistoryEntry]
    /// true: the stored history could not be read, so an empty `notifications` does NOT mean that nothing was sent.
    /// `unreadableMessage` (in the app's language) is present only then.
    public var unreadable: Bool = false
    public var unreadableMessage: String? = nil
}

/// The words for a history that could not be read (the window and the MCP answer). Here, not in the view, because the
/// MCP server target compiles this file and not the view.
enum NotificationHistoryText {
    static var unreadable: String {
        loc("通知履歴を確認できません。保存されている履歴が壊れていて読み込めませんでした。次の通知を記録するとき、壊れた履歴は消さずに別の名前で残します。")
    }
}

public struct MCPPortAnomalyIncidentPayload: Codable, Equatable {
    public let timestamp: String
    public let port: Int
    public let processName: String
    public let pid: Int
    public let executablePath: String?
}

/// `autoIsolatedPorts` is a present-tense snapshot with no timestamps;
/// nothing used to distinguish it from the timestamped `incidents` list
/// once both landed in the same object, which is exactly what let a local
/// LLM fold a long-isolated, unrelated port into a live incident's
/// narrative during a fire drill (same bug, same fix, as the Linux
/// edition). The two `*Note` fields are additive rather than a
/// restructuring — the existing flat fields are kept as-is so this stays
/// source-compatible with anything already decoding this type.
public struct MCPPortAnomalyIncidentsPayload: Codable, Equatable, MCPUnreadableRecordPayload {
    public let incidentsNote: String
    public let isEnabled: Bool
    public let baselineCaptured: Bool
    public let currentPortStateNote: String
    public let autoIsolatedPorts: [Int]
    public let incidents: [MCPPortAnomalyIncidentPayload]
    /// root が持つ設定ファイルを読めなかったときだけ。`baselineCaptured` は、保存した値ではない。
    public var settingsNote: String? = nil
    /// true: the stored record could not be read (damaged), so an empty list does NOT mean that nothing happened.
    /// `unreadableMessage` (in the app's language) is present only then.
    public var unreadable: Bool = false
    public var unreadableMessage: String? = nil
}

/// One SSH login as `get_ssh_guard_incidents` reports it (an `Accepted` line of sshd's log).
public struct MCPSSHSessionPayload: Codable, Equatable {
    public let time: String
    public let user: String
    public let ip: String
    public let port: Int
    public let method: String
    public let keyType: String?
    public let fingerprint: String?
    /// Whether the connection was still open when the app last looked (the newest sessions only).
    public let active: Bool?
}

/// One SSH brute-force record. `kind`: `banned` (the source reached the limit and was banned),
/// `detected` (it reached the limit but nothing was banned; `note` says why), `successAfterFailures`
/// (a login succeeded from a source that had been failing; `session` is that login).
public struct MCPSSHGuardIncidentPayload: Codable, Equatable {
    public let timestamp: String
    public let kind: String
    public let source: String
    public let failureCount: Int
    public let windowSecs: Int
    public let banSecs: Int?
    public let ports: [Int]
    public let note: String?
    public let usersTried: [String]
    public let session: MCPSSHSessionPayload?
}

public struct MCPSSHBanPayload: Codable, Equatable {
    public let source: String
    public let expiresAt: String
    public let remainingSecs: Int
}

public struct MCPSSHGuardPayload: Codable, Equatable, MCPUnreadableRecordPayload {
    public let isEnabled: Bool
    public let attackTechnique: String
    public let incidentsNote: String
    public let incidents: [MCPSSHGuardIncidentPayload]
    public let statusNote: String
    public let statusAsOf: String?
    public let remoteLoginOn: Bool?
    public let watching: Bool?
    public let sshPorts: [Int]
    public let otherBanningTool: String?
    public let activeBans: [MCPSSHBanPayload]
    public let sessionsNote: String
    public let recentSessions: [MCPSSHSessionPayload]
    /// true: the stored record could not be read (damaged), so an empty list does NOT mean that nothing happened.
    /// `unreadableMessage` (in the app's language) is present only then.
    public var unreadable: Bool = false
    public var unreadableMessage: String? = nil
}

/// Field-for-field mirror of `SensorAuditFinding` (`Shared/HelperProtocol.swift`),
/// itself a mirror of `roamswitch-sensor`'s `ScanFinding`.
public struct MCPSensorAuditFindingPayload: Codable, Equatable {
    public let port: Int
    public let title: String
    public let recommendation: String
}

/// One outstanding or completed active-audit request this Mac made to a
/// paired RoamSwitch Sensor — mirrors `SensorAuditResult`. `status` is
/// "pending" / "completed" / "failed"; see that type's doc comment.
public struct MCPSensorAuditResultPayload: Codable, Equatable {
    public let requestId: String
    public let sensorName: String
    public let requestedAt: String
    public let status: String
    public let pullAttempts: Int
    public let findings: [MCPSensorAuditFindingPayload]
    /// Set only when `status == "failed"`: `"not_paired"` / `"invalid_signature"`
    /// (the Sensor explicitly rejected the pull — see `SensorAuditResult
    /// .failureReason`'s doc comment), `"not_found"`, or `"timed_out"`.
    public let failureReason: String?
}

public struct MCPSensorAuditResultsPayload: Codable, Equatable {
    public let pairedSensorCount: Int
    public let results: [MCPSensorAuditResultPayload]
    /// true: the helper's paired-Sensor or audit-result file exists but could not be read, so a 0 count or an empty
    /// `results` does NOT mean that nothing is paired or recorded. `unreadableMessage` (in the app's language) and
    /// `unreadableFiles` (paths) are present only then.
    public var unreadable: Bool = false
    public var unreadableMessage: String? = nil
    public var unreadableFiles: [String]? = nil
}

public struct MCPRuntimeThreatIncidentPayload: Codable, Equatable {
    public let timestamp: String
    public let process: String
    public let category: String
    public let severity: String
    public let message: String
}

/// Mac equivalent of the Linux eBPF Runtime Guard's status/incident MCP
/// tool — scoped to a single latest incident, not a history array, matching
/// `RuntimeThreatContainmentManager`'s own single-`lastIncident` design.
public struct MCPRuntimeThreatStatusPayload: Codable, Equatable {
    public let isEnabled: Bool
    public let isIsolated: Bool
    public let lastContainmentDate: String?
    public let lastIncident: MCPRuntimeThreatIncidentPayload?
    /// true: 直近の検知の記録は在るが読めなかった。`lastIncident` が無いのは、検知がなかったという意味ではない。
    public var lastIncidentUnreadable: Bool? = nil
}

public struct MCPGuardEntryPayload: Codable, Equatable {
    public let key: String
    public let enabledInSettings: Bool
    /// `true` when no value is stored for this toggle (the user never
    /// changed it), so `enabledInSettings` is the guard's own built-in
    /// default. Optional for wire compatibility with pre-1.9.25 clients.
    public let usingDefault: Bool?
    /// `on`, `off`, `partial` or `unknown`. Unlike `enabledInSettings` (the toggle), this says whether the guard can
    /// see its input: a guard whose reader cannot read its source is `off`, one that lost input within the last day
    /// is `partial`, one that has not reported is `unknown`. Absent from older builds.
    public var liveState: String? = nil
    /// Why `liveState` is not the state of the readers: `pro_not_active` (the guard needs Pro and Pro is not active),
    /// `helper_not_connected` (it needs the helper, or part of it does, and the app says the helper is not connected) or
    /// `helper_status_unknown` (it needs the helper and the app has not reported lately, so it may not be running) or
    /// `secure_dns_unreachable` (the DNS threat guard: this network does not reach the provider's servers, so the network's own DNS
    /// is in use and nothing is blocked at the name lookup; the guard says `off` until another network, or a reachable one) or
    /// `secure_dns_vpn` (the DNS threat guard: a WireGuard VPN whose config sets `DNS` is up, so the VPN's DNS is in use and whether
    /// malicious names are blocked depends on it; the guard says `off` until the VPN is disconnected, then sets its servers again) or
    /// `input_lost_recently` (`partial` only because input was lost within the last 24 hours; `liveStateDetail` says when the last loss was
    /// and how much was lost in all; the guard reads `on` again after 24 hours without a new loss).
    /// Absent when `liveState` is just the toggle and the readers.
    public var liveStateReason: String? = nil
    /// What `liveStateReason` is about, when it names a thing: for `secure_dns_unreachable`, the provider and its servers
    /// (`Quad9 (9.9.9.9 / 149.112.112.112)`). Absent otherwise.
    public var liveStateDetail: String? = nil
    /// For a guard that reads a stream or a file: what its reader(s) have lost. Absent for the others.
    public var readers: [MCPReaderHealthPayload]? = nil
    /// `ransomwareEntropyGuard` only: how many programs the person has on the exclusion list (not paused when files they wrote look
    /// encrypted; the detection, notice and history stay). `userExclusionsUnreadable`: the list file cannot be trusted, so nothing is
    /// excluded. Read only; the list is edited in the app with an administrator password.
    public var userExclusionCount: Int? = nil
    public var userExclusionsUnreadable: Bool? = nil
    /// `ransomwareEntropyGuard` only: the folders the person excluded from the guard (a file under one is not counted; the detection of
    /// everything else stays), at most 64 of `userExcludedFolderCount`. `userExcludedFoldersUnreadable` is true when the root-owned
    /// settings file cannot be trusted or read: the list is then empty and says nothing about what is excluded. Read only.
    public var userExcludedFolders: [String]? = nil
    public var userExcludedFolderCount: Int? = nil
    public var userExcludedFoldersUnreadable: Bool? = nil
    /// `beaconPeriodicityWatch` and `browserCredentialWatchGuard` only: what the person told the app to stop notifying about (the
    /// entries of the "stopped notices" lists, `userExclusionCount` of them; at most 64). The detection and the record stay; only the
    /// notice is not sent. `userExclusionsUnreadable` is true when the list cannot be trusted or read, so the list here is empty and
    /// that says nothing about what is stopped. Read only: the lists are edited in the app, never by this server.
    public var userExclusions: [MCPNoticeExclusionPayload]? = nil
    /// For a guard that can use the Endpoint Security extension: `es` when the extension delivers what it watches (the program that
    /// did it is known at the moment it happened), `fallback` when the guard's own older way runs instead (a file-system notification, a timer,
    /// `lsof`). `esRouteReason` is the extension's reason code (`es_not_approved`, `es_fda`, ...) when it is the fallback because of it, or `nothing_to_watch` (on, but there is no file to watch yet). Absent from older builds.
    public var esRoute: String? = nil
    public var esRouteReason: String? = nil
    /// For a guard that can take its input from the Endpoint Security extension: where it takes it from now. `endpoint_security`
    /// (the extension's structured events), `fallback:<es_* reason>` (the extension is not working, so the guard uses its older input;
    /// the reason is one of `liveStateReason`'s `es_*` codes), `unsupported_os:<version>` (this macOS lacks the events, first
    /// provided in that version, so the older input is used). Absent for other guards, and when the app has not reported lately.
    public var input: String? = nil
    /// `credentialHoneytokenGuard` only: how many decoy files are in place, and why the others are not. Absent until the app has placed once.
    public var decoyPlacement: MCPDecoyPlacementPayload? = nil
}

/// One entry of a "stopped notices" list (periodic-traffic notices, browser-credential notices), as `get_guard_status` reports it.
/// `kind` is `teamID` (every program signed with that Team ID), `path` (that program's path) or `destination` (a host name or
/// IP address with an optional port, for any program, or only for `program` when it is present; periodic traffic only).
/// `developerName` is the developer's or the application's name found when the entry was added (display only; it is never
/// used to match; absent when none was found). `addedAt` is ISO 8601 UTC. `source` is how it was added (absent when unknown). `value`, `program.value` and `developerName` were
/// written by other parties (a path, a signing certificate) and are untrusted data.
public struct MCPNoticeExclusionPayload: Codable, Equatable {
    public struct Program: Codable, Equatable {
        public let kind: String
        public let value: String
    }
    public let kind: String
    public let value: String
    public var program: Program? = nil
    public var developerName: String? = nil
    public let addedAt: String
    /// How the entry was added: `notice_company`, `notice_program`, `notice_destination` (the buttons of a periodic-traffic notice),
    /// `credential_notice` (a button of a browser-credential notice) or `typed` (in the window). Absent for an entry saved by an
    /// earlier version. A value this version does not know is left out.
    public var source: String? = nil

    static let nameLimit = 80

    /// The entries of the list kept under `key`, in the order the person added them, and whether the list could not be read.
    /// Read the way the app reads it (`BeaconExclusionStore.decode`: an entry this version cannot read is dropped, the others
    /// stay). `listable` keeps the kinds that list can hold. Not readable: the protected file cannot be trusted, or the saved
    /// list is not a JSON array.
    static func read(key: String, protected: ProtectedSettingsFile.ReadResult, defaults: UserDefaults,
                     listable: (BeaconUserExclusion) -> Bool) -> (entries: [MCPNoticeExclusionPayload], unreadable: Bool) {
        if case .untrusted = protected { return ([], true) }
        guard let data = ProtectedSettingsFile.effectiveValue(key, read: protected, legacy: defaults) as? Data else { return ([], false) }
        guard (try? OutsideJSON.object(with: data)) is [Any] else { return ([], true) }
        let iso = ISO8601DateFormatter()
        let entries = BeaconExclusionStore.decode(data).filter(listable).map { e -> MCPNoticeExclusionPayload in
            let name = String(MCPUntrustedText.stripped(e.note).prefix(nameLimit))
            return MCPNoticeExclusionPayload(kind: e.kind.rawValue, value: e.value,
                                             program: e.program.map { Program(kind: $0.kind.rawValue, value: $0.value) },
                                             developerName: name.isEmpty ? nil : name,
                                             addedAt: iso.string(from: Date(timeIntervalSince1970: TimeInterval(e.addedAt))),
                                             source: e.source.flatMap { BeaconExclusionSource.known.contains($0) ? $0 : nil })
        }
        return (entries, false)
    }
}

/// What one input source of a guard has lost (see `GuardReaderHealth`). Times are ISO 8601.
/// `gaps` counts the times the input stopped while it should have been flowing; nothing is replayed afterwards, so what
/// happened in between was not seen. `reason`: reader_not_running, start_refused, launch_failed, too_many_restarts,
/// permission, tool_missing, restarting, not_running, source_missing, unreadable_file, helper_unreachable, watch_failed.
public struct MCPReaderHealthPayload: Codable, Equatable {
    public let source: String
    public let unreadable: Bool
    public let reason: String?
    public let restarts: Int
    public let lastRestartAt: String?
    public let gaps: Int
    public let lastGapAt: String?
    public let linesDropped: UInt64?
    public let oversizeDropped: UInt64?
    /// Files the last scan or batch skipped because they could not be opened or read (nil where the guard has no such step),
    /// and when a scan last skipped one. The guard's detection is unchanged; those files were not looked at.
    public var filesUnreadable: Int? = nil
    public var filesUnreadableAt: String? = nil
    /// Folders the last scan could not list (everything below them was not looked at), and files it read only the start of.
    public var foldersUnreadable: Int? = nil
    public var filesTruncated: Int? = nil
    /// True when the last scan left part of what it should watch out because a limit was reached (more working copies
    /// than it keeps, a walk that stopped at its folder limit). nil where the guard has no such limit.
    public var scopeLimited: Bool? = nil
    /// Folders that arrived whole and were too large to be examined to the end (`skippedSamples` names them, reason `not_finished`).
    /// Scanning the folder by hand clears it.
    public var foldersNotFinished: Int? = nil
    /// Why the last read of a log query delivered only part of the window (`timeout`, `output_cap`, `exit_error`), and when
    /// (`readLimitedAt`); nil when it was whole. The scheduled log audit, and `es_extension_old` for the pre-exec block's
    /// notice log (an extension of an earlier build runs: denials trimmed away while the app was not running cannot be ruled out).
    public var readLimited: String? = nil
    public var readLimitedAt: String? = nil
    /// Examples of what the last scan could not examine, with the reason for each (`permission_denied`, `not_permitted`,
    /// `type_unreadable`, `too_large`, `not_found`, `name_taken`, `not_finished`, `other`); at most 5, replaced by every scan. The path is on this Mac.
    public var skippedSamples: [GuardSkippedItem]? = nil
    /// When a line or an event was last dropped (ISO 8601). nil where nothing was ever dropped.
    public var lastDropAt: String? = nil
    /// How many of `gaps` were times RoamSwitch itself (the app or its helper) was not running, and when the last one began
    /// (ISO 8601). nil when there was none.
    public var gapsWhileNotRunning: Int? = nil
    public var lastNotRunningAt: String? = nil
}

/// アプリが「Tailscale が使えるようになるのを待っている」と残す記録。別のプロセスの MCP が読む。
enum TailscaleWaitRecord {
    static let key = "RoamSwitch.TailscaleWaitingSince"
    /// これより古い記録は、アプリが動いていないかもしれないので使わない。
    static let freshSecs: TimeInterval = 150

    static func write(_ waiting: Bool, defaults: UserDefaults, now: Date = Date()) {
        if waiting { defaults.set(now.timeIntervalSince1970, forKey: key) } else { defaults.removeObject(forKey: key) }
    }

    /// 待っていると最後に記録してからの秒数。分からなければ nil。
    static func secondsAgo(defaults: UserDefaults, now: Date = Date()) -> Int? {
        guard defaults.object(forKey: key) != nil else { return nil }
        let age = now.timeIntervalSince1970 - defaults.double(forKey: key)
        return age >= 0 && age <= freshSecs ? Int(age) : nil
    }
}

/// アプリがいま当てている保護レベルと、その時刻。MCP サーバーは別のプロセスで、接続の種類や偽ルーターの疑いを見て
/// 下げたレベルを自分では計算できないので、アプリの記録を読む。
enum ActiveLevelRecord {
    static let key = "RoamSwitch.ActiveLevelInForce"
    /// アプリは 1 分ごとに書き直す。これより古い記録は、アプリが動いていないかもしれないので使わない。
    static let freshSecs: TimeInterval = 150

    /// `raisedByIsolation`: 人ではなく、自動の隔離が上げたレベル。
    static func write(_ level: SecurityLevel, raisedByIsolation: Bool = false, defaults: UserDefaults, now: Date = Date()) {
        defaults.set(["level": level.rawValue, "at": now.timeIntervalSince1970, "isolation": raisedByIsolation] as [String: Any], forKey: key)
    }

    static func read(defaults: UserDefaults, now: Date = Date()) -> (level: SecurityLevel, secondsAgo: Int, raisedByIsolation: Bool)? {
        guard let record = defaults.dictionary(forKey: key),
              let level = (record["level"] as? String).flatMap(SecurityLevel.init(rawValue:)),
              let at = record["at"] as? Double else { return nil }
        let age = now.timeIntervalSince1970 - at
        return age >= 0 && age <= freshSecs ? (level, Int(age), record["isolation"] as? Bool ?? false) : nil
    }
}

/// ヘルパーが使えなかった設定の一覧。root のファイルなので MCP サーバーは読めず、アプリが 1 分ごとに残したものを読む。
/// 名前、理由、いまの扱いだけで、中身とパスは入れない。
enum UnusableSettingsRecord {
    static let key = "RoamSwitch.UnusableSettings"

    static func write(_ list: [(name: String, reason: String, fallback: String)], defaults: UserDefaults, now: Date = Date()) {
        guard !list.isEmpty else {
            if defaults.object(forKey: key) != nil { defaults.removeObject(forKey: key) }
            return
        }
        defaults.set(["at": now.timeIntervalSince1970, "items": list.map { ["name": $0.name, "reason": $0.reason, "fallback": $0.fallback] }] as [String: Any], forKey: key)
    }

    static func read(defaults: UserDefaults, now: Date = Date()) -> (items: [MCPUnusableSettingPayload], secondsAgo: Int)? {
        guard let record = defaults.dictionary(forKey: key), let at = record["at"] as? Double,
              let items = record["items"] as? [[String: String]] else { return nil }
        func word(_ s: String?) -> String? {
            s.flatMap { !$0.isEmpty && $0.count <= 40 && $0.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_") } ? $0 : nil }
        }
        let shown = items.prefix(32).compactMap { item in
            word(item["name"]).flatMap { n in word(item["reason"]).flatMap { r in word(item["fallback"]).map { MCPUnusableSettingPayload(name: n, reason: r, fallback: $0) } } }
        }
        let age = now.timeIntervalSince1970 - at
        return shown.isEmpty || !age.isFinite || age < 0 || age > 1e9 ? nil : (shown, Int(age))
    }
}

public struct MCPUnusableSettingPayload: Codable, Equatable {
    public let name: String
    public let reason: String
    public let fallback: String
}

/// MCP の答えに出す保護レベル。`secondsAgo` が nil なら、アプリの記録がなく、設定から計算した値。
struct ReportedLevel: Equatable {
    let level: SecurityLevel
    let secondsAgo: Int?
    /// 自動の隔離が上げたレベル。
    var raisedByIsolation = false
    var source: String { secondsAgo == nil ? "calculated" : "app" }
}

/// Every field added after the original five is optional so older
/// RoamSwitchKit / MCP clients decoding the previous shape keep working.
public struct MCPGuardStatusPayload: Codable, Equatable {
    public let activeSecurityLevel: String
    public let activeSecurityLevelLabel: String
    public let isCurrentNetworkTrusted: Bool
    public let guards: [MCPGuardEntryPayload]
    /// "off" | "warn" | "block" (default "block").
    public let linkGuardMode: String?
    /// "wireguard" | "tailscale" (default "wireguard").
    public let vpnBackend: String?
    public let tailscaleExitNodeConfigured: Bool?
    /// "quad9" | "cloudflareSecurity" | "adguard" | "cleanBrowsing" (default "quad9").
    public let dnsThreatGuardProvider: String?
    /// "awayOnly" | "always" (default "awayOnly").
    public let dnsThreatGuardScope: String?
    /// Dev-server ports the user has isolated from the LAN, ascending.
    public let isolatedDevPorts: [Int]?
    public let usbStorageAllowedVolumeCount: Int?
    public let caveats: [String]
    /// When each signed data feed last updated and the last failure, if the last attempt failed. A feed that keeps
    /// failing leaves old data in use (a CVE scan against an old map, an old link list).
    public var feedUpdates: [MCPFeedUpdatePayload]? = nil
    /// The protection preset in force (Pro): which one the settings match. Read only: this server never changes it.
    public var preset: MCPPresetPayload? = nil
    /// What the `agent-check` PreToolUse hook judged on this account (`AgentCheckLog`'s counter): absent when this server
    /// did not read it.
    public var agentCheck: MCPAgentCheckPayload? = nil
    /// true: the app reported in the last few minutes that it is waiting for Tailscale to become usable and will then
    /// connect the VPN by itself. Absent when nothing was reported (which does not say that it is connected).
    public var tailscaleWaitingToConnect: Bool? = nil
    /// "app": the level the app is applying, as it last reported (`activeSecurityLevelSecondsAgo`). "calculated": the app
    /// has not reported lately, so the level was worked out from the settings and may differ from the one in force.
    public var activeSecurityLevelSource: String? = nil
    public var activeSecurityLevelSecondsAgo: Int? = nil
    /// "isolation": 自動の隔離が上げた。人が選んだものではない。ほかのときは出さない。
    public var activeSecurityLevelReason: String? = nil
    /// ヘルパーが読めなかった設定(`UnusableSettingsRecord`)。なければ出さない。
    public var unusableSettings: [MCPUnusableSettingPayload]? = nil
    public var unusableSettingsSecondsAgo: Int? = nil
}

/// The hook's counter for `get_guard_status`. `lastDecisionAt` nil with no `days` means no call has been judged on this
/// account: the hook is not installed, not turned on in the agent's settings, or the counter was removed. Allowed calls
/// are counted here but not written to `agent_check_log.jsonl`, which holds the ask and deny answers.
public struct MCPAgentCheckPayload: Codable, Equatable {
    public struct Day: Codable, Equatable {
        public let day: String
        public let allow: Int
        public let ask: Int
        public let deny: Int
    }
    /// RFC 3339 UTC.
    public let lastDecisionAt: String?
    /// Newest first, UTC days, at most 30.
    public let days: [Day]
    public let note: String

    static let fixedNote = "Calls the agent-check PreToolUse hook judged on this account, per UTC day, the last 30 days. lastDecisionAt null and no days: no call has been judged here (the hook is not installed, not turned on in the agent's settings, or the counter was removed). Allowed calls are counted here but not written to agent_check_log.jsonl, which holds the ask and deny answers."

    static let unreadableNote = "The counter file exists but could not be read, so no days are listed. This does NOT mean that no call was judged. " + fixedNote

    static func make(lastDecisionAt: String?, days: [(day: String, allow: Int, ask: Int, deny: Int)], unreadable: Bool = false) -> MCPAgentCheckPayload {
        MCPAgentCheckPayload(lastDecisionAt: lastDecisionAt,
                             days: days.sorted { $0.day > $1.day }.map { Day(day: $0.day, allow: $0.allow, ask: $0.ask, deny: $0.deny) },
                             note: unreadable ? unreadableNote : fixedNote)
    }
}

/// `get_guard_status`'s protection preset (RoamSwitch.Preset.*; the table is `ProtectionPresetTable`).
public struct MCPPresetPayload: Codable, Equatable {
    /// The preset the person applied last (`light`, `balanced`, `standard`, `maximum`), or nil when none was.
    public let selected: String?
    /// What the settings are now: `light`, `balanced`, `standard`, `maximum`, `default` (never chosen, nothing moved
    /// off the shipped defaults) or `custom` (changed one by one after, or without, a preset).
    public let matches: String
    /// True when the licence is not active: a preset can only be applied with Pro, and the guards it set are stopped.
    public let lockedByLicense: Bool
    /// The settings that differ from the preset `selected` names, by `get_guard_status` key where there is one (empty
    /// when `matches` is that preset).
    public let differsFromSelected: [String]
}

public struct MCPFeedUpdatePayload: Codable, Equatable {
    /// `packageCveMap`, `activeVulnCveMap`, `linkGuardFeed` or `webRules`.
    public let feed: String
    public let lastSuccessAt: String?
    /// Present only while the last attempt failed.
    public let lastError: String?
    public let lastErrorAt: String?
    /// Present (true) only when the feed is in use and has not been checked for a week (two for the CVE maps, which are
    /// fetched weekly), whether the checks worked or not. The updater is not running, so the data is ageing.
    public var stale: Bool? = nil

    static func make(feed: String, record: FeedUpdateRecord, stale: Bool = false) -> MCPFeedUpdatePayload {
        let iso = ISO8601DateFormatter()
        func time(_ t: Double?) -> String? { t.map { iso.string(from: Date(timeIntervalSince1970: $0)) } }
        return MCPFeedUpdatePayload(feed: feed, lastSuccessAt: time(record.lastSuccessAt),
                                    lastError: record.isFailing ? record.lastError : nil, lastErrorAt: record.isFailing ? time(record.lastErrorAt) : nil,
                                    stale: stale ? true : nil)
    }
}

/// One `ContainmentIncidentTimeline` entry. `source`/`actionTaken`/`status`
/// are stable identifiers; the `...Label` fields are localized.
/// `{"code": "...", "args": {...}}`: see `ContainmentSummaryCode`.
public struct MCPSummaryCodePayload: Codable, Equatable {
    public let code: String
    public let args: [String: String]
}

public struct MCPIncidentTimelineEventPayload: Codable, Equatable {
    public let id: String
    public let timestamp: String
    /// "arpSpoof" | "ransomwareCanary" | "runtimeThreat" | "portAnomaly" | "clickFix"
    public let source: String
    public let sourceLabel: String
    public let severity: String
    /// In the language shown now when the record has a `summaryCode` this build knows; otherwise the text as recorded.
    public let summary: String
    /// Added later, and left out when absent: the kind of sentence `summary` is and its values (the Linux edition's
    /// `summary_code` shape), so a reader can write it in its own language. Records made before it have none.
    public var summaryCode: MCPSummaryCodePayload? = nil
    public let processName: String?
    public let processID: Int32?
    public let attackTechnique: String?
    /// "air_gap" | "port_block" | ...
    public let actionTaken: String
    public let actionTakenLabel: String
    /// "open" | "released" | "autoTimeout" | "allowlisted"
    public let status: String
    public let resolvedAt: String?
    /// Added later, and left out when absent: the id of the record that caused this one (for example the detection an
    /// evidence capture was started for).
    public var parentEventID: String? = nil
    /// The first record of the chain this one belongs to.
    public var rootEventID: String? = nil
    /// Evidence bundles saved for this record: bundle folder name, optional file name, optional SHA-256. Never content.
    public var evidenceRefs: [MCPEvidenceRefPayload]? = nil
    /// true (else left out) when the guard's input was lost around this record's time: something related may not have
    /// been seen.
    public var blindNear: Bool? = nil
    /// The remote address the record is about (SSH source, port-scan source, reverse-shell peer), when it has one.
    public var sourceAddress: String? = nil
    /// The SSH session the process ran in, `<pid>@<start unix seconds>` of the outermost sshd.
    public var sshSession: String? = nil
    /// true (else left out) when this record's link to the one before it does not match (`chain`).
    public var chainBreak: Bool? = nil
}

/// The hash chain of the stored records (`IncidentChain`).
public struct MCPIncidentChainPayload: Codable, Equatable {
    public let intact: Bool
    public let verifiedCount: Int
    /// Records from before the chain existed: they start it and are not checked.
    public let legacyCount: Int
    public let breakEventIds: [String]
}

public struct MCPEvidenceRefPayload: Codable, Equatable {
    public let bundle: String
    public let artifact: String?
    public let sha256: String?
}

/// One reconciled incident: the timeline records that belong together, summarised. Built by
/// `MCPResponseFormatting.reconcileIncidents`; `events` stays the record of truth.
public struct MCPReconciledIncidentPayload: Codable, Equatable {
    /// The `rootEventID` the records share when they have one, else the id of the oldest record.
    public let incidentId: String
    public let firstTimestamp: String
    public let lastTimestamp: String
    public let eventCount: Int
    /// Ids of the records, oldest first. Look them up in `events`.
    public let eventIds: [String]
    /// Distinct `source` values, in the order they first appear.
    public let sources: [String]
    /// More than one guard recorded something for this incident.
    public let crossSource: Bool
    /// From the oldest record that names a process.
    public let processName: String?
    public let processID: Int32?
    /// The highest severity among the records.
    public let severity: String
    /// "open" when any detection is unresolved; otherwise the status of the last detection. "recorded" when the
    /// incident holds only evidence captures or expired risk acceptances (nothing to resolve).
    public let status: String
    public let attackTechniques: [String]
    /// Evidence bundles saved for the records (at most 8), no content.
    public var evidenceRefs: [MCPEvidenceRefPayload]? = nil
    /// The summary of the oldest record with the highest severity.
    public let summary: String
    /// Remote addresses of the records (left out when none).
    public var sourceAddresses: [String]? = nil
    /// SSH sessions of the records (left out when none).
    public var sshSessions: [String]? = nil
    /// true (else left out) when any record is `blindNear`.
    public var blindNear: Bool? = nil
}

public struct MCPIncidentTimelinePayload: Codable, Equatable {
    public let unresolvedCount: Int
    public let events: [MCPIncidentTimelineEventPayload]
    public let caveats: [String]
    /// The records grouped into incidents by `rootEventID` and by the same process within 15 minutes, newest first.
    /// A grouping aid: `events` is the record of truth.
    public var incidents: [MCPReconciledIncidentPayload] = []
    public var openIncidentCount: Int = 0
    /// `ok`, `missing` (no incident was ever recorded) or `unreadable` (the file exists but cannot be read: an empty
    /// `events` list then does NOT mean there were no incidents).
    public var recordFile: String? = nil
    /// Whether the links between the stored records check out. Left out when it was not checked.
    public var chain: MCPIncidentChainPayload? = nil
    /// Present when a record points at an evidence bundle: how each bundle stands against the anchor chain right now.
    /// Same name and shape as the Linux edition's `evidenceChecks`.
    public var evidenceChecks: [MCPEvidenceCheckPayload]? = nil
    public var evidenceChecksNote: String? = nil
    /// The end of the evidence chain and, when `witness` was passed, the check of it (see `MCPForensicEvidenceBundlesPayload`).
    public var chainHead: MCPChainHeadPayload? = nil
    public var chainWitness: String? = nil
    /// 以前につながらなくなって残した証拠の記録(`MCPForensicEvidenceBundlesPayload` と同じ)。
    public var earlierBrokenLogs: [MCPBrokenEvidenceLogPayload]? = nil
}

/// One evidence bundle named by timeline records, checked against `chain.log` (see `ForensicChain.check`).
public struct MCPEvidenceCheckPayload: Codable, Equatable {
    public let bundle: String
    /// `matches`, `bundle_missing`, `manifest_altered`, `ref_changed`, `chain_broken`, `anchor_removed`, `not_anchored` or `unchecked`.
    public let status: String
    /// The reference no longer matches the chain: every status except `matches` and `unchecked` (not being able to check is not a verdict).
    public let stale: Bool
    /// Only with `chain_broken`: the first bundle whose chain line does not follow. This edition names a bundle; the
    /// Linux edition gives a line number.
    public var chainBrokenAt: String? = nil
}

public struct MCPKnownNetworkPayload: Codable, Equatable {
    public let ssid: String
    public let gatewayCount: Int
    public let lastSeen: String
}

public struct MCPLookalikeNetworkPairPayload: Codable, Equatable {
    public let ssid: String
    public let similarTo: String
    public let editDistance: Int
}

public struct MCPNetworkHistoryPayload: Codable, Equatable, MCPUnreadableRecordPayload {
    public let knownNetworkCount: Int
    public let networks: [MCPKnownNetworkPayload]
    public let lookalikePairs: [MCPLookalikeNetworkPairPayload]
    public let caveats: [String]
    /// true: the history file could not be read, so a 0 count does NOT mean no network was seen.
    public var unreadable: Bool = false
    public var unreadableMessage: String? = nil
}

// MARK: - Pure formatting / decision functions

/// Reused by RoamSwitchMCPServer and, indirectly, tested here via
/// `@testable import RoamSwitch` (a separate `type: tool` target isn't a
/// practical XCTest target, so this file lives in the main app module and
/// is compiled into both targets — see project.yml).
public enum MCPResponseFormatting {
    private static let trustedNetworksKey = "RoamSwitch.trustedNetworks"
    private static let manualOverrideKey = "RoamSwitch.manualOverrideLevel"
    /// 手の指定より自動のレベルのほうが厳しい間は、自動のほうを使う印(`AppState.manualOverrideIsFloor`)。
    static let manualOverrideIsFloorKey = "RoamSwitch.manualOverrideIsFloor"
    /// Written by `DevicePostureTrust` (app) so the headless tools report the level the app really applies.
    static let postureLowersTrustKey = "RoamSwitch.DevicePosture.LowersTrust"
    private static let awaySecurityLevelKey = "RoamSwitch.awaySecurityLevel"

    static let portAnomalyGuardKey = "RoamSwitch.PortAnomalyGuardEnabled"
    static let arpSpoofAutoContainmentKey = "RoamSwitch.ARPSpoofAutoContainmentEnabled"
    static let usbKeyboardGuardKey = "RoamSwitch.USBKeyboardGuardEnabled"
    static let usbStorageGuardKey = "RoamSwitch.USBStorageGuardEnabled"
    static let bluetoothGuardKey = "RoamSwitch.BluetoothGuardEnabled"
    static let webMailDownloadGuardKey = "RoamSwitch.WebMailDownloadGuardEnabled"
    static let dnsThreatGuardKey = "RoamSwitch.DNSThreatGuardEnabled"
    static let runtimeThreatContainmentKey = "RoamSwitch.RuntimeThreatContainmentEnabled"
    // Keys below are verified against each guard's own `enabledKey` (see the
    // file named in the trailing comment); defaults mirror that guard's getter.
    static let ransomwareCanaryGuardKey = "RoamSwitch.RansomwareCanaryGuardEnabled"   // RansomwareCanaryGuard — false; Pro default-on
    static let ransomwareEntropyGuardKey = "RoamSwitch.RansomwareEntropyGuardEnabled" // RansomwareEntropyGuard — false; Pro default-on
    static let credentialHoneytokenGuardKey = "RoamSwitch.CredentialHoneytokenGuardEnabled" // CredentialHoneytokenGuard — false; Pro default-on
    static let reverseShellWatchKey = "RoamSwitch.ReverseShellWatchEnabled"           // ReverseShellWatchGuard — false; Pro default-on
    static let preExecBlockKey = "RoamSwitch.PreExecBlockEnabled"                     // ExecBlockGuard — false; Pro default-on (needs the extension's approval and Full Disk Access)
    static let networkSettingsWatchKey = "RoamSwitch.NetworkSettingsWatchEnabled"     // NetworkSettingsWatchGuard — false; Pro default-on
    static let beaconExclusionsKey = "RoamSwitch.BeaconPeriodicityWatch.Exclusions" // the stopped periodic-traffic notices (the key BeaconPeriodicityWatch keeps its list under)
    static let browserCredentialAllowKey = "RoamSwitch.BrowserCredentialWatch.Allow" // the stopped browser-credential notices (CredentialWatchAllow.listKey)
    static let browserCredentialWatchGuardKey = "RoamSwitch.BrowserCredentialWatchGuardEnabled" // BrowserCredentialWatchGuard — false; opt-in even for Pro
    static let credentialFileWatchGuardKey = "RoamSwitch.CredentialFileWatchEnabled"  // CredentialFileWatchGuard — false; Pro default-on (needs the extension's approval and Full Disk Access)
    static let logTamperWatchGuardKey = "RoamSwitch.LogTamperWatchEnabled"            // LogTamperWatchGuard — false; opt-in (needs the extension's approval and Full Disk Access)
    static let clickFixGuardKey = "RoamSwitch.ClickFixGuardEnabled"                   // ClickFixGuard — false
    static let execRecorderKey = "RoamSwitch.ExecRecorder.Enabled"                    // ExecRecorderManager — false (Pro, opt-in)
    static let dockerEventGuardKey = "RoamSwitch.DockerEventGuardEnabled"             // DockerEventGuard — false
    static let criticalPathFimKey = "RoamSwitch.CriticalPathFimEnabled"               // CriticalPathFimGuard — false; Pro default-on
    static let lockfileTamperGuardKey = "RoamSwitch.LockfileTamperGuardEnabled"       // LockfileTamperGuard — false; Pro default-on
    static let npmSupplyWatchKey = "RoamSwitch.NpmSupplyWatchEnabled"                 // NpmSupplyWatch — true (Pro; the menu item turns it off)
    static let agentSetupWatchKey = "RoamSwitch.AgentSetupWatchEnabled"               // AgentSetupWatch — true (Pro; needs an accepted state; the menu item turns it off)
    static let dependencyWatchKey = "RoamSwitch.DependencyWatchEnabled"               // DependencyWatch — true (Pro; the menu item turns it off)
    static let configRegressionNoticeKey = "RoamSwitch.ConfigRegressionNoticeEnabled" // ConfigRegressionNotice — true (every user; the menu item turns it off)
    /// The guards that can take their input from Endpoint Security events, and the use (`ESSystemUse`) of each: `get_guard_status` says
    /// where the input comes from now (`MCPGuardEntryPayload.input`). A test keeps the names equal to `ESSystemUse`'s.
    static let endpointSecurityInputUses: [String: String] = [
        "persistenceMonitor": "btm", "sshGuard": "ssh", "runtimeThreatContainment": "xprotect",
        "reverseShellWatch": "reverseShellHint", "dockerEventGuard": "dockerHint", "webWorkerCrashWatch": "webWorkerExit",
        "esAccountWatch": "sudo", "esInjectionWatch": "injection", "esQuarantineWatch": "quarantine",
    ]

    /// What the app wrote for the use (`ESSystemPathRecord`, in `Shared/ESSystemEvents.swift`, which this smaller module does not link: the
    /// key prefix and the 180-second freshness are repeated here and a test keeps them equal), if it is fresh.
    static func endpointSecurityInput(use: String, defaults: UserDefaults, now: Double) -> String? {
        guard let r = defaults.dictionary(forKey: "RoamSwitch.ESSystemPathV1." + use), let s = r["state"] as? String, let at = r["at"] as? Double,
              now - at <= 180, at - now <= 180 else { return nil }
        return s
    }

    /// The guards that are only the Endpoint Security extension's system-events client (`ESSystemWatch.guardKeys`; a test keeps the two equal).
    static let endpointSecurityWatchKeys: Set<String> = ["esAccountWatch", "esInjectionWatch", "esQuarantineWatch"]
    static let esInjectionWatchKey = "RoamSwitch.ESInjectionWatchEnabled"           // ESInjectionWatchGuard — false; opt-in even for Pro (needs the Endpoint Security extension)
    static let esQuarantineWatchKey = "RoamSwitch.ESQuarantineWatchEnabled"         // ESQuarantineWatchGuard — false; opt-in even for Pro (needs the Endpoint Security extension)
    static let esAccountWatchKey = "RoamSwitch.ESAccountWatchEnabled"               // ESAccountWatchGuard — false; opt-in even for Pro (needs the Endpoint Security extension)
    static let outboundScanWatchKey = "RoamSwitch.OutboundScanWatchEnabled"           // OutboundScanWatch — false; opt-in even for Pro (needs the system extension)
    static let beaconPeriodicityWatchKey = "RoamSwitch.BeaconPeriodicityWatchEnabled" // BeaconPeriodicityWatch — false; opt-in even for Pro (needs the system extension)
    static let portScanGuardKey = "RoamSwitch.PortScanGuardEnabled"                   // PortScanGuard — false; Pro default-on
    static let sshGuardKey = "RoamSwitch.SSHGuardEnabled"                             // SSHGuard — false; Pro default-on (works only while Remote Login is on)
    static let persistenceMonitorKey = "RoamSwitch.PersistenceMonitorEnabled"         // PersistenceMonitorGuard — true
    static let gatewayARPLockKey = "RoamSwitch.GatewayARPLockEnabled"                 // GatewayARPLockManager — false
    static let scheduledLogAuditKey = "RoamSwitch.ScheduledLogAuditEnabled"           // ScheduledLogAuditGuard — false; Pro default-on
    static let secretLeakAuditorKey = "RoamSwitch.SecretLeakAuditorEnabled"           // SecretLeakAuditor (clipboard) — true
    static let airGapAutoWiFiKillKey = "RoamSwitch.AirGapAutoWiFiKillEnabled"         // *ContainmentManager — true
    static let wireGuardVPNKey = "RoamSwitch.WireGuardVPNEnabled"                     // WireGuardVPNManager — false
    static let tailscaleKillSwitchKey = "RoamSwitch.VPNTailscaleKillSwitch"           // TailscaleVPNManager — false
    static let tailscaleExitNodeKey = "RoamSwitch.VPNTailscaleExitNode"               // TailscaleVPNManager
    static let vpnBackendKey = "RoamSwitch.VPNBackend"                                // VPNBackend — "wireguard"
    static let linkGuardModeKey = "RoamSwitch.LinkGuardMode"                          // LinkGuardManager — "block"
    static let linkGuardUpdatesKey = "RoamSwitch.LinkGuardUpdatesEnabled"             // LinkGuardManager — true
    static let dnsThreatGuardProviderKey = "RoamSwitch.DNSThreatGuardProvider"        // DNSThreatGuard — "quad9"
    static let dnsThreatGuardScopeKey = "RoamSwitch.DNSThreatGuardScope"              // DNSThreatGuard — "awayOnly"
    static let isolatedDevPortsKey = "RoamSwitch.IsolatedDevPorts"                    // DevServerIsolator — [Int]
    static let usbAllowedVolumesKey = "RoamSwitch.USBGuardAllowedVolumes"             // USBStorageGuard — JSON array

    // MARK: get_security_report

    /// Wi-Fiインターフェースはあるが SSID が取れなかった状態。「本当に未接続」と「位置情報の権限が無くて読めない」を
    /// 区別できないので、この読み取りは信頼できない。`get_security_report` の注意書きと
    /// `verify_security_findings` の inconclusive 判定で同じ条件を使う。
    public static func wifiReadingUnreliable(interfacePresent: Bool, ssidResolved: Bool) -> Bool {
        interfacePresent && !ssidResolved
    }

    static var wifiLocationCaveat: String {
        loc("Wi-Fi暗号化強度の判定は、位置情報の権限を持たないためこのツールからは行えない場合があります。「未接続」と表示されていても、実際にはOpen Wi-Fi等に接続している可能性があります。RoamSwitchアプリ本体の表示もあわせてご確認ください。")
    }

    /// 判定が「RoamSwitchでオンにしているか」という設定値で、実際に動作していることの実測ではない項目。
    /// `host_firewall` / `network_stealth_mode` と同じ扱い: 合否は設定どおりに出し(inconclusive にはしない)、
    /// 注意書きでその限界を明示する。
    static let configOnlyCheckIds: Set<String> = ["gateway_arp_lock", "malware_scanning", "dns_threat_guard", "usb_zero_trust"]

    static var configOnlyCaveat: String {
        loc("ゲートウェイARP固定・ダウンロード自動スキャン(マルウェア対策)・DNS脅威保護・USBガードの判定は、RoamSwitchでオンにしているかという設定値で、実際に動作して効いていることの実測ではありません。")
    }

    /// ARP監視が「問題なし」と言えるのは、登録済みの信頼ネットワークのゲートウェイMACと一致したときだけ。
    static var arpTrustedBaselineCaveat: String {
        loc("ARPスプーフィング監視は、登録済みの信頼ネットワークのゲートウェイMACと一致したときだけ「問題なし」と判定します。登録が無いと、このプロセス自身の観測だけでは偽装を見抜けないため確認できません (no_baseline)。")
    }

    static let trustedOpenCheckIds: Set<String> = ["host_firewall", "network_stealth_mode"]

    /// 保護レベルが信頼(open)だと、ファイアウォール/ステルスは設計上「対象外」。macOS側の状態が変わったわけではない。
    static var trustedOpenNotApplicableCaveat: String {
        loc("保護レベルが信頼(open)のため対象外です。macOSファイアウォール自体の状態は変更されていません。")
    }

    /// 非特権の lsof には root 所有のリスナーが出ない(この別プロセスは特権ヘルパーを持たない)。
    static var exposedPortsVisibilityCaveat: String {
        loc("外部公開ポートの判定は lsof の結果に基づきます。このツールを実行しているユーザーから見えるリスナーに限られ、root所有のものは見えません。")
    }

    static var exposedPortsUnmeasuredCaveat: String {
        loc("外部公開ポートは lsof の実行に失敗したため測定できていません。「公開ポートなし」という意味ではありません。")
    }

    /// `get_exposed_ports` / `run_active_vuln_scan` が lsof の失敗を空リスト(= ポートなし)で返さないためのエラー文。
    static var portListUnavailableMessage: String {
        loc("待ち受けポートの一覧を取得できませんでした (lsof の実行に失敗)。ポートが無いという意味ではありません。")
    }

    public static func makeSecurityReportPayload(
        report: ComprehensiveSecurityReport,
        wifiInterfacePresent: Bool,
        wifiSSIDResolved: Bool
    ) -> MCPSecurityReportPayload {
        var caveats: [String] = []
        // An interface exists but no SSID came back: ambiguous between
        // "genuinely not connected" and "no Location Services permission" —
        // a bare command-line tool can't be granted that permission the way
        // the app bundle can, so this reading can't be trusted either way.
        if wifiReadingUnreliable(interfacePresent: wifiInterfacePresent, ssidResolved: wifiSSIDResolved) {
            caveats.append(wifiLocationCaveat)
        }
        if report.items.contains(where: { $0.checkId == "exposed_ports" }) {
            caveats.append(exposedPortsVisibilityCaveat)
        }
        if report.items.contains(where: { $0.checkId == "exposed_ports" && $0.inconclusiveReason == "tool_failed" && !$0.isApplicable }) {
            caveats.append(exposedPortsUnmeasuredCaveat)
        }
        if report.items.contains(where: { configOnlyCheckIds.contains($0.checkId) }) {
            caveats.append(configOnlyCaveat)
        }
        if report.items.contains(where: { $0.checkId == "arp_spoof_monitor" && $0.inconclusiveReason == "no_baseline" }) {
            caveats.append(arpTrustedBaselineCaveat)
        }
        if report.items.contains(where: { trustedOpenCheckIds.contains($0.checkId) && !$0.isApplicable }) {
            caveats.append(trustedOpenNotApplicableCaveat)
        }

        return MCPSecurityReportPayload(
            score: report.score,
            grade: report.grade,
            totalChecks: report.totalChecks,
            passedChecks: report.passedChecks,
            items: report.items.map {
                MCPSecurityAuditItemPayload(
                    category: $0.category,
                    title: $0.title,
                    isPassed: $0.isPassed,
                    statusText: $0.statusText,
                    detail: $0.detail,
                    recommendation: $0.recommendation,
                    settingsURL: $0.settingsURL,
                    isApplicable: $0.isApplicable,
                    checkId: $0.checkId,
                    cisControl: $0.cisControlID,
                    nistCsf: $0.nistCsfCategories,
                    inconclusiveReason: SecurityCheckVerification.inconclusiveReason(of: $0)
                )
            },
            caveats: caveats,
            timestamp: ISO8601DateFormatter().string(from: report.timestamp)
        )
    }

    // MARK: verify_security_findings

    /// 1回に指定できる checkId の上限(超過分は無視して注意書きを付ける)。一度に直す指摘の数より十分大きく、
    /// 巨大な引数でレスポンスが膨らまないための歯止め。
    public static let maxVerifyCheckIds = 50
    /// 未知の checkId をそのまま返すときの最大文字数(入力はエージェント由来で信頼できない)。
    static let maxEchoedCheckIdLength = 64

    /// `verify_security_findings` の `checkIds` 引数の検証。省略・null は「全項目」(`ids == nil`)。
    /// 配列でない・文字列以外を含むものは不正(`isValid == false`)。空配列は `makeVerifyPayload` で全項目扱い。
    static func parseVerifyCheckIds(_ arguments: [String: Any]) -> (ids: [String]?, isValid: Bool) {
        guard let raw = arguments["checkIds"], !(raw is NSNull) else { return (nil, true) }
        guard let list = raw as? [Any], let ids = list as? [String] else { return (nil, false) }
        return (ids, true)
    }

    /// 全項目を再評価した `report` から、`requestedCheckIds`(nil/空 = 全項目)に絞って判定を作る純粋関数。
    /// 結果は指定順(重複は最初の1件)。レポートに無い id は、全体を失敗させず、その id だけ
    /// `inconclusive` + `unknown_check_id` にする。
    public static func makeVerifyPayload(
        report: ComprehensiveSecurityReport,
        requestedCheckIds: [String]?,
        wifiInterfacePresent: Bool,
        wifiSSIDResolved: Bool,
        /// アプリの診断が残した前回の測定(`FindingHistory.read`)。空なら、どの結果も `no_earlier_check`。
        history: [String: FindingHistoryEntry] = [:],
        /// The stored history is there but could not be read: every result is `no_earlier_check` because nothing was read.
        historyUnreadable: Bool = false
    ) -> MCPVerifySecurityFindingsPayload {
        var caveats: [String] = []
        if historyUnreadable { caveats.append(StoredRecord.findingHistory.message) }
        var itemsById: [String: SecurityAuditItem] = [:]
        for item in report.items where !item.checkId.isEmpty && itemsById[item.checkId] == nil {
            itemsById[item.checkId] = item
        }

        let selected: [String]
        if let requested = requestedCheckIds, !requested.isEmpty {
            // 長すぎる id は先に切り詰め、切り詰めた後の文字列で重複を除く(先頭64文字が同じ別々の id が
            // 同じ checkId の2行にならないように)。実在する checkId はどれも短いので、切り詰めても一致は変わらない。
            var seen = Set<String>()
            var ordered: [String] = []
            for raw in requested {
                let id = String(raw.prefix(maxEchoedCheckIdLength))
                if seen.insert(id).inserted { ordered.append(id) }
            }
            if ordered.count > maxVerifyCheckIds {
                ordered = Array(ordered.prefix(maxVerifyCheckIds))
                caveats.append(String(format: loc("一度に指定できる checkId は %d 件までです。それを超える分は無視しました。"), maxVerifyCheckIds))
            }
            selected = ordered
        } else {
            selected = report.items.map(\.checkId).filter { !$0.isEmpty }
        }

        let results: [MCPVerifiedFindingPayload] = selected.map { id in
            guard let item = itemsById[id] else {
                return MCPVerifiedFindingPayload(
                    checkId: String(id.prefix(maxEchoedCheckIdLength)),
                    title: "",
                    verdict: .inconclusive,
                    reason: "unknown_check_id",
                    statusText: "",
                    detail: "",
                    verificationStatus: VerifyFindingDiscipline.status(verdict: .inconclusive, reason: "unknown_check_id"),
                    rationale: VerifyFindingDiscipline.rationale(reason: "unknown_check_id"),
                    counterEvidence: nil,
                    severityChangesIf: nil
                )
            }
            let classification = SecurityCheckVerification.classify(item)
            let entry = history[item.checkId]
            let change = FindingHistory.change(verdict: classification.verdict, entry: entry)
            // The earlier measurement is shown for a conclusive verdict only: next to "could not observe" an old
            // failure would read as a current one.
            let previous = change == nil ? nil : entry?.last
            return MCPVerifiedFindingPayload(
                checkId: item.checkId,
                title: item.title,
                verdict: classification.verdict,
                reason: classification.reason,
                statusText: item.statusText,
                detail: item.detail,
                verificationStatus: VerifyFindingDiscipline.status(verdict: classification.verdict, reason: classification.reason),
                rationale: VerifyFindingDiscipline.rationale(reason: classification.reason, change: change, previousAt: previous?.at),
                counterEvidence: classification.verdict == .stillPresent ? VerifyFindingDiscipline.counterEvidence(checkId: item.checkId) : nil,
                severityChangesIf: classification.verdict == .stillPresent ? VerifyFindingDiscipline.severityChangesIf(checkId: item.checkId) : nil,
                change: change?.rawValue,
                previousVerdict: previous?.verdict,
                previousCheckedAt: previous.map { ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: $0.at)) }
            )
        }
        let evaluated = Set(results.filter { $0.reason != "unknown_check_id" }.map(\.checkId))

        if wifiReadingUnreliable(interfacePresent: wifiInterfacePresent, ssidResolved: wifiSSIDResolved),
           evaluated.contains("wifi_encryption_strength") {
            caveats.append(wifiLocationCaveat)
        }
        if !evaluated.isDisjoint(with: ["host_firewall", "network_stealth_mode"]) {
            caveats.append(loc("macOS ファイアウォールとステルスモードの判定は、RoamSwitchの保護レベル設定がそうなっているべき状態を示すもので、macOS自体のファイアウォール設定の実測値ではありません。"))
        }
        if evaluated.contains("exposed_ports") {
            caveats.append(exposedPortsVisibilityCaveat)
            if let ports = itemsById["exposed_ports"], ports.inconclusiveReason == "tool_failed", !ports.isApplicable {
                caveats.append(exposedPortsUnmeasuredCaveat)
            }
        }
        if !evaluated.isDisjoint(with: configOnlyCheckIds) {
            caveats.append(configOnlyCaveat)
        }
        if results.contains(where: { $0.verdict == .resolved && $0.change == FindingChange.noEarlierCheck.rawValue }) {
            caveats.append(loc("判定が「解消」で change が no_earlier_check の項目には、前回の測定の記録がないため、直したのか、元から当てはまらなかったのかは分かりません。記録するのは RoamSwitch アプリが自分の診断のあとに残す測定だけなので、アプリを起動して診断を実行してから、もう一度確認してください。"))
        }
        if results.contains(where: { $0.checkId == "arp_spoof_monitor" && $0.reason == "no_baseline" }) {
            caveats.append(arpTrustedBaselineCaveat)
        }
        if results.contains(where: { trustedOpenCheckIds.contains($0.checkId) && $0.reason == "not_applicable" }) {
            caveats.append(trustedOpenNotApplicableCaveat)
        }

        return MCPVerifySecurityFindingsPayload(
            results: results,
            caveats: caveats,
            timestamp: ISO8601DateFormatter().string(from: report.timestamp)
        )
    }

    // MARK: get_exposed_ports

    public static func makePortPayload(
        portInfo: ListeningPortInfo,
        auditResult: PortSecurityAuditResult?
    ) -> MCPPortPayload {
        MCPPortPayload(
            processName: MCPUntrustedText.sanitize(portInfo.processName),
            pid: portInfo.pid,
            port: portInfo.port,
            isGloballyExposed: portInfo.isGloballyExposed,
            executablePath: portInfo.executablePath.map { MCPUntrustedText.sanitize($0) },
            auditPerformed: auditResult != nil,
            overallRisk: auditResult?.overallRisk.rawValue,
            findings: (auditResult?.findings ?? []).map {
                MCPPortFindingPayload(
                    title: $0.title,
                    riskLevel: $0.riskLevel.rawValue,
                    description: $0.description,
                    recommendation: $0.recommendation
                )
            },
            httpHeaders: auditResult?.httpHeaders,
            aiRuntimes: (auditResult?.aiRuntimes).flatMap { $0.isEmpty ? nil : $0.map { MCPAIRuntimePayload(product: $0.product, confidence: $0.confidence.rawValue, basis: $0.basis) } }
        )
    }

    static func inventoryCode(_ state: PackageCveScan.InventoryState) -> String {
        switch state {
        case .brewMissing: return "brew_missing"
        case .brewFailed: return "brew_failed"
        case .read: return "read"
        }
    }

    // MARK: get_guard_status / activeSecurityLevel

    /// アプリがいま当てているレベル。アプリの新しい記録がなければ、設定からの計算(`resolveActiveSecurityLevel`)。
    /// ゲートウェイは、計算するときだけ調べる。
    static func activeLevel(gatewayMAC: @autoclosure () -> String?, defaults: UserDefaults, now: Date = Date()) -> ReportedLevel {
        if let record = ActiveLevelRecord.read(defaults: defaults, now: now) {
            return ReportedLevel(level: record.level, secondsAgo: record.secondsAgo, raisedByIsolation: record.raisedByIsolation)
        }
        return ReportedLevel(level: resolveActiveSecurityLevel(gatewayMAC: gatewayMAC(), defaults: defaults), secondsAgo: nil)
    }

    /// Replicates `AppState.activeSecurityLevel`'s UserDefaults-backed
    /// precedence (manual override > matched trusted network > away-level
    /// default) without touching `AppState` itself, which pulls in
    /// AppKit/Combine and isn't safe to compile into a headless CLI target.
    public static func resolveActiveSecurityLevel(
        gatewayMAC: String?,
        defaults: UserDefaults = .standard
    ) -> SecurityLevel {
        if let savedOverride = defaults.string(forKey: manualOverrideKey),
           let override = SecurityLevel(rawValue: savedOverride) {
            guard defaults.bool(forKey: manualOverrideIsFloorKey) else { return override }
            return override.stricter(automaticSecurityLevel(gatewayMAC: gatewayMAC, defaults: defaults))
        }
        return automaticSecurityLevel(gatewayMAC: gatewayMAC, defaults: defaults)
    }

    private static func automaticSecurityLevel(gatewayMAC: String?, defaults: UserDefaults) -> SecurityLevel {
        if let gatewayMAC,
           let data = defaults.data(forKey: trustedNetworksKey),
           let networks = try? JSONDecoder().decode([TrustedNetwork].self, from: data),
           let matched = networks.first(where: { $0.macAddress.caseInsensitiveCompare(gatewayMAC) == .orderedSame }) {
            // `DevicePostureTrust` holds a network registered as 信頼(オープン) at 標準保護 while this Mac shows signs of compromise.
            if matched.securityLevel == .open, defaults.bool(forKey: postureLowersTrustKey) { return .balanced }
            return matched.securityLevel
        }

        if let savedAway = defaults.string(forKey: awaySecurityLevelKey),
           let level = SecurityLevel(rawValue: savedAway) {
            return level
        }

        return .lockdown
    }

    public static func isCurrentNetworkTrusted(
        gatewayMAC: String?,
        defaults: UserDefaults = .standard
    ) -> Bool {
        guard let gatewayMAC,
              let data = defaults.data(forKey: trustedNetworksKey),
              let networks = try? JSONDecoder().decode([TrustedNetwork].self, from: data) else {
            return false
        }
        return networks.contains { $0.macAddress.caseInsensitiveCompare(gatewayMAC) == .orderedSame }
    }

    /// The feeds this Mac is using, i.e. the ones an updater is expected to check: the package CVE map and the web
    /// rules always; the link list while the link guard is on with its updates and Pro; the active-scan CVE map while
    /// the active scan is on.
    static func feedsInUse(defaults: UserDefaults) -> [String] {
        var feeds = [FeedUpdateStatusStore.packageCveMap, FeedUpdateStatusStore.webRules]
        let linkMode = LinkGuardMode(rawValue: defaults.string(forKey: linkGuardModeKey) ?? "") ?? .block
        let linkUpdates = defaults.object(forKey: linkGuardUpdatesKey) == nil ? true : defaults.bool(forKey: linkGuardUpdatesKey)
        if linkMode != .off, linkUpdates, defaults.bool(forKey: "RoamSwitch.IsProCache") { feeds.append(FeedUpdateStatusStore.linkGuardFeed) }
        if defaults.bool(forKey: ActiveVulnScan.enabledDefaultsKey) { feeds.append(FeedUpdateStatusStore.activeVulnCveMap) }
        return feeds
    }

    /// The feeds in use that the updaters have not checked for a week (two for the weekly CVE maps), with the time of
    /// the last check, oldest first. The Linux build's `signedUpdates` guard says the same for its update timer.
    static func staleFeeds(defaults: UserDefaults, now: Date = Date()) -> [(feed: String, lastRun: Double)] {
        feedsInUse(defaults: defaults).compactMap { feed in
            let record = FeedUpdateStatusStore.read(feed, defaults: defaults)
            guard FeedUpdateStatusStore.isStale(record, feed: feed, now: now), let run = FeedUpdateStatusStore.lastRun(record) else { return nil }
            return (feed, run)
        }.sorted { $0.lastRun < $1.lastRun }
    }

    public static func makeGuardStatusPayload(
        gatewayMAC: String?,
        defaults: UserDefaults = .standard,
        /// The root-kept settings (`ProtectedSettingsFile`) as read; absent: the preferences, as before the copy.
        protected: ProtectedSettingsFile.ReadResult = .absent,
        readerHealth: [String: GuardReaderHealth]? = nil,
        now: Date = Date(),
        environment: GuardEnvironment = .unchecked,
        agentSetupBaselineAccepted: Bool = false,
        agentCheck: MCPAgentCheckPayload? = nil
    ) -> MCPGuardStatusPayload {
        let reported = activeLevel(gatewayMAC: gatewayMAC, defaults: defaults, now: now)
        let level = reported.level
        let unusable = UnusableSettingsRecord.read(defaults: defaults, now: now)
        let health = readerHealth ?? GuardReaderHealthStore.all(defaults: defaults)
        let iso = ISO8601DateFormatter()
        func time(_ t: Double?) -> String? { t.map { iso.string(from: Date(timeIntervalSince1970: $0)) } }

        func entry(_ key: String, _ defaultsKey: String, defaultWhenUnset: Bool) -> MCPGuardEntryPayload {
            let isUnset = defaults.object(forKey: defaultsKey) == nil
            let enabled = isUnset ? defaultWhenUnset : defaults.bool(forKey: defaultsKey)
            return MCPGuardEntryPayload(key: key, enabledInSettings: enabled, usingDefault: isUnset,
                                        liveState: GuardReaderHealthStore.guardLiveState(guardKey: key, enabledInSettings: enabled, records: health, now: now.timeIntervalSince1970),
                                        readers: readers(for: key))
        }
        func readers(for key: String) -> [MCPReaderHealthPayload]? {
            let ids = GuardReaderHealthStore.sourceIDs(forGuard: key)
            guard !ids.isEmpty else { return nil }
            return ids.compactMap { id in
                health[id].map {
                    MCPReaderHealthPayload(source: id, unreadable: $0.unreadable, reason: $0.reason, restarts: $0.restarts,
                                           lastRestartAt: time($0.lastRestartAt), gaps: $0.gaps, lastGapAt: time($0.lastGapAt),
                                           linesDropped: $0.linesDropped, oversizeDropped: $0.oversizeDropped,
                                           filesUnreadable: $0.filesUnreadable, filesUnreadableAt: time($0.filesUnreadableAt),
                                           foldersUnreadable: $0.foldersUnreadable, filesTruncated: $0.filesTruncated,
                                           scopeLimited: $0.scopeLimited, foldersNotFinished: $0.foldersNotFinished, readLimited: $0.readLimited, readLimitedAt: time($0.readLimitedAt),
                                           skippedSamples: $0.skippedSamples, lastDropAt: time($0.lastDropAt),
                                           gapsWhileNotRunning: $0.gapsWhileDown, lastNotRunningAt: time($0.lastDownAt))
                }
            }
        }

        let storedLinkMode = defaults.string(forKey: linkGuardModeKey)
        let linkMode = LinkGuardMode(rawValue: storedLinkMode ?? "") ?? .block

        var guards: [MCPGuardEntryPayload] = []
        guards.append(entry("portAnomalyGuard", portAnomalyGuardKey, defaultWhenUnset: false))
        guards.append(entry("portScanGuard", portScanGuardKey, defaultWhenUnset: false))
        guards.append(entry("outboundScanWatch", outboundScanWatchKey, defaultWhenUnset: false))
        var beaconEntry = entry("beaconPeriodicityWatch", beaconPeriodicityWatchKey, defaultWhenUnset: false)
        let beaconStopped = MCPNoticeExclusionPayload.read(key: beaconExclusionsKey, protected: protected, defaults: defaults) { _ in true }
        beaconEntry.userExclusions = beaconStopped.entries
        beaconEntry.userExclusionCount = beaconStopped.entries.count
        beaconEntry.userExclusionsUnreadable = beaconStopped.unreadable
        guards.append(beaconEntry)
        guards.append(entry("sshGuard", sshGuardKey, defaultWhenUnset: false))
        guards.append(entry("arpSpoofAutoContainment", arpSpoofAutoContainmentKey, defaultWhenUnset: false))
        guards.append(entry("usbKeyboardGuard", usbKeyboardGuardKey, defaultWhenUnset: false))
        guards.append(entry("usbStorageGuard", usbStorageGuardKey, defaultWhenUnset: false))
        guards.append(entry("bluetoothGuard", bluetoothGuardKey, defaultWhenUnset: false))
        guards.append(entry("webMailDownloadGuard", webMailDownloadGuardKey, defaultWhenUnset: true))
        guards.append(entry("dnsThreatGuard", dnsThreatGuardKey, defaultWhenUnset: true))
        guards.append(entry("runtimeThreatContainment", runtimeThreatContainmentKey, defaultWhenUnset: false))
        guards.append(entry("ransomwareCanaryGuard", ransomwareCanaryGuardKey, defaultWhenUnset: false))
        var entropyEntry = entry("ransomwareEntropyGuard", ransomwareEntropyGuardKey, defaultWhenUnset: false)
        let userExclusions = RansomwareProgramAllowlist.read()
        entropyEntry.userExclusionCount = userExclusions.entries.count
        entropyEntry.userExclusionsUnreadable = userExclusions.unreadable
        let excludedFolders = MCPRansomwareExcludedFoldersPayload.read(protected: protected, defaults: defaults)
        entropyEntry.userExcludedFolders = excludedFolders.folders
        entropyEntry.userExcludedFolderCount = excludedFolders.count
        entropyEntry.userExcludedFoldersUnreadable = excludedFolders.unreadable
        guards.append(entropyEntry)
        guards.append(entry("credentialHoneytokenGuard", credentialHoneytokenGuardKey, defaultWhenUnset: false))
        var browserEntry = entry("browserCredentialWatchGuard", browserCredentialWatchGuardKey, defaultWhenUnset: false)
        // The same list shape as the stopped periodic-traffic notices, but it holds a Team ID or a path only (`CredentialWatchAllow.isListable`).
        let browserStopped = MCPNoticeExclusionPayload.read(key: browserCredentialAllowKey, protected: protected, defaults: defaults) {
            ($0.kind == .teamID || $0.kind == .path) && $0.program == nil
        }
        browserEntry.userExclusions = browserStopped.entries
        browserEntry.userExclusionCount = browserStopped.entries.count
        browserEntry.userExclusionsUnreadable = browserStopped.unreadable
        guards.append(browserEntry)
        guards.append(entry("credentialFileWatchGuard", credentialFileWatchGuardKey, defaultWhenUnset: false))
        guards.append(entry("logTamperWatchGuard", logTamperWatchGuardKey, defaultWhenUnset: false))
        guards.append(entry("reverseShellWatch", reverseShellWatchKey, defaultWhenUnset: false))
        guards.append(entry("preExecBlock", preExecBlockKey, defaultWhenUnset: false))
        guards.append(entry("esAccountWatch", esAccountWatchKey, defaultWhenUnset: false))
        guards.append(entry("esInjectionWatch", esInjectionWatchKey, defaultWhenUnset: false))
        guards.append(entry("esQuarantineWatch", esQuarantineWatchKey, defaultWhenUnset: false))
        guards.append(entry("networkSettingsWatch", networkSettingsWatchKey, defaultWhenUnset: false))
        guards.append(entry("clickFixGuard", clickFixGuardKey, defaultWhenUnset: false))
        guards.append(entry("execRecorder", execRecorderKey, defaultWhenUnset: false))
        guards.append(entry("dockerEventGuard", dockerEventGuardKey, defaultWhenUnset: false))
        guards.append(entry("criticalPathFim", criticalPathFimKey, defaultWhenUnset: false))
        guards.append(entry("lockfileTamperGuard", lockfileTamperGuardKey, defaultWhenUnset: false))
        guards.append(entry("npmSupplyWatch", npmSupplyWatchKey, defaultWhenUnset: true))
        guards.append(entry("dependencyWatch", dependencyWatchKey, defaultWhenUnset: true))
        guards.append(entry("configRegressionNotice", configRegressionNoticeKey, defaultWhenUnset: true))
        guards.append(entry("persistenceMonitor", persistenceMonitorKey, defaultWhenUnset: true))
        guards.append(entry("gatewayARPLock", gatewayARPLockKey, defaultWhenUnset: false))
        guards.append(entry("scheduledLogAudit", scheduledLogAuditKey, defaultWhenUnset: false))
        guards.append(entry("secretLeakClipboardAuditor", secretLeakAuditorKey, defaultWhenUnset: true))
        guards.append(entry("airGapAutoWiFiKill", airGapAutoWiFiKillKey, defaultWhenUnset: true))
        guards.append(entry("wireGuardVPN", wireGuardVPNKey, defaultWhenUnset: false))
        guards.append(entry("tailscaleKillSwitch", tailscaleKillSwitchKey, defaultWhenUnset: false))
        // The better enforcement point (the content-filter system extension) may be missing or waiting for the person's
        // approval; then the guard works with less (the /etc/hosts list only), which DoH browsers bypass.
        var linkLive = linkMode != .off ? "on" : "off"
        var linkReason: String?
        if linkMode != .off, let enforcement = LinkGuardEnforcement.read(defaults: defaults, now: now.timeIntervalSince1970), enforcement.isDegraded {
            linkLive = "partial"
            linkReason = enforcement == .waitingForApproval ? "system_extension_not_approved" : "system_extension_not_active"
        }
        guards.append(MCPGuardEntryPayload(key: "linkGuard", enabledInSettings: linkMode != .off, usingDefault: storedLinkMode == nil,
                                           liveState: linkLive, liveStateReason: linkReason))
        guards.append(entry("linkGuardFeedUpdates", linkGuardUpdatesKey, defaultWhenUnset: true))
        // The signed detection data (CVE maps, web rules, the link list) is only as good as its last update. It has no
        // switch: it is "on" while the updaters are expected to run, and `off` (`state_stale`) when none of the feeds in
        // use was checked for a week. It is not pushed as a notification; the menu and this list say it.
        let staleNow = staleFeeds(defaults: defaults, now: now)
        guards.append(MCPGuardEntryPayload(key: "signedUpdates", enabledInSettings: true, usingDefault: nil,
                                           liveState: staleNow.isEmpty ? "on" : "off",
                                           liveStateReason: staleNow.isEmpty ? nil : "state_stale"))
        guards.append(entry("activeVulnScan", ActiveVulnScan.enabledDefaultsKey, defaultWhenUnset: false))
        // The web-rules folder scan has no switch of its own: it runs daily for Pro. Its entry follows the Pro cache.
        let scanOn = defaults.bool(forKey: "RoamSwitch.IsProCache")
        guards.append(MCPGuardEntryPayload(
            key: "webRulesFolderScan", enabledInSettings: scanOn, usingDefault: nil,
            liveState: GuardReaderHealthStore.guardLiveState(guardKey: "webRulesFolderScan", enabledInSettings: scanOn, records: health, now: now.timeIntervalSince1970),
            readers: readers(for: "webRulesFolderScan")))

        // The web worker crash watch has no switch either: it starts with the app and follows the error logs it finds; its
        // alert is Pro. Its entry follows the Pro cache, like the web rules folder scan.
        guards.append(MCPGuardEntryPayload(
            key: "webWorkerCrashWatch", enabledInSettings: scanOn, usingDefault: nil,
            liveState: GuardReaderHealthStore.guardLiveState(guardKey: "webWorkerCrashWatch", enabledInSettings: scanOn, records: health, now: now.timeIntervalSince1970),
            readers: readers(for: "webWorkerCrashWatch")))

        // The AI agent setup change watch is on by default and has a menu switch, but it compares with the state the person
        // accepted in the "AI agent setup" window, so "on" also means such a state exists. Without one it watches nothing
        // (`no_baseline`); switched off, it says nothing about a state.
        let agentWatchSwitch = (defaults.object(forKey: agentSetupWatchKey) as? Bool) ?? true
        let agentWatchOn = agentSetupBaselineAccepted && agentWatchSwitch
        guards.append(MCPGuardEntryPayload(
            key: "agentSetupWatch", enabledInSettings: agentWatchOn, usingDefault: nil,
            liveState: GuardReaderHealthStore.guardLiveState(guardKey: "agentSetupWatch", enabledInSettings: agentWatchOn, records: health, now: now.timeIntervalSince1970),
            readers: readers(for: "agentSetupWatch")))

        // Pro and the helper: a guard that needs either and does not have it is not working, whatever its toggle says.
        guards = guards.map { g in
            let folded = GuardReaderHealthStore.applyingEnvironment(guardKey: g.key, enabledInSettings: g.enabledInSettings,
                                                                    state: g.liveState ?? (g.enabledInSettings ? "on" : "off"), environment: environment)
            var out = g
            out.liveState = folded.state
            out.liveStateReason = folded.reason ?? g.liveStateReason
            // `partial` with no other reason: input was lost within the last day. Say when, and how much, so that a reader can tell a
            // moment of lost lines in a burst from a guard that is blind (2026-11-19: 11 guards read `partial` for a day after 173 lost lines).
            if out.liveState == "partial", out.liveStateReason == nil,
               let loss = GuardInputLoss.summary(forGuard: g.key, records: health, now: now.timeIntervalSince1970) {
                out.liveStateReason = GuardInputLoss.reasonCode
                out.liveStateDetail = loss
            }
            if g.key == "agentSetupWatch", !g.enabledInSettings, agentWatchSwitch { out.liveStateReason = "no_baseline" }
            // 下の確認は「一部のみ動作」のガードにも行う。取りこぼしの記録は 24 時間残るので、そのあいだに止まったガードを「一部のみ動作」と
            // 出さないため。止まっている理由を優先し、取りこぼしの説明(`liveStateDetail`)は消す。
            func canStop(_ e: MCPGuardEntryPayload) -> Bool { e.liveState == "on" || e.liveState == "partial" }
            func stop(_ e: inout MCPGuardEntryPayload, _ reason: String?) {
                e.liveState = "off"
                e.liveStateReason = reason
                e.liveStateDetail = nil
            }
            // The outbound scan notices are counted by the content-filter system extension: without it the switch does nothing.
            if (g.key == "outboundScanWatch" || g.key == "beaconPeriodicityWatch"), g.enabledInSettings, canStop(out),
               let enforcement = LinkGuardEnforcement.read(defaults: defaults, now: now.timeIntervalSince1970), enforcement != .systemExtension {
                stop(&out, enforcement == .waitingForApproval ? "system_extension_not_approved" : "system_extension_not_active")
            }
            // The DNS threat guard sets the provider's servers only where the network reaches them. Where it does not, the network's
            // own DNS is in use: the guard is on in the settings and blocks nothing here.
            if g.key == "dnsThreatGuard", g.enabledInSettings, canStop(out),
               let reach = SecureDNSReach.read(defaults: defaults, now: now.timeIntervalSince1970) {
                if reach.state.isStandby {
                    // 設定どおりか、通信そのものが止まっている。壊れてはいないので、理由だけを添える。
                    out.liveStateReason = reach.state.reasonCode
                } else if let reason = reach.state.reasonCode {
                    stop(&out, reason)
                    if reach.state == .unreachable { out.liveStateDetail = SecureDNSReach.detail(provider: reach.provider) }
                }
            }
            // The pre-exec block is the Endpoint Security extension: with the switch on but the extension not approved, not
            // allowed Full Disk Access or not running, nothing is stopped, whatever the switch says.
            if g.key == "preExecBlock", g.enabledInSettings, canStop(out),
               let enforcement = ESEnforcement.read(purpose: ESPurpose.execBlock, defaults: defaults, now: now.timeIntervalSince1970), !enforcement.isActive {
                stop(&out, enforcement.reasonCode)
            }
            // Which way the guard sees the change it watches: through the Endpoint Security extension ("es") or by its own older way
            // ("fallback", with the extension's reason). Two guards have no older way (real credential files, log and history tampering):
            // without the extension they see nothing, whatever the switch says.
            if let id = ESGuardRouteState.guardID(forKey: g.key),
               let route = ESGuardRouteState.read(id, defaults: defaults, now: now.timeIntervalSince1970) {
                out.esRoute = route.state.rawValue
                out.esRouteReason = route.reason
                // A guard that has just started and whose watch the extension has not taken up yet is starting, not stopped.
                if ESGuardRouteState.hasNoFallback(key: g.key), g.enabledInSettings, canStop(out), route.state == .fallback,
                   !ESGuardRouteState.isStarting(route, now: now.timeIntervalSince1970) {
                    stop(&out, route.reason ?? "es_not_active")
                }
            }
            if g.key == "credentialHoneytokenGuard", g.enabledInSettings {
                out.decoyPlacement = DecoyPlacementStore.read(key: DecoyPlacementStore.honeytokenKey, defaults: defaults).map(MCPDecoyPlacementPayload.init)
            }
            // The account watch is only the Endpoint Security extension: with the switch on but the extension not approved, not
            // allowed Full Disk Access or not running, nothing is watched, whatever the switch says.
            if let use = Self.endpointSecurityInputUses[g.key], g.enabledInSettings || g.key == "webWorkerCrashWatch" {
                out.input = Self.endpointSecurityInput(use: use, defaults: defaults, now: now.timeIntervalSince1970)
            }
            if Self.endpointSecurityWatchKeys.contains(g.key), g.enabledInSettings, canStop(out),
               let enforcement = ESEnforcement.read(purpose: ESPurpose.systemEvents, defaults: defaults, now: now.timeIntervalSince1970), !enforcement.isActive {
                stop(&out, enforcement.reasonCode)
            }
            return out
        }

        // Mirrors `VPNBackend.fromStored` (TailscaleVPNManager.swift, AppKit-only).
        let storedBackend = (defaults.string(forKey: vpnBackendKey) ?? "").lowercased()
        let vpnBackend = (storedBackend == "tailscale" || storedBackend == "ts") ? "tailscale" : "wireguard"
        let exitNode = defaults.string(forKey: tailscaleExitNodeKey) ?? ""

        // Mirrors `SecureDNSProvider` / `DNSApplicationScope` (DNSThreatGuard.swift).
        let knownProviders: Set<String> = ["quad9", "cloudflareSecurity", "adguard", "cleanBrowsing"]
        let storedProvider = defaults.string(forKey: dnsThreatGuardProviderKey) ?? ""
        let dnsProvider = knownProviders.contains(storedProvider) ? storedProvider : "quad9"
        let storedScope = defaults.string(forKey: dnsThreatGuardScopeKey) ?? ""
        let dnsScope = (storedScope == "always") ? "always" : "awayOnly"

        let isolatedPorts = ((defaults.array(forKey: isolatedDevPortsKey) as? [Int]) ?? []).sorted()

        var allowedVolumeCount = 0
        var allowedVolumesOverLimit = false
        if let data = ProtectedSettingsFile.effectiveValue(usbAllowedVolumesKey, read: protected, legacy: defaults) as? Data {
            do {
                allowedVolumeCount = (try OutsideJSON.object(with: data) as? [Any])?.count ?? 0
            } catch is OutsideJSON.TooDeep { allowedVolumesOverLimit = true } catch {}
        }

        var caveats: [String] = []
        if case .untrusted = protected { caveats.append(ProtectedSettingsFile.unreadableNote) }
        if allowedVolumesOverLimit { caveats.append(String(format: loc("%@: 読み取れません"), "usbStorageAllowedVolumeCount")) }
        caveats.append(loc("enabledInSettings は、Settingsのトグルだけを示します。liveState には、アプリが保存したPro版の有効の記録と、ヘルパーの接続の記録も使います。このツールは別プロセスなので、ライセンスの署名は検証しません。"))
        caveats.append(loc("usingDefault が true の項目は、ユーザーが一度も切り替えていない既定値です。ポート異常ガード・着信ポートスキャン検知・ARPスプーフィング自動封じ込め・ランタイム脅威封じ込め・ランサムウェア検知（カナリア・エントロピー）・認証情報ハニートークン・重要パスの改ざん監視・依存関係ロックファイルの改ざん監視・定期ログ監査は、Pro版を有効化した時点で一度だけ自動的にオンになります。USBキーボード／ストレージ・Bluetooth・ClickFix・Docker・ゲートウェイARP固定・プロセス実行記録・ブラウザ認証情報の監視・VPNは、Proでも既定ではオフです。"))
        caveats.append(loc("liveState が off のとき、そのガードは入力を読めていないか、必要なPro版やヘルパーがありません(入力は readers に、Pro版とヘルパーは liveStateReason に理由があります)。partial は、直近24時間に入力を取りこぼしたことを示します。gaps は、読み取りが止まってから再開するまでの間に起きたことを見られなかった回数で、再開しても遡って読むことはありません。unknown は、まだ状態の報告がないことを示します。ヘルパーが止まっていると記録は更新されません。"))
        caveats.append(loc("VPNトンネルの実際の接続状態とキルスイッチの適用状態は特権ヘルパーが管理しているため、このツールからは確認できません。VPN関連の項目は設定値のみを示しています。"))
        caveats.append(loc("clickFixGuard は、シェルが履歴ファイルに書いたコマンドを読みます。zshの既定設定では、書かれるのはシェルを終了したときなので、Terminalのタブを閉じるまで検知されません。~/.zshrc に「setopt INC_APPEND_HISTORY」を足すと、実行の直後に読めます。"))

        return MCPGuardStatusPayload(
            activeSecurityLevel: level.rawValue,
            activeSecurityLevelLabel: level.displayName,
            isCurrentNetworkTrusted: isCurrentNetworkTrusted(gatewayMAC: gatewayMAC, defaults: defaults),
            guards: guards,
            linkGuardMode: linkMode.rawValue,
            vpnBackend: vpnBackend,
            tailscaleExitNodeConfigured: !exitNode.isEmpty,
            dnsThreatGuardProvider: dnsProvider,
            dnsThreatGuardScope: dnsScope,
            isolatedDevPorts: isolatedPorts,
            usbStorageAllowedVolumeCount: allowedVolumeCount,
            caveats: caveats,
            feedUpdates: FeedUpdateStatusStore.all.map { name in
                MCPFeedUpdatePayload.make(feed: name, record: FeedUpdateStatusStore.read(name, defaults: defaults), stale: staleNow.contains { $0.feed == name })
            },
            preset: presetPayload(defaults: defaults),
            agentCheck: agentCheck,
            tailscaleWaitingToConnect: vpnBackend == "tailscale" && TailscaleWaitRecord.secondsAgo(defaults: defaults) != nil ? true : nil,
            activeSecurityLevelSource: reported.source,
            activeSecurityLevelSecondsAgo: reported.secondsAgo,
            activeSecurityLevelReason: reported.raisedByIsolation ? "isolation" : nil,
            unusableSettings: unusable?.items,
            unusableSettingsSecondsAgo: unusable?.secondsAgo
        )
    }

    /// The protection preset for `get_guard_status`, read from the same keys the app writes.
    static func presetPayload(defaults: UserDefaults) -> MCPPresetPayload {
        let state = ProtectionPresetTable.state(defaults: defaults)
        let selected = ProtectionPresetTable.selected(defaults: defaults)
        let matches: String
        switch state {
        case .preset(let p): matches = p.rawValue
        case .defaultSettings: matches = "default"
        case .custom: matches = "custom"
        }
        var differs: [String] = []
        if let selected, state != .preset(selected) {
            differs = ProtectionPresetTable.settings
                .filter { ProtectionPresetTable.effectiveValue(of: $0, defaults: defaults) != $0.value(for: selected) }
                .map(\.id)
        }
        return MCPPresetPayload(selected: selected?.rawValue, matches: matches,
                                lockedByLicense: !defaults.bool(forKey: "RoamSwitch.IsProCache"), differsFromSelected: differs)
    }

    // MARK: get_incident_timeline

    static func containmentSourceLabel(_ source: ContainmentIncidentSource) -> String {
        switch source {
        case .arpSpoof: return loc("ARPスプーフィング（なりすまし通信）検知時に自動遮断")
        case .ransomwareCanary: return loc("ランサムウェアおとりファイル検知")
        case .runtimeThreat: return loc("XProtectのマルウェア検知時に自動でネットワーク遮断")
        case .portAnomaly: return loc("未知のリスニングポートを自動遮断")
        case .clickFix: return loc("不審なTerminalコマンド(ClickFix対策)検知時に自動遮断")
        case .execRecorder: return loc("プロセス実行の記録")
        case .ransomwareEntropy: return loc("汎用ランサムウェア検知(エントロピー解析)")
        case .honeytoken: return loc("認証情報ハニートークン")
        case .browserCredentialWatch: return loc("ブラウザ認証情報アクセス監視")
        case .credentialFileWatch: return loc("認証情報ファイルの読み取り監視")
        case .logTamperWatch: return loc("ログと履歴の消去の検知")
        case .reverseShellWatch: return loc("リバースシェルを常時監視")
        case .networkSettingsWatch: return loc("ネットワーク設定の変化を監視")
        case .sshGuard: return loc("SSH総当たりの検知と遮断")
        case .vulnerabilityAcceptance: return loc("脆弱性の受容")
        case .criticalPathFim: return loc("重要システムファイルの改ざんを定期監視")
        case .forensicCapture: return loc("証拠バンドルの保存")
        case .rmmInstallerUnofficialSource: return loc("リモートアクセスツールの非公式配布元検知")
        case .persistence: return loc("新規の自動起動登録(LaunchAgent/Daemon)を監視")
        case .tailnetRoute: return loc("Tailscaleの経路とLANの重なり")
        }
    }

    static func containmentActionLabel(_ action: String) -> String {
        switch action {
        case "air_gap": return loc("ネットワーク全遮断 (Air-Gap)")
        case "port_block": return loc("ポートのLAN公開を遮断")
        case "ssh_block": return loc("SSH接続元を遮断（新しい接続のみ）")
        // `PortScanGuard` (1.17.39: shown as the bare token "port_scan_block").
        case "port_scan_block": return loc("ポートスキャン元を遮断")
        case "notify_only": return loc("通知のみ（遮断は行わない）")
        case "air_gap_degraded": return loc("Air-Gapを縮退モードへ移行（新規の外部通信は遮断を継続）")
        case "baseline_accepted": return loc("基準を更新（人の操作）")
        case "baseline_os_update": return loc("macOSの更新のあと基準に取り込み")
        // Stored by the credential and decoy watches, the evidence capture and ClickFix (1.17.39: shown as the bare
        // token, "notified", "evidence_captured", to whoever read the timeline).
        case "notified": return loc("通知のみ（遮断は行わない）")
        case "recorded", "create_only_recorded": return loc("履歴に記録のみ（通知なし）")
        case "evidence_captured": return loc("証拠を保存")
        case "cascade_decoy_deployed": return loc("追加のおとりを配置")
        case "air_gap_confirmed": return loc("ネットワーク全遮断 (Air-Gap) を確認")
        case "air_gap_unconfirmed": return loc("ネットワーク全遮断 (Air-Gap) を確かめられなかった")
        case "air_gap_failed": return loc("ネットワーク全遮断 (Air-Gap) に失敗")
        case "air_gap_recommended": return loc("ネットワーク全遮断 (Air-Gap) を推奨（自動の対応の上限）")
        // A ransomware detection while already isolated, and a pause the helper did not do or confirm (were shown as the token).
        case "process_paused": return loc("書き込んだプロセスを一時停止")
        case "air_gap_process_paused": return loc("ネットワーク全遮断 (Air-Gap) と、書き込んだプロセスの一時停止")
        // 検知の記録は、一時停止を頼む前に書く。結果は、頼んだあとの別の記録に出る。
        case "process_pause_requested": return loc("書き込んだプロセスの一時停止を依頼")
        case "air_gap_process_pause_requested": return loc("ネットワーク全遮断 (Air-Gap) と、書き込んだプロセスの一時停止を依頼")
        case "process_pause_confirmed": return loc("プロセスの一時停止を確認")
        case "process_pause_not_requested": return loc("人が再開したため、一時停止は頼んでいない")
        case "process_already_ended": return loc("プロセスはすでに終了（一時停止はしていない）")
        case "process_pause_failed": return loc("プロセスの一時停止に失敗")
        case "process_pause_unconfirmed": return loc("プロセスの一時停止を確かめられなかった")
        case "not_counted_user_allowlist": return loc("除外プログラムの書き込みのため数えなかった")
        default: return action
        }
    }

    /// "open" while a record has neither a resolution nor a resolve time.
    /// Sources whose records are never resolved and are not detections: an evidence bundle that was saved, and a
    /// risk acceptance that ran out. They do not keep an incident open. (The Linux edition's list also holds Fleet.)
    static func isNonDetection(_ source: ContainmentIncidentSource) -> Bool {
        source == .forensicCapture || source == .vulnerabilityAcceptance
    }

    static func incidentStatus(of event: ContainmentIncidentEvent) -> String {
        if let resolution = event.resolution { return resolution.rawValue }
        return event.resolvedAt != nil ? "released" : "open"
    }

    /// Records of one process further apart than this are not taken as one incident on the process alone.
    static let incidentProcessGap: TimeInterval = 15 * 60
    /// Records about one remote address further apart than this are not taken as one incident on the address alone.
    static let incidentAddressGap: TimeInterval = 60 * 60
    static let maxIncidentEvidenceRefs = 8

    static func severityRank(_ severity: String) -> Int {
        switch severity.lowercased() {
        case "critical": return 5
        case "high": return 4
        case "medium", "warning": return 3
        case "low": return 2
        case "info": return 1
        default: return 0
        }
    }

    /// Groups timeline records into incidents. Two records belong together when (a) they share a `rootEventID`, or one
    /// is the root or the parent of the other, or (b) they carry the same process id and name and the next record of
    /// that process is at most 15 minutes after the previous one, or (c) they are about the same remote address
    /// (`IncidentCorrelation.sourceAddress`) and the next such record is at most 60 minutes after the previous one, or
    /// (d) they ran in the same SSH session (`sshSession`, which carries the session's start time, so no time limit).
    /// The grouping is transitive. A record with no link is an incident of its own. It is an aid for reading the
    /// timeline, not a statement that two records are one attack: PIDs are reused, one process can be involved in
    /// unrelated events, and one address can be shared by many people. `blindNear` says, for a record, whether its
    /// guard lost input around its time; the stored mark is used when it is not given.
    public static func reconcileIncidents(events: [ContainmentIncidentEvent],
                                          blindNear: ((ContainmentIncidentEvent) -> Bool)? = nil) -> [MCPReconciledIncidentPayload] {
        let sorted = events.enumerated().sorted { a, b in
            a.element.timestamp != b.element.timestamp ? a.element.timestamp < b.element.timestamp : a.offset < b.offset
        }.map(\.element)
        guard !sorted.isEmpty else { return [] }

        var parent = Array(0..<sorted.count)
        func find(_ i: Int) -> Int {
            var root = i
            while parent[root] != root { root = parent[root] }
            var node = i
            while parent[node] != root { let next = parent[node]; parent[node] = root; node = next }
            return root
        }
        func union(_ a: Int, _ b: Int) {
            let ra = find(a), rb = find(b)
            if ra != rb { parent[max(ra, rb)] = min(ra, rb) }
        }

        // (a) links recorded by the guards themselves.
        var indexOfID: [UUID: Int] = [:]
        for (i, e) in sorted.enumerated() { indexOfID[e.id] = i }
        var firstWithRoot: [UUID: Int] = [:]
        for (i, e) in sorted.enumerated() {
            if let root = e.rootEventID {
                if let rootIndex = indexOfID[root] { union(i, rootIndex) }
                if let seen = firstWithRoot[root] { union(i, seen) } else { firstWithRoot[root] = i }
            }
            if let p = e.parentEventID, let parentIndex = indexOfID[p] { union(i, parentIndex) }
        }

        // (b) the same process, close in time.
        var byProcess: [String: [Int]] = [:]
        for (i, e) in sorted.enumerated() {
            guard let pid = e.processID, pid > 0 else { continue }
            byProcess["\(pid)|\(e.processName ?? "")", default: []].append(i)
        }
        for indexes in byProcess.values {
            for (a, b) in zip(indexes, indexes.dropFirst()) where sorted[b].timestamp.timeIntervalSince(sorted[a].timestamp) <= incidentProcessGap {
                union(a, b)
            }
        }

        // (c) the same remote address, close in time.
        let addresses = sorted.map(IncidentCorrelation.sourceAddress(of:))
        var byAddress: [String: [Int]] = [:]
        for (i, a) in addresses.enumerated() { if let a { byAddress[a, default: []].append(i) } }
        for indexes in byAddress.values {
            for (a, b) in zip(indexes, indexes.dropFirst()) where sorted[b].timestamp.timeIntervalSince(sorted[a].timestamp) <= incidentAddressGap {
                union(a, b)
            }
        }

        // (d) the same SSH session.
        var firstOfSession: [String: Int] = [:]
        for (i, e) in sorted.enumerated() {
            guard let session = e.sshSession else { continue }
            if let first = firstOfSession[session] { union(i, first) } else { firstOfSession[session] = i }
        }
        let isBlind = blindNear ?? { $0.blindNear }

        var members: [Int: [Int]] = [:]
        for i in sorted.indices { members[find(i), default: []].append(i) }

        let iso = ISO8601DateFormatter()
        let referencedAsRoot = Set(sorted.compactMap(\.rootEventID))
        var incidents: [(last: Date, payload: MCPReconciledIncidentPayload)] = []
        for indexes in members.values {
            let group = indexes.map { sorted[$0] }   // oldest first: indexes are ascending and `sorted` is by time
            let incidentID = group.lazy.compactMap { $0.rootEventID ?? (referencedAsRoot.contains($0.id) ? $0.id : nil) }.first ?? group[0].id

            var sources: [String] = []
            for e in group where !sources.contains(e.source.rawValue) { sources.append(e.source.rawValue) }

            let top = group.map { severityRank($0.severity) }.max() ?? 0
            let topEvent = group.first { severityRank($0.severity) == top } ?? group[0]

            let detections = group.filter { !isNonDetection($0.source) }
            let status: String
            if detections.isEmpty { status = "recorded" }
            else if detections.contains(where: { incidentStatus(of: $0) == "open" }) { status = "open" }
            else { status = incidentStatus(of: detections[detections.count - 1]) }

            var techniques: [String] = []
            for e in group { if let t = e.attackTechnique, !techniques.contains(t) { techniques.append(t) } }

            var refs: [MCPEvidenceRefPayload] = []
            for e in group {
                for r in e.evidenceRefs {
                    let p = MCPEvidenceRefPayload(bundle: r.bundle, artifact: r.artifact, sha256: r.sha256)
                    if !refs.contains(p), refs.count < maxIncidentEvidenceRefs { refs.append(p) }
                }
            }

            let named = group.first { $0.processName != nil }
            var groupAddresses: [String] = []
            for i in indexes { if let a = addresses[i], !groupAddresses.contains(a) { groupAddresses.append(a) } }
            var sessions: [String] = []
            for e in group { if let s = e.sshSession, !sessions.contains(s) { sessions.append(s) } }
            var payload = MCPReconciledIncidentPayload(
                incidentId: incidentID.uuidString,
                firstTimestamp: iso.string(from: group[0].timestamp),
                lastTimestamp: iso.string(from: group[group.count - 1].timestamp),
                eventCount: group.count,
                eventIds: group.map { $0.id.uuidString },
                sources: sources,
                crossSource: sources.count > 1,
                processName: named?.processName,
                processID: named?.processID,
                severity: topEvent.severity,
                status: status,
                attackTechniques: techniques,
                evidenceRefs: refs.isEmpty ? nil : refs,
                summary: topEvent.displaySummary
            )
            payload.sourceAddresses = groupAddresses.isEmpty ? nil : groupAddresses
            payload.sshSessions = sessions.isEmpty ? nil : sessions
            payload.blindNear = group.contains(where: isBlind) ? true : nil
            incidents.append((group[group.count - 1].timestamp, payload))
        }
        return incidents.sorted { a, b in
            a.last != b.last ? a.last > b.last : a.payload.incidentId < b.payload.incidentId
        }.map(\.payload)
    }

    /// What `evidenceChecks` means, in the Linux edition's wording.
    static let evidenceChecksNote = "evidenceChecks compares each evidence bundle the events refer to (evidenceRefs[].bundle) with chain.log as it is now. matches: the chain is intact and the manifest is as recorded. bundle_missing: pruned or deleted. manifest_altered: the manifest differs from the one recorded at capture. ref_changed: the hash held by the timeline differs from the chain's. chain_broken: the chain does not follow on (chainBrokenAt is the first bundle that no longer follows), or the bundle belongs to a log that was found broken earlier (earlierBrokenLogs) and has no line in its readable part. A chain can stop following on because it was edited, or because an earlier version saved two bundles at the same time; the log itself does not tell which. earlierBrokenLogs lists the logs found broken and kept, even when the chain in use now is intact: tell the person about them. anchor_removed: the chain begins with a start mark, the bundle was captured after it, and its line is gone (cut off the end). not_anchored: the chain has no line for it (a bundle from before the chain, or a chain with no start mark). chainHead is the end of the chain now ({seq, chain}); keep it elsewhere and pass it back as witness \"SEQ:HASH\" to get chainWitness: consistent, truncated (the chain has fewer lines), diverged (that line differs), in_broken_log (the head is from a log in earlierBrokenLogs), invalid or chain_broken. unchecked: the chain could not be read. stale: true means the reference no longer matches and the evidence should not be relied on without checking get_forensic_evidence_bundles."

    /// `chain`: the check of the whole stored file (nil: not checked). `evidenceChecks`: how each evidence bundle the records name stands against the anchor chain (empty: none named or not checked). `readerHealth`: the reader-health records saved
    /// now, so a gap recorded after a record was written still marks it `blindNear` (nil: only the stored mark).
    public static func makeIncidentTimelinePayload(events: [ContainmentIncidentEvent], fileState: ContainmentIncidentTimeline.FileState = .ok,
                                                   chain: IncidentChain.Verification? = nil,
                                                   readerHealth: [String: GuardReaderHealth]? = nil,
                                                   evidenceChecks: [MCPEvidenceCheckPayload] = [],
                                                   chainHead: MCPChainHeadPayload? = nil,
                                                   chainWitness: String? = nil,
                                                   earlierBrokenLogs: [MCPBrokenEvidenceLogPayload]? = nil) -> MCPIncidentTimelinePayload {
        let iso = ISO8601DateFormatter()
        let isBlind: (ContainmentIncidentEvent) -> Bool = { e in
            e.blindNear || (readerHealth.map { IncidentBlindSpot.isBlindNear(e, records: $0) } ?? false)
        }
        let breaks = Set(chain?.breaks ?? [])
        var payloads: [MCPIncidentTimelineEventPayload] = []
        var unresolved = 0
        for event in events {
            let status: String
            if let resolution = event.resolution {
                status = resolution.rawValue
            } else if event.resolvedAt != nil {
                status = "released"
            } else {
                status = "open"
                unresolved += 1
            }
            var payload = MCPIncidentTimelineEventPayload(
                id: event.id.uuidString,
                timestamp: iso.string(from: event.timestamp),
                source: event.source.rawValue,
                sourceLabel: containmentSourceLabel(event.source),
                severity: event.severity,
                summary: event.displaySummary,
                summaryCode: event.summaryCode.map { MCPSummaryCodePayload(code: $0.code, args: $0.args) },
                processName: event.processName,
                processID: event.processID,
                attackTechnique: event.attackTechnique,
                actionTaken: event.actionTaken,
                actionTakenLabel: containmentActionLabel(event.actionTaken),
                status: status,
                resolvedAt: event.resolvedAt.map { iso.string(from: $0) },
                parentEventID: event.parentEventID?.uuidString,
                rootEventID: event.rootEventID?.uuidString,
                evidenceRefs: event.evidenceRefs.isEmpty ? nil : event.evidenceRefs.map { MCPEvidenceRefPayload(bundle: $0.bundle, artifact: $0.artifact, sha256: $0.sha256) }
            )
            payload.blindNear = isBlind(event) ? true : nil
            payload.sourceAddress = IncidentCorrelation.sourceAddress(of: event)
            payload.sshSession = event.sshSession
            payload.chainBreak = breaks.contains(event.id) ? true : nil
            payloads.append(payload)
        }
        var caveats: [String] = [
            locLLM("summary は、summaryCode のある記録では、今の表示言語で書き直した文です。summaryCode のない記録(この機能より前の記録など)は、検知の時点の文言のままです。"),
            locLLM("事象(incidents)は、rootEventID、同じプロセス(15分以内の間隔)、同じ接続元アドレス(60分以内の間隔)、同じ SSH セッションによる自動的なまとめです。同じ攻撃だという証明ではありません。個々の events が正本です。")
        ]
        if let chain, !chain.intact {
            caveats.append(locLLM("記録の連鎖が途切れています。chainBreak の付いた記録の直前で、記録が書き換えられたか、消されています。読み出しは続けています。"))
        }
        if payloads.contains(where: { $0.blindNear == true }) {
            caveats.append(locLLM("blindNear の付いた記録は、その前後に検知の入力が途切れていました。関連する出来事を取りこぼしている可能性があります。"))
        }
        if fileState == .unreadable {
            caveats.append(locLLM("インシデントの記録ファイルを読めませんでした。events が空でも、インシデントがなかったとは限りません。壊れたファイルは、次の記録の前に .bak として退避されます。"))
        }
        let fileName: String
        switch fileState {
        case .ok: fileName = "ok"
        case .missing: fileName = "missing"
        case .unreadable: fileName = "unreadable"
        }
        let incidents = reconcileIncidents(events: events, blindNear: isBlind)
        var result = MCPIncidentTimelinePayload(unresolvedCount: unresolved, events: payloads, caveats: caveats, incidents: incidents,
                                                openIncidentCount: incidents.filter { $0.status == "open" }.count, recordFile: fileName)
        // 読めなかった記録は、つながりも確かめていない。
        result.chain = (fileState == .unreadable ? nil : chain).map {
            MCPIncidentChainPayload(intact: $0.intact, verifiedCount: $0.verified, legacyCount: $0.legacy, breakEventIds: $0.breaks.map(\.uuidString))
        }
        if !evidenceChecks.isEmpty {
            result.evidenceChecks = evidenceChecks
            result.evidenceChecksNote = evidenceChecksNote
        }
        result.chainHead = chainHead
        result.chainWitness = chainWitness
        result.earlierBrokenLogs = earlierBrokenLogs
        if earlierBrokenLogs != nil, result.evidenceChecksNote == nil { result.evidenceChecksNote = evidenceChecksNote }
        return result
    }

    // MARK: get_network_history

    static func makeNetworkHistoryPayload(
        entries: [NetworkHistoryGuard.HistorySnapshotEntry],
        lookalikes: [NetworkHistoryGuard.LookalikePair],
        limit: Int,
        unreadable: Bool = false
    ) -> MCPNetworkHistoryPayload {
        let iso = ISO8601DateFormatter()
        let networks: [MCPKnownNetworkPayload] = entries.prefix(max(limit, 0)).map {
            MCPKnownNetworkPayload(ssid: $0.ssid, gatewayCount: $0.gatewayCount, lastSeen: iso.string(from: $0.lastSeen))
        }
        let pairs: [MCPLookalikeNetworkPairPayload] = lookalikes.map {
            MCPLookalikeNetworkPairPayload(ssid: $0.ssid, similarTo: $0.similarTo, editDistance: $0.distance)
        }
        let caveats: [String] = [
            loc("ゲートウェイのMACアドレスは出力せず、ネットワークごとの件数のみを返します。lookalikePairs は名前が酷似しているのに共通のゲートウェイ機器がない組み合わせで、なりすましアクセスポイント（Evil Twin）の可能性があります。")
        ]
        var payload = MCPNetworkHistoryPayload(
            knownNetworkCount: entries.count,
            networks: networks,
            lookalikePairs: pairs,
            caveats: caveats
        )
        payload.markUnreadable(unreadable ? StoredRecord.networkHistory : nil)
        return payload
    }

    // MARK: audit_url_safety

    public static func makeLinkAuditPayload(report: LinkAuditReport, networkChecks: String = "disabled") -> MCPLinkAuditPayload {
        MCPLinkAuditPayload(
            originalURL: report.originalURLString,
            finalURL: report.finalURLString,
            redirectChain: report.redirectChain,
            domain: report.domain,
            score: report.score,
            riskLevel: report.riskLevel.rawValue,
            isHTTPS: report.isHTTPS,
            schemeGiven: report.schemeGiven,
            riskFactors: report.riskFactors.map {
                MCPLinkRiskFactorPayload(
                    title: $0.title,
                    detail: $0.detail,
                    isSevere: $0.isSevere,
                    kind: $0.kind?.rawValue
                )
            },
            networkChecks: networkChecks,
            isEmailAddress: report.isEmailAddress,
            redirectBlockedReason: report.redirectBlockedReason
        )
    }
}

public struct MCPLinkRiskFactorPayload: Codable, Equatable {
    public let title: String
    public let detail: String
    public let isSevere: Bool
    /// Language-independent `LinkRiskFactorKind` raw value (e.g. "homograph").
    public let kind: String?
}

public struct MCPLinkAuditPayload: Codable, Equatable {
    public let originalURL: String
    public let finalURL: String
    public let redirectChain: [String]
    public let domain: String
    public let score: Int
    public let riskLevel: String
    public let isHTTPS: Bool
    /// False when the address as given named neither http nor https: it was analysed as https, which was not confirmed.
    public let schemeGiven: Bool
    public let riskFactors: [MCPLinkRiskFactorPayload]
    /// What the network part did: `performed` (the redirects were followed and the certificate date read with HEAD requests,
    /// or an email address's MX/SPF/DMARC records were looked up), `disabled` (the switch in the link check window is off,
    /// the default: only the on-device analysis ran and nothing was sent; `redirectChain` is empty and `finalURL` is the
    /// address as given), `rate_limited`, `url_too_long` or `timed_out` (the on-device result is returned; the link was
    /// not checked on the network). The language-independent counterpart of the risk factors that say a hop could not
    /// be reached.
    public let networkChecks: String
    /// True when the input was an email address. Then the checks are the domain's MX, SPF and DMARC records and
    /// `redirectChain` is empty.
    public let isEmailAddress: Bool
    /// Present when the redirect trace stopped at an address it refuses to connect to (loopback, private, link-local,
    /// cloud metadata, or a host written so that it could be read two ways). `redirectChain` then ends with a
    /// `blocked:internal` or `blocked:ambiguous` entry.
    public let redirectBlockedReason: String?
}


// MARK: - get_ransomware_recovery_snapshots

/// One snapshot as `get_ransomware_recovery_snapshots` reports it.
public struct MCPRansomwareSnapshotPayload: Codable, Equatable {
    public let id: String
    /// `pre_damage`, `detection` or `manual`.
    public let kind: String
    public let createdAt: String
    /// False once macOS (or anyone) removed the snapshot.
    public let exists: Bool
    /// True for the one snapshot to recover from: the newest pre-damage one that still exists.
    public let recommended: Bool
    /// Present where the kind needs explaining (a detection snapshot may already hold encrypted files).
    public let note: String?
}

public struct MCPRansomwareRecoverySnapshotsPayload: Codable, Equatable, MCPUnreadableRecordPayload {
    /// Hours between scheduled pre-damage snapshots; 0 means they are turned off.
    public let scheduledIntervalHours: Int
    /// True while a detection snapshot is newer than the last pre-damage one: new
    /// scheduled snapshots and pruning are paused so the encrypted state cannot
    /// push out the last good generation.
    public let retentionMode: Bool
    public let recommendedSnapshotId: String?
    public let snapshots: [MCPRansomwareSnapshotPayload]
    public let notes: [String]
    /// Present when the last attempt to take a snapshot failed (`tmutil localsnapshot`): the reason, when, and how
    /// many attempts in a row. A list that is empty or old may be because of this. Absent after a success.
    public var lastSnapshotError: MCPRansomwareSnapshotErrorPayload? = nil
    /// true: the stored records could not be read, so an empty `snapshots` does NOT mean there is none.
    public var unreadable: Bool = false
    public var unreadableMessage: String? = nil
    /// The pre-write vault (copies taken right before a write), the first place to restore from. Counts only, from the
    /// Endpoint Security extension's own report (root-owned `status.json`); file names are not listed here.
    public var vault: MCPVaultSummaryPayload? = nil
    /// Absent until the first check ran. `verified` means the snapshot was mounted and read; `checked` means only that the pieces are in place.
    public var verification: MCPSnapshotVerificationPayload? = nil
    /// false: 今回は macOS から一覧を取れず、`exists` は前に確かめた値のまま。取れたときは省く。
    public var existsRechecked: Bool? = nil
}

/// The last check of the recovery snapshots. `status`: `verified` (the snapshot was mounted and a marker file and the Documents
/// listing could be read: that, and no more), `checked` (permission, existence and free space are fine, but nothing was read out of
/// a snapshot: NOT a proof that files can be restored), `failed` (the only failure), `unavailable` and `unverified` (could not be
/// checked; not failures). No path, file name, checksum or helper text is given.
public struct MCPSnapshotVerificationPayload: Codable, Equatable {
    public let status: String
    public let snapshotId: String?
    /// Last time the marker file and the listing could be read out of a mounted snapshot.
    public let verifiedAt: String?
    /// Last time permission, existence and free space were found fine.
    public let checkedAt: String?
    public let lastAttemptAt: String
    /// `no_full_disk_access`, `snapshot_gone`, `no_snapshot`, `low_space`, `helper_outdated`, `helper_unresponsive`, `no_console_user`,
    /// `mount_busy`, `mount_failed`, `sentinel_not_found`, `sentinel_self_check_failed`, `sentinel_mismatch`, `no_sentinel_yet`.
    public let failureReason: String?
    public let consecutiveFailures: Int
    /// Free space of the data volume without purgeable space, and with it, and the total, in bytes.
    public let availableBytes: Int64?
    public let availableForImportantUsageBytes: Int64?
    public let totalBytes: Int64?
}

public struct MCPVaultSummaryPayload: Codable, Equatable {
    /// The vault client is created, subscribed and reported within the last 90 seconds.
    public let running: Bool
    public let copiesTaken: UInt64
    public let bytesHeld: UInt64
    public let capBytes: UInt64
    /// Older copies removed to make room for newer ones (the cap is half of free space plus the vault).
    public let evicted: UInt64
    /// Copies not taken because the cap was reached or free space was low.
    public let skippedOverCap: UInt64
    public let skippedLowFree: UInt64
    public let reportedAt: String
}

public struct MCPRansomwareSnapshotErrorPayload: Codable, Equatable {
    public let message: String
    public let at: String
    public let consecutiveFailures: Int
}

enum MCPRansomwareRecoveryFormatting {
    static let detectionNote = "Taken when a detection fired, so it may already contain files encrypted before the detection. It is NOT a source to recover pre-encryption data from; use the recommended pre-damage snapshot."

    static let notRecheckedNote = "The list of local snapshots could not be read from macOS this time (`existsRechecked` is false): `exists` is the last known value, not a fresh check. A snapshot shown as existing may be gone."

    static let generalNotes: [String] = [
        "Read-only: this tool never creates, deletes or mounts a snapshot, and there is no MCP tool that restores anything. Recovery is always manual and file-level, from the RoamSwitch Ransomware Recovery window: files are copied to ~/RoamSwitch-Recovered/<snapshot id>/, and current files are never overwritten. A whole-volume restore is not offered.",
        "macOS may delete local snapshots on its own after about 24 hours, and sooner when free space is low; `exists` is re-checked against the disk on every call.",
        "Taking files out of a snapshot needs the RoamSwitch helper to have Full Disk Access (creating snapshots does not).",
        "`verification.status`: `verified` means the snapshot was mounted and a marker file and a folder listing could be read, nothing more. `checked` only means Full Disk Access, the snapshot's existence and free space looked fine; it does not show that files can be restored. `unavailable` and `unverified` are not failures.",
        "Snapshots are a secondary source: when free space runs low during an attack, macOS can delete them (measured in a VM: about 41 seconds into a rewrite larger than the free space). The first place to restore from is the vault (`vault`): copies of files in the protected folders taken right before each write or delete, restored from the same window.",
    ]

    /// The vault part, from the extension's report; nil when there is no report or no vault client in it.
    static func vaultSummary(_ status: ESExtensionStatus?, now: Double) -> MCPVaultSummaryPayload? {
        guard let status, let c = status.client(ESPurpose.vault) else { return nil }
        let x = c.extra
        return MCPVaultSummaryPayload(
            running: ESStatusFile.isClientRunning(ESPurpose.vault, status: status, now: now),
            copiesTaken: x["captured"] ?? 0,
            bytesHeld: x["usedBytes"] ?? 0,
            capBytes: x["capBytes"] ?? 0,
            evicted: x["evicted"] ?? 0,
            skippedOverCap: x["skip_overCap"] ?? 0,
            skippedLowFree: x["skip_lowFree"] ?? 0,
            reportedAt: ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: status.updatedEpoch))
        )
    }

    static func payload(_ status: RansomwareSnapshotStatusReader.Status) -> MCPRansomwareRecoverySnapshotsPayload {
        let iso = ISO8601DateFormatter()
        var payload = MCPRansomwareRecoverySnapshotsPayload(
            scheduledIntervalHours: status.intervalHours,
            retentionMode: status.retentionMode,
            recommendedSnapshotId: status.recommendedID,
            snapshots: status.snapshots.map {
                MCPRansomwareSnapshotPayload(
                    id: $0.id,
                    kind: $0.kind.rawValue,
                    createdAt: iso.string(from: $0.createdAt),
                    exists: $0.exists,
                    recommended: $0.id == status.recommendedID,
                    note: $0.kind == .detection ? detectionNote : nil
                )
            },
            notes: status.existsRechecked ? generalNotes : [notRecheckedNote] + generalNotes,
            lastSnapshotError: status.lastFailure.map {
                MCPRansomwareSnapshotErrorPayload(message: $0.message, at: iso.string(from: $0.at), consecutiveFailures: $0.consecutive)
            }
        )
        payload.existsRechecked = status.existsRechecked ? nil : false
        payload.verification = status.verification.map {
            MCPSnapshotVerificationPayload(
                status: $0.status.rawValue,
                snapshotId: $0.snapshotID,
                verifiedAt: $0.verifiedAt.map { iso.string(from: $0) },
                checkedAt: $0.checkedAt.map { iso.string(from: $0) },
                lastAttemptAt: iso.string(from: $0.lastAttemptAt),
                failureReason: $0.failureReason,
                consecutiveFailures: $0.consecutiveFailures,
                availableBytes: $0.availableBytes,
                availableForImportantUsageBytes: $0.availableForImportantUsageBytes,
                totalBytes: $0.totalBytes
            )
        }
        payload.markUnreadable(status.recordsUnreadable ? StoredRecord.ransomwareSnapshots : nil)
        return payload
    }
}

// MARK: - Finding discipline for verify_security_findings

/// The fields `verify_security_findings` adds so a reader can tell how far a verdict can be trusted.
/// Everything here is a fixed, hand-written text chosen by the language-independent `checkId` / `reason`
/// codes (no model, no free text from the machine), in the app's display language.
///
/// - `verificationStatus` says how well the *verdict* is established, not which way it points:
///   `verified` (the check applies and was measured: `stillPresent` or `resolved`/`passing`),
///   `false_positive` (by design the check does not apply with the current settings, so it never stood
///   as a finding), `unverified` (the probe could not be trusted; the verdict is `inconclusive`).
/// - `rationale` explains the status in one sentence, per `reason` code.
/// - `counterEvidence` is the strongest reason a failing check could be benign, and `severityChangesIf`
///   what would raise or lower the concern. Both are only given when the check still fails.
///
/// Same field names and status values on the Linux edition.
enum VerifyFindingDiscipline {
    static func status(verdict: SecurityCheckVerification, reason: String) -> String {
        switch verdict {
        case .inconclusive: return "unverified"
        case .resolved: return reason == "not_applicable" ? "false_positive" : "verified"
        case .stillPresent: return "verified"
        }
    }

    /// `rationale(reason:)`, sharpened by what the earlier measurement says: a check that failed before and passes
    /// now was fixed; one that already passed was not.
    static func rationale(reason: String, change: FindingChange?, previousAt: Double?) -> String {
        let day: String = {
            guard let previousAt else { return "?" }
            let f = DateFormatter()
            f.locale = Locale(identifier: "en_US_POSIX")
            f.dateFormat = "yyyy-MM-dd"
            return f.string(from: Date(timeIntervalSince1970: previousAt))
        }()
        switch (reason, change) {
        case ("passing", .fixed?):
            return String(format: loc("前回測ったとき(%@)は不合格で、いまは合格しています。その後に直った項目です。"), day)
        case ("passing", .alreadyResolved?):
            return String(format: loc("いまは合格していて、前回測ったとき(%@)も合格でした。最近の変更で直したのではなく、元から当てはまらなかったか、それより前に直っていました。"), day)
        case ("failing", .newlyPresent?):
            return String(format: loc("同じ判定条件で測り直した結果、この項目は不合格です。前回測ったとき(%@)は合格だったので、再発したか、新しく出た問題です。"), day)
        default:
            return rationale(reason: reason)
        }
    }

    static func rationale(reason: String) -> String {
        switch reason {
        case "failing": return loc("同じ判定条件で測り直した結果、この項目は今も不合格です。")
        case "passing": return loc("同じ判定条件で測り直した結果、この項目は合格しています。")
        case "not_applicable": return loc("この項目は、現在の設定では適用対象外です(意図した設定のため、指摘としては成立しません)。")
        case "helper_unavailable": return loc("特権ヘルパーに接続できず、確認できませんでした。判断は保留です。")
        case "gateway_unknown": return loc("ゲートウェイを特定できず、確認できませんでした。判断は保留です。")
        case "no_baseline": return loc("比較の基準になる、登録済みの信頼ネットワークがなく、確認できませんでした。判断は保留です。")
        case "location_unavailable": return loc("位置情報の権限がなく、Wi-Fiの情報を読めませんでした。判断は保留です。")
        case "tool_failed": return loc("確認に必要なコマンドの実行に失敗しました。判断は保留です。")
        case "not_verifiable": return loc("この項目は、今の方法では状態を確かめられません。判断は保留です。")
        case "not_measured": return loc("この項目はまだ測定が終わっていません。時間をおいて、もう一度確認してください。判断は保留です。")
        case "unknown_check_id": return loc("この checkId は存在しません。get_security_report で有効な checkId を確認してください。")
        default: return loc("この項目は、今の方法では状態を確かめられません。判断は保留です。")
        }
    }

    /// Hand-written, per check. nil for an id this table does not know.
    static func counterEvidence(checkId: String) -> String? {
        switch checkId {
        case "luks_encryption": return loc("FileVaultが無効でも、持ち出さない据え置きのMacで、機密データを保存していなければ、実害は小さい構成です。")
        case "lsm_active": return loc("開発や研究のためにSIPを意図して無効、または一部だけ無効にしているMacでは、この状態は設定どおりです。")
        case "gatekeeper_app_verification": return loc("署名のないアプリを意図して実行している開発用のMacでは、この状態は設定どおりのことがあります。")
        case "auto_security_updates": return loc("更新を手動、または管理ツール(MDM)で適用している場合は、自動更新がオフでもパッチは当たっています。")
        case "os_builtin_malware_detection": return loc("判定は確認した時点の状態です。一時的に停止中と読めた可能性があるため、時間をおいて同じ結果になるか確かめてください。")
        case "host_firewall": return loc("この判定は、RoamSwitchの保護レベルが示す状態で、macOS自体のファイアウォール設定を測ったものではありません。自宅など信頼できるネットワークだけで使うMacなら、優先度は下がります。")
        case "network_stealth_mode": return loc("ステルスモードは、待ち受けているポートそのものは守りません。公開しているポートが無ければ、影響は小さいです。")
        case "wifi_encryption_strength": return loc("Wi-Fiが暗号化されていなくても、VPNなどで通信自体が暗号化されていれば、盗聴の影響は小さくなります。")
        case "arp_spoof_monitor": return loc("ARPの変化は、ルーターの交換や、ゲートウェイが複数台ある構成でも起きます。実際の攻撃ではない可能性があります。")
        case "gateway_arp_lock": return loc("ゲートウェイARP固定は予防策で、オフでも攻撃を受けているとは限りません。この判定はRoamSwitchの設定値で、実際に効いていることの実測ではありません。")
        case "ssh_hardening": return loc("リモートログイン(SSH)が外部から届かない状態(ファイアウォールで遮断、または信頼できるネットワークの中だけ)なら、設定の甘さは悪用されにくいです。")
        case "sudo_hygiene": return loc("NOPASSWDは、自動化スクリプトのために、特定のコマンドだけを対象にして意図して設定している場合があります。")
        case "exposed_ports": return loc("公開ポートは、意図して起動した開発サーバーなどかもしれません。また、root所有のリスナーはこの確認では見えません。")
        case "malware_scanning": return loc("この判定は、RoamSwitchの設定値(ダウンロード自動スキャンのオン/オフ)です。ClamAV以外のマルウェア対策を使っているなら、オフでも無防備とは限りません。")
        case "dns_threat_guard": return loc("この判定は、RoamSwitchの設定値です。ルーターなど別のDNSサービスで悪質なドメインを遮断しているなら、オフでも保護はあります。")
        case "browser_phishing_protection": return loc("Safariを使わず、別のブラウザだけで閲覧している場合、Safariの詐欺Webサイト警告の設定は日常の保護に影響しません。")
        case "usb_zero_trust": return loc("この判定は、RoamSwitchの設定値です。外部のUSB機器を使わない据え置きのMacでは、物理ポートからの攻撃のリスクは小さいです。")
        case "accessory_connection_protection": return loc("この設定が扱うのは、Macがロックされている間の新しいアクセサリの接続だけです。使用中の接続は対象外です。")
        case "package_cve_exposure": return loc("入っているだけで、サーバーとして動かしていない、または外部の入力を処理しないパッケージなら、実際に悪用される可能性は小さくなります。")
        case "backup_recency": return loc("Time Machine以外の方法(別のバックアップアプリなど)でバックアップしている場合、この判定は実態と違います。RoamSwitchが読めるのはTime Machineの記録だけです。")
        case "proxy_autodiscovery": return loc("会社や学校が管理するMacで、プロキシ自動検出を管理者が意図して設定している場合は、この状態は設定どおりです。")
        case "trust_anchors": return loc("会社が配布した証明書や、開発用の証明書(mkcert など)を意図して信頼している場合は、この状態は設定どおりです。")
        case "overlay_exposure": return loc("tailnetに入っている端末がすべて自分のもので、tailnetのアクセス制御(ACL)で接続元を限っているなら、実際に届く相手は限られます。この確認が読むのは、このデバイスが受け取ったACLの規則だけで、読めないときはACLなしの判定のままです。ngrokやcloudflaredは、公開する先が決まった用途に限っているなら、リスクは小さくなります。")
        case "snmp_exposure": return loc("SNMPを自分で使っていて、コミュニティ名を初期値のまま、信頼できる管理ネットワークの中だけで使っているなら、実際に届く相手は限られます。snmpd が停止中なら、今は誰にも届きません。")
        case "container_image_map": return loc("Alpine のイメージを検査しないなら、地図は要らず、無いままでも何も変わりません。設定したばかりの Mac なら、次の週 1 回の更新で地図が入ります。")
        case "trusted_network_identity": return loc("ゲートウェイが自分の知っている機器(固定の家庭用ルーターなど)で、同じ MAC を名乗る別のネットワークが現れる心配が小さいなら、リンクが未記録でも実際の危険は小さいです。登録し直すかどうかは任意です。")
        case "agent_credential_files": return loc("同期フォルダやgit管理下に見えても、そのファイルを同期や追跡の対象から外している場合は、実際には外に出ていません。RoamSwitchは、その除外設定までは確認しません。")
        default: return nil
        }
    }

    static func severityChangesIf(checkId: String) -> String? {
        switch checkId {
        case "luks_encryption": return loc("ノートPCなど持ち出すMac、または機密データや認証情報を保存しているMacなら、重大になります。別の方法でディスク全体が暗号化されていると確認できれば、下がります。")
        case "lsm_active": return loc("通常の作業(Web閲覧、ダウンロードしたアプリの実行)に使うMacでSIPが無効なら、重大になります。隔離した検証専用の環境なら、下がります。")
        case "gatekeeper_app_verification": return loc("ダウンロードしたアプリを頻繁に開くMacなら、重大になります。実行するアプリが自作のものだけなら、下がります。")
        case "auto_security_updates": return loc("macOSが最新でない場合は、重大になります。システム設定で最新の状態と確認できれば、下がります。")
        case "os_builtin_malware_detection": return loc("macOSの更新が長く止まっている場合は、重大になります。再確認で稼働中に戻れば、下がります。")
        case "host_firewall": return loc("公衆Wi-Fiなど信頼できないネットワークで使うなら、重大になります。外部から届くポートが無ければ、下がります。")
        case "network_stealth_mode": return loc("公衆Wi-Fiなど信頼できないネットワークで使うなら、上がります。信頼できるネットワークだけで使うなら、下がります。")
        case "wifi_encryption_strength": return loc("VPNを使わずに、暗号化のないWi-FiやWEPに接続しているなら、重大になります。WPA2またはWPA3の接続に切り替えれば、解消します。")
        case "arp_spoof_monitor": return loc("ゲートウェイのMACアドレスが予期せず変わり、同時に通信の途切れや証明書エラーも出ているなら、重大になります。ルーターを交換した直後なら、下がります。")
        case "gateway_arp_lock": return loc("カフェなど信頼できないネットワークをよく使うなら、上がります。自宅など信頼できるネットワークだけなら、下がります。")
        case "ssh_hardening": return loc("SSHがインターネットや共有のLANから届く状態なら、重大になります。パスワード認証を止めて鍵認証のみにし、rootログインを禁止すれば、解消します。")
        case "sudo_hygiene": return loc("すべてのコマンドを対象にした NOPASSWD: ALL なら、重大になります。限定された1つのコマンドだけなら、下がります。")
        case "exposed_ports": return loc("認証のないデータベース、AIの推論サーバー、管理画面が公開されているなら、重大になります。待ち受けを127.0.0.1に限定するか、ファイアウォールで遮断すれば、下がります。")
        case "malware_scanning": return loc("ブラウザやメールで受け取ったファイルをよく開くなら、上がります。受け取るファイルが少ない環境なら、下がります。")
        case "dns_threat_guard": return loc("公衆Wi-Fiなど信頼できないネットワークで使うなら、上がります。信頼できるネットワークだけなら、下がります。")
        case "browser_phishing_protection": return loc("Safariで知らない相手のリンクを開くことがあるなら、上がります。")
        case "usb_zero_trust": return loc("共有スペースや外出先で、他人がMacに触れられるなら、上がります。")
        case "accessory_connection_protection": return loc("席を離れたMacに他人が触れられる場所で使うなら、上がります。")
        case "package_cve_exposure": return loc("そのパッケージを、インターネットから届くサービス(Webサーバー、PHP、Node.jsなど)として動かしているなら、重大になります。brew upgradeで修正版にすれば、解消します。")
        case "backup_recency": return loc("ランサムウェアに暗号化されたら取り戻せない大事なファイルがあるなら、重大になります。大事なデータがすべて別の場所に世代管理つきで保存されているなら、下がります。")
        case "proxy_autodiscovery": return loc("カフェやホテルなど、他人が管理するネットワークをよく使うなら、重大になります。自宅や職場の管理されたネットワークだけなら、下がります。")
        case "trust_anchors": return loc("ログインやAPIキーを含む通信を、カフェなど他人が管理するネットワークで行うなら、重大になります。信頼している証明書をすべて把握しているなら、下がります。")
        case "overlay_exposure": return loc("tailnetに他人の端末や、インターネットに公開したサーバーが入っているなら、重大になります。tailnetが自分の端末だけで、受信遮断を入れれば、解消します。")
        case "snmp_exposure": return loc("snmpd が待ち受け中で、インターネットや共有のLANから届くなら、重大になります。snmpd が停止中のままなら、下がります。書き込み(rwcommunity)が開いているなら、設定を変えられるので、重大になります。")
        case "container_image_map": return loc("Alpine のイメージを、配備してよいかの判断にこの検査で使っているなら、重大になります。「調べていない」が「問題なし」に読まれやすいためです。この Mac で Alpine のイメージを動かしていないなら、下がります。")
        case "trusted_network_identity": return loc("誰でも参加できるネットワーク(共有オフィスなど)を、信頼(オープン)で登録しているなら、重大になります。有線で、自分だけが接続できるなら、下がります。")
        case "agent_credential_files": return loc("ファイルが他のユーザーに読める権限や、公開されうる同期・git管理下にあるなら、重大になります。所有者だけが読める権限で、手元のディスクにだけあるなら、解消します。")
        default: return nil
        }
    }
}
