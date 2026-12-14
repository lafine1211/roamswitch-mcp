// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.12 (build 248).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

// Process-exec recorder: shared data model + defensive parser for the JSON
// stream of Apple's own `/usr/bin/eslogger`. Used by RoamSwitchHelper (root:
// runs eslogger, records, correlates), the app (status, notifications, viewer)
// and RoamSwitchMCPServer (read-only queries). Dependency-free on purpose.
//
// eslogger is NOT an entitlement of ours: it ships with macOS 13+, runs as
// root and needs Full Disk Access for the process that launches it (here the
// helper). It is notify-only telemetry; nothing here blocks an exec.

public enum ExecRecorderPaths {
    /// Same root-owned directory the helper already uses for its other state
    /// (`PortScanDetector`, gateway ARP lock, ...).
    public static let stateDir = "/Library/Application Support/RoamSwitch"
    public static let logDir = stateDir + "/exec_log"
    public static let statusFile = stateDir + "/exec_recorder_status.json"
    public static let configFile = stateDir + "/exec_recorder_config.json"
    public static let alertsFile = stateDir + "/exec_alerts.jsonl"
}

public enum ExecSignatureClass: String, Codable, Equatable {
    /// Apple platform binary (`is_platform_binary`).
    case platform
    /// Signed with a Team ID (Developer ID / App Store / Apple Development).
    case developer
    /// Has a code-signing identifier but no Team ID and is not a platform
    /// binary (linker-signed / `codesign -s -`).
    case adhoc
    /// No code-signing identifier at all.
    case unsigned
}

/// One recorded process event. `path` and the signing fields describe the
/// process image the event is about: the NEW image for `exec`, the child for
/// `fork`, the exiting process for `exit`.
public struct ExecEventRecord: Codable, Equatable {
    public var seq: UInt64
    /// Unix epoch seconds.
    public var time: Double
    /// "exec" | "fork" | "exit"
    public var kind: String
    public var pid: Int32
    /// exec: the parent pid; fork: the forking (parent) pid; exit: the parent pid.
    public var ppid: Int32
    public var uid: UInt32?
    public var path: String
    public var args: [String]?
    public var cwd: String?
    /// exec only: the image the process had BEFORE this exec (for fork+exec
    /// this is the parent's image — a fallback when the parent was never seen).
    public var priorPath: String?
    public var signingID: String?
    public var teamID: String?
    public var cdhash: String?
    public var isPlatform: Bool?
    public var csFlags: UInt32?
    public var exitStatus: Int32?
    /// exec only: the value of `DYLD_INSERT_LIBRARIES` if that environment
    /// variable was set for this exec, `nil` otherwise. The ONE deliberate,
    /// narrow exception to this recorder never reading `event.exec.env`
    /// (see `ESLoggerParser`'s header comment) — dylib injection via this
    /// variable is a well-known macOS LOTL technique (T1574.006) worth
    /// detecting, and its *value* (a library path) is not itself typically
    /// a secret the way arbitrary env values can be. No other environment
    /// variable is ever read, and the full `env` array is never kept.
    public var dyldInsertLibraries: String?
    /// The controlling terminal of the new process (`/dev/ttys003`), "" when EndpointSecurity reported none, nil when
    /// the event did not say (older records).
    public var tty: String?
    /// Set only on a `repeat` line of the exec log (`ExecRepeatFolder`): the same program, arguments, signature,
    /// parent image and terminal ran again and again less than `ExecRepeatFolder.gapSecs` apart (a health check every
    /// 30 seconds). The first run is written as an ordinary `exec` record; the later ones are kept here as
    /// (pid, ppid, time, seq) only, and the line itself carries the last run's pid, ppid, time and seq. The rules saw
    /// every run. Readers give the runs back as `exec` records (`ExecRepeat.expand`). Encoded as `repeat`; an older
    /// reader ignores it and sees one record of kind `repeat`.
    public var repeatInfo: ExecRepeatInfo?

    enum CodingKeys: String, CodingKey {
        case seq, time, kind, pid, ppid, uid, path, args, cwd, priorPath, signingID, teamID, cdhash, isPlatform, csFlags,
             exitStatus, dyldInsertLibraries, tty
        case repeatInfo = "repeat"
    }

    public init(
        seq: UInt64 = 0, time: Double, kind: String, pid: Int32, ppid: Int32, uid: UInt32? = nil,
        path: String, args: [String]? = nil, cwd: String? = nil, priorPath: String? = nil,
        signingID: String? = nil, teamID: String? = nil, cdhash: String? = nil,
        isPlatform: Bool? = nil, csFlags: UInt32? = nil, exitStatus: Int32? = nil,
        dyldInsertLibraries: String? = nil, tty: String? = nil, repeatInfo: ExecRepeatInfo? = nil
    ) {
        self.seq = seq
        self.time = time
        self.kind = kind
        self.pid = pid
        self.ppid = ppid
        self.uid = uid
        self.path = path
        self.args = args
        self.cwd = cwd
        self.priorPath = priorPath
        self.signingID = signingID
        self.teamID = teamID
        self.cdhash = cdhash
        self.isPlatform = isPlatform
        self.csFlags = csFlags
        self.exitStatus = exitStatus
        self.dyldInsertLibraries = dyldInsertLibraries
        self.tty = tty
        self.repeatInfo = repeatInfo
    }

    public var signatureClass: ExecSignatureClass {
        if isPlatform == true { return .platform }
        if let t = teamID, !t.isEmpty { return .developer }
        // CS_ADHOC (0x2) wins over a stray identifier.
        if let f = csFlags, f & 0x2 != 0 { return .adhoc }
        if let s = signingID, !s.isEmpty { return .adhoc }
        return .unsigned
    }

    /// Basename of `path`.
    public var executableName: String { (path as NSString).lastPathComponent }
}

/// One correlation-rule hit. `detail` is a neutral fact string (English, never
/// shown as-is in the UI except in the log); the UI localizes by `ruleID`.
public struct ExecAlert: Codable, Equatable {
    public var alertSeq: UInt64
    public var id: String
    public var time: Double
    public var ruleID: String
    /// MITRE ATT&CK technique id.
    public var technique: String
    /// "medium" | "high"
    public var severity: String
    public var eventSeq: UInt64
    public var pid: Int32
    public var ppid: Int32
    public var path: String
    public var args: [String]?
    public var parentPath: String?
    public var detail: String
    /// `exec.keychain_access` only: the Developer ID team of the ancestor that ran `security`
    /// (nil when it is not Developer ID signed) and the `-s` item it read. What "allow this
    /// program" needs; absent (nil) in alerts written by older builds.
    public var parentTeamID: String?
    public var keychainService: String?
    /// A short, rule-specific fact worth showing a human reviewing the
    /// notification — a URL, script snippet, plist path, injected library
    /// path, or tmutil arguments, depending on `ruleID`. `detail` itself is
    /// an internal, English, non-localized fact string never shown as-is;
    /// this is the one piece of its underlying data that is. nil for rules
    /// that don't have one, and for alerts written by older builds.
    public var userFact: String?
    /// The same rule, program and parent as an alert raised less than five minutes before
    /// (`ExecCorrelationEngine.cooldownSecs`). Kept in the alert file and the incident timeline, never notified on its
    /// own. nil (not a repeat) in alerts written by older builds, which dropped repeats instead.
    public var repeated: Bool?

    public init(
        alertSeq: UInt64 = 0, id: String = UUID().uuidString, time: Double, ruleID: String, technique: String,
        severity: String, eventSeq: UInt64, pid: Int32, ppid: Int32, path: String, args: [String]?,
        parentPath: String?, detail: String, parentTeamID: String? = nil, keychainService: String? = nil,
        userFact: String? = nil
    ) {
        self.alertSeq = alertSeq
        self.id = id
        self.time = time
        self.ruleID = ruleID
        self.technique = technique
        self.severity = severity
        self.eventSeq = eventSeq
        self.pid = pid
        self.ppid = ppid
        self.path = path
        self.args = args
        self.parentPath = parentPath
        self.detail = detail
        self.parentTeamID = parentTeamID
        self.keychainService = keychainService
        self.userFact = userFact
    }
}

/// A keychain item that one specific program is expected to read on its own.
/// `service` is the `-s` value of `security find-generic-password`. The program is
/// named either by the Developer ID team of the process that runs it (`teamID`, for
/// signed tools) or by its executable name (`executableName`, for unsigned or ad-hoc
/// tools such as a Homebrew build, the same way the Linux edition allowlists the
/// opener of a credential file by name). The item must match too, so a program run
/// by such a tool cannot use the exemption to read some other item.
public struct TrustedKeychainReader: Codable, Equatable, Hashable {
    public var teamID: String?
    public var executableName: String?
    public var service: String
    public init(teamID: String? = nil, executableName: String? = nil, service: String) {
        self.teamID = teamID
        self.executableName = executableName
        self.service = service
    }

    /// The entry "allow this program" would add for a `keychain_access` alert: the ancestor's
    /// Developer ID team when it has one (a signature the program cannot fake by renaming),
    /// otherwise its executable name, together with the item that was read. nil when the alert
    /// does not say which item (nothing is allowed for "everything").
    public static func suggestion(for alert: ExecAlert) -> TrustedKeychainReader? {
        // The rule id is spelled out: `ExecRuleID` lives in `ExecCorrelationRules`, which the MCP
        // target does not compile (this file is in it).
        guard alert.ruleID == "exec.keychain_access",
              let service = alert.keychainService, !service.isEmpty else { return nil }
        if let team = alert.parentTeamID, !team.isEmpty {
            return TrustedKeychainReader(teamID: team, service: service)
        }
        guard let parent = alert.parentPath else { return nil }
        let name = (parent as NSString).lastPathComponent
        return name.isEmpty ? nil : TrustedKeychainReader(executableName: name, service: service)
    }
}

// MARK: - File-event watch rules (the rest of the file-event recorder is in FileActorModel.swift)

public enum FileActorLabel: String, Codable, Equatable, CaseIterable {
    /// A decoy credential file (honeytoken): a READ is the signal.
    case decoy
    /// A file that steers an AI agent: a WRITE is the signal.
    case agent
    /// A file or folder that runs something by itself (shell start-up files, LaunchAgents, hooks): a WRITE is the signal.
    case startup
}

public enum FileActorPaths {
    /// `/private/var/at/tabs/x` -> `/var/at/tabs/x` (the same file; `/var`, `/etc` and `/tmp` are links into `/private`).
    public static func canonical(_ path: String) -> String {
        for dir in ["/private/var/", "/private/etc/", "/private/tmp/"] where path.hasPrefix(dir) {
            return String(path.dropFirst("/private".count))
        }
        if path == "/private/etc" || path == "/private/var" || path == "/private/tmp" { return String(path.dropFirst("/private".count)) }
        return path
    }
}

/// What the helper keeps an eye out for in eslogger's stream. The app builds the list (it knows the home folder,
/// the decoys and the agent folders) and pushes it with the recorder's config.
public struct FileWatchRule: Codable, Equatable {
    public enum Mode: String, Codable, Equatable {
        /// The path is exactly `pattern`.
        case exact
        /// The path is `pattern` or below it (`pattern` is a folder; a trailing slash is allowed).
        case prefix
        /// `pattern` appears somewhere in the path.
        case contains
    }

    public var mode: Mode
    public var pattern: String
    public var label: FileActorLabel
    /// True: a read-only open counts (decoys). False: only a write counts (an open for writing, a create, a rename, a delete).
    public var reads: Bool
    public var requirePrefix: String?
    public var requireSuffixes: [String]
    public var requireContains: String?
    public var excludeSuffixes: [String]
    public var excludeContains: [String]

    public init(mode: Mode, pattern: String, label: FileActorLabel, reads: Bool = false, requirePrefix: String? = nil,
                requireSuffixes: [String] = [], requireContains: String? = nil, excludeSuffixes: [String] = [],
                excludeContains: [String] = []) {
        self.mode = mode
        self.pattern = FileActorPaths.canonical(pattern)
        self.label = label
        self.reads = reads
        self.requirePrefix = requirePrefix.map(FileActorPaths.canonical)
        self.requireSuffixes = requireSuffixes
        self.requireContains = requireContains
        self.excludeSuffixes = excludeSuffixes
        self.excludeContains = excludeContains
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mode = try c.decode(Mode.self, forKey: .mode)
        pattern = try c.decode(String.self, forKey: .pattern)
        label = try c.decode(FileActorLabel.self, forKey: .label)
        reads = try c.decodeIfPresent(Bool.self, forKey: .reads) ?? false
        requirePrefix = try c.decodeIfPresent(String.self, forKey: .requirePrefix)
        requireSuffixes = try c.decodeIfPresent([String].self, forKey: .requireSuffixes) ?? []
        requireContains = try c.decodeIfPresent(String.self, forKey: .requireContains)
        excludeSuffixes = try c.decodeIfPresent([String].self, forKey: .excludeSuffixes) ?? []
        excludeContains = try c.decodeIfPresent([String].self, forKey: .excludeContains) ?? []
    }

    /// Whether `path` is a file this rule watches (the kind of access is decided separately, see `accepts`).
    public func matches(_ rawPath: String) -> Bool {
        let path = FileActorPaths.canonical(rawPath)
        switch mode {
        case .exact: guard path == pattern else { return false }
        case .prefix:
            let folder = pattern.hasSuffix("/") ? pattern : pattern + "/"
            guard path.hasPrefix(folder) || path + "/" == folder else { return false }
        case .contains: guard path.contains(pattern) else { return false }
        }
        if let requirePrefix, !path.hasPrefix(requirePrefix) { return false }
        if !requireSuffixes.isEmpty, !requireSuffixes.contains(where: { path.hasSuffix($0) }) { return false }
        if let requireContains, !path.contains(requireContains) { return false }
        if excludeSuffixes.contains(where: { path.hasSuffix($0) }) { return false }
        if excludeContains.contains(where: { path.contains($0) }) { return false }
        return true
    }
}

public struct ExecRecorderConfig: Codable, Equatable {
    public var enabled: Bool
    public var maxTotalMB: Int
    public var maxAgeDays: Int
    public var segmentMB: Int
    public var hashChain: Bool
    /// Persist `fork`/`exit` lines too (they always feed the in-memory process
    /// table). Off by default: exec lines alone carry pid/ppid for the tree.
    public var persistForkExit: Bool
    public var rulesEnabled: Bool
    /// Executable path prefixes exempt from every correlation rule.
    public var allowlistPrefixes: [String]
    /// A LaunchAgent/Daemon plist counts as "just written" within this window.
    public var launchPlistRecentSecs: Int
    /// Keychain reads that stay quiet in `exec.keychain_access`. `nil` (also what an
    /// older config file decodes to) means the built-in list.
    public var trustedKeychainReaders: [TrustedKeychainReader]?
    /// Accounts added to the built-in service accounts of `exec.shell_from_service` (`_www` and the like).
    /// The setting adds to the list; it never removes `_www` from it. Empty by default.
    public var serviceUsers: [String]
    /// Opt-in, on top of `enabled`: also keep an eye on the files in `fileWatchRules` and remember, for a few minutes
    /// and in memory only, which process read or wrote them (`FileActorModel`). Off by default: eslogger cannot
    /// filter by path, so this costs CPU on every open the Mac makes (the helper stops it when it costs too much).
    public var fileActors: Bool
    /// The files to watch, built by the app. Ignored unless `enabled && fileActors`; an older helper ignores both.
    public var fileWatchRules: [FileWatchRule]
    /// The CPU limit of the `open` eslogger, percent of one core (five-minute average). nil: the built-in 12. Bounded by
    /// `minFileActorBudgetPercent...maxFileActorBudgetPercent`. An older helper ignores it.
    public var fileActorOpenBudgetPercent: Double?
    /// `exec.agent_repeat` (an AI agent runs the same operation again and again). Off by default; notify only.
    public var agentRepeatEnabled: Bool
    /// The same operation this many times inside the window is told (`agentRepeatCountRange`).
    public var agentRepeatCount: Int
    public var agentRepeatWindowSecs: Int

    /// Claude Code reads its own login items from the keychain on every start
    /// (Developer ID: Anthropic PBC). Both names were seen on a real Mac, read by the
    /// `claude` binary itself: the current item, and the older one without a suffix.
    public static let defaultTrustedKeychainReaders: [TrustedKeychainReader] = [
        TrustedKeychainReader(teamID: "Q6L2SF6YDW", service: "Claude Code-credentials"),
        TrustedKeychainReader(teamID: "Q6L2SF6YDW", service: "Claude Code"),
        // GitHub CLI reads its own token (a Homebrew build is ad-hoc signed, so by name).
        TrustedKeychainReader(executableName: "gh", service: "gh:github.com"),
    ]

    public var effectiveTrustedKeychainReaders: [TrustedKeychainReader] {
        trustedKeychainReaders ?? Self.defaultTrustedKeychainReaders
    }

    public static let maxFileWatchRules = 400
    /// Bounds of `fileActorOpenBudgetPercent` (`FileActorLoadGovernor` uses the same).
    public static let minFileActorBudgetPercent: Double = 2
    public static let maxFileActorBudgetPercent: Double = 60
    /// `exec.agent_repeat`: the defaults and bounds (the rule itself is `ExecAgentRepeat`, which only the engine links).
    public static let defaultAgentRepeatCount = 6
    public static let defaultAgentRepeatWindowSecs = 600
    public static let agentRepeatCountRange = 3...1000
    public static let agentRepeatWindowRange = 30...86_400
    public static let defaultMaxTotalMB = 200
    public static let defaultMaxAgeDays = 14

    public init(
        enabled: Bool = false, maxTotalMB: Int = ExecRecorderConfig.defaultMaxTotalMB,
        maxAgeDays: Int = ExecRecorderConfig.defaultMaxAgeDays, segmentMB: Int = 8, hashChain: Bool = true,
        persistForkExit: Bool = false, rulesEnabled: Bool = true, allowlistPrefixes: [String] = [],
        launchPlistRecentSecs: Int = 86_400, trustedKeychainReaders: [TrustedKeychainReader]? = nil,
        serviceUsers: [String] = [], fileActors: Bool = false, fileWatchRules: [FileWatchRule] = [],
        fileActorOpenBudgetPercent: Double? = nil,
        agentRepeatEnabled: Bool = false, agentRepeatCount: Int = ExecRecorderConfig.defaultAgentRepeatCount,
        agentRepeatWindowSecs: Int = ExecRecorderConfig.defaultAgentRepeatWindowSecs
    ) {
        self.enabled = enabled
        self.maxTotalMB = maxTotalMB
        self.maxAgeDays = maxAgeDays
        self.segmentMB = segmentMB
        self.hashChain = hashChain
        self.persistForkExit = persistForkExit
        self.rulesEnabled = rulesEnabled
        self.allowlistPrefixes = allowlistPrefixes
        self.launchPlistRecentSecs = launchPlistRecentSecs
        self.trustedKeychainReaders = trustedKeychainReaders
        self.serviceUsers = serviceUsers
        self.fileActors = fileActors
        self.fileWatchRules = fileWatchRules
        self.fileActorOpenBudgetPercent = fileActorOpenBudgetPercent
        self.agentRepeatEnabled = agentRepeatEnabled
        self.agentRepeatCount = agentRepeatCount
        self.agentRepeatWindowSecs = agentRepeatWindowSecs
    }

    /// Splits the stored setting (comma separated, like `exec_rule_service_users` in the Linux build).
    public static func parseServiceUsers(_ text: String) -> [String] {
        var seen = Set<String>()
        return text.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && seen.insert($0).inserted }
    }

    /// Tolerant of missing keys (older/newer writers) — same `decodeIfPresent`
    /// convention as the other persisted structs.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = ExecRecorderConfig()
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? d.enabled
        maxTotalMB = try c.decodeIfPresent(Int.self, forKey: .maxTotalMB) ?? d.maxTotalMB
        maxAgeDays = try c.decodeIfPresent(Int.self, forKey: .maxAgeDays) ?? d.maxAgeDays
        segmentMB = try c.decodeIfPresent(Int.self, forKey: .segmentMB) ?? d.segmentMB
        hashChain = try c.decodeIfPresent(Bool.self, forKey: .hashChain) ?? d.hashChain
        persistForkExit = try c.decodeIfPresent(Bool.self, forKey: .persistForkExit) ?? d.persistForkExit
        rulesEnabled = try c.decodeIfPresent(Bool.self, forKey: .rulesEnabled) ?? d.rulesEnabled
        allowlistPrefixes = try c.decodeIfPresent([String].self, forKey: .allowlistPrefixes) ?? d.allowlistPrefixes
        launchPlistRecentSecs = try c.decodeIfPresent(Int.self, forKey: .launchPlistRecentSecs) ?? d.launchPlistRecentSecs
        // Absent (an older writer) stays nil = the built-in list.
        trustedKeychainReaders = try c.decodeIfPresent([TrustedKeychainReader].self, forKey: .trustedKeychainReaders)
        serviceUsers = try c.decodeIfPresent([String].self, forKey: .serviceUsers) ?? d.serviceUsers
        fileActors = try c.decodeIfPresent(Bool.self, forKey: .fileActors) ?? d.fileActors
        fileWatchRules = try c.decodeIfPresent([FileWatchRule].self, forKey: .fileWatchRules) ?? d.fileWatchRules
        fileActorOpenBudgetPercent = try c.decodeIfPresent(Double.self, forKey: .fileActorOpenBudgetPercent)
        agentRepeatEnabled = try c.decodeIfPresent(Bool.self, forKey: .agentRepeatEnabled) ?? d.agentRepeatEnabled
        agentRepeatCount = try c.decodeIfPresent(Int.self, forKey: .agentRepeatCount) ?? d.agentRepeatCount
        agentRepeatWindowSecs = try c.decodeIfPresent(Int.self, forKey: .agentRepeatWindowSecs) ?? d.agentRepeatWindowSecs
    }

    /// Bounds every numeric field so a corrupt or hostile config can neither
    /// fill the disk nor disable rotation.
    public func clamped() -> ExecRecorderConfig {
        var c = self
        c.maxTotalMB = min(max(c.maxTotalMB, 16), 4096)
        c.maxAgeDays = min(max(c.maxAgeDays, 1), 365)
        c.segmentMB = min(max(c.segmentMB, 1), 64)
        c.launchPlistRecentSecs = min(max(c.launchPlistRecentSecs, 60), 7 * 86_400)
        c.allowlistPrefixes = Array(c.allowlistPrefixes.prefix(64))
        c.serviceUsers = Array(c.serviceUsers.map { String($0.prefix(64)) }.prefix(64))
        c.fileWatchRules = Array(c.fileWatchRules.prefix(ExecRecorderConfig.maxFileWatchRules)).filter { $0.pattern.hasPrefix("/") && $0.pattern.count <= 512 }
        c.agentRepeatCount = min(max(c.agentRepeatCount, Self.agentRepeatCountRange.lowerBound), Self.agentRepeatCountRange.upperBound)
        c.agentRepeatWindowSecs = min(max(c.agentRepeatWindowSecs, Self.agentRepeatWindowRange.lowerBound), Self.agentRepeatWindowRange.upperBound)
        c.fileActorOpenBudgetPercent = c.fileActorOpenBudgetPercent.map {
            $0.isFinite ? min(max($0, Self.minFileActorBudgetPercent), Self.maxFileActorBudgetPercent) : Self.minFileActorBudgetPercent
        }
        return c
    }
}

/// Written by the helper (atomic, root-only, mode 0600, contains no secrets: counters and times). The app UI and the MCP server read it
/// through the snapshot the app asks the helper for (`HelperHealthMirror`).
public struct ExecRecorderStatus: Codable, Equatable {
    /// "stopped" | "starting" | "running" | "needsFullDiskAccess" |
    /// "esloggerMissing" | "backoff" | "failed"
    public var state: String
    public var updatedAt: Double
    public var startedAt: Double?
    public var eventsRecorded: UInt64
    /// Lines dropped because the bounded queue overflowed (drop-oldest).
    public var eventsDropped: UInt64
    /// Malformed / oversized eslogger lines skipped.
    public var malformedLines: UInt64
    public var alertsRaised: UInt64
    public var restartCount: Int
    public var nextRetryAt: Double?
    public var lastError: String?
    /// When eslogger last ended and a restart was scheduled (unix seconds). Nothing is replayed over that gap.
    public var lastRestartAt: Double?
    /// Where the events come from now: "es" (the Endpoint Security client of the RoamSwitchESClient extension) or
    /// "eslogger" (Apple's eslogger as a child process). nil: not running, or a helper that only knew eslogger.
    public var source: String?

    public init(
        state: String = "stopped", updatedAt: Double = Date().timeIntervalSince1970, startedAt: Double? = nil,
        eventsRecorded: UInt64 = 0, eventsDropped: UInt64 = 0, malformedLines: UInt64 = 0, alertsRaised: UInt64 = 0,
        restartCount: Int = 0, nextRetryAt: Double? = nil, lastError: String? = nil, lastRestartAt: Double? = nil,
        source: String? = nil
    ) {
        self.state = state
        self.updatedAt = updatedAt
        self.startedAt = startedAt
        self.eventsRecorded = eventsRecorded
        self.eventsDropped = eventsDropped
        self.malformedLines = malformedLines
        self.alertsRaised = alertsRaised
        self.restartCount = restartCount
        self.nextRetryAt = nextRetryAt
        self.lastError = lastError
        self.lastRestartAt = lastRestartAt
        self.source = source
    }

    public static func read(path: String = ExecRecorderPaths.statusFile) -> ExecRecorderStatus? {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)) else { return nil }
        return try? JSONDecoder().decode(ExecRecorderStatus.self, from: data)
    }
}

// MARK: - Bounded FIFO with drop-oldest

/// Thread-safe bounded line queue. When full, the OLDEST entry is dropped and
/// counted — the recorder must never let a burst grow memory or stall eslogger.
public final class BoundedLineQueue {
    private let lock = NSLock()
    private var items: [Data] = []
    private var head = 0
    private var bytes = 0
    private let maxItems: Int
    private let maxBytes: Int
    private var droppedTotal: UInt64 = 0

    public init(maxItems: Int = 4000, maxBytes: Int = 32 * 1024 * 1024) {
        self.maxItems = max(1, maxItems)
        self.maxBytes = max(1, maxBytes)
    }

    public var count: Int { lock.lock(); defer { lock.unlock() }; return items.count - head }
    public var dropped: UInt64 { lock.lock(); defer { lock.unlock() }; return droppedTotal }

    public func push(_ line: Data) {
        lock.lock(); defer { lock.unlock() }
        items.append(line)
        bytes += line.count
        while (items.count - head) > maxItems || (bytes > maxBytes && (items.count - head) > 1) {
            bytes -= items[head].count
            items[head] = Data()
            head += 1
            droppedTotal += 1
        }
        compactIfNeeded()
    }

    public func drain(max n: Int) -> [Data] {
        lock.lock(); defer { lock.unlock() }
        let avail = items.count - head
        let take = min(max(n, 0), avail)
        guard take > 0 else { return [] }
        let out = Array(items[head..<(head + take)])
        for i in head..<(head + take) { items[i] = Data() }
        head += take
        for d in out { bytes -= d.count }
        compactIfNeeded()
        return out
    }

    private func compactIfNeeded() {
        if head > 1024 && head * 2 > items.count {
            items.removeFirst(head)
            head = 0
        }
    }
}

// MARK: - Line splitting (bounded)

/// Splits a byte stream into newline-terminated lines with a hard cap on line
/// length: an over-long line is discarded (counted), never buffered whole.
public struct ESLineSplitter {
    public static let defaultMaxLineBytes = 1_048_576

    private var buffer = Data()
    private var discarding = false
    private let maxLineBytes: Int
    public private(set) var oversizedLines: UInt64 = 0

    public init(maxLineBytes: Int = ESLineSplitter.defaultMaxLineBytes) {
        self.maxLineBytes = max(16, maxLineBytes)
    }

    public mutating func feed(_ chunk: Data) -> [Data] {
        var data = chunk
        if discarding {
            guard let nl = data.firstIndex(of: 0x0A) else { return [] }
            data = Data(data[(nl + 1)...])
            discarding = false
        }
        buffer.append(data)
        var out: [Data] = []
        var start = buffer.startIndex
        while let nl = buffer[start...].firstIndex(of: 0x0A) {
            let len = nl - start
            if len > 0 {
                if len <= maxLineBytes {
                    out.append(Data(buffer[start..<nl]))
                } else {
                    oversizedLines += 1
                }
            }
            start = nl + 1
        }
        buffer = start >= buffer.endIndex ? Data() : Data(buffer[start...])
        if buffer.count > maxLineBytes {
            buffer = Data()
            discarding = true
            oversizedLines += 1
        }
        return out
    }
}

// MARK: - eslogger JSON parser

/// Parses one line of `eslogger exec fork exit` output (one JSON object per
/// line, `schema_version` 1). Field paths used (from Apple's es_message_t JSON
/// serialization):
///
///   time                                   ISO-8601 string (fractional seconds)
///   process.audit_token.{pid,euid,ruid}    the acting process
///   process.ppid, process.executable.path, process.signing_id, process.team_id,
///   process.cdhash, process.is_platform_binary, process.cs_flags
///   event.exec.target                      the NEW process (same fields as above)
///   event.exec.args                        [String]
///   event.exec.cwd.path
///   event.exec.target.tty                  es_file_t (its path) or null: no controlling terminal
///   event.fork.child                       the child process (same fields)
///   event.exit.stat                        Int
///
/// Unknown fields are ignored, malformed input yields `.malformed` — never a
/// crash. NOTE: not yet verified against real eslogger output on a Mac (see
/// docs/EXEC_RECORDER.md).
///
/// `event.exec.env` (confirmed present in eslogger's exec JSON — a
/// third-party Swift eslogger-JSON parser, github.com/nubcoxyz/ESLogger,
/// models it as `env: [String]?` on its exec event struct) is still never
/// kept wholesale: arbitrary environment variables can carry credentials.
/// The ONE deliberate exception is `DYLD_INSERT_LIBRARIES` specifically —
/// its *value* is a library path, not itself typically a secret, and its
/// presence is a well-known macOS dylib-injection LOTL technique
/// (`ExecEventRecord.dyldInsertLibraries`, `ExecCorrelationRules`'s
/// `dyldInsertLibraries` rule) — every other name in the `env` array is
/// discarded immediately after this one lookup.
public enum ESLoggerParser {
    public static let maxLineBytes = ESLineSplitter.defaultMaxLineBytes
    public static let maxArgs = 64
    public static let maxArgChars = 512
    public static let maxPathChars = 1024

    public enum ParseResult: Equatable {
        case record(ExecEventRecord)
        /// A valid message of a kind we do not record.
        case ignored
        case malformed
    }

    public static func parse(_ line: Data, seq: UInt64 = 0) -> ParseResult {
        guard !line.isEmpty, line.count <= maxLineBytes else { return .malformed }
        guard let obj = try? JSONSerialization.jsonObject(with: line, options: []),
              let root = obj as? [String: Any],
              let event = root["event"] as? [String: Any] else { return .malformed }
        let process = root["process"] as? [String: Any] ?? [:]
        let time = parseTime(root["time"]) ?? Date().timeIntervalSince1970

        if let exec = event["exec"] as? [String: Any] {
            // An exec reads only the acting process's ids and image from `process`, not its signature fields.
            let acting = info(process, signature: false)
            guard let target = exec["target"] as? [String: Any] else { return .malformed }
            let t = info(target)
            guard let path = t.path else { return .malformed }
            guard let pid = t.pid ?? acting.pid else { return .malformed }
            var args: [String]?
            if let raw = exec["args"] as? [Any] {
                args = raw.prefix(maxArgs).compactMap { str($0, max: maxArgChars, allowEmpty: true) }
            }
            let cwd = (exec["cwd"] as? [String: Any]).flatMap { str($0["path"], max: maxPathChars) }
            let dyldInsertLibraries = dyldInsertLibrariesValue(from: exec["env"])
            let tty = ttyValue(target)
            return .record(ExecEventRecord(
                seq: seq, time: time, kind: "exec", pid: pid, ppid: t.ppid ?? acting.ppid ?? 0,
                uid: t.uid ?? acting.uid, path: path, args: args, cwd: cwd, priorPath: acting.path,
                signingID: t.signingID, teamID: t.teamID, cdhash: t.cdhash, isPlatform: t.isPlatform, csFlags: t.csFlags,
                dyldInsertLibraries: dyldInsertLibraries, tty: tty
            ))
        }
        if let fork = event["fork"] as? [String: Any] {
            let acting = info(process)
            guard let child = fork["child"] as? [String: Any] else { return .malformed }
            let c = info(child)
            guard let pid = c.pid, let path = c.path ?? acting.path else { return .malformed }
            return .record(ExecEventRecord(
                seq: seq, time: time, kind: "fork", pid: pid, ppid: acting.pid ?? c.ppid ?? 0,
                uid: c.uid ?? acting.uid, path: path, signingID: c.signingID ?? acting.signingID,
                teamID: c.teamID ?? acting.teamID, cdhash: c.cdhash ?? acting.cdhash,
                isPlatform: c.isPlatform ?? acting.isPlatform, csFlags: c.csFlags ?? acting.csFlags
            ))
        }
        if let exit = event["exit"] as? [String: Any] {
            let acting = info(process)
            guard let pid = acting.pid, let path = acting.path else { return .malformed }
            let stat = int(exit["stat"]).map { Int32(truncatingIfNeeded: $0) }
            return .record(ExecEventRecord(
                seq: seq, time: time, kind: "exit", pid: pid, ppid: acting.ppid ?? 0, uid: acting.uid, path: path,
                signingID: acting.signingID, teamID: acting.teamID, cdhash: acting.cdhash,
                isPlatform: acting.isPlatform, csFlags: acting.csFlags, exitStatus: stat
            ))
        }
        return .ignored
    }

    // MARK: helpers

    struct ProcInfo {
        var pid: Int32?
        var ppid: Int32?
        var uid: UInt32?
        var path: String?
        var signingID: String?
        var teamID: String?
        var cdhash: String?
        var isPlatform: Bool?
        var csFlags: UInt32?
    }

    static func info(_ p: [String: Any], signature: Bool = true) -> ProcInfo {
        var r = ProcInfo()
        if let tok = p["audit_token"] as? [String: Any] {
            r.pid = int(tok["pid"]).flatMap { Int32(exactly: $0) }
            r.uid = int(tok["euid"]).flatMap { UInt32(exactly: $0) } ?? int(tok["ruid"]).flatMap { UInt32(exactly: $0) }
        }
        r.ppid = int(p["ppid"]).flatMap { Int32(exactly: $0) }
        if let exe = p["executable"] as? [String: Any] { r.path = str(exe["path"], max: maxPathChars) }
        guard signature else { return r }
        r.signingID = str(p["signing_id"], max: 256)
        r.teamID = str(p["team_id"], max: 32)
        r.cdhash = str(p["cdhash"], max: 64)
        r.isPlatform = p["is_platform_binary"] as? Bool
        r.csFlags = int(p["cs_flags"]).flatMap { UInt32(exactly: $0) }
        return r
    }

    /// `process.tty` of an EndpointSecurity process: an `es_file_t` (its `path`) or JSON null when the process has no
    /// controlling terminal. "" for null, nil when the key is missing or holds something else.
    static func ttyValue(_ p: [String: Any]) -> String? {
        guard let v = p["tty"] else { return nil }
        if v is NSNull { return "" }
        if let f = v as? [String: Any] { return str(f["path"], max: 256) }
        return nil
    }

    static func str(_ v: Any?, max: Int, allowEmpty: Bool = false) -> String? {
        guard let s = v as? String else { return nil }
        if s.isEmpty && !allowEmpty { return nil }
        // At most `max` bytes means at most `max` characters: nothing to cut, and no need to count characters.
        if s.utf8.count <= max { return s }
        return s.count > max ? String(s.prefix(max)) : s
    }

    /// Scans `event.exec.env` (an array of `"NAME=value"` strings) for
    /// `DYLD_INSERT_LIBRARIES` ONLY and returns its value, bounded to
    /// `maxPathChars` (an injected library path, same order of magnitude as
    /// the other path fields this parser already caps). Every other name in
    /// the array — and the array itself — is discarded once this one lookup
    /// is done; nothing else from `env` is ever read or kept, per this
    /// file's header comment.
    private static func dyldInsertLibrariesValue(from envField: Any?) -> String? {
        guard let raw = envField as? [Any] else { return nil }
        let prefix = "DYLD_INSERT_LIBRARIES="
        for entry in raw {
            guard let s = entry as? String, s.hasPrefix(prefix) else { continue }
            let value = String(s.dropFirst(prefix.count))
            guard !value.isEmpty else { return nil }
            if value.utf8.count <= maxPathChars { return value }
            return value.count > maxPathChars ? String(value.prefix(maxPathChars)) : value
        }
        return nil
    }

    static func int(_ v: Any?) -> Int64? {
        if let n = v as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() { return n.int64Value }
        return nil
    }

    /// The two formatters are built once: making a formatter for every event was the main cost of the exec parse worker.
    private static let isoWithFraction: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()
    private static let isoWithoutFraction: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f
    }()

    /// `YYYY-MM-DDTHH:MM:SS[.fraction]Z`, the form the logger writes: read from the bytes without a formatter. The fraction is cut
    /// to milliseconds as below. Anything else, or a date that does not exist, is nil here and goes to the formatters.
    static func parseUTCTimeFast(_ s: String) -> Double? {
        var s = s
        return s.withUTF8 { b -> Double? in
            let n = b.count
            guard n >= 20, b[n - 1] == 0x5A, b[4] == 0x2D, b[7] == 0x2D, b[10] == 0x54, b[13] == 0x3A, b[16] == 0x3A else { return nil }
            func d(_ i: Int) -> Int? { let c = Int(b[i]) - 48; return (0...9).contains(c) ? c : nil }
            func two(_ i: Int) -> Int? { guard let a = d(i), let c = d(i + 1) else { return nil }; return a * 10 + c }
            guard let y1 = two(0), let y2 = two(2), let mo = two(5), let da = two(8), let hh = two(11), let mi = two(14), let ss = two(17) else { return nil }
            let year = y1 * 100 + y2
            guard (1...12).contains(mo), hh < 24, mi < 60, ss < 60 else { return nil }
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
            let monthDays = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
            guard da >= 1, da <= monthDays[mo - 1] else { return nil }
            var ms = 0
            if n > 20 {
                guard b[19] == 0x2E, n >= 22 else { return nil }
                var scale = 100
                for i in 20..<(n - 1) {
                    guard let digit = d(i) else { return nil }
                    if scale > 0 { ms += digit * scale; scale /= 10 }
                }
            } else if b[19] != 0x5A { return nil }
            // Days from 1970-01-01 (proleptic Gregorian).
            let yy = mo <= 2 ? year - 1 : year
            let era = (yy >= 0 ? yy : yy - 399) / 400
            let yoe = yy - era * 400
            let doy = (153 * (mo + (mo > 2 ? -3 : 9)) + 2) / 5 + da - 1
            let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
            let days = era * 146097 + doe - 719468
            return Double(days * 86400 + hh * 3600 + mi * 60 + ss) + Double(ms) / 1000.0
        }
    }

    /// ISO-8601 with 0-9 fractional digits; unparsable -> nil (caller uses "now").
    static func parseTime(_ v: Any?) -> Double? {
        guard let s = v as? String, !s.isEmpty else { return nil }
        if let t = parseUTCTimeFast(s) { return t }
        // More than 3 fractional digits are rejected by ISO8601DateFormatter: trim to ms first (the usual form of a record's time).
        var text = s
        if let dot = s.firstIndex(of: "."), let z = s[dot...].firstIndex(where: { $0 == "Z" || $0 == "+" || $0 == "-" }) {
            let frac = s[s.index(after: dot)..<z]
            if frac.count > 3 { text = String(s[..<dot]) + "." + String(frac.prefix(3)) + String(s[z...]) }
        }
        if let d = isoWithFraction.date(from: text) { return d.timeIntervalSince1970 }
        if let d = isoWithoutFraction.date(from: s) { return d.timeIntervalSince1970 }
        return nil
    }
}
