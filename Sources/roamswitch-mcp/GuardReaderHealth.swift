// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.14 (build 250).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

// A guard that reads a stream (`log stream`, tcpdump, eslogger) or a file can lose input without anyone
// noticing: the process ends and is started again, nothing is replayed, and the guard looks the same as
// before. This is the small counted record of that, kept per input source, plus how it is stored and how
// it turns into the one word `get_guard_status` and `get_detection_coverage` show as `liveState`.
//
// What is counted is only what the code can truly count:
// - `gaps`: how many times the input stopped while it should have been flowing. Each is an interval of
//   unknown length in which nothing was observed and nothing is replayed afterwards.
// - `restarts`: how many times the reader was started again after such a stop.
// - `linesDropped` / `oversizeDropped`: lines refused by a line budget or lost because the parser was
//   unavailable (counted per line), and the number of times an unterminated oversize buffer was thrown
//   away (counted per event, since the number of lines in it is unknown). Both are nil for a source
//   that has no such step.
// - `unreadable` with a `reason` code: the source cannot be read right now.
// A helper restart is itself a gap for every helper reader that was running (see `begin`).

/// One file or folder the last scan could not examine, and why. The path is local to this Mac; `reason` is a code
/// (`permission_denied`, `not_permitted`, `type_unreadable`, `too_large`, `other`), never a sentence.
public struct GuardSkippedItem: Codable, Equatable {
    public var path: String
    public var reason: String
    public init(path: String, reason: String) { self.path = path; self.reason = reason }
}

public enum GuardSkip {
    /// How many examples a guard keeps for the last scan (the count is kept in full).
    public static let sampleCap = 5
    public static let permissionDenied = "permission_denied"
    public static let notPermitted = "not_permitted"
    public static let typeUnreadable = "type_unreadable"
    public static let tooLarge = "too_large"
    /// A folder the guard was told to look at that does not exist (a registered root that was deleted or renamed).
    public static let notFound = "not_found"
    public static let other = "other"

    /// The reason code for a failed open, or nil when the file is simply gone (deleted while the scan ran: there is
    /// nothing left to examine, so it is not a skipped file).
    public static func reason(forErrno e: Int32) -> String? {
        switch e {
        case ENOENT, ENOTDIR: return nil
        case EACCES: return permissionDenied
        case EPERM: return notPermitted
        default: return other
        }
    }

    /// Asks the system why `path` cannot be opened for reading right now. nil: it opens after all or it is gone.
    public static func openFailureReason(path: String) -> String? {
        let fd = open(path, O_RDONLY)
        if fd >= 0 { close(fd); return other }
        return reason(forErrno: errno)
    }

    /// Why the folder `path` cannot be listed: the reason code, `notFound` for a folder that is not there.
    public static func listFailureReason(path: String) -> String {
        guard let dir = opendir(path) else { return reason(forErrno: errno) ?? notFound }
        closedir(dir)
        return other
    }

    /// The reason code for an error the file enumerator reports for a folder it cannot enter; nil when the folder is
    /// simply gone (deleted while the walk ran).
    public static func reason(for error: Error) -> String? {
        let ns = error as NSError
        if ns.domain == NSPOSIXErrorDomain { return reason(forErrno: Int32(ns.code)) }
        if let under = ns.userInfo[NSUnderlyingErrorKey] as? NSError, under.domain == NSPOSIXErrorDomain {
            return reason(forErrno: Int32(under.code))
        }
        if ns.domain == NSCocoaErrorDomain {
            switch ns.code {
            case NSFileReadNoPermissionError: return permissionDenied
            case NSFileNoSuchFileError, NSFileReadNoSuchFileError: return nil
            default: break
            }
        }
        return other
    }

    /// The files among `paths` that cannot be opened now, with the reason for each (examples capped). A file that is
    /// gone is not counted.
    public static func unreadable(among paths: [String]) -> (count: Int, samples: [GuardSkippedItem]) {
        var count = 0
        var samples: [GuardSkippedItem] = []
        for path in paths {
            guard let why = openFailureReason(path: path) else { continue }
            count += 1
            append(&samples, path: path, reason: why)
        }
        return (count, samples)
    }

    public static func append(_ list: inout [GuardSkippedItem], path: String, reason: String) {
        guard list.count < sampleCap, !list.contains(where: { $0.path == path }) else { return }
        list.append(GuardSkippedItem(path: path, reason: reason))
    }
}

public struct GuardReaderHealth: Codable, Equatable {
    /// The reader is meant to be running (set when it starts, cleared on an intentional stop).
    public var active = false
    public var restarts = 0
    /// Unix seconds.
    public var lastRestartAt: Double?
    public var gaps = 0
    public var lastGapAt: Double?
    /// A gap is open: the input stopped and has not been read again since.
    public var inGap = false
    /// The source cannot be read right now.
    public var unreadable = false
    /// `reader_not_running`, `start_refused`, `launch_failed`, `too_many_restarts`, `permission`, `tool_missing`,
    /// `restarting`, `not_running`, `unreadable_file`, `helper_unreachable`.
    public var reason: String?
    public var linesDropped: UInt64?
    public var oversizeDropped: UInt64?
    /// When a line was last dropped, or an oversize buffer thrown away, or events were lost on the way (unix seconds). The
    /// counts alone only ever grow; this is what lets a loss in the last day mark the guard `partial` and an old one stop doing so.
    public var lastDropAt: Double?
    /// Files the last scan or batch could not open or read and so skipped (nil for a source that has no such step).
    public var filesUnreadable: Int?
    /// When a scan last skipped at least one file (unix seconds).
    public var filesUnreadableAt: Double?
    /// Folders the last scan could not list, so everything below them was not looked at (nil where the source has no folders).
    public var foldersUnreadable: Int?
    /// Files the last scan read only the beginning and the end of, because they are longer than the whole-read limit (nil where there is no limit).
    public var filesTruncated: Int?
    /// The last scan left part of what it should watch out because a limit was reached (more working copies than it
    /// keeps, a walk that stopped at its folder limit, more files than its list holds). nil where the source has no such
    /// limit. What was left out was not looked at, the same as an unreadable file.
    public var scopeLimited: Bool?
    /// The last read of a log query (the scheduled log audit) delivered only part of the window, and why: `timeout` (the
    /// wall-clock ceiling stopped it), `output_cap` (the output went past the byte cap and the oldest part was dropped) or
    /// `exit_error` (it ended with an error after some output). nil when the last read was whole, or the source is no log
    /// query. Replaced by every read, so a whole read clears it. It is not a file that was skipped. Also `es_extension_old`
    /// (the pre-exec block's notice log, `ExecBlockGuard.oldExtensionReason`): the extension that runs is an earlier build
    /// that leaves no mark of a trim, so denials trimmed away while the app was not running cannot be ruled out; cleared
    /// when the new build runs.
    public var readLimited: String?
    /// When a read last came back limited (unix seconds).
    public var readLimitedAt: Double?
    /// Examples of what the last scan could not examine (at most `GuardSkip.sampleCap`), with the reason for each.
    /// Replaced by every scan, so a clean scan clears it. nil where the source does not record examples.
    public var skippedSamples: [GuardSkippedItem]?
    public var updatedAt: Double = 0

    public init() {}

    private enum CodingKeys: String, CodingKey {
        case active, restarts, lastRestartAt, gaps, lastGapAt, inGap, unreadable, reason, linesDropped, oversizeDropped, lastDropAt
        case filesUnreadable, filesUnreadableAt, foldersUnreadable, filesTruncated, scopeLimited, readLimited, readLimitedAt, skippedSamples, updatedAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        active = try c.decodeIfPresent(Bool.self, forKey: .active) ?? false
        restarts = try c.decodeIfPresent(Int.self, forKey: .restarts) ?? 0
        lastRestartAt = try c.decodeIfPresent(Double.self, forKey: .lastRestartAt)
        gaps = try c.decodeIfPresent(Int.self, forKey: .gaps) ?? 0
        lastGapAt = try c.decodeIfPresent(Double.self, forKey: .lastGapAt)
        inGap = try c.decodeIfPresent(Bool.self, forKey: .inGap) ?? false
        unreadable = try c.decodeIfPresent(Bool.self, forKey: .unreadable) ?? false
        reason = try c.decodeIfPresent(String.self, forKey: .reason)
        linesDropped = try c.decodeIfPresent(UInt64.self, forKey: .linesDropped)
        oversizeDropped = try c.decodeIfPresent(UInt64.self, forKey: .oversizeDropped)
        lastDropAt = try c.decodeIfPresent(Double.self, forKey: .lastDropAt)
        filesUnreadable = try c.decodeIfPresent(Int.self, forKey: .filesUnreadable)
        filesUnreadableAt = try c.decodeIfPresent(Double.self, forKey: .filesUnreadableAt)
        foldersUnreadable = try c.decodeIfPresent(Int.self, forKey: .foldersUnreadable)
        filesTruncated = try c.decodeIfPresent(Int.self, forKey: .filesTruncated)
        scopeLimited = try c.decodeIfPresent(Bool.self, forKey: .scopeLimited)
        readLimited = try c.decodeIfPresent(String.self, forKey: .readLimited)
        readLimitedAt = try c.decodeIfPresent(Double.self, forKey: .readLimitedAt)
        skippedSamples = try c.decodeIfPresent([GuardSkippedItem].self, forKey: .skippedSamples)
        updatedAt = try c.decodeIfPresent(Double.self, forKey: .updatedAt) ?? 0
    }

    // MARK: Transitions (pure)

    private mutating func openGap(at now: Double) {
        guard !inGap else { return }
        inGap = true
        gaps += 1
        lastGapAt = now
    }

    /// The record says the reader is not (yet) reading: it is stopped, it cannot read, or a gap is still open. A reader
    /// that decides again and again whether it is fine calls `markStarted` when this is true. A gap is open after a
    /// restart of the process that owned the record (`markLostWhileProcessWasDown` leaves `active` true), so
    /// `!active || unreadable` alone would never close it.
    public var needsStart: Bool { !active || unreadable || inGap }

    /// The reader began reading. Closes an open gap.
    public mutating func markStarted(now: Double) {
        active = true
        inGap = false
        unreadable = false
        reason = nil
        updatedAt = now
    }

    /// The reader ended on its own while it should have kept running: a gap opens.
    public mutating func markEnded(now: Double) {
        active = true
        openGap(at: now)
        updatedAt = now
    }

    /// The reader is being started again after a gap.
    public mutating func markRestarting(now: Double) {
        restarts += 1
        lastRestartAt = now
        updatedAt = now
    }

    /// The source cannot be read (the reader process is missing, refused, would not launch, keeps dying).
    public mutating func markUnreadable(reason: String, now: Double) {
        active = true
        unreadable = true
        self.reason = reason
        openGap(at: now)
        updatedAt = now
    }

    /// An intentional stop (guard switched off, nothing left to watch). Not a gap.
    public mutating func markStopped(now: Double) {
        active = false
        inGap = false
        unreadable = false
        reason = nil
        updatedAt = now
    }

    public mutating func addDropped(_ lines: Int, now: Double) {
        guard lines > 0 else { return }
        linesDropped = (linesDropped ?? 0) + UInt64(lines)
        lastDropAt = now
        updatedAt = now
    }

    public mutating func addOversize(now: Double) {
        oversizeDropped = (oversizeDropped ?? 0) + 1
        lastDropAt = now
        updatedAt = now
    }

    /// Events were lost on the way to this reader while it kept running (the kernel dropped them for the Endpoint Security client,
    /// the extension's queue was full, a batch could not be written). `events` is how many were lost, 0 when only the fact is known.
    /// Counts one gap that is already closed: nothing is replayed, and the guard is `partial` for the next day.
    public mutating func recordLoss(events: UInt64, now: Double) {
        gaps += 1
        lastGapAt = now
        if events > 0 {
            linesDropped = (linesDropped ?? 0) &+ events
            lastDropAt = now
        }
        updatedAt = now
    }

    /// The result of one scan: how many files it had to skip because they could not be opened or read. Replaces the
    /// previous count (it is "the last scan", not a running total); the time moves only when something was skipped.
    public mutating func setFilesUnreadable(_ count: Int, samples: [GuardSkippedItem] = [], now: Double) {
        filesUnreadable = count
        skippedSamples = samples
        if count > 0 { filesUnreadableAt = now }
        updatedAt = now
    }

    /// The result of one folder scan: files it could not open, folders it could not list (everything below them
    /// unseen) and files it read only the start of. Each replaces the previous scan's count; the time moves only
    /// when the scan skipped a file or folder.
    public mutating func setScanResult(filesUnreadable files: Int, foldersUnreadable folders: Int, filesTruncated truncated: Int, samples: [GuardSkippedItem] = [], now: Double) {
        skippedSamples = samples
        filesUnreadable = files
        foldersUnreadable = folders
        filesTruncated = truncated
        if files > 0 || folders > 0 { filesUnreadableAt = now }
        updatedAt = now
    }

    /// Whether the last scan left part of its scope out because a limit was reached. Replaces the previous answer.
    public mutating func setScopeLimited(_ limited: Bool, now: Double) {
        scopeLimited = limited
        updatedAt = now
    }

    /// The result of one read of a log query: `reason` is why only part of the window came back, nil for a whole read. Replaces
    /// the previous result; the time moves only when the read was limited.
    public mutating func setReadLimited(_ reason: String?, now: Double) {
        readLimited = reason
        if reason != nil { readLimitedAt = now }
        updatedAt = now
    }

    /// Makes the unreadable-files count exist (as 0) for a source whose scans skip files they cannot read.
    public mutating func enableFileCounter() {
        if filesUnreadable == nil { filesUnreadable = 0 }
    }

    /// Makes the counters exist (as 0) for a source that has the step they count.
    public mutating func enableDropCounters() {
        if linesDropped == nil { linesDropped = 0 }
        if oversizeDropped == nil { oversizeDropped = 0 }
    }

    /// The previous run of the process that owned this reader ended without a clean stop (the helper was
    /// killed, restarted for an update, or the Mac was shut down while the reader was running). The time in
    /// between is a gap that started when the record was last written.
    public mutating func markLostWhileProcessWasDown(now: Double) {
        guard active else { return }
        gaps += 1
        lastGapAt = updatedAt > 0 ? updatedAt : now
        restarts += 1
        lastRestartAt = now
        inGap = true
        updatedAt = now
    }
}

/// What the helper (root) knows about its own readers, for the app and the MCP server, which are not root.
///
/// The files the helper writes (`reader_health.json`, `exec_recorder_status.json`, `file_actor_status.json`) are **root-only, mode 0600**:
/// the times a guard was blind, how many lines it dropped and when it restarted say when the Mac was not watched, and another account
/// has no business reading that. The app asks the helper (`HelperProtocol.getHelperHealthSnapshot`) every few seconds and keeps the
/// answer in its preferences (the same shared preferences that already carry the app's own records); the app's screens and the MCP server
/// read it there. Nothing in a reader reads the root's files.
///
/// **Where it is kept, and who can read it.** In the preferences of the account that runs the app (`~/Library/Preferences/com.tetsuharu.RoamSwitch.plist`,
/// owner the account, mode 0600, inside `~/Library`, which is 0700). Another account cannot open it. The MCP server is started by the person's
/// AI client as that same account and reads the same preferences (`AppLanguage.sharedDefaults`, the suite `com.tetsuharu.RoamSwitch`, which is
/// the app's own domain). A process of the same account can read it, as it can read everything else of that account's.
///
/// A helper that cannot answer (an older one, or none): the app reads the files as the account can (an older helper has not narrowed them;
/// with a newer one the open is refused). A snapshot older than `freshSecs` counts for nothing. The guards that depend on the helper's
/// records then show as unknown, never as healthy.
public struct HelperHealthSnapshot: Codable {
    /// The helper's clock, when it read the files.
    public var fetchedAt: Double
    public var readerHealth: [String: GuardReaderHealth]
    public var execStatus: ExecRecorderStatus?
    public var fileActorStatus: FileActorStatus?

    public init(fetchedAt: Double, readerHealth: [String: GuardReaderHealth], execStatus: ExecRecorderStatus?, fileActorStatus: FileActorStatus?) {
        self.fetchedAt = fetchedAt; self.readerHealth = readerHealth; self.execStatus = execStatus; self.fileActorStatus = fileActorStatus
    }
}

public enum HelperHealthMirror {
    public static let defaultsKey = "RoamSwitch.HelperHealthMirrorV1"
    /// Older than this (the app is not running, or the helper does not answer), the snapshot is not evidence of anything.
    public static let freshSecs: Double = 600

    public static func store(_ snapshot: HelperHealthSnapshot, defaults: UserDefaults = .standard, appNow: Double = Date().timeIntervalSince1970) {
        // The time on this side is what is judged: the helper's clock and the reader's are the same Mac's, but a stored copy has an age.
        // Sorted keys: the same answer encodes to the same bytes, which is how "the same" is told.
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        var copy = snapshot
        copy.fetchedAt = 0
        guard let body = try? encoder.encode(copy) else { return }
        // The preferences file is large and every write rewrites it: an answer that is the same as the last one is written again only
        // when the last write is getting old (a quarter of the time it is believed).
        if let last = defaults.data(forKey: defaultsKey), let prior = try? JSONDecoder().decode(HelperHealthSnapshot.self, from: last),
           appNow - prior.fetchedAt < freshSecs / 4, appNow >= prior.fetchedAt {
            var same = prior
            same.fetchedAt = 0
            if (try? encoder.encode(same)) == body { return }
        }
        copy.fetchedAt = appNow
        if let data = try? JSONEncoder().encode(copy) { defaults.set(data, forKey: defaultsKey) }
    }

    /// What the helper (root) answers: its three files, read now. For the helper; no other process can read them.
    public static func snapshotFromFiles(now: Double = Date().timeIntervalSince1970,
                                         helperPath: String = GuardReaderHealthStore.helperFile,
                                         execStatusPath: String = ExecRecorderPaths.statusFile,
                                         fileActorPath: String = FileActorStatus.path) -> HelperHealthSnapshot {
        HelperHealthSnapshot(fetchedAt: now, readerHealth: GuardReaderHealthStore.readHelper(path: helperPath),
                             execStatus: ExecRecorderStatus.read(path: execStatusPath), fileActorStatus: FileActorStatus.read(path: fileActorPath))
    }

    /// The last snapshot, nil when there is none or it is stale.
    public static func read(defaults: UserDefaults, now: Double = Date().timeIntervalSince1970) -> HelperHealthSnapshot? {
        guard let data = defaults.data(forKey: defaultsKey),
              let s = try? JSONDecoder().decode(HelperHealthSnapshot.self, from: data),
              now - s.fetchedAt <= freshSecs, s.fetchedAt - now <= freshSecs else { return nil }
        return s
    }
}

/// Persists the records. The helper writes one root-only file (`reader_health.json`, mode 0600); the app writes its own readers to the
/// shared preferences. The app and the MCP server read the helper's through `HelperHealthMirror`.
public enum GuardReaderHealthStore {
    public static let stateDir = "/Library/Application Support/RoamSwitch"
    public static let helperFile = stateDir + "/reader_health.json"
    public static let appDefaultsKey = "RoamSwitch.GuardReaderHealthV1"

    /// Where the app keeps the health of its readers: the app's preferences, and, while the code runs under XCTest, a
    /// throwaway domain of its own. The unit tests run inside the app's own bundle id, so the preferences they wrote were
    /// the installed app's: the guards the tests started and stopped counted 55 restarts and 56 gaps in one afternoon on
    /// the owner's Mac (2026-11-20, "partial" for 24 hours on the log audit and on the readers beside it).
    public static var processDefaults: UserDefaults {
        guard isRunningUnderXCTest else { return .standard }
        return testDefaults
    }

    private static var isRunningUnderXCTest: Bool {
        ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil
            || ProcessInfo.processInfo.environment["XCTestBundlePath"] != nil
            || NSClassFromString("XCTestCase") != nil
    }

    /// Emptied the first time a test process asks, so one test run does not see what the run before left.
    private static let testDefaults: UserDefaults = {
        let name = "com.tetsuharu.RoamSwitch.XCTestReaderHealth"
        let d = UserDefaults(suiteName: name) ?? .standard
        d.removePersistentDomain(forName: name)
        return d
    }()

    private static let lock = NSLock()

    struct File: Codable { var sources: [String: GuardReaderHealth] = [:] }

    /// Reads the helper's file: **root only** (mode 0600). For the helper itself; the app and the MCP server use `HelperHealthMirror`.
    public static func readHelper(path: String = helperFile) -> [String: GuardReaderHealth] {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
              let file = try? JSONDecoder().decode(File.self, from: data) else { return [:] }
        return file.sources
    }

    public static func writeHelper(source: String, health: GuardReaderHealth, path: String = helperFile) {
        lock.lock(); defer { lock.unlock() }
        var file = File(sources: readHelper(path: path))
        file.sources[source] = health
        guard let data = try? JSONEncoder().encode(file) else { return }
        let dir = (path as NSString).deletingLastPathComponent
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        try? AtomicFile.write(data, to: URL(fileURLWithPath: path), mode: 0o600)
    }

    public static func readApp(defaults: UserDefaults) -> [String: GuardReaderHealth] {
        guard let data = defaults.data(forKey: appDefaultsKey),
              let file = try? JSONDecoder().decode(File.self, from: data) else { return [:] }
        return file.sources
    }

    public static func writeApp(source: String, health: GuardReaderHealth, defaults: UserDefaults = GuardReaderHealthStore.processDefaults) {
        lock.lock(); defer { lock.unlock() }
        var file = File(sources: readApp(defaults: defaults))
        file.sources[source] = health
        if let data = try? JSONEncoder().encode(file) { defaults.set(data, forKey: appDefaultsKey) }
    }

    /// The exec recorder keeps its own status; its health is derived from that instead of written twice.
    public static func health(fromExecRecorder status: ExecRecorderStatus?) -> GuardReaderHealth? {
        guard let s = status else { return nil }
        var h = GuardReaderHealth()
        h.updatedAt = s.updatedAt
        h.restarts = s.restartCount
        h.gaps = s.restartCount
        h.linesDropped = s.eventsDropped
        h.oversizeDropped = nil
        h.active = s.state != "stopped"
        switch s.state {
        case "needsFullDiskAccess": h.unreadable = true; h.reason = "permission"
        case "esloggerMissing": h.unreadable = true; h.reason = "tool_missing"
        case "failed": h.unreadable = true; h.reason = "too_many_restarts"
        case "backoff": h.unreadable = true; h.reason = "restarting"
        default: break
        }
        h.inGap = h.unreadable
        if let at = s.lastRestartAt { h.lastRestartAt = at; h.lastGapAt = at }
        return h
    }

    /// Every record the app or the MCP server can see, by source id: the app's own, and the helper's from the snapshot the app keeps
    /// (`HelperHealthMirror`). With `helperPath` and `execStatusPath` (a test, or the helper) the files are read instead.
    public static func all(defaults: UserDefaults, now: Double = Date().timeIntervalSince1970,
                           helperPath: String? = nil, execStatusPath: String? = nil) -> [String: GuardReaderHealth] {
        var out: [String: GuardReaderHealth] = [:]
        let snapshot = (helperPath == nil && execStatusPath == nil) ? HelperHealthMirror.read(defaults: defaults, now: now) : nil
        out = helperPath.map { readHelper(path: $0) } ?? snapshot?.readerHealth ?? [:]
        for (k, v) in readApp(defaults: defaults) { out[k] = v }
        let exec = execStatusPath.map { ExecRecorderStatus.read(path: $0) } ?? snapshot?.execStatus
        if let exec = health(fromExecRecorder: exec) { out["execRecorder"] = exec }
        return out
    }

    // MARK: guard -> sources, and the one word

    public struct GuardSources {
        /// Without these the guard sees nothing.
        public let sources: [String]
        /// Narrower inputs: when one of these is down the guard still works with less (`partial`).
        public let auxiliary: [String]
        /// Nothing to read while the reader is idle is healthy (the SSH guard only reads while Remote Login is on).
        public let idleIsHealthy: Bool
    }

    /// The guards of `get_guard_status` that read a stream or a file, and which health records belong to them.
    public static let guardSources: [String: GuardSources] = withEndpointSecurityClients(baseGuardSources)

    /// A guard that reads events of the Endpoint Security extension also depends on the client that delivers them: a loss in
    /// that client (`ESDropWatch`) is a gap of the guard, shown as `partial` for the next day. The records are auxiliary: a
    /// guard that has no fallback and whose extension does not run is `off` by the route record, not by these.
    static func withEndpointSecurityClients(_ base: [String: GuardSources]) -> [String: GuardSources] {
        var out = base
        for (key, clients) in ESDropAccounting.clientSourcesByGuard {
            if let def = out[key] {
                out[key] = GuardSources(sources: def.sources, auxiliary: def.auxiliary + clients.filter { !def.auxiliary.contains($0) && !def.sources.contains($0) },
                                        idleIsHealthy: def.idleIsHealthy)
            } else {
                out[key] = GuardSources(sources: [], auxiliary: clients, idleIsHealthy: true)
            }
        }
        // The app reads the pre-exec block's notice log (`ExecBlockGuard.noticeLogSource`): denials the extension trimmed
        // away before they were read got no notice, and mark the guard `partial` too.
        if let def = out["preExecBlock"] {
            out["preExecBlock"] = GuardSources(sources: def.sources, auxiliary: def.auxiliary + ["execBlockNoticeLog"], idleIsHealthy: def.idleIsHealthy)
        }
        return out
    }

    private static let baseGuardSources: [String: GuardSources] = [
        "sshGuard": GuardSources(sources: ["sshLogStream"], auxiliary: [], idleIsHealthy: true),
        // pflog0 is the input; the second capture only checks whether a source address is forged.
        "portScanGuard": GuardSources(sources: ["portScanTcpdump"], auxiliary: ["linkSource"], idleIsHealthy: false),
        "execRecorder": GuardSources(sources: ["execRecorder"], auxiliary: [], idleIsHealthy: false),
        "runtimeThreatContainment": GuardSources(sources: ["runtimeThreatLogStream"], auxiliary: [], idleIsHealthy: false),
        // The clipboard check is the narrower input: without macOS's permission to read it the guard still sees the history.
        "clickFixGuard": GuardSources(sources: ["clickFixHistory"], auxiliary: ["clickFixClipboard"], idleIsHealthy: false),
        // FSEvents is a trigger here and the timer is the backstop, so a watch that cannot start is `partial`, not `off`.
        "criticalPathFim": GuardSources(sources: ["criticalPathFimHelper"], auxiliary: ["criticalPathFimFSEvents"], idleIsHealthy: false),
        "lockfileTamperGuard": GuardSources(sources: ["lockfileTamperScan"], auxiliary: ["lockfileTamperFSEvents"], idleIsHealthy: false),
        // The automatic npm check: the scan is what runs (it says when no project folder is registered); FSEvents only brings
        // it forward, and the daily look is the backstop, so a stream that cannot start is `partial`.
        "npmSupplyWatch": GuardSources(sources: ["npmSupplyWatchScan"], auxiliary: ["npmSupplyWatchStream"], idleIsHealthy: false),
        // The automatic dependency vulnerability check: the same shape as the npm one (the scan says when no project folder is
        // registered; FSEvents only brings it forward and the daily look is the backstop).
        "dependencyWatch": GuardSources(sources: ["dependencyWatchScan"], auxiliary: ["dependencyWatchStream"], idleIsHealthy: false),
        // The notice for a setting that passed at the last diagnosis and fails now. It has no input of its own: it reads the
        // finding history the diagnosis already writes, so there is no reader to fail.
        "configRegressionNotice": GuardSources(sources: [], auxiliary: [], idleIsHealthy: true),
        // FSEvents is the only input of these: a watch that cannot start means the guard sees nothing.
        "ransomwareEntropyGuard": GuardSources(sources: ["ransomwareEntropyFSEvents"], auxiliary: [], idleIsHealthy: false),
        // The plist watch is FSEvents; the start-up script poll (shell rc, periodic, hooks) is a narrower input.
        "persistenceMonitor": GuardSources(sources: ["persistenceMonitorFSEvents"], auxiliary: ["startupScriptPoll"], idleIsHealthy: false),
        // The static signature pass runs per batch of downloads; what it could not examine in the last batch is the auxiliary record.
        "webMailDownloadGuard": GuardSources(sources: ["webMailDownloadFSEvents"], auxiliary: ["staticSignatureScan"], idleIsHealthy: false),
        "browserCredentialWatchGuard": GuardSources(sources: ["browserCredentialWatchFSEvents"], auxiliary: [], idleIsHealthy: false),
        // Endpoint Security only: the extension's events are the input. Without the extension the guard says so through the route record
        // (`ESGuardRouteState`, `get_guard_status`), not through a reader that is not there.
        // A poll of the process table (libproc) every few seconds; if the table cannot be read the guard sees nothing.
        "reverseShellWatch": GuardSources(sources: ["reverseShellScan"], auxiliary: [], idleIsHealthy: false),
        // A subscription to the system configuration store; if it cannot be set up the guard sees nothing.
        "networkSettingsWatch": GuardSources(sources: ["networkSettingsStore"], auxiliary: [], idleIsHealthy: false),
        "ransomwareCanaryGuard": GuardSources(sources: ["ransomwareCanaryFiles"], auxiliary: [], idleIsHealthy: false),
        // The decoy files themselves are the input: with none in place (every path holds a real file, or cannot be
        // written) the guard watches nothing, whatever its switch says.
        "credentialHoneytokenGuard": GuardSources(sources: ["honeytokenPlaced"], auxiliary: [], idleIsHealthy: false),
        // The comparison itself runs on a timer; FSEvents only brings it forward. A stream that cannot start leaves the
        // timer (five minutes), so the guard still works with less.
        "agentSetupWatch": GuardSources(sources: [], auxiliary: ["agentSetupWatchStream"], idleIsHealthy: true),
        // The guard drives `blueutil`; with the tool gone, the switch does nothing.
        "bluetoothGuard": GuardSources(sources: ["bluetoothBlueutil"], auxiliary: [], idleIsHealthy: false),
        // The error logs of nginx, Apache and PHP-FPM; with none to follow, a crashing worker is not seen.
        "webWorkerCrashWatch": GuardSources(sources: ["webWorkerCrashLogs"], auxiliary: [], idleIsHealthy: false),
        // `docker ps` is how the guard sees containers; without an answer it sees none.
        "dockerEventGuard": GuardSources(sources: ["dockerDaemon"], auxiliary: [], idleIsHealthy: false),
        // A batch scan (daily and on demand), so being idle between runs is healthy; what it can report is what the last
        // scan could not examine.
        "webRulesFolderScan": GuardSources(sources: ["webRuleFolderScan"], auxiliary: [], idleIsHealthy: true),
        // The Unified Log query (`log show`) of the scheduled and manual audit: a batch read, so idle is healthy; what it can
        // report is that the last query could not be read at all (`off`) or was cut short (`partial`).
        "scheduledLogAudit": GuardSources(sources: ["scheduledLogAudit"], auxiliary: [], idleIsHealthy: true),
        // The app reads these from logs the extensions trim to their last part: lines trimmed away before they were read got
        // no notice, and mark the guard `partial` for a day (`HelperLogFollower.onLoss`, `AppendedLineTail.Read.lost`).
        "beaconPeriodicityWatch": GuardSources(sources: [], auxiliary: ["beaconNoticeLog"], idleIsHealthy: true),
        "outboundScanWatch": GuardSources(sources: [], auxiliary: ["outboundScanNoticeLog"], idleIsHealthy: true),
        "linkGuard": GuardSources(sources: [], auxiliary: ["linkEventsLog"], idleIsHealthy: true),
        "usbStorageGuard": GuardSources(sources: [], auxiliary: ["usbMountNoticeLog"], idleIsHealthy: true),
    ]

    /// A gap this recent still marks the guard `partial`.
    public static let gapWindowSecs: Double = 86_400

    /// The records that belong to a guard, in `guardSources` order (required first, then auxiliary).
    public static func sourceIDs(forGuard guardKey: String) -> [String] {
        guard let def = guardSources[guardKey] else { return [] }
        return def.sources + def.auxiliary
    }

    /// `on`, `off`, `partial` or `unknown`.
    /// - toggle off -> `off`
    /// - a guard with no reader to check -> `on`
    /// - a required record missing -> `unknown` (never reported, so not shown as healthy)
    /// - a required reader that cannot read its source, or is not running when it should be -> `off`
    /// - input lost within the last day, or a narrower input down -> `partial`
    /// - otherwise `on`
    public static func guardLiveState(guardKey: String, enabledInSettings: Bool, records: [String: GuardReaderHealth], now: Double) -> String {
        guard enabledInSettings else { return "off" }
        guard let def = guardSources[guardKey] else { return "on" }
        let required = def.sources.map { records[$0] }
        if required.contains(where: { $0 == nil }) { return "unknown" }
        let healths = required.compactMap { $0 }
        if healths.contains(where: { $0.unreadable }) { return "off" }
        if !def.idleIsHealthy && healths.contains(where: { !$0.active }) { return "off" }
        // Input lost recently, or the last scan had to skip files it could not read.
        func lostRecently(_ h: GuardReaderHealth) -> Bool {
            h.inGap || (h.lastGapAt.map { now - $0 <= gapWindowSecs } ?? false)
                || (h.lastDropAt.map { now - $0 <= gapWindowSecs } ?? false)
                || (h.filesUnreadable ?? 0) > 0 || (h.foldersUnreadable ?? 0) > 0 || (h.filesTruncated ?? 0) > 0
                || h.scopeLimited == true || h.readLimited != nil
        }
        if healths.contains(where: lostRecently) { return "partial" }
        for id in def.auxiliary {
            // A missing auxiliary record is not held against the guard: it may simply not have started.
            guard let h = records[id] else { continue }
            if h.unreadable || lostRecently(h) { return "partial" }
        }
        return "on"
    }
}

/// Keeps one source's record: applies a change, stamps the time and hands the record to `persist`, at most
/// every five seconds unless `force`, with a trailing write so the last counter change is not left behind.
public final class GuardReaderHealthRecorder {
    public typealias Persist = (_ source: String, _ health: GuardReaderHealth) -> Void
    public static let minWriteInterval: Double = 5

    private let lock = NSLock()
    private var health: GuardReaderHealth
    private let source: String
    private let persist: Persist
    private var lastWriteAt: Double = 0
    private var flushScheduled = false
    private let flushQueue = DispatchQueue(label: "com.tetsuharu.RoamSwitch.readerHealthFlush")

    /// `prior` is the record the previous run of this process left. If it was meant to be running, its end
    /// was not clean and that interval is counted as a gap.
    public init(source: String, prior: GuardReaderHealth?, now: Double = Date().timeIntervalSince1970, persist: @escaping Persist) {
        self.source = source
        self.persist = persist
        var h = prior ?? GuardReaderHealth()
        h.markLostWhileProcessWasDown(now: now)
        health = h
        if prior != nil { persist(source, h); lastWriteAt = now }
    }

    /// A recorder for a reader that lives in the app; its record is kept in the shared preferences.
    public static func forApp(source: String, defaults: UserDefaults = GuardReaderHealthStore.processDefaults) -> GuardReaderHealthRecorder {
        GuardReaderHealthRecorder(source: source, prior: GuardReaderHealthStore.readApp(defaults: defaults)[source],
                                  persist: { GuardReaderHealthStore.writeApp(source: $0, health: $1, defaults: defaults) })
    }

    public var snapshot: GuardReaderHealth { lock.lock(); defer { lock.unlock() }; return health }

    /// For a reader whose own check says "it is fine now": starts the record when it is stopped, unreadable or still in a gap
    /// (the first check after a restart closes the gap the restart left). Returns whether anything was written.
    @discardableResult
    public func ensureStarted(now: Double = Date().timeIntervalSince1970) -> Bool {
        guard snapshot.needsStart else { return false }
        update(now: now, force: true) { h, t in h.markStarted(now: t) }
        return true
    }

    public func update(now: Double = Date().timeIntervalSince1970, force: Bool = false, _ change: (inout GuardReaderHealth, Double) -> Void) {
        lock.lock()
        change(&health, now)
        health.updatedAt = now
        let snap = health
        let due = force || now - lastWriteAt >= Self.minWriteInterval
        if due { lastWriteAt = now }
        let needTrailing = !due && !flushScheduled
        if needTrailing { flushScheduled = true }
        lock.unlock()
        if due {
            persist(source, snap)
        } else if needTrailing {
            flushQueue.asyncAfter(deadline: .now() + Self.minWriteInterval) { [weak self] in self?.flush() }
        }
    }

    public func flush() {
        lock.lock()
        flushScheduled = false
        let snap = health
        lastWriteAt = max(lastWriteAt, health.updatedAt)
        lock.unlock()
        persist(source, snap)
    }
}

// MARK: - What a guard needs besides its toggle: Pro and the helper

/// What `get_guard_status` and `get_detection_coverage` know about the environment of the guards. The tool runs in
/// its own process, so it cannot ask the licence or the helper. It reads what the app saved: the Pro mirror
/// (`RoamSwitch.IsProCache`) and the helper-link record (`HelperLinkSnapshot`).
public struct GuardEnvironment: Equatable {
    public var isPro: Bool
    /// Whether the app has a working connection to the helper. `nil`: not known (the app has not written the record
    /// lately, so it may not be running).
    public var helperConnected: Bool?

    public init(isPro: Bool, helperConnected: Bool?) {
        self.isPro = isPro
        self.helperConnected = helperConnected
    }

    /// Nothing is checked: Pro and the helper are taken as present. For callers that only want the reader state.
    public static let unchecked = GuardEnvironment(isPro: true, helperConnected: true)

    public static let proCacheKey = "RoamSwitch.IsProCache"

    public static func read(defaults: UserDefaults, now: Date = Date()) -> GuardEnvironment {
        GuardEnvironment(isPro: defaults.bool(forKey: proCacheKey),
                         helperConnected: HelperLinkSnapshot.read(defaults: defaults, now: now.timeIntervalSince1970))
    }
}

/// Whether the app can reach the helper, written by the app (every minute and when its status changes) and read by
/// the MCP tool. A record that is older than `freshSecs` is not trusted: the app is probably not running.
public enum HelperLinkSnapshot {
    public static let defaultsKey = "RoamSwitch.HelperLinkV1"
    public static let freshSecs: Double = 180

    public static func write(connected: Bool?, now: Double, defaults: UserDefaults = .standard) {
        var record: [String: Any] = ["at": now]
        if let connected { record["connected"] = connected }
        defaults.set(record, forKey: defaultsKey)
    }

    /// `true` or `false` as the app last wrote it; `nil` when there is no record, it is stale, or the app did not know.
    public static func read(defaults: UserDefaults, now: Double) -> Bool? {
        guard let record = defaults.dictionary(forKey: defaultsKey),
              let at = record["at"] as? Double, now - at <= freshSecs, at - now <= freshSecs else { return nil }
        return record["connected"] as? Bool
    }
}

extension GuardReaderHealthStore {

    public enum HelperNeed: Equatable {
        /// Works without the helper.
        case none
        /// Works without the helper, but with less (a response such as the Air-Gap, or the listeners of other users).
        case partial
        /// Sees nothing without the helper (the helper reads its input, or the guard is a setting the helper applies).
        case required
    }

    public struct Requirements: Equatable {
        public let pro: Bool
        public let helper: HelperNeed
    }

    /// What each guard of `get_guard_status` needs, read from the code of the guard (a `LicenseManager.shared.isPro` gate
    /// where it starts or runs; a call to the helper for its input or for its response). A guard that is not listed
    /// needs neither: `secretLeakClipboardAuditor`, `airGapAutoWiFiKill` (a setting, no gate of its own) and `activeVulnScan`.
    public static let guardRequirements: [String: Requirements] = [
        "portAnomalyGuard": Requirements(pro: true, helper: .partial),               // the listeners of other users come from the helper
        "portScanGuard": Requirements(pro: true, helper: .required),                 // pflog is captured by the helper
        "sshGuard": Requirements(pro: true, helper: .required),                      // the helper reads sshd's log
        "esAccountWatch": Requirements(pro: true, helper: .required),                // the helper writes the extension's settings
        "esInjectionWatch": Requirements(pro: true, helper: .required),
        "esQuarantineWatch": Requirements(pro: true, helper: .required),
        "outboundScanWatch": Requirements(pro: true, helper: .required),             // the helper writes the extension's settings
        "beaconPeriodicityWatch": Requirements(pro: true, helper: .required),        // the helper writes the extension's settings
        "arpSpoofAutoContainment": Requirements(pro: true, helper: .partial),        // detection in the app; the Air-Gap is the helper's
        "usbKeyboardGuard": Requirements(pro: true, helper: .none),
        "usbStorageGuard": Requirements(pro: true, helper: .none),
        "bluetoothGuard": Requirements(pro: true, helper: .none),
        "webMailDownloadGuard": Requirements(pro: true, helper: .none),
        "dnsThreatGuard": Requirements(pro: true, helper: .required),                // the helper sets the DNS servers
        "runtimeThreatContainment": Requirements(pro: true, helper: .partial),       // the log is read in the app; the Air-Gap is the helper's
        "ransomwareCanaryGuard": Requirements(pro: true, helper: .partial),          // detection in the app; stopping the process and the Air-Gap are the helper's
        "ransomwareEntropyGuard": Requirements(pro: true, helper: .partial),
        "credentialHoneytokenGuard": Requirements(pro: true, helper: .none),
        "webWorkerCrashWatch": Requirements(pro: true, helper: .none),                   // the alert is Pro; there is no switch
        "agentSetupWatch": Requirements(pro: true, helper: .none),                       // the comparison and the notice are Pro; it needs an accepted state
        "browserCredentialWatchGuard": Requirements(pro: true, helper: .none),
        "credentialFileWatchGuard": Requirements(pro: true, helper: .none),
        "logTamperWatchGuard": Requirements(pro: true, helper: .none),
        "reverseShellWatch": Requirements(pro: true, helper: .none),
        "preExecBlock": Requirements(pro: true, helper: .required),                  // the helper writes the extension's settings
        "networkSettingsWatch": Requirements(pro: true, helper: .none),
        "clickFixGuard": Requirements(pro: true, helper: .partial),
        "execRecorder": Requirements(pro: true, helper: .required),                  // the helper runs eslogger
        "dockerEventGuard": Requirements(pro: true, helper: .none),
        "criticalPathFim": Requirements(pro: true, helper: .required),               // the helper computes the hashes
        "lockfileTamperGuard": Requirements(pro: true, helper: .none),
        "npmSupplyWatch": Requirements(pro: true, helper: .none),                    // the comparison and the notice are Pro
        "dependencyWatch": Requirements(pro: true, helper: .none),                   // the comparison and the notice are Pro
        "configRegressionNotice": Requirements(pro: false, helper: .none),           // the notice is told to every user (the history is recorded for everyone)
        "persistenceMonitor": Requirements(pro: true, helper: .none),
        "gatewayARPLock": Requirements(pro: true, helper: .required),                // the helper sets the static entry
        "scheduledLogAudit": Requirements(pro: true, helper: .none),
        "wireGuardVPN": Requirements(pro: true, helper: .required),                  // the helper brings the tunnel up
        "tailscaleKillSwitch": Requirements(pro: true, helper: .required),           // the helper applies the kill switch
        "linkGuard": Requirements(pro: true, helper: .none),
        "linkGuardFeedUpdates": Requirements(pro: true, helper: .none),
        "webRulesFolderScan": Requirements(pro: true, helper: .none),
    ]

    /// Folds Pro and the helper into the state the reader records gave (`guardLiveState`), and says why.
    /// - the toggle is off: `off`, no reason;
    /// - Pro is needed and the Pro mirror is not set: `off`, `pro_not_active` (whatever the readers say);
    /// - the helper is needed (`required`) and the app says it is not connected: `off`, `helper_not_connected`; when the
    ///   app has not said (no fresh record): `unknown`, `helper_status_unknown`;
    /// - the helper is needed for a part (`partial`) and the app says it is not connected: `on` becomes `partial`,
    ///   `helper_not_connected`. An unknown helper does not change a guard that only needs it for a response;
    /// - otherwise the state of the readers.
    public static func applyingEnvironment(guardKey: String, enabledInSettings: Bool, state: String,
                                           environment: GuardEnvironment) -> (state: String, reason: String?) {
        guard enabledInSettings, let need = guardRequirements[guardKey] else { return (state, nil) }
        if need.pro && !environment.isPro { return ("off", "pro_not_active") }
        switch need.helper {
        case .none:
            return (state, nil)
        case .required:
            if environment.helperConnected == false { return ("off", "helper_not_connected") }
            if environment.helperConnected == nil { return state == "off" ? (state, nil) : ("unknown", "helper_status_unknown") }
            return (state, nil)
        case .partial:
            if environment.helperConnected == false && state == "on" { return ("partial", "helper_not_connected") }
            return (state, nil)
        }
    }
}
