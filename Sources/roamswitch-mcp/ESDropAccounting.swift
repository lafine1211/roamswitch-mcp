// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.17 (build 253).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

// What the Endpoint Security extension counts when it loses events, and how the app turns it into the reader-health records
// that `get_guard_status` shows. The extension writes the counters into `esclient/status.json` (`ESClientStatus`); until this
// existed nothing read them, so the kernel could drop events, or the extension's queue overflow, and every guard stayed `on`.
//
// What is read, per client of the extension:
//  - `droppedEvents`: events the kernel dropped for the client (a gap in `seq_num`). A loss of that many events and one gap.
//  - `<stream>.droppedQueueFull`: lines the extension's writer dropped because its queue was full. A loss of that many.
//    The pre-exec block's `lateCheck.droppedQueueFull` is read the same way: programs allowed at once under overload that
//    did not fit on the queue examined after the answer, so they were never examined (`ExecLateCheckQueue`). So are
//    `lateCheck.unreadable` and `lateUnreadable.giveUp`: programs that ran and whose file was gone before the late look.
//  - `<stream>.writeErrors`: writes that failed, each losing a batch of unknown size. A gap, no count.
//  - `muteOverflow` (the narrow clients): more paths than the kernel takes, so some were left out. Part of what the guards should
//    watch is not delivered: `scopeLimited`. `muteRefused` (a `contains` pattern with no coarse prefix) is not read: the guards
//    register only exact and prefix patterns, so it belongs to another watch (the file-actor recorder) and would mark guards
//    that lost nothing.
//  - `received`: not a loss. It only tells that the extension started over (the count went back), so the baseline is reset
//    and a restart is not read as a negative number.
// Not read, with the reason: `ESSequenceGapCounter.droppedByType` stays inside the extension (it is a finer cut of the same
// drops and is not in the status file); `rotations`, `submitted` and `written` are throughput, not loss; `received` is not
// used as proof of life, because a quiet client (system events on an idle Mac) is healthy with no message for hours.

/// The counters of one client, summed over the streams it writes.
struct ESClientCounters: Equatable, Codable {
    var received: UInt64 = 0
    var droppedEvents: UInt64 = 0
    var droppedQueueFull: UInt64 = 0
    var writeErrors: UInt64 = 0
    var muteRefused: UInt64 = 0
    var muteOverflow: UInt64 = 0

    /// The pre-exec block's programs that ran and could not be examined after the answer, because the file was deleted or
    /// replaced first (from the overload queue, and after the give-up timer answered): a loss of that many, like a full queue.
    static let notExaminedKeys: Set<String> = ["lateCheck.unreadable", "lateUnreadable.giveUp"]

    init() {}

    init(_ c: ESClientStatus) {
        received = c.received
        droppedEvents = c.droppedEvents
        muteRefused = c.extra["muteRefused"] ?? 0
        muteOverflow = c.extra["muteOverflow"] ?? 0
        for (k, v) in c.extra {
            if k.hasSuffix(".droppedQueueFull") || Self.notExaminedKeys.contains(k) { droppedQueueFull &+= v }
            else if k.hasSuffix(".writeErrors") { writeErrors &+= v }
        }
    }
}

/// What changed for one client since the last reading.
struct ESLossDelta: Equatable {
    /// Events or lines lost since the last reading.
    var events: UInt64 = 0
    /// Failed writes since the last reading (each lost a batch of unknown size).
    var writeErrors: UInt64 = 0
    /// Whether the client's watches are not fully delivered now (nil: not a client that mutes).
    var scopeLimited: Bool?
    /// The extension started over: the counters went back, so this reading is the new baseline and adds nothing.
    var restarted = false
    /// An unplanned restart that `ESDropWatch` counts as a gap: when the reading before it was taken (the extension was not
    /// delivering events for some time after it). Nil for every other reading.
    var gapSince: Double?
    /// A restart that is not a gap: the app replaced or installed the extension, or the Mac started again. Told in the history only.
    var plannedRestart = false

    var hasLoss: Bool { events > 0 || writeErrors > 0 || gapSince != nil }
}

enum ESDropAccounting {
    /// The reader-health record of each client of the extension that delivers events to a guard.
    static let sourceByPurpose: [String: String] = [
        ESPurpose.processEvents: "esClientProcessEvents",
        ESPurpose.systemEvents: "esClientSystemEvents",
        ESPurpose.pathWatchBroad: "esClientPathBroad",
        ESPurpose.pathWatchNarrow: "esClientPathNarrow",
        ESPurpose.pathWatchClose: "esClientPathClose",
        ESPurpose.execBlock: "esClientExecBlock",
    ]

    /// The loss between two readings. `previousPID` is the extension process the previous reading came from.
    static func delta(previous: ESClientCounters?, previousPID: Int32?, current: ESClientCounters, currentPID: Int32) -> ESLossDelta {
        var d = ESLossDelta()
        d.scopeLimited = current.muteOverflow > 0
        guard let previous else { return d }
        // A different process, or a count that went back: the extension started over. Its own start is not a loss in its stream.
        if previousPID != currentPID || current.received < previous.received || current.droppedEvents < previous.droppedEvents {
            d.restarted = true
            return d
        }
        d.events = (current.droppedEvents - previous.droppedEvents)
            &+ (current.droppedQueueFull >= previous.droppedQueueFull ? current.droppedQueueFull - previous.droppedQueueFull : 0)
        d.writeErrors = current.writeErrors >= previous.writeErrors ? current.writeErrors - previous.writeErrors : 0
        return d
    }

    /// The records of the clients that deliver events to the guard (empty for a guard that does not use the extension). The path
    /// guards share the broad and close clients, the credential guards the narrow one; the system-events guards and the
    /// process-event guards each share one client. A loss in a client marks every guard that reads it: the extension cannot say
    /// whose events were dropped.
    static let clientSourcesByGuard: [String: [String]] = {
        let broadClose = ["esClientPathBroad", "esClientPathClose"]
        var t: [String: [String]] = [:]
        for g in ["credentialFileWatchGuard", "browserCredentialWatchGuard", "credentialHoneytokenGuard"] {
            t[g] = ["esClientPathNarrow", "esGuardStream"]
        }
        for g in ["logTamperWatchGuard", "criticalPathFim", "lockfileTamperGuard", "persistenceMonitor", "ransomwareCanaryGuard",
                  "ransomwareEntropyGuard", "webMailDownloadGuard", "agentSetupWatch", "webRulesFolderScan"] {
            t[g] = broadClose + ["esGuardStream"]
        }
        // The system-events client also feeds the BTM check of the persistence monitor, the SSH guard and XProtect.
        t["persistenceMonitor"]! += ["esClientSystemEvents"]
        for g in ["esAccountWatch", "esInjectionWatch", "esQuarantineWatch", "sshGuard", "runtimeThreatContainment"] {
            t[g] = (t[g] ?? []) + ["esClientSystemEvents"]
        }
        for g in ["execRecorder", "reverseShellWatch", "dockerEventGuard", "webWorkerCrashWatch"] {
            t[g] = (t[g] ?? []) + ["esClientProcessEvents"]
        }
        // The pre-exec block's own client: a program that was neither examined in time nor afterwards marks it `partial`.
        t["preExecBlock"] = ["esClientExecBlock"]
        return t
    }()
}

extension ESDropAccounting {
    /// The guards that read each client's events (the inverse of `clientSourcesByGuard`).
    static let guardsBySource: [String: Set<String>] = {
        var out: [String: Set<String>] = [:]
        for (g, sources) in clientSourcesByGuard { for s in sources { out[s, default: []].insert(g) } }
        return out
    }()
}

/// How many lines a reader lost in the last while: the losses by time, bounded, so that a rule can ask "was the input incomplete just
/// now" without keeping every reading. Counts only. Pure: the time is passed in.
struct ESLossWindow: Equatable {
    /// Readings older than this are forgotten.
    static let keepSecs: Double = 600
    static let maxSamples = 512
    private(set) var samples: [(at: Double, count: UInt64)] = []

    static func == (a: ESLossWindow, b: ESLossWindow) -> Bool {
        a.samples.count == b.samples.count && zip(a.samples, b.samples).allSatisfy { $0.at == $1.at && $0.count == $1.count }
    }

    mutating func record(_ count: UInt64, at now: Double) {
        guard count > 0 else { return }
        samples.removeAll { now - $0.at > Self.keepSecs }
        if let last = samples.last, now - last.at < 1 {
            samples[samples.count - 1].count &+= count
        } else {
            samples.append((now, count))
            if samples.count > Self.maxSamples { samples.removeFirst(samples.count - Self.maxSamples) }
        }
    }

    /// Lines lost within `secs` before `now`.
    func lost(within secs: Double, now: Double) -> UInt64 {
        samples.reduce(0) { $0 &+ (now - $1.at <= secs && $1.at <= now ? $1.count : 0) }
    }
}

/// One recorder per reader-health source for the whole process. Two recorders over one source would each write their own copy of
/// the record over the other's; the readers of the system-events client (the drop watch and the hub) share this one.
enum ESLossRecorders {
    private static let lock = NSLock()
    private static var byID: [String: GuardReaderHealthRecorder] = [:]

    static func recorder(_ source: String) -> GuardReaderHealthRecorder {
        lock.lock(); defer { lock.unlock() }
        if let r = byID[source] { return r }
        let r = GuardReaderHealthRecorder.forApp(source: source)
        byID[source] = r
        return r
    }
}

/// What a reading of the extension tells about a restart: nothing (no restart, or the first reading), a line in the history (a
/// planned restart: an update, an installation, a removal, a restart of the Mac), or a notice and a gap of the guards that read
/// the clients it lost (an unexpected stop: a kill, a crash, the extension alone started again). Pure.
enum ESRestartTelling: Equatable {
    case nothing
    case historyOnly
    case notice(guards: Set<String>, since: Double)

    static func of(_ losses: [String: ESLossDelta]) -> ESRestartTelling {
        var guards: Set<String> = []
        var since: Double?
        var planned = false
        for (source, d) in losses {
            if let s = d.gapSince {
                guards.formUnion(ESDropAccounting.guardsBySource[source] ?? [])
                since = min(since ?? s, s)
            } else if d.plannedRestart {
                planned = true
            }
        }
        if let since { return .notice(guards: guards, since: since) }
        return planned ? .historyOnly : .nothing
    }
}

/// When the app last had the extension replaced by a newer build (`ESSystemExtensionManager`): a restart soon after is the
/// update, not a gap.
enum ESPlannedRestart {
    static let window: Double = 600
    private static let lock = NSLock()
    private static var at: Double?

    static func mark(now: Double = Date().timeIntervalSince1970) {
        lock.lock(); at = now; lock.unlock()
    }

    static func last() -> Double? {
        lock.lock(); defer { lock.unlock() }
        return at
    }
}

/// Keeps what the last reading of the extension's counters was, across restarts of the app (so what the extension lost while the
/// app was not running is counted at the next start), and writes the losses into the reader-health records.
final class ESDropWatch {
    static let defaultsKey = "RoamSwitch.ESDropBaselineV1"

    private struct Baseline: Codable, Equatable {
        var pid: Int32
        var counters: ESClientCounters
        /// When this reading was taken (absent in baselines kept by older builds).
        var at: Double?
    }

    /// Whether a restart of the extension seen now is a gap: it was not the app replacing the extension (an update, within
    /// `ESPlannedRestart.window`) and not a restart of the Mac (the previous reading is from before the boot). An extension that
    /// was stopped (killed by the kernel when it missed an answer's deadline, or by anything else) and started again by macOS
    /// delivered nothing in between, and its counters began again at 0: that loss was not counted anywhere. Pure.
    static func restartIsGap(previousAt: Double?, bootEpoch: Double, plannedAt: Double?, now: Double) -> Bool {
        guard let previousAt else { return false }
        if bootEpoch > 0, previousAt < bootEpoch { return false }
        if let plannedAt, now - plannedAt <= ESPlannedRestart.window, plannedAt >= previousAt - ESPlannedRestart.window { return false }
        return true
    }

    /// The boot time of the Mac (`kern.boottime`), 0 when unknown.
    static func bootEpoch() -> Double {
        var tv = timeval()
        var size = MemoryLayout<timeval>.stride
        var mib: [Int32] = [CTL_KERN, KERN_BOOTTIME]
        guard sysctl(&mib, 2, &tv, &size, nil, 0) == 0 else { return 0 }
        return Double(tv.tv_sec)
    }

    private let defaults: UserDefaults
    private let recorder: (String) -> GuardReaderHealthRecorder
    private var recorders: [String: GuardReaderHealthRecorder] = [:]
    private let lock = NSLock()

    init(defaults: UserDefaults = .standard,
         recorder: @escaping (String) -> GuardReaderHealthRecorder = { ESLossRecorders.recorder($0) }) {
        self.defaults = defaults
        self.recorder = recorder
    }

    private func baselines() -> [String: Baseline] {
        guard let data = defaults.data(forKey: Self.defaultsKey),
              let b = try? JSONDecoder().decode([String: Baseline].self, from: data) else { return [:] }
        return b
    }

    /// One reading of the extension's report. A report that is not fresh is not read (the extension is not running; that is
    /// `ESEnforcement.notRunning`, a different notice). Returns the loss of each reader-health source that lost events since the last
    /// reading.
    @discardableResult
    func poll(status: ESExtensionStatus?, now: Double = Date().timeIntervalSince1970,
              bootEpoch: Double = ESDropWatch.bootEpoch(), plannedAt: Double? = ESPlannedRestart.last()) -> [String: ESLossDelta] {
        guard let status, status.isFresh(now: now) else { return [:] }
        lock.lock(); defer { lock.unlock() }
        var losses: [String: ESLossDelta] = [:]
        var known = baselines()
        for c in status.clients {
            guard let source = ESDropAccounting.sourceByPurpose[c.purpose] else { continue }
            let counters = ESClientCounters(c)
            let before = known[c.purpose]
            var d = ESDropAccounting.delta(previous: before?.counters, previousPID: before?.pid, current: counters, currentPID: status.pid)
            if d.restarted, before?.at != nil {
                if Self.restartIsGap(previousAt: before?.at, bootEpoch: bootEpoch, plannedAt: plannedAt, now: now) {
                    d.gapSince = before?.at
                } else {
                    d.plannedRestart = true
                    losses[source] = d
                }
            }
            known[c.purpose] = Baseline(pid: status.pid, counters: counters, at: now)
            let rec: GuardReaderHealthRecorder
            if let r = recorders[source] { rec = r } else { rec = recorder(source); recorders[source] = rec }
            if d.hasLoss {
                rec.update(now: now, force: true) { h, t in h.recordLoss(events: d.events, now: t) }
                losses[source] = d
            }
            if let limited = d.scopeLimited, rec.snapshot.scopeLimited != limited, limited || rec.snapshot.scopeLimited != nil {
                rec.update(now: now, force: true) { h, t in h.setScopeLimited(limited, now: t) }
            }
        }
        if let data = try? JSONEncoder().encode(known) { defaults.set(data, forKey: Self.defaultsKey) }
        return losses
    }
}
