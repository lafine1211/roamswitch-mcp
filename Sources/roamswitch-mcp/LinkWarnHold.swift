// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.17 (build 253).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// Bookkeeping of the connections the link-guard filter holds for a `warn` (shared by the system extension and the tests).
///
/// A held connection waits for the person's answer and is blocked when none comes. What is decided here is kept free of the
/// extension's state, so tests can drive it:
///  - how many connections may be held at once (past the limit a connection is not held: it is blocked at once, the same
///    outcome a hold that ran out has, never a pass), and
///  - how often a block that came without an answer is reported (one report per host and window, so a program that retries
///    does not raise a notice per retry).
enum LinkWarnHold {
    /// One report per host and cause in this time.
    static let reportWindow: TimeInterval = 600

    /// Event kind written to `events.log` when a held (or refused) `warn` connection was blocked without an answer.
    /// The 4th field is the cause (`Cause`), the 5th the program, as for the other kinds.
    static let eventKind = "warnblocked"

    enum Cause: String {
        case timeout, capacity
        /// A line that stands for hosts that were blocked but got no line of their own: its host field is their number.
        case capacityMore = "capacity_more"
    }

    /// Hosts waiting for an answer at the same time.
    static let maxHeldHosts = 32
    /// Connections waiting for an answer at the same time, over all hosts.
    static let maxHeldFlows = 256

    /// How often held connections are looked at for the person's answer. A hold's deadline is not part of this look: each hold
    /// has its own timer, so the end of a hold does not depend on how many others are waiting.
    static let pollInterval: TimeInterval = 1.5

    enum Admission: Equatable { case hold, refuse }

    /// Whether one more `warn` connection may be held. `hostAlreadyHeld`: the host has a hold already (the connection joins it,
    /// which costs no new host slot).
    static func admit(hostAlreadyHeld: Bool, heldHosts: Int, heldFlows: Int, lastRefusal: Date? = nil, now: Date = Date()) -> Admission {
        if heldFlows >= maxHeldFlows { return .refuse }
        if !hostAlreadyHeld {
            if heldHosts >= maxHeldHosts { return .refuse }
            // A burst that was refused a moment ago is still going: a new host is not held in the places that freed up, so a
            // burst is one group of holds, ended on its deadline, and not one group after another.
            if let t = lastRefusal, t <= now, now.timeIntervalSince(t) < refusalQuiet { return .refuse }
        }
        return .hold
    }

    /// How long after a refusal for want of room a new host is still refused.
    static let refusalQuiet: TimeInterval = 8
}

/// Limits how many lines a burst may write in a window. Pure.
struct LinkWarnLineBudget {
    static let maxLines = 64
    private var windowStart: Date?
    private var used = 0
    /// Hosts that were refused a line and are not counted anywhere yet.
    private(set) var dropped = 0

    /// Returns and clears the number of hosts that got no line.
    mutating func takeDropped() -> Int {
        defer { dropped = 0 }
        return dropped
    }

    mutating func take(now: Date, window: TimeInterval = LinkWarnHold.reportWindow) -> Bool {
        if let start = windowStart, start <= now, now.timeIntervalSince(start) < window {
            guard used < Self.maxLines else { dropped += 1; return false }
        } else {
            windowStart = now
            used = 0
        }
        used += 1
        return true
    }
}

/// Lets one report through per key and window. Pure.
struct LinkWarnReportGate {
    private var last: [String: Date] = [:]
    private let capacity = 512

    mutating func allow(key: String, now: Date, window: TimeInterval = LinkWarnHold.reportWindow) -> Bool {
        if let t = last[key], t <= now, now.timeIntervalSince(t) < window { return false }
        last[key] = now
        if last.count > capacity { LinkFilterEngine.prune(&last, capacity: capacity, window: window, now: now) }
        return true
    }
}

/// The blocks without an answer that an events log holds after a given time (what a start of the app tells at once).
struct LinkHeldBlockDigest: Equatable {
    var hosts: [String]
    var count: Int
    var newestEpoch: Int
    /// Hosts that were blocked and have no line of their own (a `capacity_more` line stands for them).
    var more: Int = 0

    /// `lines`: the log's lines. Only `LinkWarnHold.eventKind` lines with an epoch after `afterEpoch` count; nil when none does.
    static func make(lines: [String], afterEpoch: Int) -> LinkHeldBlockDigest? {
        var hosts: [String] = []
        var count = 0
        var more = 0
        var newest = afterEpoch
        for line in lines {
            guard let e = LinkFilterEngine.parseEventLine(line[...]), e.kind == LinkWarnHold.eventKind,
                  let epoch = LinkFilterEngine.parseEventEpoch(line[...]).map({ Int($0.timeIntervalSince1970) }), epoch > afterEpoch else { continue }
            newest = max(newest, epoch)
            if e.reason == LinkWarnHold.Cause.capacityMore.rawValue { more += Int(e.host) ?? 0; continue }
            count += 1
            if !hosts.contains(e.host) { hosts.append(e.host) }
        }
        return count == 0 && more == 0 ? nil : LinkHeldBlockDigest(hosts: hosts, count: count, newestEpoch: newest, more: more)
    }
}

/// Whether an event line is too old to be a connection that is being held now. The app raises a window and a notice for a `warn`
/// line so that a held connection can be answered; a line that is read again after the hold is over (the log rewritten, a
/// reader that started again, a replay) has no connection to answer, and raising it would put a notice at the top that nobody
/// can act on. Pure.
enum LinkEventFreshness {
    /// A held connection is answered or blocked within the hold, so a `warn` line older than this is a replay.
    static let staleAfter: TimeInterval = 30

    static func isStaleWarn(kind: String, eventTime: Date?, now: Date) -> Bool {
        guard kind == "warn", let eventTime else { return false }
        return now.timeIntervalSince(eventTime) > staleAfter
    }
}
