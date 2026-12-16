// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.14 (build 250).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// Beacon periodicity: a program that opens new connections to the same destination at (nearly) regular intervals.
/// The macOS half of the Linux edition's per-destination periodicity detection; the judgement and its numbers are the
/// same on both systems (see `docs/BEACON_PERIODICITY_MAC.md`). Tests: `BeaconPeriodicityTests`.
///
/// What it sees: the content-filter system extension (`RoamSwitchLinkFilter`) reports every new outbound TCP flow
/// with the program that opened it (the audit token's executable path) and the destination (the host name the OS
/// attached, or the literal address, and the port). The tracker keeps, per (user, program, destination), the times of
/// the last few flows. When it has enough intervals between them and their mean is in range and their spread is small,
/// the series is **periodic**:
///
///  * at least `minIntervals` intervals (12);
///  * mean interval from `minMeanSecs` to `maxMeanSecs` (20 s to 900 s);
///  * coefficient of variation (population standard deviation / mean) of at most `maxCV` (0.2).
///
/// It says only that the series is periodic. Update checks, sync clients and health checks are periodic too, so the
/// exclusions below exist and a notice never names a cause.
///
/// **Notify only.** Nothing here decides a verdict, blocks or kills. The extension counts and judges the series, and
/// writes one line per finding; the app (`BeaconWatch`) applies the user's exclusions (they do not expire) and notifies.
///
/// What it cannot see: a program that keeps one connection open and talks on it at intervals opens no new flow, so
/// there is no series. Intervals with a large jitter (a coefficient of variation above 0.2) and human-like intervals
/// are not flagged. UDP (QUIC) is not counted.
///
/// Memory is bounded: `maxIntervalsKept` per series, `maxKeysPerProgram` series per program, `maxKeys` series in all.
///
/// Pure (Foundation only) and shared with the extension target, so the same file is what the tests run. Time is
/// injected as a monotonic count of seconds that also runs while the Mac sleeps (the extension uses
/// `CLOCK_MONOTONIC`), so a night's sleep is a gap that ends the series. Not thread-safe by itself: the caller owns
/// the lock.
enum BeaconDefaults {
    /// Intervals needed (that is, 13 flows). The Linux edition's "12 samples".
    static let minIntervals = 12
    /// Mean interval range, seconds.
    static let minMeanSecs: Double = 20
    static let maxMeanSecs: Double = 900
    /// Coefficient of variation at most. A default idle poll of the studied implant is about 0.10, its reconnect
    /// back-off ends at a fixed 600 s (0), its hello is uniform 5 to 60 s (about 0.49, not flagged).
    static let maxCV: Double = 0.2
    /// The judgement looks at the latest this many intervals, so a long run does not dilute a recent change.
    static let judgedIntervals = 24
    /// Per series; one more time than intervals.
    static let maxIntervalsKept = 32
    /// Flows of one series closer than this are one burst (parallel connections of one request), not an interval.
    static let burstCoalesceSecs: Double = 2
    /// A gap longer than this ends the series (twice the longest mean in range). Sleep ends a series the same way.
    static let seriesBreakSecs: Double = 1800
    static let maxKeysPerProgram = 64
    static let maxKeys = 512
    static let sweepIntervalSecs: Double = 120
    /// At most one report per series and this many seconds.
    static let renotifySecs = 86_400
    /// At most this many reports in an hour over all series.
    static let maxReportsPerHour = 10
}

// MARK: - Keys

/// Where the program connected: the host name when the OS attached one (a name is stable where addresses rotate),
/// else the literal address. Lower case; no zone id.
struct BeaconDestination: Hashable {
    var host: String
    var port: UInt16

    init(host: String, port: UInt16) {
        var h = host.trimmingCharacters(in: .whitespaces).lowercased()
        if h.hasSuffix(".") { h.removeLast() }
        if let pct = h.firstIndex(of: "%") { h = String(h[..<pct]) }
        self.host = String(h.prefix(253))
        self.port = port
    }

    var label: String { host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)" }
}

/// One series: who and where. The program is the executable's full path (a name alone is not an identity: two
/// programs can share one), `nil` when the OS gave none.
struct BeaconKey: Hashable {
    var uid: UInt32?
    var program: String?
    var dest: BeaconDestination
}

struct BeaconEvent: Equatable {
    var key: BeaconKey
}

/// A periodic series found: the numbers the notice shows. No payload, no list of times.
struct BeaconIncident: Equatable {
    var key: BeaconKey
    var intervals: Int
    var meanSecs: Double
    var cv: Double
    /// Seconds from the first to the last flow of the judged intervals.
    var spanSecs: Double
}

// MARK: - Statistics and the judgement

enum BeaconStats {
    struct Summary: Equatable {
        var mean: Double
        var stdDev: Double
        var cv: Double
    }

    /// Mean, population standard deviation (divides by n) and their ratio. nil for no intervals or a mean of 0 or less.
    static func summary(_ intervals: [Double]) -> Summary? {
        guard !intervals.isEmpty else { return nil }
        let n = Double(intervals.count)
        let mean = intervals.reduce(0, +) / n
        guard mean > 0, mean.isFinite else { return nil }
        let variance = intervals.reduce(0) { $0 + ($1 - mean) * ($1 - mean) } / n
        let sd = variance.squareRoot()
        return Summary(mean: mean, stdDev: sd, cv: sd / mean)
    }

    /// The judgement on the latest `judgedIntervals` intervals. nil when not periodic.
    static func periodic(_ intervals: [Double]) -> Summary? {
        guard intervals.count >= BeaconDefaults.minIntervals else { return nil }
        let tail = Array(intervals.suffix(BeaconDefaults.judgedIntervals))
        guard let s = summary(tail),
              s.mean >= BeaconDefaults.minMeanSecs, s.mean <= BeaconDefaults.maxMeanSecs,
              s.cv <= BeaconDefaults.maxCV else { return nil }
        return s
    }
}

// MARK: - Tracker

struct BeaconTracker {
    private struct Series {
        /// Times of the flows, oldest first; at most `maxIntervalsKept + 1`.
        var times: [Double] = []
        var lastSeen: Double = 0
    }

    private var series: [BeaconKey: Series] = [:]
    private var perProgram: [String: Int] = [:]
    private var lastSweep: Double = 0

    private static let unknownProgram = "?"

    var trackedSeriesCount: Int { series.count }
    func trackedTimeCount(for key: BeaconKey) -> Int { series[key]?.times.count ?? 0 }
    func trackedSeriesCount(forProgram program: String?) -> Int { perProgram[program ?? Self.unknownProgram] ?? 0 }

    /// Folds in one new flow at `now` (monotonic seconds) and returns an incident when its series is now periodic.
    /// The caller owns the notify cooldown. O(1) except for a series with at least `minIntervals` intervals (at most
    /// 32 numbers) and the sweep (at most once per `sweepIntervalSecs`).
    mutating func record(_ e: BeaconEvent, now: Double) -> BeaconIncident? {
        sweep(now: now)
        let progKey = e.key.program ?? Self.unknownProgram
        var s: Series
        if let existing = series[e.key] {
            s = existing
        } else {
            guard series.count < BeaconDefaults.maxKeys || makeRoom(now: now) else { return nil }
            guard (perProgram[progKey] ?? 0) < BeaconDefaults.maxKeysPerProgram else { return nil }
            s = Series()
            perProgram[progKey, default: 0] += 1
        }
        let sinceAny = now - s.lastSeen
        s.lastSeen = now
        if let last = s.times.last {
            let gap = now - last
            if gap < 0 {
                s.times = [now] // the clock went back: the series starts again
            } else if gap > BeaconDefaults.seriesBreakSecs {
                s.times = [now]
            } else if sinceAny < BeaconDefaults.burstCoalesceSecs {
                // Same burst (parallel connections of one request): the series keeps the burst's first time, so the
                // next interval runs from the burst's start. A stream of flows that never pauses is never an interval.
                series[e.key] = s
                return nil
            } else {
                s.times.append(now)
                if s.times.count > BeaconDefaults.maxIntervalsKept + 1 {
                    s.times.removeFirst(s.times.count - (BeaconDefaults.maxIntervalsKept + 1))
                }
            }
        } else {
            s.times = [now]
        }
        series[e.key] = s
        guard s.times.count > BeaconDefaults.minIntervals else { return nil }
        var intervals: [Double] = []
        intervals.reserveCapacity(s.times.count - 1)
        for i in 1..<s.times.count { intervals.append(s.times[i] - s.times[i - 1]) }
        guard let sum = BeaconStats.periodic(intervals) else { return nil }
        let judged = min(intervals.count, BeaconDefaults.judgedIntervals)
        return BeaconIncident(key: e.key, intervals: judged, meanSecs: sum.mean, cv: sum.cv,
                              spanSecs: intervals.suffix(judged).reduce(0, +))
    }

    /// Forgets one series (after it was reported, so the next report needs a fresh run).
    mutating func forget(_ key: BeaconKey) {
        if series.removeValue(forKey: key) != nil { decrement(key.program) }
    }

    private mutating func decrement(_ program: String?) {
        let k = program ?? Self.unknownProgram
        if let n = perProgram[k] { perProgram[k] = n <= 1 ? nil : n - 1 }
    }

    /// Drops the series that have been idle longer than `seriesBreakSecs` (they would restart anyway).
    private mutating func sweep(now: Double) {
        guard now - lastSweep >= BeaconDefaults.sweepIntervalSecs || now < lastSweep else { return }
        lastSweep = now
        for (k, s) in series where now - s.lastSeen > BeaconDefaults.seriesBreakSecs || now < s.lastSeen {
            series[k] = nil
            decrement(k.program)
        }
    }

    /// At the global cap: drops the least recently seen eighth. False when that did not make room (cannot happen).
    private mutating func makeRoom(now: Double) -> Bool {
        let drop = max(BeaconDefaults.maxKeys / 8, 1)
        for (k, _) in series.sorted(by: { $0.value.lastSeen < $1.value.lastSeen }).prefix(drop) {
            series[k] = nil
            decrement(k.program)
        }
        return series.count < BeaconDefaults.maxKeys
    }
}

// MARK: - Notify cooldown

/// At most one report per series and `renotifySecs`, and `maxReportsPerHour` in all. A series that is excluded is
/// marked the same way, so it is not judged again at every flow.
struct BeaconCooldown {
    private var told: [BeaconKey: Int] = [:]
    private var recent: [Int] = []
    private static let maxEntries = 512

    /// True when `key` is quiet now (told or marked within `renotifySecs`).
    mutating func isQuiet(_ key: BeaconKey, now: Int) -> Bool {
        if let t = told[key] {
            if now - t < BeaconDefaults.renotifySecs { return true }
            told[key] = nil
        }
        return false
    }

    /// Whether another report may go out now (the hourly cap). Does not mark.
    mutating func hourlyRoom(now: Int) -> Bool {
        recent.removeAll { now - $0 >= 3600 }
        return recent.count < BeaconDefaults.maxReportsPerHour
    }

    /// Marks `key` as handled. `reported` false (an exclusion) does not use the hourly allowance.
    mutating func mark(_ key: BeaconKey, now: Int, reported: Bool) {
        if told.count >= Self.maxEntries {
            told = told.filter { now - $0.value < BeaconDefaults.renotifySecs }
            if told.count >= Self.maxEntries, let oldest = told.min(by: { $0.value < $1.value })?.key { told[oldest] = nil }
        }
        told[key] = now
        if reported { recent.append(now) }
    }
}

// MARK: - Exclusions

/// Who is not reported. Identity by signature first: a program is known by its signing Team ID when its signature
/// is valid, or by its full path; never by name alone. The built-in lists are what a person does not want to hear
/// about (the system's own services, browsers, updaters, sync, mail, messaging). A user exclusion does not expire: the
/// person stopped it, so it stays stopped until the person takes it out.
struct BeaconProgramIdentity: Equatable {
    /// The executable's full path; nil when unknown.
    var path: String?
    /// The signing Team ID; nil when the program has none or it could not be read.
    var teamID: String?
    /// True only when the code signature of the running process was checked and is valid.
    var signatureValid: Bool
    /// True only when the signature is valid **and** chains to Apple's own root (`anchor apple`: the OS's programs, which
    /// carry no Team ID). Read by the extension from the running process; a line that does not say so is false.
    var appleSigned: Bool = false
}

enum BeaconExclusionKind: String, Equatable, Codable {
    case teamID
    case path
    /// A destination: a host name or an IP address, with an optional port (`example.com:443`, `[2001:db8::1]:443`). Exact
    /// match only. It silences the destination for any program, or, with `program`, for that program only.
    case destination
}

/// The program an entry of kind `.destination` is paired with: both the program and the destination have to match.
/// Only a Team ID or a path (never another destination).
struct BeaconExclusionProgram: Equatable, Codable {
    var kind: BeaconExclusionKind
    var value: String
}

/// How an exclusion was added, kept in `BeaconUserExclusion.source` for the window and the MCP status. A text of lower-case
/// letters and `_` (at most 32), so a saved list can never carry anything else through it.
enum BeaconExclusionSource {
    /// The notice's button "この会社の通知を止める" (periodic traffic).
    static let noticeCompany = "notice_company"
    /// The notice's button "このプログラムの通知を止める" (periodic traffic).
    static let noticeProgram = "notice_program"
    /// The notice's button "この通信先だけ止める" (periodic traffic).
    static let noticeDestination = "notice_destination"
    /// Typed in the window.
    static let typed = "typed"
    /// A button of a browser-credential notice (company or program).
    static let credentialNotice = "credential_notice"
    static let known = [noticeCompany, noticeProgram, noticeDestination, typed, credentialNotice]

    static func clean(_ s: String?) -> String? {
        guard let s, !s.isEmpty, s.utf8.count <= 32, s.utf8.allSatisfy({ ($0 >= 0x61 && $0 <= 0x7a) || $0 == 0x5f }) else { return nil }
        return s
    }

    /// The source of the button of a periodic-traffic notice that adds `kind`.
    static func notice(kind: BeaconExclusionKind) -> String { kind == .teamID ? noticeCompany : noticeProgram }
}

struct BeaconUserExclusion: Equatable, Codable {
    var kind: BeaconExclusionKind
    var value: String
    /// Unix seconds. Informational: it is never used to decide anything.
    var addedAt: Int
    /// A name for display (the developer's or the application's), as found when the entry was added; never used to match.
    var note: String
    /// Only for `.destination`: the program that has to match as well. nil: any program, an unknown one included.
    var program: BeaconExclusionProgram?
    /// How the entry came to be (one of `BeaconExclusionSource`). Display only (the window, `get_guard_status`); never used to
    /// decide anything. nil for an entry an earlier version saved, and for a value this version does not know how to show.
    var source: String?

    init(kind: BeaconExclusionKind, value: String, addedAt: Int, note: String, program: BeaconExclusionProgram? = nil, source: String? = nil) {
        self.kind = kind
        self.value = value
        self.addedAt = addedAt
        self.note = note
        self.program = program
        self.source = BeaconExclusionSource.clean(source)
    }

    /// An entry from an earlier version has no `program`. A kind this version does not know, or a `program` that is
    /// present but unreadable, fails the decoding of that entry (it is dropped by `BeaconExclusionStore.decode`; an entry
    /// is never read as broader than it was written).
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        kind = try c.decode(BeaconExclusionKind.self, forKey: .kind)
        value = try c.decode(String.self, forKey: .value)
        addedAt = try c.decode(Int.self, forKey: .addedAt)
        note = try c.decode(String.self, forKey: .note)
        program = try c.decodeIfPresent(BeaconExclusionProgram.self, forKey: .program)
        // Absent in a list an earlier version saved; a value of another type or an odd one reads as absent (display only).
        source = BeaconExclusionSource.clean(try? c.decodeIfPresent(String.self, forKey: .source))
    }

    /// The same entry as the person sees it: kind, value and paired program (the note and the time are not part of it).
    func sameEntry(as o: BeaconUserExclusion) -> Bool { kind == o.kind && value == o.value && program == o.program }
    // There is no expiry. Lists saved by an earlier version carry an `expiresAt` per entry; the decoder ignores it, so
    // those entries are read as they are and are valid until the person takes them out.
}

enum BeaconExclusionPolicy {
    static let maxUserEntries = 64
    static let maxValueLength = 256

    /// A built-in exclusion: a vendor whose programs are periodic by design. The first 19 were checked against the
    /// vendors' own signatures on 2026-11-17 (all matched). **Verify each new Team ID with
    /// `codesign -dv --verbose=2 <app>` before adding it**: a wrong ID only fails to match (the program is then
    /// reported, never hidden).
    struct Vendor: Equatable {
        var teamID: String
        var name: String
        var category: String
    }

    static let vendors: [Vendor] = [
        Vendor(teamID: "EQHXZ8M8AV", name: "Google", category: "browser, updater, sync"),
        Vendor(teamID: "43AQ936H96", name: "Mozilla", category: "browser"),
        Vendor(teamID: "UBF8T346G9", name: "Microsoft", category: "browser, mail, sync, updater, messaging"),
        Vendor(teamID: "KL8N8XSYF4", name: "Brave", category: "browser"),
        Vendor(teamID: "A2P9LX4JPN", name: "Opera", category: "browser"),
        Vendor(teamID: "G7HH3F8CAK", name: "Dropbox", category: "sync"),
        Vendor(teamID: "M683GB7CPW", name: "Box", category: "sync"),
        Vendor(teamID: "NKUJUXUJ3B", name: "Nextcloud", category: "sync"),
        Vendor(teamID: "BQR82RBBHL", name: "Slack", category: "messaging"),
        Vendor(teamID: "BJ4HAAB9B3", name: "Zoom", category: "messaging"),
        Vendor(teamID: "53Q6R32WPB", name: "Discord", category: "messaging"),
        Vendor(teamID: "6N38VWS5BX", name: "Telegram", category: "messaging"),
        Vendor(teamID: "57T9237FN3", name: "WhatsApp", category: "messaging"),
        Vendor(teamID: "JQ525L2MZD", name: "Adobe", category: "updater"),
        Vendor(teamID: "2FNC3A47ZF", name: "Spotify", category: "media"),
        Vendor(teamID: "2BUA8C4S2C", name: "1Password", category: "sync"),
        Vendor(teamID: "W5364U7YZB", name: "Tailscale", category: "network"),
        Vendor(teamID: "9BNSXJN65R", name: "Docker", category: "container"),
        Vendor(teamID: "68WVV388M8", name: "Cloudflare", category: "network"),
        // Added 2026-11-17. Each ID was read from the vendor's own signed software and matched by at least two
        // independent sources (the codesign output of the installed app, and the vendor's own repository or
        // documentation), except where a line says fewer. Not added on purpose: Cisco (`DE8Y96K9QP`: one ID for all of
        // Cisco, too broad), Microsoft's `QGS93ZLCU7` (a different organisation's signature), and any ID taken from a
        // personal public list (one such list puts Signal's ID on Discord's row).
        Vendor(teamID: "LTZ2PFU5D6", name: "Bitwarden", category: "sync"),
        Vendor(teamID: "2SB5Z68H26", name: "Proton AG", category: "messaging, sync"), // Mail, Drive, Pass, Bridge
        Vendor(teamID: "J6S6Q257EK", name: "Proton VPN", category: "network"), // ProtonVPN AG: its own ID, not Proton AG's
        Vendor(teamID: "U68MSDN6DR", name: "Signal", category: "messaging"),
        Vendor(teamID: "LBQJ96FQ8D", name: "Notion", category: "productivity"),
        Vendor(teamID: "T8RA8NE3B7", name: "Figma", category: "productivity"),
        Vendor(teamID: "VEKTX9H2N7", name: "GitHub", category: "developer"),
        Vendor(teamID: "2ZEFAR8TH3", name: "JetBrains", category: "developer"),
        Vendor(teamID: "SY64MV22J9", name: "Raycast", category: "productivity"),
        // LY Corporation (LINE). Only two sources (codesign on a Mac with the app installed, and the vendor's repository):
        // fewer than the others. A wrong ID only fails to match, so the program is reported, never hidden.
        Vendor(teamID: "VUTU7AKEUR", name: "LINE", category: "messaging"),
        // Anthropic (Claude Code, which keeps one connection to api.anthropic.com open and calls it about every 15 minutes).
        // Two sources. (1) The signature as measured (`codesign -dv --verbose=2`: `Identifier=com.anthropic.claude-code`,
        // `Authority=Developer ID Application: Anthropic PBC (Q6L2SF6YDW)`) on two binaries of two distributions, the npm package
        // (`@anthropic-ai/claude-code/bin/claude.exe`) and the VS Code extension (`anthropic.claude-code-*/resources/native-binary/claude`):
        // the same Team ID, but one signature. (2) Installomator's label for Claude Desktop (`fragments/labels/claudedesktop.sh`,
        // downloaded from downloads.claude.ai): `expectedTeamID="Q6L2SF6YDW"`; a third party's record, read 2026-12-08. Not confirmed in
        // Anthropic's own public documents. A wrong ID only fails to match, so the program is reported, never hidden.
        Vendor(teamID: "Q6L2SF6YDW", name: "Anthropic", category: "developer, AI"),
    ]

    /// Folders that System Integrity Protection keeps from every writer but the OS: a program that runs from one of
    /// them is the system's own, with no signature lookup. `/usr/bin` and `/bin` are not here: `curl`, `ssh`, `nc`,
    /// `python3` and the shells live there and are the tools a person can point at a destination.
    static let systemPathPrefixes: [String] = [
        "/System/", "/usr/libexec/", "/usr/sbin/", "/sbin/", "/Library/Apple/",
    ]

    static func isSystemPath(_ path: String?) -> Bool {
        guard let path, !path.contains("/../"), !path.hasSuffix("/..") else { return false }
        return systemPathPrefixes.contains { path.hasPrefix($0) }
    }

    /// The vendor a program belongs to: only with a Team ID **and** a valid signature.
    static func vendor(of id: BeaconProgramIdentity) -> Vendor? {
        guard id.signatureValid, let team = id.teamID, !team.isEmpty else { return nil }
        return vendors.first { $0.teamID == team }
    }

    /// Whether the program is excluded without the user having asked: a system service, a listed vendor, or this
    /// product's own program (`ownTeamID`, read from the running extension's own signature).
    static func isBuiltInExcluded(_ id: BeaconProgramIdentity, ownTeamID: String?) -> Bool {
        if isSystemPath(id.path) { return true }
        if vendor(of: id) != nil { return true }
        if isOwnProduct(id, ownTeamID: ownTeamID) { return true }
        return false
    }

    /// RoamSwitch's own programs (the app, the helper, the extensions, the MCP server, the updater): the signer is this
    /// product's Team ID **and the signature was checked and is valid**. The person has no way to judge whether the product's
    /// own connections are normal, so they are never reported (no button, not in the window's list). A signature that is invalid
    /// or could not be checked is not the product: a program that only claims the Team ID is reported. `ownTeamID` comes from
    /// the running code's own signature (`SecCodeCopySelf`), not from a constant, so a build signed with another identity
    /// still recognizes itself; nil (not signed) matches nothing.
    static func isOwnProduct(_ id: BeaconProgramIdentity, ownTeamID: String?) -> Bool {
        guard id.signatureValid, let team = id.teamID, !team.isEmpty, let own = ownTeamID, !own.isEmpty else { return false }
        return team == own
    }

    /// The OS's remote-shell clients. A copy elsewhere (`/tmp/ssh`) or a program of another name is not these.
    static let remoteShellPaths: Set<String> = ["/usr/bin/ssh", "/usr/bin/scp", "/usr/bin/sftp"]

    /// A private literal address: RFC 1918, link-local (169.254/16, fe80::/10) or ULA (fc00::/7). Not 100.64/10 (it is
    /// also a Tailscale/carrier range), not loopback, not a host name (a name can be pointed anywhere).
    static func isPrivateLiteral(_ host: String) -> Bool {
        guard let a = OutboundScanAddress.parse(host), a.isPrivate else { return false }
        if !a.isV6, (a.lo >> 24) & 0xFF == 100 { return false }
        return true
    }

    /// A development routine: Apple's own `ssh`, `scp` or `sftp` (exact path, valid Apple signature) polling a private
    /// address on port 22. Not notified; the finding is kept in the history only (see `BeaconPeriodicityWatch.announce`).
    /// Any other program, destination or port is judged as before.
    static func isPrivateRemoteShell(_ id: BeaconProgramIdentity, dest: BeaconDestination) -> Bool {
        guard id.signatureValid, id.appleSigned, let path = id.path, remoteShellPaths.contains(path) else { return false }
        return dest.port == 22 && isPrivateLiteral(dest.host)
    }

    /// The first user exclusion that matches. A Team ID entry needs a valid signature; a path entry is the exact path
    /// (a file put in its place later still matches: a path carries no signature to compare).
    static func userMatch(_ id: BeaconProgramIdentity, entries: [BeaconUserExclusion], dest: BeaconDestination? = nil) -> BeaconUserExclusion? {
        entries.first { e in
            switch e.kind {
            case .teamID, .path: return programMatches(id, kind: e.kind, value: e.value)
            case .destination:
                // Without a destination to judge (a caller that has none) a destination entry silences nothing.
                guard let dest, BeaconExclusionStore.destinationMatches(e.value, dest) else { return false }
                guard let p = e.program else { return true }
                return programMatches(id, kind: p.kind, value: p.value)
            }
        }
    }

    private static func programMatches(_ id: BeaconProgramIdentity, kind: BeaconExclusionKind, value: String) -> Bool {
        switch kind {
        case .teamID: return id.signatureValid && id.teamID == value
        case .path: return id.path != nil && id.path == value
        case .destination: return false
        }
    }

    /// Not reported: built in, or a user exclusion. An unknown program (no path, no Team ID) is never excluded.
    static func isExcluded(_ id: BeaconProgramIdentity, entries: [BeaconUserExclusion], ownTeamID: String?, dest: BeaconDestination? = nil) -> Bool {
        isBuiltInExcluded(id, ownTeamID: ownTeamID) || userMatch(id, entries: entries, dest: dest) != nil
    }

    /// The clock of the notice button's ledger and its daily limit: the later of the wall clock and the latest time
    /// seen before, so setting the clock back neither revives a used notice nor lifts the daily limit (the Linux
    /// allow list's rule, `effective_now`). No exclusion is judged on it.
    static func effectiveNow(wall: Int, lastSeen: Int) -> Int { max(wall, lastSeen) }
}

// MARK: - Mute from the notice (the person's own press only)

/// What one notice's "stop these notices" button would exclude: decided when the notice is posted, from
/// the identity the finding carried, and never read back from anything the notification itself holds.
struct BeaconNoticeTarget: Equatable, Codable {
    var kind: BeaconExclusionKind
    var value: String

    /// The Team ID when the signature was checked and is valid (every program of that signer); else the executable's
    /// full path. nil (no button) when neither is usable: an unknown program, an odd path, or a program that is itself
    /// an interpreter, shell or network tool (`/usr/bin/python3`, `node`, `curl`): excluding it would hide every
    /// script run through it, so only the menu can do that.
    init?(identity id: BeaconProgramIdentity) {
        if let path = id.path, BeaconNoticeTarget.isGenericTool(path) { return nil }
        if id.signatureValid, let team = id.teamID, BeaconExclusionStore.valid(team, kind: .teamID) {
            self.init(kind: .teamID, value: team)
        } else if let path = id.path, BeaconExclusionStore.valid(path, kind: .path) {
            self.init(kind: .path, value: path)
        } else {
            return nil
        }
    }

    init(kind: BeaconExclusionKind, value: String) {
        self.kind = kind
        self.value = value
    }

    var isValid: Bool { BeaconExclusionStore.valid(value, kind: kind) }

    static let genericToolNames: Set<String> = [
        "sh", "bash", "zsh", "dash", "ksh", "tcsh", "csh", "fish", "python", "python2", "python3", "perl", "ruby", "php",
        "node", "deno", "bun", "java", "osascript", "curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp",
        "telnet", "openssl", "go", "lua", "swift", "pwsh", "powershell",
    ]

    /// By the file name, with a trailing version (`python3.12`) ignored.
    static func isGenericTool(_ path: String) -> Bool {
        let name = (path.split(separator: "/").last.map(String.init) ?? path).lowercased()
        if genericToolNames.contains(name) { return true }
        var base = name
        while let c = base.last, c.isNumber || c == "." { base.removeLast() }
        return !base.isEmpty && base != name && genericToolNames.contains(base)
    }
}

/// The notices the app posted that carry a button, by the notification's own identifier. The button's action looks the
/// target up here and ignores the notification's `userInfo` (another process cannot make the app act on a target it
/// did not record itself, and an identifier that is not here does nothing). An entry is used once and is kept for
/// `ttlSecs`, at most `maxEntries`.
struct BeaconNoticeLedger: Codable, Equatable {
    struct Entry: Codable, Equatable {
        var id: String
        var target: BeaconNoticeTarget
        var createdAt: Int
        /// The program's executable path, for a name to show with the entry the button makes (never to match).
        var programPath: String?

        init(id: String, target: BeaconNoticeTarget, createdAt: Int, programPath: String? = nil) {
            self.id = id
            self.target = target
            self.createdAt = createdAt
            self.programPath = programPath
        }
    }

    static let maxEntries = 64
    static let ttlSecs = 7 * 86_400
    static let maxIDLength = 100

    var entries: [Entry] = []

    static func validID(_ id: String) -> Bool {
        !id.isEmpty && id.count <= maxIDLength && id.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
    }

    mutating func record(id: String, target: BeaconNoticeTarget, now: Int, programPath: String? = nil) {
        guard Self.validID(id), target.isValid else { return }
        entries.removeAll { $0.id == id || now - $0.createdAt >= Self.ttlSecs || now < $0.createdAt }
        entries.append(Entry(id: id, target: target, createdAt: now,
                             programPath: programPath.flatMap { BeaconExclusionStore.valid($0, kind: .path) ? $0 : nil }))
        if entries.count > Self.maxEntries { entries.removeFirst(entries.count - Self.maxEntries) }
    }

    /// The recorded target of a live entry, re-checked; nil for an identifier that was not recorded.
    func target(for id: String, now: Int) -> BeaconNoticeTarget? {
        guard Self.validID(id),
              let e = entries.first(where: { $0.id == id }),
              now >= e.createdAt, now - e.createdAt < Self.ttlSecs, e.target.isValid else { return nil }
        return e.target
    }

    func programPath(for id: String) -> String? { entries.first { $0.id == id }?.programPath }

    mutating func consume(id: String) { entries.removeAll { $0.id == id } }

    static func decode(_ data: Data?) -> BeaconNoticeLedger {
        guard let data, var l = try? JSONDecoder().decode(BeaconNoticeLedger.self, from: data) else { return BeaconNoticeLedger() }
        l.entries = Array(l.entries.filter { validID($0.id) && $0.target.isValid }.suffix(maxEntries))
        return l
    }

    func encode() -> Data? { try? JSONEncoder().encode(self) }
}

/// What the notice's second button ("stop this destination only") would exclude, recorded when the notice is posted under its
/// identifier, like `BeaconNoticeLedger` (the same rules: looked up here, never read from `userInfo`; used once; kept for
/// `ttlSecs`, at most `maxEntries`). The destination is the one the finding carried; the program is the one the first
/// button would have used (nil when that button is not offered: an unknown program, an odd path or a generic tool), and
/// then the entry is for the destination alone.
struct BeaconDestinationLedger: Codable, Equatable {
    struct Entry: Codable, Equatable {
        var id: String
        var destination: String
        var program: BeaconExclusionProgram?
        /// The program's executable path, for a name to show (never to match).
        var programPath: String?
        var createdAt: Int
    }

    var entries: [Entry] = []

    static func destinationText(_ d: BeaconDestination) -> String? {
        let host = d.host.contains(":") ? "[\(d.host)]" : d.host
        return BeaconExclusionStore.normalizeDestination("\(host):\(d.port)")
    }

    mutating func record(id: String, destination: String, program: BeaconNoticeTarget?, programPath: String?, now: Int) {
        guard BeaconNoticeLedger.validID(id), BeaconExclusionStore.valid(destination, kind: .destination) else { return }
        let p = program.flatMap { $0.isValid && $0.kind != .destination ? BeaconExclusionProgram(kind: $0.kind, value: $0.value) : nil }
        entries.removeAll { $0.id == id || now - $0.createdAt >= BeaconNoticeLedger.ttlSecs || now < $0.createdAt }
        entries.append(Entry(id: id, destination: destination, program: p,
                             programPath: programPath.flatMap { BeaconExclusionStore.valid($0, kind: .path) ? $0 : nil }, createdAt: now))
        if entries.count > BeaconNoticeLedger.maxEntries { entries.removeFirst(entries.count - BeaconNoticeLedger.maxEntries) }
    }

    func entry(for id: String, now: Int) -> Entry? {
        guard BeaconNoticeLedger.validID(id), let e = entries.first(where: { $0.id == id }),
              now >= e.createdAt, now - e.createdAt < BeaconNoticeLedger.ttlSecs,
              BeaconExclusionStore.valid(BeaconUserExclusion(kind: .destination, value: e.destination, addedAt: 0, note: "", program: e.program)) else { return nil }
        return e
    }

    mutating func consume(id: String) { entries.removeAll { $0.id == id } }

    static func decode(_ data: Data?) -> BeaconDestinationLedger {
        guard let data, var l = try? JSONDecoder().decode(BeaconDestinationLedger.self, from: data) else { return BeaconDestinationLedger() }
        l.entries = Array(l.entries.filter { BeaconNoticeLedger.validID($0.id) }.suffix(BeaconNoticeLedger.maxEntries))
        return l
    }

    func encode() -> Data? { try? JSONEncoder().encode(self) }
}

/// How many exclusions the notice button may add in a day: a notice that is pressed again and again (or a flood of
/// notices) cannot silence the detection wholesale.
struct BeaconMuteRate: Codable, Equatable {
    static let maxPerDay = 20
    static let windowSecs = 86_400

    var times: [Int] = []

    /// The list after one more use at `now`, or nil when `maxPerDay` were already used in the last day.
    func adding(now: Int) -> BeaconMuteRate? {
        let recent = times.filter { now >= $0 && now - $0 < Self.windowSecs }
        guard recent.count < Self.maxPerDay else { return nil }
        return BeaconMuteRate(times: recent + [now])
    }

    static func decode(_ data: Data?) -> BeaconMuteRate {
        guard let data, let r = try? JSONDecoder().decode(BeaconMuteRate.self, from: data) else { return BeaconMuteRate() }
        return BeaconMuteRate(times: Array(r.times.suffix(maxPerDay)))
    }

    func encode() -> Data? { try? JSONEncoder().encode(self) }
}

// MARK: - Detector (what the extension runs for one flow)

/// What the extension does for one new flow, without the Network Extension types so that it can be tested. Phase one
/// (`observe`, on the flow path): skip the system's own programs, skip a series told recently, fold the flow into its
/// series. Phase two (`finish`, once per finding, on a queue of its own): with who the program is (the only costly
/// step: it reads the signature), apply the built-in exclusions. A
/// finding that is excluded is marked quiet for the cooldown; one that is not becomes a log record. It returns a
/// record or nothing; it never returns a verdict for the flow.
struct BeaconDetector {
    /// Who a finding's program is, looked up from the process: the account name, the identity (path, Team ID,
    /// whether the signature is valid) and this product's own Team ID (excluded).
    struct Lookup {
        var user: String?
        var identity: BeaconProgramIdentity
        var ownTeamID: String?
    }

    private(set) var tracker = BeaconTracker()
    private(set) var cooldown = BeaconCooldown()

    /// Phase one, cheap, for the flow path: counts the flow and returns a finding when its series just became
    /// periodic and was not told recently. `now` is monotonic seconds that also run during sleep.
    mutating func observe(uid: UInt32?, program: String?, host: String, port: UInt16, now: Double, wall: Int) -> BeaconIncident? {
        if BeaconExclusionPolicy.isSystemPath(program) { return nil }
        let dest = BeaconDestination(host: host, port: port)
        guard !dest.host.isEmpty else { return nil }
        let key = BeaconKey(uid: uid, program: program, dest: dest)
        if cooldown.isQuiet(key, now: wall) { return nil }
        guard let incident = tracker.record(BeaconEvent(key: key), now: now) else { return nil }
        // The series starts again after a finding: the next one needs 12 fresh intervals.
        tracker.forget(key)
        return incident
    }

    /// Phase two, for a finding, off the flow path (the lookup reads the program's signature, which is slow): the
    /// built-in exclusions, the cooldown and the hourly cap. Returns the record to write, or nothing. `wall` is Unix
    /// seconds.
    mutating func finish(_ incident: BeaconIncident, wall: Int, lookup: Lookup) -> BeaconLogRecord? {
        let key = incident.key
        if cooldown.isQuiet(key, now: wall) { return nil }
        // Told once per interval, whether or not it is reported: an excluded program is not judged again at every flow.
        if BeaconExclusionPolicy.isBuiltInExcluded(lookup.identity, ownTeamID: lookup.ownTeamID) {
            cooldown.mark(key, now: wall, reported: false)
            return nil
        }
        guard cooldown.hourlyRoom(now: wall) else { return nil }
        cooldown.mark(key, now: wall, reported: true)
        return BeaconLogRecord(epoch: wall, incident: incident, user: lookup.user, identity: lookup.identity)
    }

    /// Both phases in one call (what the tests drive).
    mutating func observe(uid: UInt32?, program: String?, host: String, port: UInt16, now: Double, wall: Int,
                          lookup: (BeaconIncident) -> Lookup) -> BeaconLogRecord? {
        guard let incident = observe(uid: uid, program: program, host: host, port: port, now: now, wall: wall) else { return nil }
        return finish(incident, wall: wall, lookup: lookup(incident))
    }
}

/// The person's exclusion list as the app keeps it (a JSON array in the preferences). Read defensively: a list that
/// does not parse is empty, an entry with an odd value is dropped, the list is capped. An `expiresAt` that an earlier
/// version wrote is ignored: the entry stays valid.
enum BeaconExclusionStore {
    /// One element of the saved array, read on its own: an entry this version cannot read (a kind it does not know) is
    /// dropped without losing the others.
    private struct Lossy: Decodable {
        let entry: BeaconUserExclusion?
        init(from decoder: Decoder) throws { entry = try? BeaconUserExclusion(from: decoder) }
    }

    static func decode(_ data: Data?) -> [BeaconUserExclusion] {
        guard let data, let list = try? JSONDecoder().decode([Lossy].self, from: data) else { return [] }
        return Array(list.compactMap(\.entry).filter { valid($0) }.prefix(BeaconExclusionPolicy.maxUserEntries))
    }

    static func encode(_ list: [BeaconUserExclusion]) -> Data? {
        try? JSONEncoder().encode(Array(list.prefix(BeaconExclusionPolicy.maxUserEntries)))
    }

    /// `list` without the entry of that kind, value and paired program (the inverse of `adding`: the person took it out, so
    /// the notices of that program, company or destination come again). The others stay, in their order. nil when there is no
    /// such entry: nothing to save.
    static func removing(kind: BeaconExclusionKind, value: String, program: BeaconExclusionProgram? = nil, from list: [BeaconUserExclusion]) -> [BeaconUserExclusion]? {
        let key = BeaconUserExclusion(kind: kind, value: value, addedAt: 0, note: "", program: program)
        guard list.contains(where: { $0.sameEntry(as: key) }) else { return nil }
        return list.filter { !$0.sameEntry(as: key) }
    }

    /// A Team ID is ten letters and digits; a path is absolute, has no `..`, no line break, and is not long; a destination
    /// is a host name or an IP address with an optional port, in the form `normalizeDestination` gives.
    static func valid(_ value: String, kind: BeaconExclusionKind) -> Bool {
        switch kind {
        case .teamID:
            return isTeamID(value)
        case .path:
            return value.hasPrefix("/") && value.count <= BeaconExclusionPolicy.maxValueLength && !value.contains("\n")
                && !value.contains("\t") && !value.split(separator: "/").contains("..")
        case .destination:
            return normalizeDestination(value) == value
        }
    }

    /// A whole entry: the value, and a paired program only on a destination entry, with a Team ID or a path.
    static func valid(_ e: BeaconUserExclusion) -> Bool {
        guard valid(e.value, kind: e.kind) else { return false }
        guard let p = e.program else { return true }
        return e.kind == .destination && p.kind != .destination && valid(p.value, kind: p.kind)
    }

    static func isTeamID(_ value: String) -> Bool {
        value.count == 10 && value.allSatisfy { ($0.isASCII && $0.isLetter && $0.isUppercase) || ($0.isASCII && $0.isNumber) }
    }

    // MARK: Destinations

    /// `host`, `host:port`, `[v6]`, `[v6]:port` or a bare IPv6 address, as typed → the canonical text (lower case, an IPv6
    /// address in brackets, no trailing dot), or nil. A host name has a dot, or a port follows it (a bare word is a program's name).
    /// Exact names only: no wildcard, no empty value, no space, control
    /// character, `/` or other character a host name does not have; a port is 1 to 65535.
    static func normalizeDestination(_ text: String) -> String? {
        guard let p = destinationParts(text) else { return nil }
        let host = p.isV6 ? "[\(p.host)]" : p.host
        return p.port.map { "\(host):\($0)" } ?? host
    }

    struct DestinationParts: Equatable {
        var host: String
        var port: UInt16?
        var isV6: Bool
    }

    static func destinationParts(_ text: String) -> DestinationParts? {
        var s = text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !s.isEmpty, s.count <= BeaconExclusionPolicy.maxValueLength,
              s.unicodeScalars.allSatisfy({ $0.isASCII && $0.value > 0x20 && $0.value != 0x7f }) else { return nil }
        var port: UInt16?
        func readPort(_ t: Substring) -> Bool {
            guard !t.isEmpty, t.count <= 5, t.allSatisfy({ $0.isASCII && $0.isNumber }), let n = UInt16(t), n >= 1, String(n) == String(t) else { return false }
            port = n
            return true
        }
        if s.hasPrefix("[") {
            guard let close = s.firstIndex(of: "]") else { return nil }
            let host = String(s[s.index(after: s.startIndex)..<close])
            let rest = s[s.index(after: close)...]
            if !rest.isEmpty {
                guard rest.hasPrefix(":"), readPort(rest.dropFirst()) else { return nil }
            }
            return isIPv6(host) ? DestinationParts(host: host, port: port, isV6: true) : nil
        }
        let colons = s.filter { $0 == ":" }.count
        if colons >= 2 { return isIPv6(s) ? DestinationParts(host: s, port: nil, isV6: true) : nil }
        if colons == 1 {
            let i = s.firstIndex(of: ":")!
            guard readPort(s[s.index(after: i)...]) else { return nil }
            s = String(s[..<i])
        }
        if s.hasSuffix(".") { s.removeLast() }
        guard !s.isEmpty, s.count <= 253, !s.hasPrefix("."), !s.contains(".."),
              s.allSatisfy({ ($0.isASCII && ($0.isLetter || $0.isNumber)) || $0 == "." || $0 == "-" || $0 == "_" }) else { return nil }
        // A single word with no port (`Dropbox`, `syncer`) is a program's name, not a destination: a name alone cannot stop notices.
        guard s.contains(".") || port != nil else { return nil }
        return DestinationParts(host: s, port: port, isV6: false)
    }

    private static func isIPv6(_ host: String) -> Bool { v6Bytes(host) != nil }

    private static func v6Bytes(_ host: String) -> [UInt8]? {
        guard host.contains(":"), host.allSatisfy({ $0.isASCII && ($0.isHexDigit || $0 == ":" || $0 == ".") }) else { return nil }
        var addr = in6_addr()
        guard inet_pton(AF_INET6, host, &addr) == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Array($0) }
    }

    /// Whether the saved destination `value` is this destination: the host exactly (an IPv6 address by its bytes, so that
    /// `2001:db8::1` and `2001:0db8::1` are one), and the port when the entry has one.
    static func destinationMatches(_ value: String, _ dest: BeaconDestination) -> Bool {
        guard let p = destinationParts(value) else { return false }
        if let port = p.port, port != dest.port { return false }
        if p.isV6 {
            guard let a = v6Bytes(p.host), let b = v6Bytes(dest.host) else { return false }
            return a == b
        }
        return p.host == dest.host
    }

    /// What the person typed: a Team ID (ten upper-case letters and digits), an absolute path, or a destination (a host name
    /// or an IP address, with an optional port). nil for anything else.
    static func parse(_ text: String, note: String = "", now: Int) -> BeaconUserExclusion? {
        let v = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let kind: BeaconExclusionKind
        let value: String
        if v.hasPrefix("/") {
            kind = .path
            value = v
        } else if isTeamID(v) {
            kind = .teamID
            value = v
        } else if let d = normalizeDestination(v) {
            kind = .destination
            value = d
        } else {
            return nil
        }
        guard valid(value, kind: kind) else { return nil }
        return BeaconUserExclusion(kind: kind, value: value, addedAt: now, note: String(note.prefix(80)), source: BeaconExclusionSource.typed)
    }

    /// `list` with `entry` added (the same kind, value and paired program replaces the old one). At the cap nothing is added
    /// and nothing is dropped: nil. An entry the person made is never discarded to make room.
    static func adding(_ entry: BeaconUserExclusion, to list: [BeaconUserExclusion]) -> [BeaconUserExclusion]? {
        guard valid(entry) else { return nil }
        var out = list.filter { !$0.sameEntry(as: entry) }
        guard out.count < BeaconExclusionPolicy.maxUserEntries else { return nil }
        out.append(entry)
        return out
    }
}

// MARK: - Settings file and incident log (the extension reads and writes them; the app writes and reads them)

/// `beacon.conf` in the link-filter state directory, written by the privileged helper (the directory is root-owned).
/// Absent, unreadable or without `enabled=1`: off. Only the switch is in it; the exclusions are the app's, and are
/// judged when the app reads the log.
struct BeaconConfig: Equatable {
    static let fileName = "beacon.conf"
    var enabled = false

    static func parse(_ text: String) -> BeaconConfig {
        var c = BeaconConfig()
        for raw in text.split(whereSeparator: \.isNewline).prefix(32) {
            let line = raw.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init)?
                .trimmingCharacters(in: .whitespaces) ?? ""
            guard let eq = line.firstIndex(of: "=") else { continue }
            let key = line[..<eq].trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
            if key == "enabled" { c.enabled = (value == "1") }
        }
        return c
    }

    static func render(enabled: Bool) -> String { "enabled=\(enabled ? 1 : 0)\n" }
}

/// One line of `beacon.log`:
///
///     <epoch> TAB uid TAB user TAB path TAB teamID TAB valid TAB host TAB port TAB intervals TAB meanSecs TAB cv TAB spanSecs
///
/// `uid`, `user`, `path` and `teamID` are empty when unknown; `valid` is `1` when the signature was checked and is
/// valid. Numbers are written with one decimal (mean, span) and three (cv). No payload, no list of times.
struct BeaconLogRecord: Equatable {
    static let fileName = "beacon.log"
    static let maxBytes = 65_536
    static let keepBytes = 16_384

    var epoch: Int
    var uid: UInt32?
    var user: String?
    var identity: BeaconProgramIdentity
    var dest: BeaconDestination
    var intervals: Int
    var meanSecs: Double
    var cv: Double
    var spanSecs: Double
    /// Who started the program: the file names of its parents, nearest first (`zsh`, `Terminal`, `launchd`), read by the
    /// extension while the process was alive. Empty when it was gone or the line is an older one. A side note for a person to tell
    /// their own work from an unknown program; never a reason to stop or to pass a notice.
    var ancestry: [String] = []

    static let ancestrySeparator = " ← "
    static let ancestryShown = 4

    init(epoch: Int, incident i: BeaconIncident, user: String?, identity: BeaconProgramIdentity) {
        self.epoch = epoch
        uid = i.key.uid
        self.user = user
        self.identity = identity
        dest = i.key.dest
        intervals = i.intervals
        meanSecs = i.meanSecs
        cv = i.cv
        spanSecs = i.spanSecs
    }

    init(epoch: Int, uid: UInt32?, user: String?, identity: BeaconProgramIdentity, dest: BeaconDestination,
         intervals: Int, meanSecs: Double, cv: Double, spanSecs: Double, ancestry: [String] = []) {
        self.epoch = epoch; self.uid = uid; self.user = user; self.identity = identity; self.dest = dest
        self.intervals = intervals; self.meanSecs = meanSecs; self.cv = cv; self.spanSecs = spanSecs
        self.ancestry = ancestry
    }

    private static func field(_ s: String?) -> String {
        String(String.UnicodeScalarView((s ?? "").unicodeScalars.filter { $0 != "\t" && $0 != "\n" && $0 != "\r" }.prefix(400)))
    }

    var line: String {
        [String(epoch), uid.map(String.init) ?? "", Self.field(user), Self.field(identity.path), Self.field(identity.teamID),
         identity.signatureValid ? (identity.appleSigned ? "2" : "1") : "0", Self.field(dest.host), String(dest.port), String(intervals),
         String(format: "%.1f", meanSecs), String(format: "%.3f", cv), String(format: "%.1f", spanSecs),
         Self.field(ancestry.prefix(Self.ancestryShown).joined(separator: Self.ancestrySeparator))]
            .joined(separator: "\t") + "\n"
    }

    /// nil for a line that is not a record (too few fields, a number that does not parse).
    static func parse(_ line: String) -> BeaconLogRecord? {
        let f = line.trimmingCharacters(in: .newlines).split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
        guard f.count >= 12, let epoch = Int(f[0]), let port = UInt16(f[7]), let n = Int(f[8]), n > 0,
              let mean = Double(f[9]), let cv = Double(f[10]), let span = Double(f[11]),
              mean.isFinite, cv.isFinite, span.isFinite, !f[6].isEmpty else { return nil }
        let id = BeaconProgramIdentity(path: f[3].isEmpty ? nil : f[3], teamID: f[4].isEmpty ? nil : f[4], signatureValid: f[5] == "1" || f[5] == "2",
                                     appleSigned: f[5] == "2") // "2": valid and chained to Apple (no new field: the line keeps 13)
        // The 13th field (parents of the program) is newer: a line without it is an older record, with no parents.
        let parents = f.count >= 13 && !f[12].isEmpty
            ? f[12].components(separatedBy: ancestrySeparator).filter { !$0.isEmpty }.prefix(ancestryShown).map { String($0) }
            : []
        return BeaconLogRecord(epoch: epoch, uid: UInt32(f[1]), user: f[2].isEmpty ? nil : f[2], identity: id,
                               dest: BeaconDestination(host: f[6], port: port), intervals: n, meanSecs: mean, cv: cv, spanSecs: span,
                               ancestry: parents)
    }

    static func trimmed(_ data: Data) -> Data {
        guard data.count > maxBytes else { return data }
        var kept = data.suffix(keepBytes)
        if let nl = kept.firstIndex(of: 0x0A) { kept = kept[kept.index(after: nl)...] }
        return Data(kept)
    }
}
