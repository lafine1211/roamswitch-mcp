// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.11 (build 247).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// Outbound scan detection: this Mac as the one that scans. The counterpart of `PortScanTracker` (someone else
/// scanning this Mac) and the macOS half of `roamswitch-core`'s `outbound_scan_detect.rs`. The judgement, the
/// default numbers and the filter semantics are the same on both systems; the tests are ported from the Rust ones.
///
/// What it sees: the content-filter system extension (`RoamSwitchLinkFilter`) reports every new outbound TCP flow
/// whose remote end is a literal **private** address (RFC 1918, 169.254/16, 100.64/10, IPv6 fc00::/7 and
/// fe80::/10; loopback and multicast are not). It counts, per source, over a rolling window:
///
///  * `hostSweep`: distinct private destination addresses, at least `minHosts`;
///  * `portScan`: distinct destination ports on one private address, at least `minPortsPerHost`.
///
/// The source is the pair (effective user id, executable name): the Network Extension names the program exactly,
/// which the Linux kernel log cannot. It is **notify only**: nothing here decides a verdict, blocks or kills.
///
/// Privacy: an incident keeps the number of destinations and at most three /24 (IPv6: /64) blocks with their
/// counts, never the list of addresses.
///
/// Exclusions (`OutboundScanFilter`): users by name, and programs by name. A program exclusion applies only when
/// the program is positively known and excluded; an unknown program is never suppressed. `nmap`, `ssh` and
/// `python` are not excluded by default.
///
/// Pure (Foundation only) and shared with the extension target, so the same file is what the tests run. The
/// tracker is not thread-safe by itself: the caller (`OutboundScanSensor`) owns the lock.
enum OutboundScanDefaults {
    /// Rolling window. The same on the Linux side (`OUTSCAN_WINDOW_SECS`).
    static let windowSecs = 300
    /// Distinct private destination addresses of one source in the window (`OUTSCAN_MIN_HOSTS`).
    static let minHosts = 20
    /// Distinct ports on one private address in the window (`OUTSCAN_MIN_PORTS_PER_HOST`).
    static let minPortsPerHost = 100
    /// At most one report per source and this many seconds (`OUTSCAN_RENOTIFY_SECS`).
    static let renotifySecs = 3600

    /// Bounds of the memory the tracker may hold.
    static let maxHostsPerSource = 4096
    static let maxPortsPerHost = 2048
    static let maxSources = 256
    /// All (address, port) pairs over all sources. Reached only by a flood; new pairs are then not recorded until the
    /// sweep has dropped what left the window.
    static let maxTotalEntries = 100_000
    static let sweepIntervalSecs = 60
    /// After an evaluation that found nothing, the same source is not evaluated again for this long: an evaluation
    /// walks the source's addresses, a flow must not.
    static let evalBackoffSecs = 1
    /// The most blocks and ports an incident keeps.
    static let maxBlocks = 3
    static let maxSamplePorts = 8

    /// Programs that legitimately open connections to many private hosts: container and cluster tools, backup and
    /// sync tools, monitoring scrapers, and RoamSwitch's own programs. Matched as a name, or a name followed by a
    /// non-letter (`roamswitch-daemon`, `kubectl.real`, `Docker Desktop Helper`). The first block is the same list
    /// as the Linux edition; the second names the macOS programs that carry container and VM traffic. `nmap`, `ssh`
    /// and `python` are not here.
    static let excludedPrograms: [String] = [
        "dockerd", "docker", "containerd", "kubectl", "kubelet", "k9s", "helm", "restic", "borg", "rsync", "rclone",
        "syncthing", "prometheus", "roamswitch",
        // macOS: Docker Desktop's user-space networking process and its privileged helper, and the other common
        // container and VM runtimes. "Docker Desktop Helper" is covered by "docker".
        "com.docker.backend", "com.docker.vmnetd", "vpnkit", "colima", "limactl", "orbstack",
    ]
}

// MARK: - Addresses

/// An IPv4 or IPv6 address as 16 bytes, cheap to hash and compare. IPv4 is held as an IPv4-mapped address.
struct OutboundScanAddress: Hashable {
    let hi: UInt64
    let lo: UInt64
    let isV6: Bool

    /// A literal address (`10.0.0.5`, `fd00::1`, `fe80::1%en0`, `::ffff:10.0.0.5`); nil for anything else, a host
    /// name included.
    static func parse(_ text: String) -> OutboundScanAddress? {
        var s = text
        if let pct = s.firstIndex(of: "%") { s = String(s[..<pct]) } // zone id of a link-local address
        guard !s.isEmpty, s.utf8.count <= 45 else { return nil }
        var v4 = in_addr()
        if inet_pton(AF_INET, s, &v4) == 1 {
            let n = UInt32(bigEndian: v4.s_addr)
            return OutboundScanAddress(hi: 0, lo: 0x0000_FFFF_0000_0000 | UInt64(n), isV6: false)
        }
        var v6 = in6_addr()
        guard inet_pton(AF_INET6, s, &v6) == 1 else { return nil }
        var hi: UInt64 = 0, lo: UInt64 = 0
        withUnsafeBytes(of: &v6) { raw in
            for i in 0..<8 { hi = (hi << 8) | UInt64(raw[i]) }
            for i in 8..<16 { lo = (lo << 8) | UInt64(raw[i]) }
        }
        // ::ffff:a.b.c.d is the IPv4 address a.b.c.d
        if hi == 0, lo >> 32 == 0x0000_FFFF {
            return OutboundScanAddress(hi: 0, lo: lo, isV6: false)
        }
        return OutboundScanAddress(hi: hi, lo: lo, isV6: true)
    }

    /// IPv4 octets; only meaningful when `!isV6`.
    private var octets: [UInt8] {
        let n = UInt32(truncatingIfNeeded: lo)
        return [UInt8(n >> 24), UInt8((n >> 16) & 0xFF), UInt8((n >> 8) & 0xFF), UInt8(n & 0xFF)]
    }

    /// RFC 1918, link-local, 100.64.0.0/10 (also Tailscale's range), IPv6 ULA and link-local. Loopback and
    /// multicast are not private for this purpose.
    var isPrivate: Bool {
        if isV6 {
            let first = UInt16(truncatingIfNeeded: hi >> 48)
            return (first & 0xFE00) == 0xFC00 || (first & 0xFFC0) == 0xFE80
        }
        let o = octets
        switch o[0] {
        case 10: return true
        case 172: return (16...31).contains(o[1])
        case 192: return o[1] == 168
        case 169: return o[1] == 254
        case 100: return (64...127).contains(o[1])
        default: return false
        }
    }

    /// `10.0.1.0/24`, or the /64 of an IPv6 address (`fd00:1:2:3::/64`).
    var subnetLabel: String {
        if isV6 {
            func seg(_ shift: UInt64) -> String { String(UInt16(truncatingIfNeeded: hi >> shift), radix: 16) }
            return "\(seg(48)):\(seg(32)):\(seg(16)):\(seg(0))::/64"
        }
        let o = octets
        return "\(o[0]).\(o[1]).\(o[2]).0/24"
    }
}

// MARK: - Events, incidents, tuning

struct OutboundScanTuning: Equatable {
    var windowSecs = OutboundScanDefaults.windowSecs
    var minHosts = OutboundScanDefaults.minHosts
    var minPortsPerHost = OutboundScanDefaults.minPortsPerHost
}

/// Who opened the connection. Either part may be unknown (the OS gave no audit token, or the process is gone).
struct OutboundScanSource: Hashable {
    var uid: UInt32?
    var program: String?
}

struct OutboundScanEvent: Equatable {
    var source: OutboundScanSource
    var dst: OutboundScanAddress
    var port: UInt16
}

enum OutboundScanKind: String, Equatable {
    /// Many private addresses.
    case hostSweep
    /// Many ports on one private address.
    case portScan
}

/// A confirmed outbound scan: counts and at most three blocks, never the addresses.
struct OutboundScanIncident: Equatable {
    var source: OutboundScanSource
    var kind: OutboundScanKind
    var hostCount: Int
    /// The blocks with the most destinations, at most three.
    var topSubnets: [OutboundScanSubnetCount]
    /// hostSweep: distinct ports over all destinations. portScan: distinct ports on the busiest destination.
    var distinctPorts: Int
    /// Up to eight ports, ascending.
    var samplePorts: [UInt16]
    var windowSecs: Int
}

struct OutboundScanSubnetCount: Equatable {
    var block: String
    var count: Int
}

// MARK: - Filter

struct OutboundScanFilter: Equatable {
    /// Account names whose sweeps are not reported (an administrator who scans on purpose).
    var excludeUsers: [String] = []
    /// Program names added to `OutboundScanDefaults.excludedPrograms`.
    var excludePrograms: [String] = []

    /// `name` equals `marker`, or starts with it followed by a non-letter.
    private static func nameMatches(_ name: String, _ marker: String) -> Bool {
        guard !marker.isEmpty, name.hasPrefix(marker) else { return false }
        let rest = name.dropFirst(marker.count)
        guard let c = rest.first else { return true }
        return !c.isLetter
    }

    func isProgramExcluded(_ program: String) -> Bool {
        let p = program.lowercased()
        return (OutboundScanDefaults.excludedPrograms + excludePrograms).contains { Self.nameMatches(p, $0.lowercased()) }
    }

    /// Whether an incident from `user` (nil: unknown) and `program` (nil: unknown) is not reported. A program
    /// counts only when it is positively known; an unknown one is never suppressed. Its name counts only when what the
    /// kernel says of the program backs it (`code`; nil: not read, so not backed): a copy of `nmap` renamed `docker-x` was
    /// not reported by its name (2026-12-04).
    func suppresses(user: String?, program: String?, code: OutboundScanProgramCode? = nil) -> Bool {
        if let user, excludeUsers.contains(user) { return true }
        if let program, !program.isEmpty, isProgramExcluded(program), let code, code.backs(program, filter: self) { return true }
        return false
    }

    /// The marker that excludes `name`, nil when none does.
    func excludingMarker(_ name: String) -> String? {
        let p = name.lowercased()
        return (OutboundScanDefaults.excludedPrograms + excludePrograms).first { Self.nameMatches(p, $0.lowercased()) }
    }
}

/// What the kernel says of the program of a flow (`LiveCodeIdentity`), and where it is installed.
struct OutboundScanProgramCode: Equatable {
    /// An Apple platform binary, or a valid Developer ID signature.
    var strong: Bool
    /// The name its signature gives (`SignedProgramName`), nil when unsigned.
    var signedName: String?
    /// A formula's own file in a Homebrew keg, or a root-owned file (`InstalledProgram.vouches`).
    var installed: Bool

    /// The program's name is backed: a strong signature, or a signature that gives the same kind of name (`rsync-<hash>` for
    /// `rsync`), or, for a program whose signature names nothing (Go's linker writes `a.out` for every program: Homebrew's
    /// `kubectl`, `restic`, `colima`), a program Homebrew or an administrator installed.
    func backs(_ program: String, filter: OutboundScanFilter) -> Bool {
        if strong { return true }
        guard let signedName, !signedName.isEmpty, signedName != "a.out" else { return installed }
        return filter.excludingMarker(signedName) != nil && filter.excludingMarker(signedName) == filter.excludingMarker(program)
    }
}

// MARK: - Tracker

struct OutboundScanTracker {
    private struct SourceState {
        /// destination -> port -> last time seen
        var hosts: [OutboundScanAddress: [UInt16: Int]] = [:]
        var lastSeen = 0
        /// No evaluation before this time (set after one that found nothing).
        var nextEval = 0
        /// The most ports kept for one destination (an upper bound of what is in the window; the sweep recomputes it).
        var maxPorts = 0
        var entries = 0
    }

    private var sources: [OutboundScanSource: SourceState] = [:]
    private(set) var tuning: OutboundScanTuning
    private var lastSweep = 0
    private var totalEntries = 0

    init(tuning: OutboundScanTuning = OutboundScanTuning()) {
        self.tuning = tuning
    }

    mutating func setTuning(_ t: OutboundScanTuning) { tuning = t }

    var trackedSourceCount: Int { sources.count }

    /// Number of destinations kept for `source` (tests of the memory bounds).
    func trackedHostCount(for source: OutboundScanSource) -> Int { sources[source]?.hosts.count ?? 0 }
    func trackedPortCount(for source: OutboundScanSource, dst: OutboundScanAddress) -> Int { sources[source]?.hosts[dst]?.count ?? 0 }

    /// Folds in one event at `now` (Unix seconds) and returns an incident when its source now looks like a
    /// scanner. The caller owns the notify cooldown. O(1) unless the source is near a threshold.
    mutating func record(_ e: OutboundScanEvent, now: Int) -> OutboundScanIncident? {
        record([e], now: now).first
    }

    /// Folds in a batch of events and returns an incident for every source that this batch touched and that now
    /// looks like a scanner (the same contract as the Linux `record_and_detect`).
    mutating func record(_ events: [OutboundScanEvent], now: Int) -> [OutboundScanIncident] {
        sweep(now: now)
        var touched: [OutboundScanSource] = []
        for e in events {
            var st = sources.removeValue(forKey: e.source) ?? SourceState()
            // In place, so that adding a port to a destination never copies that destination's table.
            let known = st.hosts[e.dst]?.count
            let portKnown = st.hosts[e.dst]?[e.port] != nil
            if portKnown {
                st.hosts[e.dst]?[e.port] = now
            } else if (known != nil || st.hosts.count < OutboundScanDefaults.maxHostsPerSource),
                      (known ?? 0) < OutboundScanDefaults.maxPortsPerHost,
                      totalEntries < OutboundScanDefaults.maxTotalEntries {
                st.hosts[e.dst, default: [:]][e.port] = now
                st.entries += 1
                totalEntries += 1
                st.maxPorts = max(st.maxPorts, (known ?? 0) + 1)
            }
            st.lastSeen = now
            sources[e.source] = st
            if !touched.contains(e.source) { touched.append(e.source) }
        }
        var out: [OutboundScanIncident] = []
        for source in touched {
            if let incident = evaluate(source, now: now) { out.append(incident) }
        }
        return out
    }

    private mutating func evaluate(_ source: OutboundScanSource, now: Int) -> OutboundScanIncident? {
        guard var st = sources[source], now >= st.nextEval else { return nil }
        // Cheap precheck on what is stored (a superset of what is in the window): nowhere near a threshold means
        // nothing to walk.
        guard st.hosts.count >= tuning.minHosts || st.maxPorts >= tuning.minPortsPerHost else { return nil }
        let cutoff = now - tuning.windowSecs
        var live: [(OutboundScanAddress, [UInt16])] = []
        for (ip, ports) in st.hosts {
            let p = ports.filter { $0.value >= cutoff }.map(\.key)
            if !p.isEmpty { live.append((ip, p)) }
        }
        let busiest = live.map { $0.1.count }.max() ?? 0
        let kind: OutboundScanKind
        if live.count >= tuning.minHosts {
            kind = .hostSweep
        } else if busiest >= tuning.minPortsPerHost {
            kind = .portScan
        } else {
            st.nextEval = now + OutboundScanDefaults.evalBackoffSecs
            sources[source] = st
            return nil
        }
        var blocks: [String: Int] = [:]
        for (ip, _) in live { blocks[ip.subnetLabel, default: 0] += 1 }
        let top = blocks.sorted { $0.value != $1.value ? $0.value > $1.value : $0.key < $1.key }
            .prefix(OutboundScanDefaults.maxBlocks).map { OutboundScanSubnetCount(block: $0.key, count: $0.value) }
        var ports = Set<UInt16>()
        switch kind {
        case .hostSweep: for (_, p) in live { ports.formUnion(p) }
        case .portScan: if let b = live.max(by: { $0.1.count < $1.1.count }) { ports = Set(b.1) }
        }
        let sorted = ports.sorted()
        return OutboundScanIncident(source: source, kind: kind, hostCount: live.count, topSubnets: top,
                                    distinctPorts: sorted.count, samplePorts: Array(sorted.prefix(OutboundScanDefaults.maxSamplePorts)),
                                    windowSecs: tuning.windowSecs)
    }

    /// Drops what has left the window and enforces the source cap (the least active are dropped first).
    private mutating func sweep(now: Int) {
        if now - lastSweep < OutboundScanDefaults.sweepIntervalSecs && sources.count <= OutboundScanDefaults.maxSources { return }
        lastSweep = now
        let cutoff = now - tuning.windowSecs
        for key in Array(sources.keys) {
            guard var st = sources.removeValue(forKey: key) else { continue }
            var entries = 0, maxPorts = 0
            for ip in Array(st.hosts.keys) {
                let kept = st.hosts[ip]!.filter { $0.value >= cutoff }
                if kept.isEmpty { st.hosts[ip] = nil } else {
                    st.hosts[ip] = kept
                    entries += kept.count
                    maxPorts = max(maxPorts, kept.count)
                }
            }
            totalEntries += entries - st.entries
            st.entries = entries
            st.maxPorts = maxPorts
            if !st.hosts.isEmpty { sources[key] = st }
        }
        if sources.count > OutboundScanDefaults.maxSources {
            let order = sources.map { ($0.value.lastSeen, $0.key) }.sorted { $0.0 < $1.0 }
            for (_, k) in order.prefix(sources.count - OutboundScanDefaults.maxSources) {
                if let st = sources.removeValue(forKey: k) { totalEntries -= st.entries }
            }
        }
    }
}

// MARK: - Notify cooldown

/// At most one report per source and `renotifySecs`; an excluded source is quiet for the same interval, so it is not
/// judged again at every flow.
struct OutboundScanCooldown {
    private var told: [OutboundScanSource: Int] = [:]
    private static let maxEntries = 512

    /// True when `source` is quiet now.
    mutating func isQuiet(_ source: OutboundScanSource, now: Int) -> Bool {
        if let t = told[source] {
            if now - t < OutboundScanDefaults.renotifySecs { return true }
            told[source] = nil
        }
        return false
    }

    mutating func mark(_ source: OutboundScanSource, now: Int) {
        if told.count >= Self.maxEntries {
            told = told.filter { now - $0.value < OutboundScanDefaults.renotifySecs }
            if told.count >= Self.maxEntries, let oldest = told.min(by: { $0.value < $1.value })?.key { told[oldest] = nil }
        }
        told[source] = now
    }
}

// MARK: - Settings file and incident log (the extension reads and writes them; the app writes and reads them)

/// The settings the app publishes for the extension: `outscan.conf` in the link-filter state directory, written by
/// the privileged helper (the directory is root-owned). Absent, unreadable or without `enabled=1`: off. One setting
/// per line, `#` starts a comment:
///
///     enabled=1
///     user=alice
///     program=nmap
struct OutboundScanConfig: Equatable {
    static let fileName = "outscan.conf"
    var enabled = false
    var filter = OutboundScanFilter()

    private static let maxEntries = 64
    private static let maxEntryLength = 128

    static func parse(_ text: String) -> OutboundScanConfig {
        var c = OutboundScanConfig()
        for raw in text.split(whereSeparator: \.isNewline).prefix(256) {
            let line = raw.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init)?
                .trimmingCharacters(in: .whitespaces) ?? ""
            guard let eq = line.firstIndex(of: "=") else { continue }
            let key = line[..<eq].trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
            switch key {
            case "enabled": c.enabled = (value == "1")
            case "user" where !value.isEmpty && c.filter.excludeUsers.count < maxEntries:
                c.filter.excludeUsers.append(String(value.prefix(maxEntryLength)))
            case "program" where !value.isEmpty && c.filter.excludePrograms.count < maxEntries:
                c.filter.excludePrograms.append(String(value.prefix(maxEntryLength)))
            default: break
            }
        }
        return c
    }

    /// The file text for `enabled` and the two lists. Names cannot carry a line break.
    static func render(enabled: Bool, users: [String], programs: [String]) -> String {
        func clean(_ s: String) -> String {
            String(String.UnicodeScalarView(s.unicodeScalars.filter { !CharacterSet.newlines.contains($0) && $0 != "#" && $0 != "=" }))
                .trimmingCharacters(in: .whitespaces)
        }
        var lines = ["enabled=\(enabled ? 1 : 0)"]
        lines += users.map(clean).filter { !$0.isEmpty }.prefix(maxEntries).map { "user=\($0)" }
        lines += programs.map(clean).filter { !$0.isEmpty }.prefix(maxEntries).map { "program=\($0)" }
        return lines.joined(separator: "\n") + "\n"
    }
}

/// One line of `outscan.log` (a file of its own: `events.log` feeds the link-guard notifications and its parser is
/// not to be disturbed):
///
///     <epoch> TAB sweep|ports TAB uid TAB user TAB program TAB hosts TAB ports TAB window TAB blocks TAB samplePorts
///
/// `uid`, `user` and `program` are empty when unknown. `blocks` is `10.0.1.0/24:12,10.0.2.0/24:3`, `samplePorts`
/// is `22,80`. No destination address is ever written.
struct OutboundScanLogRecord: Equatable {
    static let fileName = "outscan.log"
    /// The extension trims the file to the last `keepBytes` when it grows past `maxBytes` (as `events.log` is).
    static let maxBytes = 65_536
    static let keepBytes = 16_384

    var epoch: Int
    var kind: OutboundScanKind
    var uid: UInt32?
    var user: String?
    var program: String?
    var hostCount: Int
    var distinctPorts: Int
    var windowSecs: Int
    var blocks: [OutboundScanSubnetCount]
    var samplePorts: [UInt16]

    init(epoch: Int, incident i: OutboundScanIncident, user: String?) {
        self.epoch = epoch
        kind = i.kind
        uid = i.source.uid
        self.user = user
        program = i.source.program
        hostCount = i.hostCount
        distinctPorts = i.distinctPorts
        windowSecs = i.windowSecs
        blocks = i.topSubnets
        samplePorts = i.samplePorts
    }

    init(epoch: Int, kind: OutboundScanKind, uid: UInt32?, user: String?, program: String?, hostCount: Int,
         distinctPorts: Int, windowSecs: Int, blocks: [OutboundScanSubnetCount], samplePorts: [UInt16]) {
        self.epoch = epoch; self.kind = kind; self.uid = uid; self.user = user; self.program = program
        self.hostCount = hostCount; self.distinctPorts = distinctPorts; self.windowSecs = windowSecs
        self.blocks = blocks; self.samplePorts = samplePorts
    }

    private static func field(_ s: String?) -> String {
        String(String.UnicodeScalarView((s ?? "").unicodeScalars.filter { $0 != "\t" && $0 != "\n" && $0 != "\r" }.prefix(200)))
    }

    var line: String {
        [String(epoch), kind.rawValue, uid.map(String.init) ?? "", Self.field(user), Self.field(program),
         String(hostCount), String(distinctPorts), String(windowSecs),
         blocks.prefix(OutboundScanDefaults.maxBlocks).map { "\($0.block):\($0.count)" }.joined(separator: ","),
         samplePorts.prefix(OutboundScanDefaults.maxSamplePorts).map(String.init).joined(separator: ",")]
            .joined(separator: "\t") + "\n"
    }

    /// nil for a line that is not a record (another kind, too few fields, a number that does not parse).
    static func parse(_ line: String) -> OutboundScanLogRecord? {
        let f = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
        guard f.count >= 10, let epoch = Int(f[0]), let kind = OutboundScanKind(rawValue: f[1]),
              let hosts = Int(f[5]), let ports = Int(f[6]), let window = Int(f[7]), hosts >= 0, ports >= 0, window > 0 else { return nil }
        var blocks: [OutboundScanSubnetCount] = []
        for part in f[8].split(separator: ",") {
            guard let colon = part.lastIndex(of: ":"), let n = Int(part[part.index(after: colon)...]) else { continue }
            blocks.append(OutboundScanSubnetCount(block: String(part[..<colon]), count: n))
        }
        let samples = f[9].split(separator: ",").compactMap { UInt16($0) }
        return OutboundScanLogRecord(epoch: epoch, kind: kind, uid: UInt32(f[2]), user: f[3].isEmpty ? nil : f[3],
                                     program: f[4].isEmpty ? nil : f[4], hostCount: hosts, distinctPorts: ports,
                                     windowSecs: window, blocks: Array(blocks.prefix(OutboundScanDefaults.maxBlocks)),
                                     samplePorts: Array(samples.prefix(OutboundScanDefaults.maxSamplePorts)))
    }

    /// The tail of a log that grew past `maxBytes`, cut at a line start.
    static func trimmed(_ data: Data) -> Data {
        guard data.count > maxBytes else { return data }
        var kept = data.suffix(keepBytes)
        if let nl = kept.firstIndex(of: 0x0A) { kept = kept[kept.index(after: nl)...] }
        return Data(kept)
    }
}
