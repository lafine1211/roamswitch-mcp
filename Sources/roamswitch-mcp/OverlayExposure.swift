// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.18 (build 254).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// Audit check `overlay_exposure`: what the Tailscale tailnet adds to this Mac's exposure.
///
/// A device in the same tailnet reaches this Mac's listening ports directly, from the inside, unless Tailscale's
/// incoming-connection block ("shields up") is on. So a risky listener (SSH, a database, a remote-control port)
/// that a LAN firewall would hide is open to every device in the tailnet. And an `ngrok` or `cloudflared` tunnel
/// next to Tailscale turns a break-in through the tunnel into a way into the tailnet.
///
/// What is read, all of it local and read-only (nothing is sent anywhere, nothing is written):
/// - `tailscale status --json`: only whether the backend is running.
/// - `tailscale debug prefs`: only `ShieldsUp`, `AdvertiseRoutes` and `RunSSH`. That JSON also carries the node's
///   private keys; nothing but those three fields is kept, and nothing of it is logged or put in an error text.
/// - the listening-port list the `exposed_ports` check already has (`ListeningPortInfo`, with the bind address).
/// - the names of the running programs (`ps`), only to look for `ngrok` and `cloudflared` by exact name.
///
/// - `tailscale debug netmap`: only the `PacketFilter` list, the access rules this device received from the tailnet
///   (the ACL, already reduced to this device). That JSON also carries the node and machine keys; nothing but
///   `PacketFilter` is read, and nothing of it is logged or put in an error text. It is read only when there is a
///   risky listener the tailnet can reach and shields are down.
///
/// What it does with the rules: for each risky port it asks whether the received rules let everyone reach it
/// (still reported, as before), let only a few hosts reach it (single addresses, or prefixes of at most 64 addresses; not reported, "N sources"), or let no one
/// reach it (not reported). It never says the ACL is right: it reports what this device received. Whenever the
/// answer is not certain (the command does not run or is not allowed, the output is not the expected JSON, the
/// list is missing or empty, a rule has capabilities, a rule has capabilities or a shape that is not known, a source is a wildcard, a wide prefix or a tag)
/// the verdict is exactly what it was before this was read.
///
/// What it does not do: it does not read the ACL file itself, tags or groups (a source is judged by the addresses
/// the rules carry). It does not treat the macOS firewall as a reason to pass: whether the
/// firewall's block-all stops traffic that arrives on the Tailscale interface has not been measured, so only
/// Tailscale's own incoming block ends the listener part of the check.
/// Advertising an exit node, advertising subnet routes and Tailscale SSH are shown in the status line and never fail it.
enum OverlayExposure {

    // MARK: - Tailscale's CLI

    /// The Tailscale command-line tool, in the order it is looked for. The one inside the App Store app is last.
    /// `TailscaleVPNManager` uses this same list.
    static let cliCandidates = [
        "/usr/local/bin/tailscale",
        "/opt/homebrew/bin/tailscale",
        "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
    ]

    /// アプリの中の実行ファイルを、画面のアプリではなくコマンドとして動かす。状態を読むだけで Tailscale.app が開かないように。
    static func cliEnvironment(_ base: [String: String] = ProcessInfo.processInfo.environment) -> [String: String] {
        base.merging(["TAILSCALE_BE_CLI": "1"]) { $1 }
    }

    static func firstCLIPath(exists: (String) -> Bool = { FileManager.default.fileExists(atPath: $0) }) -> String? {
        cliCandidates.first(where: exists)
    }

    /// The standalone `tailscaled` sockets, newest Homebrew first. Empty for the App Store build (its own IPC).
    static func socketArgs(cli: String, exists: (String) -> Bool = { FileManager.default.fileExists(atPath: $0) }) -> [String] {
        guard !cli.hasPrefix("/Applications/Tailscale.app") else { return [] }
        for s in ["/var/run/tailscaled.socket", "/var/run/tailscale/tailscaled.sock"] where exists(s) {
            return ["--socket", s]
        }
        return []
    }

    // MARK: - What is read from Tailscale

    /// The three fields of `tailscale debug prefs` this check uses. Nothing else of that JSON is kept.
    struct Prefs: Equatable {
        /// Tailscale's incoming-connection block (`tailscale set --shields-up`).
        var shieldsUp: Bool
        /// `0.0.0.0/0` or `::/0` is advertised: this Mac offers itself as an exit node.
        var advertisesExitNode: Bool
        /// Advertised routes other than the default routes: this Mac offers itself as a subnet router.
        var advertisedSubnets: [String]
        /// Tailscale SSH (`tailscale set --ssh`).
        var runSSH: Bool
    }

    /// nil when `ShieldsUp` is not a boolean (the shape is not the one this reads, so nothing is guessed) or
    /// when `AdvertiseRoutes` is present but is not a list of strings.
    static func parsePrefs(_ data: Data) -> Prefs? {
        guard let root = (try? OutsideJSON.object(with: data)) as? [String: Any],
              let shields = root["ShieldsUp"] as? Bool else { return nil }
        var routes: [String] = []
        switch root["AdvertiseRoutes"] {
        case nil, is NSNull: break
        case let list as [String]: routes = list
        default: return nil
        }
        let defaults: Set<String> = ["0.0.0.0/0", "::/0"]
        return Prefs(
            shieldsUp: shields,
            advertisesExitNode: routes.contains { defaults.contains($0) },
            advertisedSubnets: routes.filter { !defaults.contains($0) },
            runSSH: (root["RunSSH"] as? Bool) ?? false)
    }

    /// `tailscale status --json`: the backend state, nil when the output is not that JSON.
    static func parseBackendState(_ data: Data) -> String? {
        ((try? OutsideJSON.object(with: data)) as? [String: Any])?["BackendState"] as? String
    }

    enum TailscaleState: Equatable {
        case notInstalled
        /// The tool is there and the backend is not running (stopped, logged out, or the service is not up).
        case notRunning
        /// The tool is there but its answer could not be read (not measured).
        case unreadable
        case running(Prefs)
    }

    // MARK: - The access rules this device received (PacketFilter)

    /// The source addresses of a rule that is provably a few hosts: every entry is one address or a prefix of at
    /// most 64 addresses. A node has an IPv4 and an IPv6 address, so the two families are kept apart.
    struct SourceSet: Equatable {
        var v4: Set<[UInt8]> = []
        var v6: Set<[UInt8]> = []
        /// The larger of the two family counts (the same node is counted once).
        var count: Int { max(v4.count, v6.count) }
        mutating func formUnion(_ o: SourceSet) { v4.formUnion(o.v4); v6.formUnion(o.v6) }
    }

    /// One rule of `PacketFilter`, reduced to what the check needs. The destination network is not looked at:
    /// a rule counts for this device whatever it names, which can only make a port look more open.
    struct FilterRule: Equatable {
        /// The rule applies to TCP (`IPProto` absent, null or empty is every protocol, or it holds 6).
        var tcp: Bool
        var ports: [ClosedRange<Int>]
        /// `Caps` or `SrcCaps` is not empty: a capability grant is not a list of hosts, it counts as everyone.
        var hasCaps: Bool
        /// The rule names no source.
        var noSources: Bool
        /// The sources when they are provably a few hosts; nil for `*`, a wide prefix, a tag, anything unknown.
        var fewHosts: SourceSet?
    }

    enum PortReach: Equatable {
        case everyone
        /// Only this many sources.
        case limited(Int)
        case unreachable
    }

    static let maxEntryHostBits = 6
    static let maxPortSourcesPerFamily = 256
    static let maxFilterRules = 5000

    /// A count of sources is compared with the number of devices this Mac sees only when it sees at least this many
    /// peers: on a tailnet of two or three devices "2 of 2" is a real choice, not a rule that lets everyone in.
    static let minPeersToCompare = 5
    /// The share of the visible peers (in tenths) at which a list of sources is read as "nearly the whole tailnet": a
    /// rule that names 9 in 10 of the devices it can see restricts nothing in practice.
    static let nearlyAllTenths = 9

    /// Whether `sources` sources among `peers` visible peers (this Mac not counted) is nearly the whole tailnet.
    /// `peers` nil (the netmap has no readable `Peers` list): not compared, the limit counts as before.
    static func isNearlyTheWholeTailnet(sources: Int, peers: Int?) -> Bool {
        guard let peers, peers >= minPeersToCompare else { return false }
        return sources * 10 >= peers * nearlyAllTenths
    }

    /// The addresses of a source list when every entry is an address or a prefix of at most 64 addresses; nil when
    /// an entry does not parse or is wider (a range, `*`, `::/0`, a tag, anything unknown), or when one family
    /// adds up to more than 256.
    static func fewHosts(_ srcs: [Any]) -> SourceSet? {
        var set = SourceSet()
        for entry in srcs {
            guard let text = entry as? String else { return nil }
            let parts = text.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
            guard let addr = parts.first, parts.count <= 2 else { return nil }
            var v4 = in_addr()
            var v6 = in6_addr()
            var bytes: [UInt8]
            let isV4: Bool
            if inet_pton(AF_INET, addr, &v4) == 1 {
                isV4 = true
                bytes = withUnsafeBytes(of: &v4) { Array($0) }
            } else if inet_pton(AF_INET6, addr, &v6) == 1 {
                isV4 = false
                bytes = withUnsafeBytes(of: &v6) { Array($0) }
            } else { return nil }
            let total = isV4 ? 32 : 128
            var length = total
            if parts.count == 2 {
                guard let l = Int(parts[1]), (0...total).contains(l) else { return nil }
                length = l
            }
            let bits = total - length
            guard bits <= maxEntryHostBits else { return nil }
            // Clear the low bits (they all sit in the last byte), then walk the prefix.
            let last = bytes.count - 1
            bytes[last] &= ~UInt8((1 << bits) - 1)
            for i in 0..<(1 << bits) {
                var b = bytes
                b[last] = bytes[last] + UInt8(i)
                if isV4 { set.v4.insert(b) } else { set.v6.insert(b) }
            }
            if set.v4.count > maxPortSourcesPerFamily || set.v6.count > maxPortSourcesPerFamily { return nil }
        }
        return set
    }

    /// The `PacketFilter` of `tailscale debug netmap`. Only that key is read. nil (so: today's verdict) when the
    /// output is not JSON, `PacketFilter` is missing, null, empty or has more than 5000 rules, or any rule has a
    /// shape that is not known (an unknown key, a wrong type, a bad port range).
    static func parseInternalForm(_ root: [String: Any]) -> [FilterRule]? {
        guard let list = root["PacketFilter"] as? [Any], !list.isEmpty, list.count <= maxFilterRules else { return nil }
        let ruleKeys: Set<String> = ["IPProto", "Srcs", "Dsts", "SrcCaps", "Caps"]
        func hasCaps(_ v: Any?) -> Bool? {
            switch v {
            case nil, is NSNull: return false
            case let a as [Any]: return !a.isEmpty
            default: return nil
            }
        }
        var rules: [FilterRule] = []
        for item in list {
            guard let rule = item as? [String: Any], Set(rule.keys).isSubset(of: ruleKeys) else { return nil }
            var tcp = true
            switch rule["IPProto"] {
            case nil, is NSNull: break
            case let a as [Any]:
                var nums: [Int] = []
                for x in a {
                    guard let n = x as? Int else { return nil }
                    nums.append(n)
                }
                tcp = nums.isEmpty || nums.contains(6)
            default: return nil
            }
            guard let dsts = rule["Dsts"] as? [Any] else { return nil }
            var ports: [ClosedRange<Int>] = []
            for d in dsts {
                guard let dst = d as? [String: Any], Set(dst.keys).isSubset(of: ["Net", "Ports"]),
                      dst["Net"] is String,
                      let pr = dst["Ports"] as? [String: Any], Set(pr.keys).isSubset(of: ["First", "Last"]),
                      let first = pr["First"] as? Int, let last = pr["Last"] as? Int,
                      first >= 0, first <= last, last <= 65535 else { return nil }
                ports.append(first...last)
            }
            guard let caps = hasCaps(rule["Caps"]), let srcCaps = hasCaps(rule["SrcCaps"]) else { return nil }
            var srcs: [Any] = []
            switch rule["Srcs"] {
            case nil, is NSNull: break
            case let a as [Any]: srcs = a
            default: return nil
            }
            rules.append(FilterRule(tcp: tcp, ports: ports, hasCaps: caps || srcCaps, noSources: srcs.isEmpty,
                                    fewHosts: srcs.isEmpty ? nil : fewHosts(srcs)))
        }
        return rules
    }

    /// The addresses of a wire-form source entry: an address, a prefix (as in the internal form) or a range
    /// `a-b` of at most 64 addresses of one family. nil for `*` and anything wider or unknown.
    static func wireSources(_ srcs: [Any]) -> SourceSet? {
        var plain: [Any] = []
        var set = SourceSet()
        for entry in srcs {
            guard let text = entry as? String else { return nil }
            guard text.contains("-") else { plain.append(text); continue }
            let ends = text.split(separator: "-", omittingEmptySubsequences: false).map(String.init)
            guard ends.count == 2 else { return nil }
            var a4 = in_addr(), b4 = in_addr(), a6 = in6_addr(), b6 = in6_addr()
            let lo: [UInt8], hi: [UInt8], isV4: Bool
            if inet_pton(AF_INET, ends[0], &a4) == 1, inet_pton(AF_INET, ends[1], &b4) == 1 {
                lo = withUnsafeBytes(of: &a4) { Array($0) }; hi = withUnsafeBytes(of: &b4) { Array($0) }; isV4 = true
            } else if inet_pton(AF_INET6, ends[0], &a6) == 1, inet_pton(AF_INET6, ends[1], &b6) == 1 {
                lo = withUnsafeBytes(of: &a6) { Array($0) }; hi = withUnsafeBytes(of: &b6) { Array($0) }; isV4 = false
            } else { return nil }
            // Only the last byte may differ, and the range holds at most 64 addresses.
            guard lo.dropLast() == hi.dropLast(), lo.last! <= hi.last!, Int(hi.last!) - Int(lo.last!) < 64 else { return nil }
            for v in lo.last!...hi.last! {
                var b = lo; b[b.count - 1] = v
                if isV4 { set.v4.insert(b) } else { set.v6.insert(b) }
            }
        }
        guard let rest = fewHosts(plain) else { return nil }
        set.formUnion(rest)
        if set.v4.count > maxPortSourcesPerFamily || set.v6.count > maxPortSourcesPerFamily { return nil }
        return set
    }

    /// The wire form of the same rules (`PacketFilterRules`): `SrcIPs`, `DstPorts` (`IP` is an address, a prefix, a
    /// range or `*`, not looked at), `IPProto` (absent is every protocol), `CapGrant`.
    static func parseWireForm(_ root: [String: Any]) -> [FilterRule]? {
        guard let list = root["PacketFilterRules"] as? [Any], !list.isEmpty, list.count <= maxFilterRules else { return nil }
        let ruleKeys: Set<String> = ["SrcIPs", "SrcBits", "DstPorts", "IPProto", "CapGrant"]
        var rules: [FilterRule] = []
        for item in list {
            guard let rule = item as? [String: Any], Set(rule.keys).isSubset(of: ruleKeys) else { return nil }
            var tcp = true
            switch rule["IPProto"] {
            case nil, is NSNull: break
            case let a as [Any]:
                var nums: [Int] = []
                for x in a { guard let n = x as? Int else { return nil }; nums.append(n) }
                tcp = nums.isEmpty || nums.contains(6)
            default: return nil
            }
            guard let dsts = rule["DstPorts"] as? [Any] else { return nil }
            var ports: [ClosedRange<Int>] = []
            for d in dsts {
                guard let dst = d as? [String: Any], Set(dst.keys).isSubset(of: ["IP", "Ports"]), dst["IP"] is String,
                      let pr = dst["Ports"] as? [String: Any], Set(pr.keys).isSubset(of: ["First", "Last"]),
                      let first = pr["First"] as? Int, let last = pr["Last"] as? Int,
                      first >= 0, first <= last, last <= 65535 else { return nil }
                ports.append(first...last)
            }
            var caps = false
            switch rule["CapGrant"] {
            case nil, is NSNull: break
            case let a as [Any]: caps = !a.isEmpty
            default: return nil
            }
            var srcs: [Any] = []
            switch rule["SrcIPs"] {
            case nil, is NSNull: break
            case let a as [Any]: srcs = a
            default: return nil
            }
            // `SrcBits` is an old field that no current control server sends; its presence is not understood.
            if rule["SrcBits"] != nil, !(rule["SrcBits"] is NSNull) { return nil }
            rules.append(FilterRule(tcp: tcp, ports: ports, hasCaps: caps, noSources: srcs.isEmpty,
                                    fewHosts: srcs.isEmpty ? nil : wireSources(srcs)))
        }
        return rules
    }

    /// What `tailscale debug netmap` printed about the rules this device received, in its two forms. The control
    /// plane's own `PacketFilterRules` and the client's `PacketFilter` carry the same rules.
    struct ReceivedRules: Equatable {
        var internalForm: [FilterRule]?
        var wireForm: [FilterRule]?
        /// How many peers the netmap lists (the devices this Mac sees, itself not counted). Only the length of the
        /// list is read; nothing of a peer is kept. nil when there is no `Peers` list.
        var peerCount: Int?

        /// Who reaches `port`. A form that could not be read is left out; when both are read and they do not
        /// agree for this port, or none could be read, the answer is `.everyone` (today's verdict).
        func reach(port: Int) -> PortReach {
            let answers = [internalForm, wireForm].compactMap { $0 }.map { OverlayExposure.tcpReach(port: port, rules: $0) }
            guard let first = answers.first, answers.allSatisfy({ $0 == first }) else { return .everyone }
            return first
        }
    }

    /// `PacketFilter` and `PacketFilterRules` of the netmap, nothing else. nil when neither can be read (not JSON,
    /// missing, null, empty, too many rules, a shape that is not known). One form is enough. Zero rules (`[]` or
    /// null: the real captures show that when no rule has this device as a destination) are not read as "nothing
    /// is reachable", because an empty answer is also what a control plane sends when it sends no update.
    static func parsePacketFilter(_ data: Data) -> ReceivedRules? {
        guard let root = (try? OutsideJSON.object(with: data)) as? [String: Any] else { return nil }
        let a = parseInternalForm(root), b = parseWireForm(root)
        return a == nil && b == nil ? nil : ReceivedRules(internalForm: a, wireForm: b, peerCount: (root["Peers"] as? [Any])?.count)
    }

    /// Who can open a TCP connection to `port` of this device by the rules (OR across rules).
    static func tcpReach(port: Int, rules: [FilterRule]) -> PortReach {
        var union = SourceSet()
        var anyLimited = false
        for r in rules where r.tcp && r.ports.contains(where: { $0.contains(port) }) {
            if r.hasCaps { return .everyone }
            if r.noSources { continue }
            guard let few = r.fewHosts else { return .everyone }
            anyLimited = true
            union.formUnion(few)
            if union.v4.count > maxPortSourcesPerFamily || union.v6.count > maxPortSourcesPerFamily { return .everyone }
        }
        return anyLimited && union.count > 0 ? .limited(union.count) : .unreachable
    }

    // MARK: - Listeners

    /// Ports whose listener is a way into the Mac from another machine: the unauthenticated services and local AI
    /// runtimes `PortSecurityAuditor.criticalUnauthenticatedServicePorts` names, plus remote login, file sharing,
    /// remote desktop and the common databases.
    static let remoteAccessPorts: Set<Int> = [22, 23, 139, 445, 2049, 2376, 3306, 3389, 5432, 5900]

    static func isRiskyPort(_ l: ListeningPortInfo) -> Bool {
        if PortSecurityAuditor.criticalUnauthenticatedServicePorts[l.port] != nil {
            return PortSecurityAuditor.namesTheService(l)
        }
        return remoteAccessPorts.contains(l.port)
    }

    /// Whether a bind address, as `lsof` prints it, can be reached from the tailnet: a wildcard, or an address of
    /// the Tailscale interface (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`). A bind to the LAN address or to loopback is not.
    static func isTailnetReachableBind(_ host: String) -> Bool {
        var h = host.trimmingCharacters(in: .whitespaces).lowercased()
        if h.hasPrefix("["), h.hasSuffix("]") { h = String(h.dropFirst().dropLast()) }
        if h == "*" || h == "0.0.0.0" || h == "::" { return true }
        if h.hasPrefix("fd7a:115c:a1e0:") { return true }
        let octets = h.split(separator: ".", omittingEmptySubsequences: false).map { Int($0) }
        if octets.count == 4, let a = octets[0], let b = octets[1], a == 100, (64...127).contains(b),
           octets.allSatisfy({ ($0 ?? -1) >= 0 && ($0 ?? 256) <= 255 }) { return true }
        return false
    }

    /// The risky TCP listeners the tailnet can reach, one per port.
    static func tailnetRiskyListeners(_ ports: [ListeningPortInfo]) -> [ListeningPortInfo] {
        var seen = Set<Int>()
        var out: [ListeningPortInfo] = []
        for l in ports.sorted(by: { $0.port < $1.port }) where l.proto == "tcp" && isRiskyPort(l) && isTailnetReachableBind(l.bindHost) {
            if seen.insert(l.port).inserted { out.append(l) }
        }
        return out
    }

    // MARK: - Tunnels

    /// Programs that publish a local service to the internet. Matched by the exact file name.
    static let tunnelPrograms: Set<String> = ["ngrok", "cloudflared"]

    /// The program names of `ps -axo comm=` (one executable path per line): the last path component of each line.
    static func parseProgramNames(_ psOutput: String) -> Set<String> {
        var names = Set<String>()
        for line in psOutput.split(whereSeparator: \.isNewline) {
            let t = line.trimmingCharacters(in: .whitespaces)
            guard !t.isEmpty else { continue }
            names.insert(t.split(separator: "/", omittingEmptySubsequences: true).last.map(String.init) ?? t)
        }
        return names
    }

    // MARK: - Verdict

    struct Outcome: Equatable {
        var isApplicable: Bool
        var isPassed: Bool
        /// `not_measured` / `tool_failed`, the codes `exposed_ports` uses; nil when the result is confirmed.
        var inconclusiveReason: String?
        var prefs: Prefs?
        /// The risky ports the tailnet reaches (empty when shields are up).
        var riskyPorts: [(port: Int, process: String)]
        /// Risky ports the received rules limit to a few single sources (not in `riskyPorts`).
        var limitedPorts: [(port: Int, process: String, sources: Int)] = []
        /// Ports of `riskyPorts` whose sources by the received rules are nearly the whole tailnet: the rule names so
        /// many devices that it limits nothing, so the port stays a finding. `peers` is how many devices this Mac sees.
        var widePorts: [(port: Int, process: String, sources: Int, peers: Int)] = []
        /// Risky ports no received rule lets anyone reach (not in `riskyPorts`).
        var unreachablePorts: [(port: Int, process: String)] = []
        /// `ngrok` / `cloudflared` found running next to Tailscale.
        var tunnels: [String]

        static func == (a: Outcome, b: Outcome) -> Bool {
            a.isApplicable == b.isApplicable && a.isPassed == b.isPassed && a.inconclusiveReason == b.inconclusiveReason
                && a.prefs == b.prefs && a.tunnels == b.tunnels
                && a.riskyPorts.map { "\($0.port) \($0.process)" } == b.riskyPorts.map { "\($0.port) \($0.process)" }
                && a.limitedPorts.map { "\($0.port) \($0.process) \($0.sources)" } == b.limitedPorts.map { "\($0.port) \($0.process) \($0.sources)" }
                && a.widePorts.map { "\($0.port) \($0.process) \($0.sources) \($0.peers)" } == b.widePorts.map { "\($0.port) \($0.process) \($0.sources) \($0.peers)" }
                && a.unreachablePorts.map { "\($0.port) \($0.process)" } == b.unreachablePorts.map { "\($0.port) \($0.process)" }
        }
    }

    /// Pure. `listeners`: nil when the port list could not be read. `programs`: nil when the program list could not
    /// be read. `listenersNotMeasuredYet`: the list was never taken (reason `not_measured`) rather than failed.
    static func evaluate(tailscale: TailscaleState, listeners: [ListeningPortInfo]?, programs: Set<String>?,
                         listenersNotMeasuredYet: Bool = false, packetFilter: ReceivedRules? = nil) -> Outcome {
        func plain(_ applicable: Bool, passed: Bool = true, reason: String? = nil) -> Outcome {
            Outcome(isApplicable: applicable, isPassed: passed, inconclusiveReason: reason, prefs: nil, riskyPorts: [], tunnels: [])
        }
        switch tailscale {
        case .notInstalled, .notRunning:
            return plain(false)
        case .unreadable:
            return plain(true, reason: "tool_failed")
        case .running(let prefs):
            let reachable = prefs.shieldsUp ? [] : tailnetRiskyListeners(listeners ?? [])
            var risky: [ListeningPortInfo] = []
            var limited: [(port: Int, process: String, sources: Int)] = []
            var wide: [(port: Int, process: String, sources: Int, peers: Int)] = []
            var unreachable: [(port: Int, process: String)] = []
            for l in reachable {
                // Without readable rules every port stays as it was.
                switch packetFilter?.reach(port: l.port) ?? .everyone {
                case .everyone: risky.append(l)
                case .limited(let n) where isNearlyTheWholeTailnet(sources: n, peers: packetFilter?.peerCount):
                    risky.append(l)
                    wide.append((l.port, l.processName, n, packetFilter?.peerCount ?? 0))
                case .limited(let n): limited.append((l.port, l.processName, n))
                case .unreachable: unreachable.append((l.port, l.processName))
                }
            }
            let tunnels = (programs ?? []).intersection(tunnelPrograms).sorted()
            let failed = !risky.isEmpty || !tunnels.isEmpty
            // A failure that was seen stands, whatever else could not be read.
            var reason: String?
            if !failed {
                if !prefs.shieldsUp && listeners == nil {
                    reason = listenersNotMeasuredYet ? "not_measured" : "tool_failed"
                } else if programs == nil {
                    reason = "tool_failed"
                }
            }
            return Outcome(isApplicable: true, isPassed: !failed, inconclusiveReason: reason, prefs: prefs,
                           riskyPorts: risky.map { ($0.port, $0.processName) },
                           limitedPorts: limited, widePorts: wide, unreachablePorts: unreachable, tunnels: tunnels)
        }
    }

    // MARK: - Reading this Mac

    /// A command with a time limit, so a Tailscale service that does not answer cannot hold the audit.
    /// nil when it could not start or did not finish in time.
    static func runWithTimeout(_ path: String, _ arguments: [String], timeout: TimeInterval = 5) -> CommandOutput? {
        let environment = cliCandidates.contains(path) ? cliEnvironment() : nil
        guard let r = TimedProcess.run(path, arguments, environment: environment, timeout: timeout, outputLimit: 4 << 20, stderrLimit: 4 << 20, grace: 2),
              !r.timedOut else { return nil }
        return CommandOutput(status: r.status, stdout: r.stdoutText, stderr: r.stderrText)
    }

    /// The text Tailscale prints when its service is not up. Only this, in a failed `status`, means "not running";
    /// any other failure is "could not read".
    static func saysServiceIsNotRunning(_ stderrAndStdout: String) -> Bool {
        let t = stderrAndStdout.lowercased()
        return t.contains("failed to connect to local tailscale") || t.contains("is tailscale running")
    }

    /// `status --json` and `debug prefs` through `run`, which is given the tool path and its arguments.
    static func readTailscale(cli: String?, socketArgs: [String], run: (String, [String]) -> CommandOutput?) -> TailscaleState {
        guard let cli else { return .notInstalled }
        // With the explicit socket first, then without it (the same order `TailscaleVPNManager` uses).
        var attempts: [[String]] = [socketArgs]
        if !socketArgs.isEmpty { attempts.append([]) }
        var statusOut: CommandOutput?
        var usedArgs: [String] = []
        var serviceDown = false
        for extra in attempts {
            guard let out = run(cli, extra + ["status", "--json"]) else { continue }
            // A status that names its backend state is the answer, whatever the exit status says.
            if parseBackendState(Data(out.stdout.utf8)) != nil {
                statusOut = out
                usedArgs = extra
                break
            }
            if saysServiceIsNotRunning(out.stderr + "\n" + out.stdout) { serviceDown = true }
        }
        guard let statusOut, let state = parseBackendState(Data(statusOut.stdout.utf8)) else {
            return serviceDown ? .notRunning : .unreadable
        }
        guard state == "Running" else { return .notRunning }
        guard let prefsOut = run(cli, usedArgs + ["debug", "prefs"]), prefsOut.status == 0,
              let prefs = parsePrefs(Data(prefsOut.stdout.utf8)) else { return .unreadable }
        return .running(prefs)
    }

    /// `debug netmap` through `run`, the same tool path and socket arguments order as `status`/`debug prefs`
    /// (explicit socket first, then none). nil on any failure: the caller then keeps today's verdict. Only
    /// `PacketFilter` is taken from the output.
    static func readPacketFilter(cli: String?, socketArgs: [String], run: (String, [String]) -> CommandOutput?) -> ReceivedRules? {
        guard let cli else { return nil }
        var attempts: [[String]] = [socketArgs]
        if !socketArgs.isEmpty { attempts.append([]) }
        for extra in attempts {
            guard let out = run(cli, extra + ["debug", "netmap"]), out.status == 0,
                  let rules = parsePacketFilter(Data(out.stdout.utf8)) else { continue }
            return rules
        }
        return nil
    }
}

/// Where Tailscale's state and the program list come from (replaced in tests).
protocol OverlayExposureSource {
    func tailscale() -> OverlayExposure.TailscaleState
    /// nil when the program list could not be read.
    func programNames() -> Set<String>?
    /// The access rules this device received; nil when they cannot be read with certainty.
    func packetFilter() -> OverlayExposure.ReceivedRules?
    /// Subnet routes that overlap this Mac's LAN (`TailnetRouteOverlap`); nil when not read.
    func tailnetOverlap() -> TailnetRouteOverlap.Report?
}

extension OverlayExposureSource {
    func packetFilter() -> OverlayExposure.ReceivedRules? { nil }
    func tailnetOverlap() -> TailnetRouteOverlap.Report? { nil }
}

struct SystemOverlayExposureSource: OverlayExposureSource {
    /// Whether a file exists, and how a command is run. A test replaces them to look at the live reading with no
    /// Tailscale on the Mac, or with a service that is not up, without touching the Tailscale that is running.
    var exists: (String) -> Bool = { FileManager.default.fileExists(atPath: $0) }
    var run: (String, [String]) -> CommandOutput? = { OverlayExposure.runWithTimeout($0, $1) }

    func tailscale() -> OverlayExposure.TailscaleState {
        let cli = OverlayExposure.firstCLIPath(exists: exists)
        return OverlayExposure.readTailscale(
            cli: cli,
            socketArgs: cli.map { OverlayExposure.socketArgs(cli: $0, exists: exists) } ?? [],
            run: run)
    }

    func packetFilter() -> OverlayExposure.ReceivedRules? {
        let cli = OverlayExposure.firstCLIPath(exists: exists)
        return OverlayExposure.readPacketFilter(
            cli: cli,
            socketArgs: cli.map { OverlayExposure.socketArgs(cli: $0, exists: exists) } ?? [],
            run: run)
    }

    func tailnetOverlap() -> TailnetRouteOverlap.Report? {
        TailnetRouteOverlap.read(exists: exists, run: run).report
    }

    func programNames() -> Set<String>? {
        guard let out = OverlayExposure.runWithTimeout("/bin/ps", ["-axo", "comm="]), out.status == 0 else { return nil }
        return OverlayExposure.parseProgramNames(out.stdout)
    }
}
