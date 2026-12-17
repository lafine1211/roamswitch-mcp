// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.16 (build 252).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation
import Darwin

/// A Tailscale subnet route that overlaps a LAN this Mac is on.
///
/// Receiving side: with "Use Tailscale subnets" on (`RouteAll`), a peer that advertises a route overlapping this Mac's
/// own LAN can pull the LAN's traffic into the tailnet. Whether it does is read from the routing table
/// (`route -n get`), never guessed. Advertising side: this Mac advertises a route that covers its own LAN.
///
/// Read-only. Nothing here changes a route or a Tailscale setting; the results go to notifications and the diagnosis.
enum TailnetRouteOverlap {

    // MARK: - Address ranges

    struct CIDR: Equatable, Hashable {
        /// 4 bytes (IPv4) or 16 bytes (IPv6), host bits cleared.
        var bytes: [UInt8]
        var prefix: Int

        var isIPv6: Bool { bytes.count == 16 }
        var bitWidth: Int { bytes.count * 8 }

        /// `"192.168.1.0/24"`, `"fd00::/64"` or a single address. nil when it is not one of those.
        init?(_ text: String) {
            let parts = text.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
            guard parts.count == 1 || parts.count == 2 else { return nil }
            var v4 = in_addr()
            var v6 = in6_addr()
            let bytes: [UInt8]
            if inet_pton(AF_INET, parts[0], &v4) == 1 {
                bytes = withUnsafeBytes(of: &v4) { Array($0) }
            } else if inet_pton(AF_INET6, parts[0], &v6) == 1 {
                bytes = withUnsafeBytes(of: &v6) { Array($0) }
            } else {
                return nil
            }
            var p = bytes.count * 8
            if parts.count == 2 {
                guard let n = Int(parts[1]), n >= 0, n <= p else { return nil }
                p = n
            }
            self.init(bytes: bytes, prefix: p)
        }

        init(bytes: [UInt8], prefix: Int) {
            var b = bytes
            for i in 0..<b.count {
                let bitsBefore = i * 8
                if prefix >= bitsBefore + 8 { continue }
                if prefix <= bitsBefore { b[i] = 0 } else { b[i] &= UInt8(truncatingIfNeeded: 0xFF << (8 - (prefix - bitsBefore))) }
            }
            self.bytes = b
            self.prefix = prefix
        }

        var addressText: String { Self.text(bytes) }
        var text: String { addressText + "/" + String(prefix) }

        static func text(_ bytes: [UInt8]) -> String {
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            let family = bytes.count == 4 ? AF_INET : AF_INET6
            return bytes.withUnsafeBytes { raw in
                inet_ntop(family, raw.baseAddress, &buf, socklen_t(buf.count)).map { String(cString: $0) } ?? ""
            }
        }

        /// This range holds all of `other`.
        func contains(_ other: CIDR) -> Bool {
            guard bytes.count == other.bytes.count, prefix <= other.prefix else { return false }
            return CIDR(bytes: other.bytes, prefix: prefix).bytes == bytes
        }

        func containsAddress(_ address: String) -> Bool {
            guard let a = CIDR(address), a.prefix == a.bitWidth else { return false }
            return contains(a)
        }

        /// The narrower of two overlapping ranges (one always holds the other); nil when they do not overlap.
        func intersection(_ other: CIDR) -> CIDR? {
            if contains(other) { return other }
            if other.contains(self) { return self }
            return nil
        }

        /// An address inside the range to ask the routing table about: the first host, or the address itself for a /31 or longer.
        var probeAddress: String {
            guard prefix < bitWidth - 1 else { return addressText }
            var b = bytes
            var i = b.count - 1
            while i >= 0 { b[i] = b[i] &+ 1; if b[i] != 0 { break }; i -= 1 }
            return Self.text(b)
        }
    }

    // MARK: - What is read from Tailscale

    struct Peer: Equatable {
        var hostName: String
        var routes: [CIDR]
    }

    struct Prefs: Equatable {
        /// "Use Tailscale subnets" (`tailscale set --accept-routes`).
        var routeAll: Bool
        var advertised: [CIDR]
    }

    /// `tailscale status --json`: the peers that currently offer subnet routes (`PrimaryRoutes`). A peer that is
    /// offline is left out. Default routes are left out (an exit node is not a subnet route). nil when the output is
    /// not a status JSON.
    static func parsePeers(_ data: Data) -> [Peer]? {
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return nil }
        guard root["BackendState"] is String else { return nil }
        var out: [Peer] = []
        let peers = (root["Peer"] as? [String: Any]) ?? [:]
        for key in peers.keys.sorted() {
            guard let p = peers[key] as? [String: Any] else { continue }
            if let online = p["Online"] as? Bool, !online { continue }
            let routes = ((p["PrimaryRoutes"] as? [String]) ?? []).compactMap(CIDR.init).filter { $0.prefix > 0 }
            guard !routes.isEmpty else { continue }
            let host = (p["HostName"] as? String) ?? (p["DNSName"] as? String) ?? "?"
            out.append(Peer(hostName: cleanName(host), routes: routes))
        }
        return out
    }

    /// A host name for display: no control characters, at most 60 characters.
    static func cleanName(_ s: String) -> String {
        String(String.UnicodeScalarView(s.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }).prefix(60))
            .trimmingCharacters(in: .whitespaces)
    }

    /// `tailscale debug prefs`: only `RouteAll` and `AdvertiseRoutes` are kept (that JSON also carries private keys).
    static func parsePrefs(_ data: Data) -> Prefs? {
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let routeAll = root["RouteAll"] as? Bool else { return nil }
        var advertised: [CIDR] = []
        switch root["AdvertiseRoutes"] {
        case nil, is NSNull: break
        case let list as [String]: advertised = list.compactMap(CIDR.init).filter { $0.prefix > 0 }
        default: return nil
        }
        return Prefs(routeAll: routeAll, advertised: advertised)
    }

    // MARK: - The routing table

    struct RouteInfo: Equatable {
        var interface: String?
        var gateway: String?
        var isTunnel: Bool { interface?.hasPrefix("utun") == true }
    }

    /// The output of `route -n get <address>`. nil when it names no interface and no gateway ("not in table").
    static func parseRouteGet(_ output: String) -> RouteInfo? {
        var info = RouteInfo()
        for raw in output.split(separator: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("interface:") { info.interface = line.dropFirst("interface:".count).trimmingCharacters(in: .whitespaces) }
            else if line.hasPrefix("gateway:") { info.gateway = line.dropFirst("gateway:".count).trimmingCharacters(in: .whitespaces) }
        }
        return info.interface == nil && info.gateway == nil ? nil : info
    }

    // MARK: - This Mac's LANs

    struct LocalSubnet: Equatable {
        var interface: String
        var cidr: CIDR
    }

    static let tunnelPrefixes = ["utun", "lo", "gif", "stf", "ipsec", "ppp", "awdl", "llw", "ap"]

    static func isTunnelOrVirtual(_ name: String) -> Bool {
        tunnelPrefixes.contains { name.hasPrefix($0) && ($0 != "ap" || name.dropFirst(2).allSatisfy(\.isNumber)) }
    }

    /// Whether an address range is one to compare: not link-local, not the loopback range.
    static func isLANRange(_ c: CIDR) -> Bool {
        if c.isIPv6 { return !(c.bytes[0] == 0xfe && c.bytes[1] & 0xc0 == 0x80) && c.bytes != [UInt8](repeating: 0, count: 16) }
        if c.bytes[0] == 127 || (c.bytes[0] == 169 && c.bytes[1] == 254) { return false }
        return c.prefix > 0
    }

    /// The subnets of the interfaces that are up and are not tunnels (`getifaddrs`).
    static func activeSubnets() -> [LocalSubnet] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }
        var out: [LocalSubnet] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            let flags = Int32(entry.pointee.ifa_flags)
            guard flags & IFF_UP != 0, flags & IFF_RUNNING != 0, flags & IFF_LOOPBACK == 0,
                  let sa = entry.pointee.ifa_addr, let mask = entry.pointee.ifa_netmask else { continue }
            let name = String(cString: entry.pointee.ifa_name)
            guard !isTunnelOrVirtual(name) else { continue }
            let addr: [UInt8], maskBytes: [UInt8]
            switch Int32(sa.pointee.sa_family) {
            case AF_INET:
                addr = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { withUnsafeBytes(of: $0.pointee.sin_addr) { Array($0) } }
                maskBytes = mask.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { withUnsafeBytes(of: $0.pointee.sin_addr) { Array($0) } }
            case AF_INET6:
                addr = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { withUnsafeBytes(of: $0.pointee.sin6_addr) { Array($0) } }
                maskBytes = mask.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { withUnsafeBytes(of: $0.pointee.sin6_addr) { Array($0) } }
            default: continue
            }
            guard addr.count == maskBytes.count else { continue }
            let c = CIDR(bytes: addr, prefix: maskBytes.reduce(0) { $0 + $1.nonzeroBitCount })
            if isLANRange(c), !out.contains(LocalSubnet(interface: name, cidr: c)) { out.append(LocalSubnet(interface: name, cidr: c)) }
        }
        return out
    }

    // MARK: - The comparison

    /// A peer's route that overlaps one of this Mac's LANs.
    struct Finding: Equatable {
        /// The overlapping range (the narrower of the two).
        var overlap: CIDR
        var lan: CIDR
        var peer: String
        var peerRoute: CIDR
        /// The interface the routing table gave for `overlap`'s probe address, when it was read.
        var viaInterface: String?
        /// The address `route -n get` was asked about when the route went through the tunnel.
        var probe: String
        /// The routing table sends this range to a tunnel.
        var viaTunnel: Bool
        /// The peer's route is longer than the LAN's prefix: it would win the lookup for that part.
        var moreSpecific: Bool { peerRoute.prefix > lan.prefix }
        var key: String { overlap.text + "|" + peer }
    }

    struct Advertised: Equatable {
        var route: CIDR
        var lan: CIDR
    }

    struct Report: Equatable {
        /// LAN traffic goes to a tunnel (verified with `route -n get`).
        var diverted: [Finding] = []
        /// An overlap exists and the route stays on the physical interface.
        var overlapOnly: [Finding] = []
        /// This Mac advertises a range that overlaps its own LAN.
        var advertising: [Advertised] = []
        /// The LAN ranges this Mac is on now (set by `read`), so that a finding that is gone can be told from a LAN that was left.
        var currentLANs: [String] = []
    }

    enum State: Equatable {
        case notInstalled
        case notRunning
        case unreadable
        case running(Prefs, [Peer])
    }

    /// `probe(address)` is `route -n get <address>` read; nil when it could not be read.
    static func evaluate(prefs: Prefs, peers: [Peer], subnets: [LocalSubnet], defaultGateway: () -> String?,
                         probe: (String) -> RouteInfo?) -> Report {
        var report = Report()
        var gatewayRead = false
        var gateway: String?
        let lans = subnets.map(\.cidr)
        if prefs.routeAll {
            var seen = Set<String>()
            for peer in peers {
                for route in peer.routes {
                    for lan in lans {
                        guard let overlap = route.intersection(lan) else { continue }
                        var addresses = [overlap.probeAddress]
                        if !gatewayRead { gateway = defaultGateway(); gatewayRead = true }
                        if let gw = gateway, overlap.containsAddress(gw), gw != addresses[0] { addresses.append(gw) }
                        var tunnelProbe: (String, String)?
                        var firstInterface: String?
                        for a in addresses {
                            guard let r = probe(a) else { continue }
                            if firstInterface == nil { firstInterface = r.interface }
                            if r.isTunnel, tunnelProbe == nil { tunnelProbe = (a, r.interface ?? "") }
                        }
                        let f = Finding(overlap: overlap, lan: lan, peer: peer.hostName, peerRoute: route,
                                        viaInterface: tunnelProbe?.1 ?? firstInterface,
                                        probe: tunnelProbe?.0 ?? addresses[0], viaTunnel: tunnelProbe != nil)
                        guard seen.insert(f.key).inserted else { continue }
                        if f.viaTunnel { report.diverted.append(f) } else { report.overlapOnly.append(f) }
                    }
                }
            }
        }
        for route in prefs.advertised {
            for lan in lans where route.intersection(lan) != nil {
                let a = Advertised(route: route, lan: lan)
                if !report.advertising.contains(a) { report.advertising.append(a) }
            }
        }
        return report
    }

    // MARK: - Reading this Mac

    /// `status --json` and `debug prefs` through `run`; `exists`/`run` are replaced in tests.
    static func readState(cli: String?, socketArgs: [String], run: (String, [String]) -> CommandOutput?) -> State {
        guard let cli else { return .notInstalled }
        var attempts: [[String]] = [socketArgs]
        if !socketArgs.isEmpty { attempts.append([]) }
        var serviceDown = false
        for extra in attempts {
            guard let out = run(cli, extra + ["status", "--json"]) else { continue }
            if let backend = OverlayExposure.parseBackendState(Data(out.stdout.utf8)) {
                guard backend == "Running" else { return .notRunning }
                guard let peers = parsePeers(Data(out.stdout.utf8)),
                      let prefsOut = run(cli, extra + ["debug", "prefs"]), prefsOut.status == 0,
                      let prefs = parsePrefs(Data(prefsOut.stdout.utf8)) else { return .unreadable }
                return .running(prefs, peers)
            }
            if OverlayExposure.saysServiceIsNotRunning(out.stderr + "\n" + out.stdout) { serviceDown = true }
        }
        return serviceDown ? .notRunning : .unreadable
    }

    static func routeGet(_ address: String, run: (String, [String]) -> CommandOutput?) -> RouteInfo? {
        let v6 = address.contains(":")
        let args = ["-n", "get"] + (v6 ? ["-inet6"] : []) + [address]
        guard let out = run("/sbin/route", args), out.status == 0 else { return nil }
        return parseRouteGet(out.stdout)
    }

    /// Reads everything and compares. `nil` report when Tailscale is not there or not readable (`state` says which).
    static func read(exists: (String) -> Bool = { FileManager.default.fileExists(atPath: $0) },
                     run: (String, [String]) -> CommandOutput? = { OverlayExposure.runWithTimeout($0, $1) },
                     subnets: () -> [LocalSubnet] = TailnetRouteOverlap.activeSubnets) -> (state: State, report: Report?) {
        let cli = OverlayExposure.firstCLIPath(exists: exists)
        let state = readState(cli: cli, socketArgs: cli.map { OverlayExposure.socketArgs(cli: $0, exists: exists) } ?? [], run: run)
        guard case .running(let prefs, let peers) = state else { return (state, nil) }
        let local = subnets()
        let report = evaluate(prefs: prefs, peers: peers, subnets: local,
                              defaultGateway: { routeGet("default", run: run)?.gateway },
                              probe: { routeGet($0, run: run) })
        var withLANs = report
        withLANs.currentLANs = local.map { $0.cidr.text }.sorted()
        return (state, withLANs)
    }
}
