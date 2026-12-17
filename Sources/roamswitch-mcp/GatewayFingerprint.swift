// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.16 (build 252).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// Fingerprints the current network by the MAC address of its default
/// gateway. Chosen over Wi-Fi SSID/BSSID (CoreWLAN) because gateway lookup
/// works for both Wi-Fi and Ethernet and needs no Location Services
/// authorization.
enum GatewayFingerprint {
    /// Interface-name prefixes that are tunnels, not the physical LAN. A VPN
    /// (WireGuard, or a Tailscale exit node) makes `route get default` point at
    /// one of these, which would make RoamSwitch think it left the trusted
    /// network. Fingerprinting must stay anchored to the physical gateway.
    private static let tunnelPrefixes = ["utun", "ipsec", "ppp", "tap", "wg", "gpd", "tun"]

    /// Physical link interfaces to probe for a DHCP router, in priority order.
    private static let physicalIfaces = (0..<8).map { "en\($0)" }

    /// The interface the default route leaves through (`route -n get default`, read-only), for the fingerprint's signals.
    static func currentGatewayInterface() -> String? {
        guard let out = runShell("/sbin/route", ["-n", "get", "default"]) else { return nil }
        for line in out.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("interface:") { return t.dropFirst("interface:".count).trimmingCharacters(in: .whitespaces) }
        }
        return nil
    }

    /// The gateway and the interface it is reached through, read together so the address and the interface cannot disagree
    /// when Wi-Fi and Ethernet are both up. The default route's own interface is asked first; the fixed `en0`...`en7` order
    /// is used only when the route points at a tunnel (or cannot be read).
    struct Gateway: Equatable {
        var ip: String
        var interface: String?
    }

    static func currentGateway() -> Gateway? {
        // 1. The interface the default route leaves through. Its DHCP router comes from the lease, which a VPN churning the
        //    routing table never changes; the route's own gateway is the answer when the interface has no DHCP router.
        let routeOut = runShell("/sbin/route", ["-n", "get", "default"])
        var routeGateway: String?
        var routeIface: String?
        if let routeOut {
            for line in routeOut.split(separator: "\n") {
                let t = line.trimmingCharacters(in: .whitespaces)
                if t.hasPrefix("gateway:") { routeGateway = t.dropFirst("gateway:".count).trimmingCharacters(in: .whitespaces) }
                if t.hasPrefix("interface:") { routeIface = t.dropFirst("interface:".count).trimmingCharacters(in: .whitespaces) }
            }
        }
        if let iface = routeIface, isPhysical(iface) {
            if let r = dhcpRouter(of: iface) { return Gateway(ip: r, interface: iface) }
            if let g = routeGateway, g.contains(".") { return Gateway(ip: g, interface: iface) }
        }

        // 2. The route points at a tunnel (or could not be read): the DHCP router on a physical interface, in priority order.
        for iface in physicalIfaces {
            if let r = dhcpRouter(of: iface) { return Gateway(ip: r, interface: iface) }
        }

        // 3. The physical `default` route from `netstat -rn`: skip tunnel interfaces and the blackhole (`!`) bridge routes.
        if let ns = runShell("/usr/sbin/netstat", ["-rn", "-f", "inet"]) {
            for line in ns.split(separator: "\n") {
                let f = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
                guard f.count >= 4, f[0] == "default" else { continue }
                let iface = f.first(where: { $0.rangeOfCharacter(from: .letters) != nil && $0 != "default" && !$0.hasPrefix("link#") && $0 != "UGScg" }) ?? (f.last ?? "")
                if tunnelPrefixes.contains(where: iface.hasPrefix) || iface.hasPrefix("bridge") { continue }
                let gw = f[1]
                if gw.contains(".") { return Gateway(ip: gw, interface: iface.isEmpty ? nil : iface) }
            }
        }
        // 4. `route get default` itself, unless it is a tunnel.
        if let iface = routeIface, tunnelPrefixes.contains(where: iface.hasPrefix) { return nil }
        if let g = routeGateway, !g.isEmpty { return Gateway(ip: g, interface: routeIface) }
        return nil
    }

    static func currentGatewayIPAddress() -> String? { currentGateway()?.ip }

    private static func isPhysical(_ iface: String) -> Bool {
        !iface.isEmpty && !tunnelPrefixes.contains(where: iface.hasPrefix) && !iface.hasPrefix("bridge")
    }

    /// The DHCP-assigned router of an interface that has an IPv4 address (`ipconfig getoption`).
    private static func dhcpRouter(of iface: String) -> String? {
        guard let addr = runShell("/usr/sbin/ipconfig", ["getifaddr", iface])?
            .trimmingCharacters(in: .whitespacesAndNewlines), !addr.isEmpty else { return nil }
        if let r = runShell("/usr/sbin/ipconfig", ["getoption", iface, "router"])?
            .trimmingCharacters(in: .whitespacesAndNewlines), r.contains(".") {
            return r
        }
        return nil
    }

    static func currentGatewayMACAddress(ignoringPermanent: Bool = false) -> String? {
        guard let gateway = currentGateway() else { return nil }
        return gatewayMACAddress(of: gateway, ignoringPermanent: ignoringPermanent)
    }

    /// The MAC of `gateway` on the interface it was read from. With `ignoringPermanent`, a static entry (ours, from the
    /// gateway ARP lock, or anyone's) is not taken as evidence of who answers now: only an entry the kernel learned counts,
    /// so a pin cannot confirm itself.
    static func gatewayMACAddress(of gateway: Gateway, ignoringPermanent: Bool = false) -> String? {
        let gatewayIP = gateway.ip
        // Look the address up on the interface the gateway was read from: with two interfaces up, the same address can
        // be answered by another one.
        let ifaceArgs = gateway.interface.map { ["-i", $0] } ?? []
        let pingBind = gateway.interface.map { ["-b", $0] } ?? []

        // A VPN (Tailscale exit node) coming up churns the routing table and can
        // briefly empty the ARP entry for the LAN gateway. That's not "left the
        // network" — retry a couple of times before giving up, so AppState
        // doesn't flip to the away/lockdown level over a transient.
        for attempt in 0..<3 {
            if attempt > 0 { Thread.sleep(forTimeInterval: 0.4) }
            _ = runShell("/sbin/ping", pingBind + ["-c", "1", "-t", "1", gatewayIP])
            if let output = runShell("/usr/sbin/arp", ["-n"] + ifaceArgs + [gatewayIP]) {
                if ignoringPermanent {
                    if let mac = learnedMAC(fromArpOutput: output, address: gatewayIP) { return mac }
                } else if let mac = parseMACAddress(fromArpOutput: output) {
                    return mac
                }
            }
        }
        return nil
    }

    /// The MAC of the first line for `address` that is not a permanent (static) entry.
    static func learnedMAC(fromArpOutput output: String, address: String) -> String? {
        for line in output.split(separator: "\n") where line.contains("(\(address))") && !line.contains("permanent") {
            if let mac = parseMACAddress(fromArpOutput: String(line)) { return mac }
        }
        return nil
    }

    static func parseMACAddress(fromArpOutput output: String) -> String? {
        // Example: "192.168.1.1 (192.168.1.1) at a1:b2:c3:d4:e5:f6 on en0 ifscope [ethernet]"
        guard let range = output.range(
            of: #"at ([0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2}"#,
            options: .regularExpression
        ) else {
            return nil
        }
        return String(output[range])
            .replacingOccurrences(of: "at ", with: "")
            .lowercased()
    }

    /// The kernel ARP cache as `arp -an` prints it. Read-only and numeric: it
    /// resolves nothing and sends no packets, so it works under a pf air-gap.
    static func arpCacheDump() -> String? {
        runShell("/usr/sbin/arp", ["-an"])
    }

    /// 10 s: `arp -an` reads the kernel's neighbour table. One that does not finish is ended with what it started
    /// (TimedProcess) and the answer is "not read" (nil), the same as a `arp` that could not be started.
    static let shellTimeout: TimeInterval = 10

    /// Replaced by tests only.
    nonisolated(unsafe) static var shellOverride: ((String, [String]) -> String?)?

    private static func runShell(_ launchPath: String, _ arguments: [String]) -> String? {
        if let o = shellOverride { return o(launchPath, arguments) }
        guard let r = TimedProcess.run(launchPath, arguments, timeout: shellTimeout), !r.timedOut else { return nil }
        return r.stdoutText
    }
}
