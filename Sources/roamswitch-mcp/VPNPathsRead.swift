// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.24 (build 264).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// 緊急復旧のあと、外への通信が VPN を通っているかを、IPv4 と IPv6 に分けて表す。
///
/// 復旧の最後に、ネットワークのサービスを入れ直す。そのあとで片方だけが VPN から外れることがあり、IPv4 だけを見て
/// 「通信は VPN を通っています」と書くと、実際と違う。Linux 版の `vpn_paths` に当たる。
struct VPNPaths: Equatable {
    enum Path: Equatable, CaseIterable {
        case vpn, outside
        /// 経路がない。そのネットワークでは使えないので、VPN から外れたとは数えない。
        case none
        /// 調べられなかった。
        case unknown
    }

    var v4: Path
    var v6: Path

    /// 使えるものがすべて VPN を通っている。
    var allInVPN: Bool { [v4, v6].contains(.vpn) && [v4, v6].allSatisfy { $0 == .vpn || $0 == .none } }
    var anyOutside: Bool { [v4, v6].contains(.outside) }

    var outsideNames: String { names(.outside) }

    func names(_ p: Path) -> String {
        [(v4, "IPv4"), (v6, "IPv6")].filter { $0.0 == p }.map(\.1).joined(separator: " / ")
    }

    /// もともと VPN に通さない設定の種類は、外を通っていても外れたとは数えない。
    func expecting(v4 e4: Bool, v6 e6: Bool) -> VPNPaths {
        VPNPaths(v4: !e4 && v4 == .outside ? .none : v4, v6: !e6 && v6 == .outside ? .none : v6)
    }

    // MARK: 読み取り

    /// `route -n get` の結果から決める。`vpn` は、調べる VPN のインターフェース。使っていない utun が IPv6 の既定の経路に
    /// 並ぶことがあるので、ほかの VPN 用のインターフェースは「経路なし」とする。
    static func path(_ r: TimedProcess.Result?, vpn: String) -> Path {
        guard let r, !r.timedOut else { return .unknown }
        guard let name = routeInterface(r.stdoutText) else {
            let text = (r.stdoutText + r.stderrText).lowercased()
            return ["not in table", "unreachable", "no route to host"].contains { text.contains($0) } ? .none : .unknown
        }
        if name == vpn { return .vpn }
        return name.hasPrefix("lo") || isVPNInterface(name) ? .none : .outside
    }

    /// いまの経路。どちらも公開の DNS サーバーの番地で、経路を調べるだけで何も送らない。
    static func read(vpn: String) -> VPNPaths {
        func one(_ args: [String]) -> Path {
            path(TimedProcess.run("/sbin/route", ["-n", "get"] + args, timeout: 10, outputLimit: 64 * 1024), vpn: vpn)
        }
        return VPNPaths(v4: one(["1.1.1.1"]), v6: one(["-inet6", "2606:4700:4700::1111"]))
    }

    /// `route -n get` の答えの、インターフェースの名前。
    static func routeInterface(_ routeGet: String) -> String? {
        for line in routeGet.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("interface:") {
                let name = t.dropFirst("interface:".count).trimmingCharacters(in: .whitespaces)
                return name.isEmpty ? nil : name
            }
        }
        return nil
    }

    static func isVPNInterface(_ name: String) -> Bool {
        ["utun", "ipsec", "ppp", "tun", "tap"].contains { name.hasPrefix($0) }
    }

    /// Tailscale が使っているインターフェース(`utunN`)。100.64.0.0/10 の番地を持つもの。名前は起動のたびに変わる。
    static func tailscaleInterface(ifconfig text: String) -> String? {
        var current: String?
        for rawLine in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let indented = rawLine.hasPrefix("\t") || rawLine.hasPrefix(" ")
            let fields = rawLine.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            if !indented {
                if let head = fields.first, head.hasSuffix(":") {
                    let name = String(head.dropLast())
                    current = name.hasPrefix("utun") ? name : nil
                }
            } else if let cur = current, let i = fields.firstIndex(of: "inet"), i + 1 < fields.count {
                let octets = fields[i + 1].split(separator: ".")
                if octets.count == 4, octets[0] == "100", let b = Int(octets[1]), (64...127).contains(b) { return cur }
            }
        }
        return nil
    }

    static func tailscaleInterface() -> String? {
        // 10 s: `ifconfig` lists the interfaces. One that does not finish is ended with what it started: "no interface found".
        guard let r = TimedProcess.run("/sbin/ifconfig", [], timeout: 10), !r.timedOut else { return nil }
        return tailscaleInterface(ifconfig: r.stdoutText)
    }
}
