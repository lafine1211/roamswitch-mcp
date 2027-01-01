// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.18 (build 254).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// インターフェースの名前から分かる種類。アプリ(`GatewayFingerprint`)とヘルパー(`ARPProbe`)が、同じ条件で選ぶ。
public enum InterfaceKind {
    /// VPN のトンネル。既定経路がここを向いていても、つながっているネットワークが変わったわけではない。
    private static let tunnelPrefixes = ["utun", "ipsec", "ppp", "tap", "wg", "gpd", "tun"]

    public static func isTunnel(_ interface: String) -> Bool { tunnelPrefixes.contains(where: interface.hasPrefix) }

    /// 実際のネットワークにつながるインターフェースか。
    public static func isPhysical(_ interface: String) -> Bool {
        !interface.isEmpty && !isTunnel(interface) && !interface.hasPrefix("bridge")
    }
}
