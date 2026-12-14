// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.11 (build 247).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// Audit check `trusted_network_identity`: is the registered network this Mac is on now registered together with the
/// kind of link it answers on (stage 1 of the trusted-network identity, `NetworkIdentity.swift`)? The Linux app has the
/// same check with the same judgement (`trusted_network_identity.rs`).
///
/// A registration made before the link was recorded is trusted by the gateway MAC alone, so another network that answers
/// for the same MAC with a weaker link goes unnoticed. The fix is one step: register the network again while connected
/// to it (the menu has the item). Local and read-only: the registrations and the gateway MAC that is already known;
/// nothing is read from the air and nothing is sent.
enum TrustedNetworkIdentityCheck {
    enum State: Equatable {
        /// Not on a registered network (or the gateway is not known): nothing to judge.
        case notApplicable
        /// On a registered network that has no recorded link.
        case unrecorded
        /// On a registered network whose link was recorded at registration.
        case recorded
    }

    private static func normalized(_ mac: String) -> String {
        mac.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().replacingOccurrences(of: "-", with: ":")
    }

    static func state(networks: [TrustedNetwork], gatewayMAC: String?) -> State {
        guard let gatewayMAC, !normalized(gatewayMAC).isEmpty else { return .notApplicable }
        guard let net = networks.first(where: { normalized($0.macAddress) == normalized(gatewayMAC) }) else { return .notApplicable }
        let recorded = !(net.linkSecurity ?? "").trimmingCharacters(in: .whitespaces).isEmpty
        return recorded ? .recorded : .unrecorded
    }

    static func item(_ state: State) -> SecurityAuditItem {
        var isPassed = true
        var isApplicable = true
        let statusText: String
        var recommendation = loc("対応は不要です。")
        switch state {
        case .notApplicable:
            isApplicable = false
            statusText = loc("対象外 (登録済みネットワークに接続していません)")
            recommendation = loc("対象がないため、点数に入れません。")
        case .recorded:
            statusText = loc("登録時のリンクを記録済み")
        case .unrecorded:
            isPassed = false
            statusText = loc("⚠️ 登録時のリンクが未記録(ゲートウェイの MAC だけで信頼)")
            recommendation = loc("このネットワークに接続したまま、メニューの「登録済みネットワーク」から、このネットワークの「いまのネットワークで登録し直して、リンクを記録」を選んでください。名前と保護レベルは変わりません。")
        }
        return SecurityAuditItem(
            category: loc("ネットワーク防御"),
            title: loc("信頼ネットワークの識別(リンクの記録)"),
            isPassed: isPassed,
            statusText: statusText,
            detail: loc("登録したネットワークは、ゲートウェイの MAC アドレスに加えて、登録したときのリンクの暗号の種類(Open、WPA2 など)で見分けます。リンクの記録がない登録は、MAC だけで信頼されるため、同じ MAC を名乗る弱い暗号の偽のネットワークに気づけません。"),
            recommendation: recommendation,
            settingsURL: nil,
            isApplicable: isApplicable,
            checkId: "trusted_network_identity",
            cisControlID: nil,
            nistCsfCategories: ["PR.IR-01"],
            inconclusiveReason: nil
        )
    }
}
