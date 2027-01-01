// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.19 (build 255).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// Whether the network the Mac is on reaches the secure-DNS provider (`SecureDNSCoordinator`). The coordinator decides in the
/// app; `get_guard_status` (the MCP server is another process) and the protection status window read this record, so that a
/// guard that is switched on and has fallen back to the network's own DNS is not shown as working.
///
/// The app writes it when the coordinator's state changes and again every minute (`GuardReaderHealthMonitor.check`); a record
/// older than [`freshSecs`] is not believed (the app is probably not running), like `LinkGuardEnforcement`.
struct SecureDNSReach: Equatable {
    /// オンのときの、いまの状態。
    enum State: String, CaseIterable {
        /// セキュア DNS を使っている。
        case applied
        /// WireGuard の VPN の DNS を使っていて、セキュア DNS を使っていない。
        case vpnDNS
        /// このネットワークから提供元に届かず、元の DNS を使っている。
        case unreachable
        /// キルスイッチがかかったまま、トンネルがない。
        case killSwitch
        /// 「外出先のみ」の設定で、信頼済みネットワークにいる。
        case trustedNetwork
        /// 設定を頼んだが、できなかった。
        case setFailed

        /// `liveStateReason` に出す理由。
        var reasonCode: String? {
            switch self {
            case .applied: return nil
            case .vpnDNS: return SecureDNSReach.vpnReasonCode
            case .unreachable: return SecureDNSReach.reasonCode
            case .killSwitch: return "secure_dns_kill_switch"
            case .trustedNetwork: return "secure_dns_trusted_network"
            case .setFailed: return "secure_dns_not_set"
            }
        }

        /// 使っていないのが、設定どおりか、通信が止まっているため。働いていない保護とは数えない。
        var isStandby: Bool { self == .killSwitch || self == .trustedNetwork }

        init?(reasonCode: String?) {
            guard let reasonCode, let found = Self.allCases.first(where: { $0.reasonCode == reasonCode }) else { return nil }
            self = found
        }
    }

    /// `SecureDNSProvider.rawValue`.
    var provider: String
    var state: State

    static let defaultsKey = "RoamSwitch.SecureDNSReachV1"
    static let freshSecs: Double = 180
    /// The reason code of `liveStateReason`.
    static let reasonCode = "secure_dns_unreachable"
    static let vpnReasonCode = "secure_dns_vpn"

    static func write(_ value: SecureDNSReach, now: Double, defaults: UserDefaults = .standard) {
        defaults.set(["provider": value.provider, "state": value.state.rawValue, "at": now] as [String: Any], forKey: defaultsKey)
    }

    static func clear(defaults: UserDefaults = .standard) {
        defaults.removeObject(forKey: defaultsKey)
    }

    /// As the app last wrote it; nil when there is none or it is stale.
    static func read(defaults: UserDefaults, now: Double) -> SecureDNSReach? {
        guard let record = defaults.dictionary(forKey: defaultsKey), let provider = record["provider"] as? String,
              let at = record["at"] as? Double, now - at <= freshSecs, at - now <= freshSecs else { return nil }
        if let state = (record["state"] as? String).flatMap(State.init(rawValue:)) { return SecureDNSReach(provider: provider, state: state) }
        // 前の版が書いた記録。
        return record["unreachable"] as? Bool == true ? SecureDNSReach(provider: provider, state: .unreachable) : nil
    }

    /// `Quad9 (9.9.9.9 / 149.112.112.112)`: what `get_guard_status` gives in `liveStateDetail` and the window shows.
    static func detail(provider: String) -> String {
        // Mirrors `SecureDNSProvider` (DNSThreatGuard.swift, AppKit-only: not compiled into the MCP server).
        switch provider {
        case "cloudflareSecurity": return "Cloudflare (1.1.1.2 / 1.0.0.2)"
        case "adguard": return "AdGuard (94.140.14.14 / 94.140.15.15)"
        case "cleanBrowsing": return "CleanBrowsing (185.228.168.9 / 185.228.169.9)"
        default: return "Quad9 (9.9.9.9 / 149.112.112.112)"
        }
    }
}

/// WireGuard の VPN の DNS を使っているあいだの文。
enum SecureDNSOnVPNText {
    static let labelKey = "VPN の DNS を使用中"
    static let menuKey = "ℹ️ VPN の DNS を使用中(悪質サイトの遮断は、VPN の DNS しだい)"
    static let causeKey = "WireGuard の VPN につないでいるあいだは、VPN の設定ファイルの DNS を使います。セキュアDNSは使っていません"
    static let impactKey = "悪質サイトを名前の問い合わせで遮断するかどうかは、VPN の DNS しだいです。"
    static let stepWaitKey = "対応は要りません。VPN を切断すると、DNS脅威保護の設定に合わせて自動で戻します"
    static let stepAskKey = "VPN につないでいるあいだも遮断が必要なら、VPN の DNS が悪質サイトを遮断するかを、VPN の提供元か管理者に確かめる"
    static let adviceKey = "WireGuard の設定ファイルに DNS があれば、つないでいるあいだは VPN の DNS を使います。悪質サイトの遮断は、VPN の DNS しだいです。切断すると、DNS脅威保護の設定に合わせて自動で戻します。"
}

/// メニューの状態の行、総合診断、保護の状態の窓、`get_guard_status` が、同じ状態を同じ言葉で言うための文。
enum SecureDNSDisplay: Equatable {
    case off
    case needsPro
    /// オンだが、いまの状態の記録がない(確かめている途中か、アプリが動いていない)。
    case unknown
    case now(SecureDNSReach.State)

    init(enabled: Bool, pro: Bool, state: SecureDNSReach.State?) {
        if !enabled {
            self = .off
        } else if !pro {
            self = .needsPro
        } else if let state {
            self = .now(state)
        } else {
            self = .unknown
        }
    }

    /// 総合診断の状態。`provider` は提供元の短い名前。
    func auditStatus(provider: String) -> String {
        switch self {
        case .off: return loc("停止中 (手動無効化)")
        case .needsPro: return loc("Proのみ")
        case .unknown: return loc(SecureDNSStateText.unknownAuditKey)
        case .now(.applied): return String(format: loc("保護中 (%@)"), provider)
        case .now(let state): return SecureDNSStateText.label(state)
        }
    }

    /// 総合診断の、すすめること。
    var auditAdvice: String {
        switch self {
        case .off: return loc("公衆Wi-Fi接続時はメニューバーよりDNS脅威保護を有効にしてください。")
        case .needsPro: return loc(SecureDNSStateText.needsProAdviceKey)
        case .unknown: return loc(SecureDNSStateText.unknownAdviceKey)
        case .now(.applied): return loc("DNS脅威保護は正常に構成されています。")
        case .now(.vpnDNS): return loc(SecureDNSOnVPNText.adviceKey)
        case .now(.unreachable): return loc(SecureDNSStateText.unreachableAdviceKey)
        case .now(.killSwitch): return loc(SecureDNSStateText.killSwitchAdviceKey)
        case .now(.trustedNetwork): return loc(SecureDNSStateText.trustedAdviceKey)
        case .now(.setFailed): return loc(SecureDNSStateText.setFailedAdviceKey)
        }
    }

    /// メニューの状態の行。
    func menuLine(provider: String, server: String) -> String {
        switch self {
        case .off: return loc(SecureDNSStateText.offMenuKey)
        case .needsPro: return loc(SecureDNSStateText.needsProMenuKey)
        case .unknown: return loc(SecureDNSStateText.unknownMenuKey)
        case .now(.applied): return String(format: loc("🟢 セキュアDNS適用中 (%@: %@)"), provider, server)
        case .now(.vpnDNS): return loc(SecureDNSOnVPNText.menuKey)
        case .now(.trustedNetwork): return loc("🏠 信頼ネットワーク（ルーター標準DNS）")
        case .now(.killSwitch): return "ℹ️ " + SecureDNSStateText.label(.killSwitch)
        case .now(let state): return "⚠️ " + SecureDNSStateText.label(state)
        }
    }
}

enum SecureDNSStateText {
    static let unreachableKey = "このネットワークでは届かず、元のDNSを使用中"
    static let unreachableAdviceKey = "対応は要りません。間隔をあけて自動で再確認し、届くようになったら、セキュアDNSを設定し直します(別のネットワークへ移ったときは、すぐ確認します)"
    static let killSwitchKey = "キルスイッチが通信を止めているため、名前を引けません"
    static let killSwitchImpactKey = "VPN がつながるまで、外への通信は止まっています。"
    static let killSwitchAdviceKey = "VPN をつなぎ直すか、キルスイッチを解除してください。通信が戻ると、DNS脅威保護の設定に合わせて自動で戻します。"
    static let trustedKey = "信頼済みネットワークのため、セキュアDNSを使っていません"
    static let trustedImpactKey = "このネットワークでは、悪質サイトを名前の問い合わせで遮断しません。ほかのネットワークでは、自動で遮断します。"
    static let trustedAdviceKey = "いまの適用ポリシーは「外出先・未信頼Wi-Fiのみ適用（推奨）」です。信頼済みネットワークでも遮断したいときは、「すべてのネットワークで常時適用 (保護環境含む)」に変えてください。"
    static let setFailedKey = "セキュアDNSを設定できていません"
    static let setFailedImpactKey = "悪質サイトを、名前の問い合わせで遮断していません。"
    static let setFailedAdviceKey = "対応は要りません。間隔をあけて、自動で設定し直します。直らないときは、RoamSwitch を終了して、開き直してください。"
    static let offMenuKey = "DNS脅威保護はオフです"
    static let needsProMenuKey = "DNS脅威保護を使うには、Pro が必要です"
    static let needsProAdviceKey = "DNS脅威保護を使うには、Pro が必要です。"
    static let unknownMenuKey = "セキュアDNSの状態を確かめています"
    static let unknownAuditKey = "オン(いまの状態は、まだ確かめていません)"
    static let unknownAdviceKey = "RoamSwitch が動いていれば、数分以内に分かります。変わらないときは、RoamSwitch を終了して、開き直してください。"
    static let standbyLabelKey = "いまは使っていません"

    static func labelKey(_ state: SecureDNSReach.State) -> String {
        switch state {
        case .applied: return "効いている"
        case .vpnDNS: return SecureDNSOnVPNText.labelKey
        case .unreachable: return unreachableKey
        case .killSwitch: return killSwitchKey
        case .trustedNetwork: return trustedKey
        case .setFailed: return setFailedKey
        }
    }

    static func label(_ state: SecureDNSReach.State) -> String { loc(labelKey(state)) }

    /// 保護の状態の窓の、原因と意味とすること。
    static func guide(_ state: SecureDNSReach.State) -> (cause: String, impact: String, steps: [String])? {
        switch state {
        case .killSwitch: return (label(state), loc(killSwitchImpactKey), [loc(killSwitchAdviceKey)])
        case .trustedNetwork: return (label(state), loc(trustedImpactKey), [loc(trustedAdviceKey)])
        case .setFailed: return (label(state), loc(setFailedImpactKey), [loc(setFailedAdviceKey)])
        case .applied, .vpnDNS, .unreachable: return nil
        }
    }
}
