// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.24 (build 264).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

public struct ARPMonitorStatus: Equatable {
    public var isSpoofingDetected: Bool
    public var message: String
    /// The gateway MAC observed immediately before this check, and the new
    /// one that replaced it — populated only when `isSpoofingDetected` is
    /// true. Kept for display purposes (e.g. an emergency containment modal
    /// explaining exactly what changed).
    public var previousMAC: String?
    public var currentMAC: String?
    /// ゲートウェイのIP/MACを取得できたか。`false` なら何とも比べていないので「正常」は何も保証しない。
    public var gatewayKnown: Bool = true
    /// 信頼できる基準と照合できたか: 現在のゲートウェイMACが、ユーザーが登録した信頼ネットワークのMACと一致した。
    /// `false` なら「疑いなし」は何とも照合していない。このプロセス自身の前回観測は基準にしない
    /// (最初の観測の時点で既に偽造されていれば、2回目以降も「一致」してしまうため)。
    public var hadBaseline: Bool = true

    /// 疑いがないとは言い切れない理由。疑いを検知していれば、それが答えなので nil。
    var unconfirmedReason: String? {
        if isSpoofingDetected { return nil }
        if !gatewayKnown { return "gateway_unknown" }
        return hadBaseline ? nil : "no_baseline"
    }

    /// 画面に出す状態。なりすましが理由の隔離中は、いまルーターがどう見えていても、疑いが残っているものとして出す。
    func shown(isolation: ARPIsolation, localeCode: String = AppLanguage.activeLocaleCode) -> ARPShown {
        func t(_ key: String) -> String { loc(key, localeCode: localeCode) }
        switch isolation {
        case .cut:
            return ARPShown(warns: true, text: "⚠️ " + t(ARPShown.cutKey), advice: t(ARPShown.releaseKey), unconfirmedReason: nil)
        case .suspected:
            return ARPShown(warns: true, text: t("⚠️ スプーフィング疑い検知"), advice: t(ARPShown.leaveKey), unconfirmedReason: nil)
        case .none:
            if isSpoofingDetected {
                return ARPShown(warns: true, text: t("⚠️ ARPスプーフィング疑い: ゲートウェイMACアドレスが急変しました"), advice: t(ARPShown.leaveKey), unconfirmedReason: nil)
            }
            let text: String, advice: String?
            switch unconfirmedReason {
            case "gateway_unknown": (text, advice) = (t(ARPShown.unreadKey), t(ARPShown.unreadAdviceKey))
            case "no_baseline": (text, advice) = (t(ARPShown.notComparedKey), t(ARPShown.notComparedAdviceKey))
            default: (text, advice) = (t("正常（スプーフィング未検知）"), nil)
            }
            return ARPShown(warns: false, text: text, advice: advice, unconfirmedReason: unconfirmedReason)
        }
    }
}

/// ルーターのなりすましが理由の隔離が、いまあるか。
enum ARPIsolation: Equatable {
    case none
    /// 通信を止めている。
    case cut
    /// 隔離を始めたが、止められていないか、止められたかを確かめられていない。
    case suspected
}

/// メニュー、詳細の窓、総合診断に出す、なりすましの監視の状態。
struct ARPShown: Equatable {
    static let cutKey = "なりすましの疑いで通信を遮断しています"
    static let releaseKey = "ルーターの交換や再起動など、心当たりがあるときは、ルーターが自分のものか確かめてから、メニューの「Air-Gap隔離を解除する」を押してください。心当たりがないときは、別のネットワークに移ってから解除してください。"
    static let leaveKey = "直ちにネットワークから切断し、信頼できる接続に変更してください。"
    static let unreadKey = "ルーターを確かめられません"
    static let unreadAdviceKey = "ゲートウェイ(ルーター)を特定できず、確認できませんでした。ネットワークにつながっているか確かめて、もう一度診断してください。"
    static let notComparedKey = "変化は見つかっていません(登録したルーターとの照合はしていません)"
    static let notComparedAdviceKey = "比べる基準になる信頼済みのネットワークが登録されていないため、確認できませんでした。自宅など信頼できるネットワークを登録すると、次から確認できます。"

    let warns: Bool
    let text: String
    /// 次にすること。正常なときはない。
    let advice: String?
    let unconfirmedReason: String?

    /// 盾の印は、ルーターを見張れているときだけ付ける。
    var menuTitle: String { warns ? text : (unconfirmedReason == "gateway_unknown" ? "ℹ️ " : "🛡️ ") + text }
}

final class ARPSpoofMonitor {
    static let shared = ARPSpoofMonitor()

    /// Guards the baseline: the gateway ARP lock reads it from a background queue.
    private let baselineLock = NSLock()
    private var lastObservedGatewayIP: String?
    private var lastObservedGatewayMAC: String?
    /// SSID observed alongside the last accepted (gatewayIP, gatewayMAC)
    /// baseline — the corroborating signal used to tell a genuine roam from
    /// an in-place spoof (see `inspectGateway`).
    private var lastObservedSSID: String?

    /// `currentSSID` is the corroborating signal that separates a genuine
    /// network move from an on-path spoof: many routers share the same
    /// default private gateway IP (192.168.1.1, 192.168.0.1, ...), so
    /// "gateway IP unchanged, MAC changed" alone also fires when walking
    /// into a *different* building whose router happens to reuse that IP.
    /// If the SSID changed too, that's an independent confirmation of a
    /// real move, so the new gateway is accepted as the fresh baseline
    /// instead of being flagged. A `nil` SSID (wired, or the Wi-Fi read
    /// failed) deliberately does *not* count as corroboration — unlike the
    /// Linux daemon's `confirmed_roam`, which trusts a `nil` SSID as "wired,
    /// trust the move": Linux has a second, independent full-ARP-cache diff
    /// layer (`ArpMonitor`) as a backstop, so it can afford to relax this
    /// one check for wired links. This is Mac's *only* gateway-spoof check,
    /// so staying conservative when the SSID can't corroborate anything
    /// avoids silently losing wired detection. If the SSID is unchanged (or
    /// unreadable on both sides), the far more likely explanation is that
    /// someone on the *same* network is now answering ARP requests for the
    /// gateway's IP with a different MAC — i.e. spoofing.
    func inspectGateway(currentIP: String?, currentMAC: String?, currentSSID: String?, matchesTrustedBaseline: Bool = false) -> ARPMonitorStatus {
        guard let ip = currentIP, let mac = currentMAC else {
            return ARPMonitorStatus(isSpoofingDetected: false, message: loc(ARPShown.unreadKey), previousMAC: nil, currentMAC: nil, gatewayKnown: false, hadBaseline: false)
        }

        // 「照合済み」と言えるのは、永続する信頼できる基準(登録済みの信頼ネットワークのゲートウェイMAC)と一致したときだけ。
        // 検知ロジック自体(プロセス内の前回観測との比較)は従来どおりだが、それは基準の信頼性を保証しない。
        let hadBaseline = matchesTrustedBaseline

        if let lastIP = lastObservedGatewayIP, let lastMAC = lastObservedGatewayMAC {
            if lastIP == ip && lastMAC.caseInsensitiveCompare(mac) != .orderedSame {
                let corroboratedRoam = currentSSID != nil && currentSSID != lastObservedSSID
                if !corroboratedRoam {
                    return ARPMonitorStatus(
                        isSpoofingDetected: true,
                        message: loc("⚠️ ARPスプーフィング疑い: ゲートウェイMACアドレスが急変しました"),
                        previousMAC: lastMAC,
                        currentMAC: mac
                    )
                }
                // SSID changed alongside the MAC — a genuine move to a
                // different network, not spoofing. Fall through to accept
                // the new gateway as the baseline.
            }
        }

        baselineLock.lock()
        lastObservedGatewayIP = ip
        lastObservedGatewayMAC = mac
        lastObservedSSID = currentSSID
        baselineLock.unlock()
        return ARPMonitorStatus(isSpoofingDetected: false, message: loc(hadBaseline ? "正常（スプーフィング未検知）" : ARPShown.notComparedKey), previousMAC: nil, currentMAC: nil, gatewayKnown: true, hadBaseline: hadBaseline)
    }

    /// Keeps the trusted gateway as the baseline (instead of adopting whatever is there now), for a release
    /// or a recovery that could not verify the cause is gone. A gateway that differs keeps being reported.
    func keepBaseline(trustedMAC: String, gatewayIP: String?, ssid: String?) {
        baselineLock.lock()
        lastObservedGatewayMAC = trustedMAC
        lastObservedGatewayIP = gatewayIP
        lastObservedSSID = ssid
        baselineLock.unlock()
    }

    /// いまの基準。まだ何も見ていなければ nil。
    var baseline: (ip: String, mac: String, ssid: String?)? {
        baselineLock.lock()
        defer { baselineLock.unlock() }
        guard let ip = lastObservedGatewayIP, let mac = lastObservedGatewayMAC else { return nil }
        return (ip, mac, lastObservedSSID)
    }

    /// True when the baseline for this gateway address is a different hardware address than `mac`: what is
    /// answering for the gateway now is not what was accepted before. Anything that would copy the current
    /// ARP entry into something durable (the gateway ARP lock) must not do so while this is true.
    func differsFromBaseline(gatewayIP ip: String, mac: String) -> Bool {
        baselineLock.lock()
        defer { baselineLock.unlock() }
        guard lastObservedGatewayIP == ip, let baseline = lastObservedGatewayMAC else { return false }
        return baseline.caseInsensitiveCompare(mac) != .orderedSame
    }

    func reset() {
        baselineLock.lock()
        lastObservedGatewayIP = nil
        lastObservedGatewayMAC = nil
        lastObservedSSID = nil
        baselineLock.unlock()
    }
}
