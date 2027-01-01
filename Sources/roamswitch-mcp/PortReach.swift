// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.18 (build 254).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// 待ち受けているポートに、外から届くか。メニュー、ポートの詳細、診断の窓、全体の診断、データベースの警告、MCP が、この 1 つの判定を使う。
enum PortReach: Equatable {
    static let tailscaleInboundKey = "RoamSwitch.TailscaleInboundAllowed"
    static let tailscalePortsKey = "RoamSwitch.TailscaleInboundPorts"

    /// このマシンの中だけで待ち受けている。
    case local
    /// RoamSwitch がこの番号を外部から隔離している。
    case isolated
    /// 保護レベルが、外からの受信を止めている。
    case blocked
    /// 止めているものがない。
    case open
    /// 保護レベルは外からの受信を止めているが、macOS のファイアウォールの許可リストにあるプログラムなので届く。
    case allowListed
    /// 標準保護で Tailscale 経由の受信を通しているので、tailnet からだけ届く。
    case tailscaleOnly
    /// 保護レベルは外からの受信を止めているが、許可リストを読めず、届くかを確かめられない。
    case unknown

    /// 届くと分かっているか。`unknown` は、届くとも遮断中とも言わない。
    var isReachable: Bool {
        switch self {
        case .local, .isolated, .blocked, .unknown: return false
        case .open, .allowListed, .tailscaleOnly: return true
        }
    }

    /// 届かないと確かめられたか。`!isReachable` は `unknown` も含むので、「遮断中」と見せるときはこちらを使う。
    var isKeptOut: Bool { !isReachable && self != .unknown }

    /// コピーする文に書く語。
    var blockedWord: String { self == .unknown ? "unknown" : isKeptOut ? "true" : "false" }
    var shieldWord: String { self == .unknown ? "Unknown" : isKeptOut ? "Active" : "Unblocked" }

    struct Rules {
        /// 標準保護の「Tailscale 経由の受信を通す」が効いているとき。LAN からの TCP は、許可リストに関係なく pf が断る。
        struct Tailscale: Equatable {
            /// トンネルのインターフェースが分かっている。分からないあいだは、どこからも届かない。
            var tunnelKnown: Bool
            /// 通すポート。空ならすべて。
            var ports: [Int]
        }

        /// 保護レベルが、全受信ブロックを使っている。
        var blockAll: Bool
        var isolated: Set<Int> = []
        var tailscale: Tailscale? = nil
        /// macOS のファイアウォールの許可リストで、受信を許しているプログラムか(nil は分からない)。全受信ブロックのときだけ尋ねる。
        var allows: (_ executablePath: String?) -> Bool? = { FirewallAllowList.allowsIncoming(executablePath: $0) }

        /// アプリの設定から作る(アプリとは別のプロセスの MCP が使う)。
        static func saved(level: SecurityLevel, defaults: UserDefaults, tunnelKnown: () -> Bool = { VPNPaths.tailscaleInterface() != nil }) -> Rules {
            var rules = Rules(blockAll: level.firewallBlockAll,
                              isolated: Set(defaults.array(forKey: PortSecurityAuditor.isolatedPortsDefaultsKey) as? [Int] ?? []))
            if level == .balanced, defaults.bool(forKey: PortReach.tailscaleInboundKey) {
                rules.tailscale = Tailscale(tunnelKnown: tunnelKnown(), ports: defaults.array(forKey: PortReach.tailscalePortsKey) as? [Int] ?? [])
            }
            return rules
        }
    }

    /// 判定に使うファイアウォールの許可リストを読んでおく。ポートを測るときに、画面の処理の外で呼ぶ。
    static func prepare() { FirewallAllowList.refresh() }

    /// 許可リストを読んでから、いまの規則を作る。MCP はすべての要求を main スレッドで処理するので、判定の前にここで読む
    /// (main スレッドの判定は、読み終わるのを待たない)。
    static func readRules(level: SecurityLevel, defaults: UserDefaults, runner: CommandRunner = SystemCommand.run) -> Rules {
        FirewallAllowList.refresh(runner: runner)
        return .saved(level: level, defaults: defaults)
    }

    static func of(_ port: ListeningPortInfo, _ rules: Rules) -> PortReach {
        guard port.isNetworkReachable else { return .local }
        let tcp = port.proto != "udp"
        if tcp, rules.isolated.contains(port.port) { return .isolated }
        if tcp, let tailscale = rules.tailscale {
            return tailscale.tunnelKnown && (tailscale.ports.isEmpty || tailscale.ports.contains(port.port)) ? .tailscaleOnly : .blocked
        }
        guard rules.blockAll else { return .open }
        return rules.allows(port.executablePath).map { $0 ? .allowListed : .blocked } ?? .unknown
    }

    static let localKey = "🛡️ このMacの中だけで待ち受けています（外部からは接続できません）"
    static let allowListedKey = "⚠️ 外部から接続可能（ファイアウォールの許可リストにあるため、遮断されません）"
    static let unknownKey = "⚠️ 外部から接続できるかを確かめられません（ファイアウォールの許可リストを読めませんでした）"
    static let unknownAdviceKey = "システム設定の「ネットワーク」→「ファイアウォール」→「オプション」で、そのアプリが「外部からの接続を許可」になっていないか確かめてください。"
    static let tailscaleKey = "⚠️ Tailscale の端末から接続可能（同じ LAN からは遮断中）"

    /// いまの状態。どの画面でも同じ文を使う。
    var statusText: String {
        switch self {
        case .local: return loc(Self.localKey)
        case .isolated: return loc("🔒 外部LANから隔離中 (127.0.0.1専用)")
        case .blocked: return loc("🛡️ ファイアウォールで完全遮断中（安全）")
        case .open: return loc("⚠️ 外部から接続可能（オープン）")
        case .allowListed: return loc(Self.allowListedKey)
        case .tailscaleOnly: return loc(Self.tailscaleKey)
        case .unknown: return loc(Self.unknownKey)
        }
    }

    static let allowListedAdviceKey = "使わせるつもりがなければ、メニュー「ポート・デバイス監視」→「外部公開ポート」でそのポートを開いて「🛡️ セキュリティ脆弱性診断…」→「外部から隔離する」を選ぶか、システム設定の「ネットワーク」→「ファイアウォール」→「オプション」でそのアプリの許可を外すか、待ち受けを 127.0.0.1 だけにしてください。"
    static let udpAdviceKey = "UDP のポートは、「外部から隔離する」では遮断できません。使わせるつもりがなければ、待ち受けを 127.0.0.1 だけにするか、そのプログラムを終了するか、システム設定の「ネットワーク」→「ファイアウォール」→「オプション」でそのアプリの許可を外してください。"
    static let tailscaleAdviceKey = "使わせるつもりがなければ、メニュー「ポート・デバイス監視」→「外部公開ポート」でそのポートを開いて「🛡️ セキュリティ脆弱性診断…」→「外部から隔離する」を選ぶか、Tailscale 経由で通すポートの設定から外すか、待ち受けを 127.0.0.1 だけにしてください。"

    /// 「外部から隔離する」が遮断するのは TCP だけ。UDP の待ち受けに、隔離のボタンと「隔離中」は出さない。
    static func canIsolate(_ port: ListeningPortInfo) -> Bool { port.proto != "udp" }

    /// 保護レベルを上げても届き続けるものに、すること。いまの保護レベルはすすめない。`nil`: これまでの文を使う。
    func advice(for port: ListeningPortInfo) -> String? {
        if self == .unknown { return loc(Self.unknownAdviceKey) }
        guard Self.canIsolate(port) else { return self == .allowListed ? loc(Self.udpAdviceKey) : nil }
        switch self {
        case .allowListed: return loc(Self.allowListedAdviceKey)
        case .tailscaleOnly: return loc(Self.tailscaleAdviceKey)
        default: return nil
        }
    }
}
