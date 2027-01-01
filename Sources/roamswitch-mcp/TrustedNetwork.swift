// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.20 (build 256).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

public enum SecurityLevel: String, Codable, CaseIterable, Identifiable {
    case open = "open"          // 信頼 (オープン)
    case balanced = "balanced"  // 標準保護
    case lockdown = "lockdown"  // 最大ロックダウン

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .open: return loc("🟢 信頼 (オープン - 保護解除)")
        case .balanced: return loc("🟡 標準保護 (ファイアウォール&ステルス)")
        case .lockdown: return loc("🔴 最大ロックダウン (共有の遮断・AirDrop停止)")
        }
    }

    public var shortName: String { loc(shortNameKey) }

    /// 訳す前の `shortName`。
    var shortNameKey: String {
        switch self {
        case .open: return "信頼(オープン)"
        case .balanced: return "標準保護"
        case .lockdown: return "ロックダウン"
        }
    }

    /// "ネットワークの保護レベル: 標準保護". The level names ("標準保護", "ロックダウン") sound like the settings presets
    /// ("標準セキュリティ", "最大セキュリティ"), so wherever a level is shown by itself this is used.
    public var labeledName: String {
        String(format: loc("ネットワークの保護レベル: %@"), shortName)
    }

    public var firewallBlockAll: Bool {
        switch self {
        case .open: return false
        case .balanced, .lockdown: return true
        }
    }

    public var sharingServicesEnabled: Bool {
        switch self {
        case .open, .balanced: return true
        case .lockdown: return false
        }
    }

    public var airDropDisabled: Bool {
        switch self {
        case .open, .balanced: return false
        case .lockdown: return true
        }
    }
}

public struct TrustedNetwork: Identifiable, Codable, Equatable {
    public var id: String { macAddress }
    public let macAddress: String
    public var name: String
    public var securityLevel: SecurityLevel
    public var createdAt: Date
    /// The kind of link the network was registered on (`open`, `wep`, `wpa1`, `wpa2`, `wpa3`, `enterprise`, `wired`, `unknown`;
    /// `NetworkIdentity.LinkKind`). The gateway MAC alone is not enough to trust the network: a weaker link than this one is not
    /// trusted. `nil` on an entry made before it was recorded (a version that does not know it wrote the list): that entry is shown as
    /// weakly identified and behaves as before until it is registered again.
    public var linkSecurity: String?

    public init(
        macAddress: String,
        name: String,
        securityLevel: SecurityLevel = .balanced,
        createdAt: Date = Date(),
        linkSecurity: String? = nil
    ) {
        self.macAddress = macAddress
        self.name = name
        self.securityLevel = securityLevel
        self.createdAt = createdAt
        self.linkSecurity = linkSecurity
    }

    enum CodingKeys: String, CodingKey {
        case macAddress
        case name
        case securityLevel
        case createdAt
        case linkSecurity
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        macAddress = try container.decode(String.self, forKey: .macAddress)
        name = try container.decode(String.self, forKey: .name)
        securityLevel = try container.decodeIfPresent(SecurityLevel.self, forKey: .securityLevel) ?? .balanced
        createdAt = try container.decodeIfPresent(Date.self, forKey: .createdAt) ?? Date()
        linkSecurity = try container.decodeIfPresent(String.self, forKey: .linkSecurity)
    }
}

extension SecurityLevel {
    /// 大きいほど厳しい。
    var strictness: Int {
        switch self {
        case .open: return 0
        case .balanced: return 1
        case .lockdown: return 2
        }
    }

    /// 2 つのうち、厳しいほう。
    func stricter(_ other: SecurityLevel) -> SecurityLevel { strictness >= other.strictness ? self : other }
}
