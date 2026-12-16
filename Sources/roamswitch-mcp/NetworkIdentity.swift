// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.14 (build 250).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// Stage 1 of the trusted-network identity (docs/plan_trusted_network_identity_2026-11-19.md): the encryption of the link a
/// network was registered on is tied to the trust, so that a network which only repeats the registered gateway MAC on a weaker link
/// is not trusted. The same rule as roamswitch-linux's `network_identity.rs`; both read the same golden cases
/// (RoamSwitchTests/Fixtures/network_identity_link_golden.json) and must agree.
///
/// Without this, the gateway MAC alone decides "trusted": a router that announces a registered MAC on an open network (an evil
/// twin) loosens the protection. A wrongly *untrusted* network costs only some convenience (the standard protection stays on); a wrongly
/// *trusted* one costs a defence, so when there is no certainty the answer is the standard protection.
enum NetworkIdentity {
    enum LinkKind: String, Codable, Equatable {
        case open, wep, wpa1, wpa2, wpa3
        /// WPA with 802.1X (a certificate or account instead of one shared key).
        case enterprise
        case wired
        /// Could not be read, or is not one of the above.
        case unknown

        /// Strength of a shared-key Wi-Fi link: open < WEP < WPA1 < WPA2 < WPA3. `nil` for the others.
        fileprivate var rank: Int? {
            switch self {
            case .open: return 0
            case .wep: return 1
            case .wpa1: return 2
            case .wpa2: return 3
            case .wpa3: return 4
            default: return nil
            }
        }
    }

    enum Reason: String, Equatable {
        /// The registered link was Wi-Fi and the current one is open or weak (WEP, WPA1).
        case weakerLink = "weaker_link"
        /// The registered link was wired and the current one is not.
        case notWired = "not_wired"
        /// The current link could not be read.
        case unreadable
        /// The current link is a step below the registered one (for example WPA3 registered, WPA2 now).
        case downgraded
        /// The registered link was enterprise Wi-Fi and the current one is not.
        case authChanged = "auth_changed"
    }

    enum Verdict: Equatable {
        /// The registered level applies.
        case full
        /// The registered level applies at most as the standard protection (`balanced`).
        case capBalanced(Reason)
        /// Not trusted at all: the network is treated as an unregistered one.
        case reject(Reason)

        var kind: String {
            switch self {
            case .full: return "full"
            case .capBalanced: return "cap_balanced"
            case .reject: return "reject"
            }
        }

        var reason: Reason? {
            switch self {
            case .full: return nil
            case .capBalanced(let r), .reject(let r): return r
            }
        }
    }

    /// The verdict for a network registered on `registered` (`nil`: an entry made before the link was recorded, or one whose link
    /// could not be read then) and now reached on `current`.
    ///
    /// * No registered link: the old behaviour (`.full`). The entry is shown as weakly identified and the person is asked to register
    ///   it again; nothing is lowered unannounced.
    /// * Registered wired: the current link must be wired, else `.reject`. Unreadable: `.capBalanced`.
    /// * Registered shared-key Wi-Fi: a wired or enterprise link is allowed (stronger); an unreadable one is `.capBalanced`; a link at or
    ///   above the registered strength is `.full`; open, WEP or WPA1 under a registered WPA2 or WPA3 is `.reject`; any other step down
    ///   is `.capBalanced`.
    /// * Registered enterprise: enterprise or wired is `.full`; a shared-key link is `.capBalanced(.authChanged)`; unreadable is `.capBalanced`.
    /// * Registered open: nothing can be said about the link, `.full`.
    static func judgeLink(registered: LinkKind?, current: LinkKind) -> Verdict {
        guard let reg = registered else { return .full }
        switch reg {
        case .unknown, .open:
            return .full
        case .wired:
            switch current {
            case .wired: return .full
            case .unknown: return .capBalanced(.unreadable)
            default: return .reject(.notWired)
            }
        case .enterprise:
            switch current {
            case .enterprise, .wired: return .full
            case .unknown: return .capBalanced(.unreadable)
            default: return .capBalanced(.authChanged)
            }
        case .wep, .wpa1, .wpa2, .wpa3:
            let regRank = reg.rank ?? 0
            switch current {
            case .wired, .enterprise: return .full
            case .unknown: return .capBalanced(.unreadable)
            default:
                let curRank = current.rank ?? 0
                if curRank >= regRank { return .full }
                if regRank >= LinkKind.wpa2.rank!, curRank <= LinkKind.wpa1.rank! { return .reject(.weakerLink) }
                if regRank <= LinkKind.wpa1.rank!, curRank == 0 { return .reject(.weakerLink) }
                return .capBalanced(.downgraded)
            }
        }
    }

    /// The level a registered `level` becomes under `verdict`: `.reject` gives `nil` (use the level of an unregistered network),
    /// `.capBalanced` turns `open` into `balanced` and leaves a stricter level as it is.
    static func applyToLevel(_ verdict: Verdict, registered: SecurityLevel) -> SecurityLevel? {
        switch verdict {
        case .full: return registered
        case .reject: return nil
        case .capBalanced: return registered == .open ? .balanced : registered
        }
    }
}
