// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.24 (build 264).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// だれでも読めるログに出す文字列。利用者の名前が入る、ホームの場所を省く。
enum PublicLogText {
    static func trimmed(_ text: String, home: String = NSHomeDirectory()) -> String {
        var out = text
        if home.count > 1 {
            let encoded = home.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? home
            // 名前の途中までが同じ、ほかの利用者のホームは、下の決まりで省く。
            for path in Set([home, encoded]) {
                out = out.replacingOccurrences(of: NSRegularExpression.escapedPattern(for: path) + #"(?![^/\s"'”’),:;\]>|])"#, with: "~", options: .regularExpression)
            }
        }
        return out.replacingOccurrences(of: #"/Users/[^/\s"'”’)]+"#, with: "~", options: .regularExpression)
    }

    /// 値の入った行をログに書く。値の入る行は、すべてここを通す。
    static func log(_ message: String) { NSLog("%@", trimmed(message)) }
}
