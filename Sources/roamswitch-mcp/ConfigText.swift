// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.19 (build 255).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// ヘルパーが書き、拡張が読むテキストの設定の、「ない」「正しい」「使えない」の見分け。
enum ConfigText {
    /// `enabled=0` か `enabled=1` の行があるときだけ返す。ないものは、途中で切れたか壊れている。
    static func withSwitch(_ data: Data) -> String? {
        guard let text = String(data: data, encoding: .utf8) else { return nil }
        return text.split(whereSeparator: \.isNewline).contains { line in
            let kv = line.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            return kv.count == 2 && kv[0] == "enabled" && (kv[1] == "0" || kv[1] == "1")
        } ? text : nil
    }

    /// 本当にない(正規のオフ)か。調べられないときは、あるものとする。
    static func isAbsent(_ path: String) -> Bool {
        var st = stat()
        return lstat(path, &st) != 0 && (errno == ENOENT || errno == ENOTDIR)
    }
}
