// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.23 (build 263).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// 設定への書き込みを減らす。設定は 1 つの値を変えるたびに全体が書き直されるので、同じ値は書かない。
extension UserDefaults {
    /// 今の値と違うときだけ書く。書いたら true。
    @discardableResult
    func setIfChanged(_ value: Any, forKey key: String) -> Bool {
        if let kept = object(forKey: key) as? NSObject, kept.isEqual(value) { return false }
        set(value, forKey: key)
        return true
    }

    /// 時刻(`at`)の付いた記録を書く。中身が同じなら、時刻だけの書き直しは `freshSecs` の 4 分の 1 ごとにする。
    /// 読む側は `freshSecs` より古い記録を使わないので、それより前に必ず書き直す。
    @discardableResult
    func setStamped(_ record: [String: Any], forKey key: String, now: Double, freshSecs: Double) -> Bool {
        guard stampIsDue(record, forKey: key, now: now, freshSecs: freshSecs) else { return false }
        set(record.merging(["at": now]) { _, new in new }, forKey: key)
        return true
    }

    func stampIsDue(_ record: [String: Any], forKey key: String, now: Double, freshSecs: Double) -> Bool {
        guard var kept = dictionary(forKey: key), let at = kept.removeValue(forKey: "at") as? Double else { return true }
        return now < at || now - at >= freshSecs / 4 || !(kept as NSDictionary).isEqual(to: record)
    }
}

enum CappedList {
    /// 先頭が最も新しい一覧を、大きさの上限に収まる件数だけ符号化する。最も新しい 1 件は必ず残す。
    static func encode<T: Encodable>(_ newestFirst: [T], maxBytes: Int) -> Data? {
        var list = newestFirst
        while true {
            guard let data = try? JSONEncoder().encode(list) else { return nil }
            if data.count <= maxBytes || list.count <= 1 { return data }
            list.removeLast(max(1, list.count / 4))
        }
    }

    /// 前の並び(古い順)を保って新しい値を後ろに足し、上限を超えた分を古いものから捨てる。
    static func append(_ now: Set<String>, to before: [String], max: Int) -> [String] {
        let kept = before.filter(now.contains)
        return Array((kept + now.subtracting(kept).sorted()).suffix(max))
    }
}
