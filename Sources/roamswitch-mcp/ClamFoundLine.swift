// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.22 (build 262).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// clamscan の検出の行「<パス>: <署名名> FOUND」。出力を読む所は、どこもこれを使う。
enum ClamFoundLine {
    private static let end = " FOUND"

    /// 読めないバイトは置き換えて読む。結果全体は捨てない。
    static func text(_ data: Data) -> String { String(decoding: data, as: UTF8.self) }

    static func lines(_ output: String) -> [String] {
        output.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
    }

    static func isDetection(_ line: String) -> Bool { line.hasSuffix(end) }

    /// 署名名は「: 」を含まないので、最後の「: 」で分ける。
    static func split(_ line: String) -> (path: String, signature: String)? {
        guard isDetection(line) else { return nil }
        let body = line.dropLast(end.count)
        guard let separator = body.range(of: ": ", options: .backwards) else { return nil }
        let signature = String(body[separator.upperBound...])
        return signature.isEmpty ? nil : (String(body[..<separator.lowerBound]), signature)
    }

    static func signature(_ line: String) -> String? { split(line)?.signature }

    /// 上限を超えて、全部は調べなかったことを知らせる行。脅威ではない。
    static func isLimit(_ line: String) -> Bool { signature(line)?.hasPrefix("Heuristics.Limits.Exceeded") ?? false }

    static func isOnDisk(_ path: String) -> Bool {
        var folder: ObjCBool = false
        return path.hasPrefix("/") && FileManager.default.fileExists(atPath: path, isDirectory: &folder) && !folder.boolValue
    }

    /// 検出の行が、どのファイルのものか。
    enum Owner: Equatable {
        case sure(String)
        /// 行だけでは決められない。候補の行を、1 つずつ調べて決める。
        case undecided([String])
    }

    private static let longestPath = 1100

    /// ファイルとフォルダーの名前には改行を入れられるので、1 つの検出が何行にも分かれて届くことがある。前の行とつないだ形も候補にする。
    static func owner(at index: Int, in lines: [String], exists: (String) -> Bool = isOnDisk) -> Owner {
        let line = lines[index]
        guard index > 0, let own = split(line) else { return .sure(line) }
        var joined: [String] = [], start = index - 1, length = line.utf8.count + lines[start].utf8.count
        // 直前に、どの検出のものでもない行が続いていて、その中にパスの始まりがあるか。
        var loose = true, partial = false
        while start >= 0, length <= longestPath + line.utf8.count {
            if isDetection(lines[start]) || lines[start].contains(": ") { loose = false }
            if loose, lines[start].hasPrefix("/") { partial = true }
            if lines[start].hasPrefix("/") {
                let whole = lines[start...index].joined(separator: "\n")
                if let path = split(whole)?.path, exists(path) { joined.append(whole) }
            }
            start -= 1
            if start >= 0 { length += lines[start].utf8.count + 1 }
        }
        if joined.isEmpty && !partial { return .sure(line) }
        let ownExists = exists(own.path)
        if joined.count == 1 && !ownExists { return .sure(joined[0]) }
        return .undecided(joined + (ownExists ? [line] : []))
    }

    /// 検出の行を、調べた対象(ファイルかフォルダー)ごとに分ける。どの対象のものか分からない行は `unknown` に入れる。対象が
    /// 1 つなら、その対象のもの。
    static func byTarget(_ lines: [String], targets: [String]) -> (found: [String: [String]], unknown: [String]) {
        var out: [String: [String]] = [:], unknown: [String] = []
        for line in lines {
            let path = split(line)?.path ?? ""
            var owners = targets.filter { path == $0 || path.hasPrefix($0.hasSuffix("/") ? $0 : $0 + "/") }
            if owners.isEmpty { owners = targets.filter { !path.isEmpty && ($0 as NSString).lastPathComponent == (path as NSString).lastPathComponent } }
            if owners.isEmpty, targets.count == 1 { owners = targets }
            if owners.isEmpty { unknown.append(line) }
            for target in owners { out[target, default: []].append(line) }
        }
        return (out, unknown)
    }

    /// 検出はあったのに、検出の行を読めなかったとき、検出の一覧に入れる文。「脅威なし」とも「調べられなかった」とも扱わせない。
    static let unreadKey = "検出はありましたが、どのファイルかを読み取れませんでした。メニュー「マルウェア対策 (XProtect & ClamAV)」から、もう一度スキャンしてください。"
}
