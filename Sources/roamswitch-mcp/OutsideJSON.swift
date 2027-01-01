// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.18 (build 254).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// 外から届く JSON(ファイル、応答、ほかのプログラムが書ける設定値)を読む共通の入口。
/// 1 回の走査で文字コードと入れ子の段数を確かめてから、解析に渡す。
enum OutsideJSON {
    /// `JSONSerialization` で読むときの段数の上限。
    static let maxDepth = 128
    /// 読んだあとに中身をたどる・書き直すもの、自分自身を含む型を `JSONDecoder` で読むものの上限。1 段ごとに使うスタックが大きい。
    static let maxRecursiveDepth = 64

    /// 段数が上限を超えた。
    struct TooDeep: Error, Equatable {}
    /// 文字コードを確かめられない。
    struct Unreadable: Error, Equatable {}

    static func object(with data: Data, options: JSONSerialization.ReadingOptions = [], maxDepth: Int = OutsideJSON.maxDepth) throws -> Any {
        let text = try checked(data, json5: options.contains(.json5Allowed), maxDepth: maxDepth)
        return try JSONSerialization.jsonObject(with: text, options: options)
    }

    /// 確かめた UTF-8 のバイト列を返す。解析には、渡されたものではなく、この戻り値を使う。
    static func checked(_ data: Data, json5: Bool = false, maxDepth: Int = OutsideJSON.maxDepth) throws -> Data {
        let text = try utf8(data)
        guard nestingWithinLimit(text, json5: json5, maxDepth: maxDepth) else { throw TooDeep() }
        return text
    }

    /// 段数が上限を超えているときだけ true。「調べられなかった」に数えるかの判断に使う。
    static func exceedsLimit(_ data: Data, json5: Bool = false, maxDepth: Int = OutsideJSON.maxDepth) -> Bool {
        do { _ = try checked(data, json5: json5, maxDepth: maxDepth) } catch is TooDeep { return true } catch {}
        return false
    }

    /// UTF-16 と UTF-32 は、BOM か先頭の NUL で見分けて UTF-8 に直す。直したあとの先頭にも NUL があるものは読まない。
    private static func utf8(_ data: Data) throws -> Data {
        let head = [UInt8](data.prefix(4))
        var encoding: String.Encoding?
        var skip = 0
        if head.starts(with: [0x00, 0x00, 0xFE, 0xFF]) { encoding = .utf32BigEndian; skip = 4 }
        else if head.starts(with: [0xFF, 0xFE, 0x00, 0x00]) { encoding = .utf32LittleEndian; skip = 4 }
        else if head.starts(with: [0xFE, 0xFF]) { encoding = .utf16BigEndian; skip = 2 }
        else if head.starts(with: [0xFF, 0xFE]) { encoding = .utf16LittleEndian; skip = 2 }
        else if head.starts(with: [0xEF, 0xBB, 0xBF]) { skip = 3 }
        else if head.count >= 4, head[0] == 0, head[1] == 0, head[2] == 0 { encoding = .utf32BigEndian }
        else if head.count >= 4, head[1] == 0, head[2] == 0, head[3] == 0 { encoding = .utf32LittleEndian }
        else if head.count >= 2, head[0] == 0 { encoding = .utf16BigEndian }
        else if head.count >= 2, head[1] == 0 { encoding = .utf16LittleEndian }

        var out = skip == 0 ? data : Data(data.dropFirst(skip))
        if let encoding {
            guard let text = String(data: out, encoding: encoding) else { throw Unreadable() }
            out = Data(text.utf8)
        }
        let start = out.prefix(4)
        guard !start.contains(0), !start.starts(with: [0xEF, 0xBB, 0xBF]) else { throw Unreadable() }
        return out
    }

    /// 文字列(`json5` では単一引用符のものと、引用符なしのキー)とコメントの中の括弧は数えない。行コメントは改行(LF か CR)で終わる。
    /// 数えられない形は、上限を超えたものと同じ扱いにする。
    private static func nestingWithinLimit(_ data: Data, json5: Bool, maxDepth: Int) -> Bool {
        enum State { case code, string(UInt8), lineComment, blockComment }
        var state = State.code
        var containers: [Bool] = [] // オブジェクトなら true
        var expectsKey = false, inName = false
        var escaped = false
        var previous: UInt8 = 0
        let bytes = [UInt8](data)
        for (i, b) in bytes.enumerated() {
            switch state {
            case .string(let quote):
                if escaped { escaped = false }
                else if b == 0x5C { escaped = true }
                else if b == quote { state = .code }
            case .lineComment:
                if b == 0x0A || b == 0x0D { state = .code }
            case .blockComment:
                if previous == 0x2A && b == 0x2F { state = .code; previous = 0; continue }
                previous = b
            case .code:
                if escaped { escaped = false; previous = 0; continue } // 名前の中の逆斜線の次の 1 文字
                switch b {
                case 0x2F where json5 && previous == 0x2F: state = .lineComment
                case 0x2A where json5 && previous == 0x2F: state = .blockComment; previous = 0; continue
                case _ where inName:
                    if b == 0x3A { inName = false }
                    escaped = b == 0x5C
                case 0x22: state = .string(b); expectsKey = false
                case 0x27 where json5: state = .string(b); expectsKey = false
                case 0x7B, 0x5B:
                    containers.append(b == 0x7B)
                    expectsKey = b == 0x7B
                    if containers.count > maxDepth { return false }
                case 0x7D, 0x5D: _ = containers.popLast(); expectsKey = false
                case 0x2C: expectsKey = containers.last == true
                case 0x09...0x0D, 0x20, 0x2A, 0x2F: break
                default:
                    guard json5, expectsKey else { break }
                    expectsKey = false
                    if b >= 0x80 {
                        // 文字でなければ、空白として読まれる場合があり、どこまでが名前か決められない。
                        let head = String(decoding: bytes[i..<min(i + 4, bytes.count)], as: UTF8.self)
                        guard head.unicodeScalars.first?.properties.isAlphabetic == true else { return false }
                        inName = true
                    } else {
                        inName = b == 0x5F || b == 0x24 || b == 0x5C || (0x41...0x5A).contains(b) || (0x61...0x7A).contains(b)
                        escaped = b == 0x5C
                    }
                }
                previous = b
                continue
            }
            if case .code = state { previous = 0 }
        }
        return true
    }
}
