// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.21 (build 260).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// macOS が、使うときだけ主のルールセットに足すアンカーの呼び出し(`/etc/pf.conf` の先頭の説明にある「system services would
/// dynamically insert anchors」)。インターネット共有と、その仕組みを使う仮想マシンの NAT は、`com.apple.internet-sharing` のように
/// `com.apple/` の下ではない名前を使うので、`com.apple/*` の呼び出し(`PFSystemAnchors`)では届かない。
///
/// `pfctl -f` は主のルールセットを丸ごと置き換え、この呼び出しを消す。アンカーの中の規則は残るが、呼ばれないので働かず、
/// 仮想マシンやインターネット共有の先の機器が外へ出られなくなる。そのため、読み込む直前に今あるアンカーの名前を調べ、
/// 読み込む規則にその呼び出しを足す。
enum PFDynamicAnchors {
    static let maxNames = 16
    private static let kinds = ["scrub-anchor", "nat-anchor", "rdr-anchor"]

    /// アンカーの名前を調べる `pfctl` の引数。呼び出しがもう消えたあとでも、アンカーの一覧(3 つ目)には名前が残る。
    static let queries = [["-s", "nat"], ["-s", "rules"], ["-s", "Anchors"]]

    /// `run`(標準出力、終了コード、標準エラー出力の順に返す)で `pfctl` に尋ねて、名前を集める。使うのは標準出力だけ。`pfctl` は
    /// 成功したときも「No ALTQ support in kernel」などを標準エラー出力に書くので、そちらを読むと名前が 1 つも取れない。
    /// `failed` は、終了コードが 0 でなかった問い合わせ。
    static func current(run: ([String]) -> (String, Int32, String)) -> (names: [String], failed: [String]) {
        var outputs: [String] = []
        var failed: [String] = []
        for args in queries {
            let (stdout, code, diagnostic) = run(args)
            if code == 0 {
                outputs.append(stdout)
            } else {
                failed.append("pfctl \(args.joined(separator: " ")) (\(code)): \(diagnostic.prefix(200))")
            }
        }
        return (names(in: outputs), failed)
    }

    /// `pfctl` の出力から、`com.apple.` で始まる最上位のアンカーの名前を取り出す(`com.apple/…` は含まない)。
    static func names(in outputs: [String]) -> [String] {
        var found = Set<String>()
        for line in outputs.joined(separator: "\n").split(separator: "\n") {
            let words = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard let first = words.first else { continue }
            var name = first
            if first == "anchor" || first.hasSuffix("-anchor") {
                guard words.count > 1 else { continue }
                name = words[1].trimmingCharacters(in: CharacterSet(charactersIn: "\""))
            } else if words.count != 1 {
                continue
            }
            let top = name.split(separator: "/", omittingEmptySubsequences: false).first.map(String.init) ?? ""
            if isSystemName(top) { found.insert(top) }
        }
        return Array(found.sorted().prefix(maxNames))
    }

    static func isSystemName(_ s: String) -> Bool {
        s.hasPrefix("com.apple.") && s.count > "com.apple.".count && s.count <= 64
            && s.unicodeScalars.allSatisfy { ("a"..."z").contains($0) || ("A"..."Z").contains($0) || ("0"..."9").contains($0) || $0 == "." || $0 == "-" || $0 == "_" }
    }

    /// `names` の呼び出しを `rules` に足す。整形と変換の呼び出しは、同じ種類の `com.apple/*` の行の直後に置く(pf の節の順番を守る)。
    /// `includeFilter`: フィルターの呼び出しも末尾に足す。すべてを止める規則(Air-Gap、起動時の遮断、キルスイッチ)では足さない。
    /// 中の `pass` が、止めた通信を通してしまうため。
    static func inserting(_ names: [String], into rules: String, includeFilter: Bool) -> String {
        guard !names.isEmpty else { return rules }
        let lines = rules.components(separatedBy: "\n")
        let present = Set(lines.map(normalized))
        func calls(_ kind: String) -> [String] {
            names.flatMap { ["\(kind) \"\($0)\"", "\(kind) \"\($0)/*\""] }.filter { !present.contains($0) }
        }
        var out: [String] = []
        var done = Set<String>()
        for line in lines {
            out.append(line)
            for kind in kinds where !done.contains(kind) && normalized(line) == "\(kind) \"com.apple/*\"" {
                out += calls(kind)
                done.insert(kind)
            }
        }
        var text = out.joined(separator: "\n")
        if includeFilter {
            let filter = calls("anchor")
            if !filter.isEmpty {
                if !text.hasSuffix("\n") { text += "\n" }
                text += filter.joined(separator: "\n") + "\n"
            }
        }
        return text
    }

    private static func normalized(_ s: String) -> String { s.split(whereSeparator: { $0 == " " || $0 == "\t" }).joined(separator: " ") }
}
