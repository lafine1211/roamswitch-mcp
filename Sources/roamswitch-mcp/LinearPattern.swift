// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.23 (build 263).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
// 外から来た長い文字に当てる形を、前から 1 回だけ読んで探す。読み直しをしないので、時間は文字の長さに比例する。
// 当たり方は NSRegularExpression に合わせる(文字はスカラー単位、空白と語の区切りも同じ扱い)。

struct LinearPattern {
    /// 形の部品。
    indirect enum Part {
        /// この文字の並び。
        case text(String)
        /// 条件に合う 1 文字。大文字小文字を区別しない形では、そろえた後の文字が渡る。
        case one((Unicode.Scalar) -> Bool)
        case seq([Part])
        case either([Part])
        /// 0 回以上。
        case many(Part)
        /// 0 回か 1 回。
        case maybe(Part)
        /// 語の区切り(`\b`)。
        case boundary
        /// 文字列の終わり。
        case end
    }

    private enum Op {
        case char(UInt32)
        case set((Unicode.Scalar) -> Bool)
        case split(Int, Int)
        case jump(Int)
        case boundary
        case end
        case match
    }

    private var ops: [Op] = []
    private let ignoresCase: Bool
    /// 当たりの先頭になれる ASCII の文字。
    private var firstASCII = [Bool](repeating: false, count: 128)

    // MARK: 文字の種類(正規表現の `\b` と `\s` に合わせる)

    static func isWord(_ s: Unicode.Scalar) -> Bool {
        let v = s.value
        if v < 128 { return (v >= 97 && v <= 122) || (v >= 65 && v <= 90) || (v >= 48 && v <= 57) || v == 95 }
        let p = s.properties
        if p.isAlphabetic || v == 0x200C || v == 0x200D { return true }
        switch p.generalCategory {
        case .nonspacingMark, .spacingMark, .enclosingMark, .decimalNumber, .connectorPunctuation: return true
        default: return false
        }
    }
    /// 語の区切りを調べるときに読み飛ばす文字(結合文字と書式文字)。
    static func isIgnored(_ s: Unicode.Scalar) -> Bool {
        s.value >= 128 && (s.properties.isGraphemeExtend || s.properties.generalCategory == .format)
    }
    static func isSpace(_ s: Unicode.Scalar) -> Bool {
        let v = s.value
        if v < 128 { return v == 32 || (v >= 9 && v <= 13) }
        return s.properties.isWhitespace
    }
    /// 正規表現の `\d`。
    static func isDigit(_ s: Unicode.Scalar) -> Bool {
        let v = s.value
        if v < 128 { return v >= 48 && v <= 57 }
        return s.properties.generalCategory == .decimalNumber
    }
    /// 大文字小文字をそろえる。`ſ` は `s`、ケルビンの記号は `k` と同じ。
    static func folded(_ s: Unicode.Scalar) -> Unicode.Scalar {
        switch s.value {
        case 65...90: return Unicode.Scalar(UInt8(s.value) + 32)
        case 0x17F: return "s"
        case 0x212A: return "k"
        default: return s
        }
    }

    /// 大文字小文字を区別しないとき、2 文字の並びと同じになる 1 文字。
    private static func ligatures(_ a: Unicode.Scalar, _ b: Unicode.Scalar) -> [UInt32] {
        switch (a, b) {
        case ("s", "s"): return [0xDF, 0x1E9E]
        case ("s", "t"): return [0xFB05, 0xFB06]
        case ("f", "i"): return [0xFB01]
        case ("f", "l"): return [0xFB02]
        case ("f", "f"): return [0xFB00]
        default: return []
        }
    }

    /// `c` の `at` に、小文字の並び `word` が大文字小文字を区別せずにあれば、その直後の位置。
    static func end(of word: String, in c: [Unicode.Scalar], at: Int) -> Int? {
        var rest = word.unicodeScalars[...]
        var i = at
        while let a = rest.first {
            guard i < c.count else { return nil }
            let second = rest.dropFirst().first
            if let b = second, ligatures(a, b).contains(c[i].value) {
                rest = rest.dropFirst(2)
            } else if folded(c[i]) == a {
                rest = rest.dropFirst()
            } else {
                return nil
            }
            i += 1
        }
        return i
    }

    /// 正規表現の `.` が当たらない文字(改行の類)。
    static func isLineTerminator(_ s: Unicode.Scalar) -> Bool {
        let v = s.value
        return (10...13).contains(v) || v == 0x85 || v == 0x2028 || v == 0x2029
    }

    /// 見た目の 1 文字を 1 つのスカラーにする。`String.range(of:options:.regularExpression)` は見た目の 1 文字の
    /// 切れ目で当たるので、その置き換えにはこの並びに当てる。ASCII はそのまま、ほかは空白、語の字、それ以外のどれか。
    static func characterUnits(_ text: String) -> [Unicode.Scalar] {
        text.map { ch in
            let scalars = ch.unicodeScalars
            let first = scalars[scalars.startIndex]
            if first.isASCII && scalars.index(after: scalars.startIndex) == scalars.endIndex { return first }
            let p = first.properties
            if p.isWhitespace { return " " }
            return p.isAlphabetic || p.numericType != nil ? "\u{E9}" : "\u{1}"
        }
    }

    // MARK: 組み立て

    init(_ parts: [Part], ignoresCase: Bool = true) {
        self.ignoresCase = ignoresCase
        compile(.seq(parts))
        ops.append(.match)
        var seen = [Bool](repeating: false, count: ops.count)
        var stack = [0]
        var sets: [(Unicode.Scalar) -> Bool] = []
        var anything = false
        while let pc = stack.popLast() {
            if seen[pc] { continue }
            seen[pc] = true
            switch ops[pc] {
            case .char(let v): if v < 128 { sets.append { $0.value == v } }
            case .set(let f): sets.append(f)
            case .split(let a, let b): stack.append(a); stack.append(b)
            case .jump(let a): stack.append(a)
            case .boundary, .end: stack.append(pc + 1)
            case .match: anything = true
            }
        }
        for v in 0..<128 {
            let s = Unicode.Scalar(UInt8(v))
            let x = ignoresCase ? Self.folded(s) : s
            firstASCII[v] = anything || sets.contains { $0(x) }
        }
    }

    private mutating func compile(_ part: Part) {
        switch part {
        case .text(let t):
            let c = Array(t.unicodeScalars)
            var i = 0
            while i < c.count {
                // 2 文字が 1 文字の合字と同じになる並び(大文字小文字を区別しないときだけ)。
                let joined = ignoresCase && i + 1 < c.count ? Self.ligatures(c[i], c[i + 1]) : []
                if joined.isEmpty {
                    ops.append(.char(c[i].value))
                    i += 1
                } else {
                    let (first, second) = (c[i], c[i + 1])
                    compile(.either([.seq([.one { $0 == first }, .one { $0 == second }]), .one { joined.contains($0.value) }]))
                    i += 2
                }
            }
        case .one(let f): ops.append(.set(f))
        case .seq(let parts): parts.forEach { compile($0) }
        case .either(let choices):
            var jumps: [Int] = []
            for (n, choice) in choices.enumerated() {
                if n == choices.count - 1 { compile(choice); break }
                let at = ops.count
                ops.append(.jump(0))
                compile(choice)
                jumps.append(ops.count)
                ops.append(.jump(0))
                ops[at] = .split(at + 1, ops.count)
            }
            for j in jumps { ops[j] = .jump(ops.count) }
        case .many(let p):
            let at = ops.count
            ops.append(.jump(0))
            compile(p)
            ops.append(.jump(at))
            ops[at] = .split(at + 1, ops.count)
        case .maybe(let p):
            let at = ops.count
            ops.append(.jump(0))
            compile(p)
            ops[at] = .split(at + 1, ops.count)
        case .boundary: ops.append(.boundary)
        case .end: ops.append(.end)
        }
    }

    // MARK: 探す

    /// 当たる所があるか。`starts` を渡すと、そこが true の位置から始まるものだけを数える。`anchored` は先頭からだけ(`^`)。
    func matches(_ c: [Unicode.Scalar], starts: [Bool]? = nil, anchored: Bool = false) -> Bool {
        firstEnd(in: c, starts: starts, anchored: anchored) != nil
    }

    /// いちばん早く終わる当たりの、直後の位置。
    func firstEnd(in c: [Unicode.Scalar], starts: [Bool]? = nil, anchored: Bool = false) -> Int? {
        let n = c.count
        // 先頭になれる文字がなければ、作業用の配列を用意せずに終える(短い行が多いファイルのため)。
        guard c.contains(where: { $0.value >= 128 || firstASCII[Int($0.value)] }) else { return nil }
        var seen = [Int](repeating: -1, count: ops.count)
        var now: [Int] = [], next: [Int] = [], stack: [Int] = []
        now.reserveCapacity(ops.count)
        next.reserveCapacity(ops.count)
        var previousIsWord = false
        var found = false

        // 位置 `i` で、文字を読まずに進める所まで進め、次に 1 文字を読む命令を `list` に入れる。
        func add(_ first: Int, _ i: Int, _ list: inout [Int]) {
            stack.append(first)
            while let pc = stack.popLast() {
                if seen[pc] == i { continue }
                seen[pc] = i
                switch ops[pc] {
                case .char, .set: list.append(pc)
                case .split(let a, let b): stack.append(b); stack.append(a)
                case .jump(let a): stack.append(a)
                case .boundary:
                    if i < n && Self.isIgnored(c[i]) { break }
                    if (i < n && Self.isWord(c[i])) != previousIsWord { stack.append(pc + 1) }
                case .end: if i == n { stack.append(pc + 1) }
                case .match: found = true
                }
            }
        }

        var i = 0
        while i <= n {
            if anchored && i > 0 {
                if now.isEmpty && !found { return nil }
            } else if starts.map({ i < n && $0[i] }) ?? true,
               !(i < n && c[i].value < 128 && !firstASCII[Int(c[i].value)]) {
                add(0, i, &now)
            }
            if found { return i }
            if i == n { break }
            let raw = c[i]
            if !Self.isIgnored(raw) { previousIsWord = Self.isWord(raw) }
            if !now.isEmpty {
                let s = ignoresCase ? Self.folded(raw) : raw
                for pc in now {
                    switch ops[pc] {
                    case .char(let v): if s.value == v { add(pc + 1, i + 1, &next) }
                    case .set(let f): if f(s) { add(pc + 1, i + 1, &next) }
                    default: break
                    }
                }
                swap(&now, &next)
                next.removeAll(keepingCapacity: true)
            }
            i += 1
        }
        return nil
    }
}

// MARK: - よく使う部品

extension LinearPattern.Part {
    /// `\s*`
    static let spaces = many(one(LinearPattern.isSpace))
    /// `\s+`
    static let someSpaces = seq([one(LinearPattern.isSpace), spaces])
    static let space = one(LinearPattern.isSpace)
    /// `.`
    static let anyInLine = one { !LinearPattern.isLineTerminator($0) }
    /// `.{0,count}`
    static func anyInLine(upTo count: Int) -> LinearPattern.Part {
        .seq(Array(repeating: .maybe(anyInLine), count: count))
    }
    /// どれか 1 つの並び。
    static func words(_ list: [String]) -> LinearPattern.Part { either(list.map { text($0) }) }
    /// `chars` にない文字を 0 回以上。
    static func manyExcept(_ chars: String) -> LinearPattern.Part {
        let set = Array(chars.unicodeScalars)
        return many(one { !set.contains($0) })
    }
    /// `sh`、`bash`、`zsh`、`dash`、`ksh`。
    static let shellName = seq([maybe(words(["ba", "z", "da", "k"])), text("sh")])
}
