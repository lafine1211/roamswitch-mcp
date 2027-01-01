// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.18 (build 254).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// The app's side of `NotificationText`: rendering a stored text in a language, and finding the catalog keys
/// behind a title and body that were rendered in the current language.
///
/// The notifications are built from `loc()` strings in a hundred places. Rather than pass a second, key-based copy
/// through each of them, the history reads the rendered text back against the catalog of the language it was
/// rendered in: a line that is a catalog value, or a catalog format with its values filled in, becomes that key
/// with those values (which are read the same way, so a translated fragment inside a sentence is translated too).
/// What no entry matches stays a literal. The result is kept only when it renders back to exactly the text that was
/// shown, so in its own language an entry is never different from the notification.
enum NotificationTextLocalization {
    /// The format of `key` in the language `code`, or `nil` when the catalog does not have the key.
    static func format(_ key: String, table: NotificationText.Table, localeCode code: String) -> String? {
        switch table {
        case .app:
            guard AppLanguage.catalogHasKey(key) else { return nil }
            return loc(key, localeCode: code)
        case .watchdog:
            guard let k = WatchdogMessages.Key(rawValue: key) else { return nil }
            return WatchdogMessages.text(k, language: WatchdogMessages.languageCode(selected: code, preferred: []))
        }
    }

    /// A key whose format in `code` has a plural substitution (`%1$#@n1@`: "1 pt" / "55 pts") is written by Foundation
    /// with its numbers (`locFormat`); the others by filling the format with the values as text.
    static func render(_ text: NotificationText, localeCode code: String) -> String? {
        switch text {
        case .literal(let s):
            return s
        case .parts(let parts):
            var out = ""
            for part in parts {
                guard let s = render(part, localeCode: code) else { return nil }
                out += s
            }
            return out
        case .key(let key, let args, let table):
            guard let format = format(key, table: table, localeCode: code) else { return nil }
            var values: [String] = []
            for arg in args {
                guard let s = render(arg, localeCode: code) else { return nil }
                values.append(s)
            }
            if table == .app, NotificationText.specifiers(in: format).contains(where: \.isPlural) {
                return pluralFilled(key: key, values: values, localeCode: code)
            }
            return NotificationText.fill(format, values)
        }
    }

    /// `locFormat(key, …)` with `values` as the arguments the key's own (Japanese) format takes: a number where it
    /// takes one. `nil` when a value is not of its type.
    static func pluralFilled(key: String, values: [String], localeCode code: String) -> String? {
        var types: [Int: Character] = [:]
        for spec in NotificationText.specifiers(in: key) where types[spec.argument] == nil {
            types[spec.argument] = spec.conversion
        }
        guard let count = types.keys.max().map({ $0 + 1 }), count == values.count else { return nil }
        var args: [CVarArg] = []
        for i in 0..<count {
            switch types[i] {
            case "d", "i", "D", "u", "U", "x", "X", "o", "O", "c":
                guard let n = Int(values[i]) else { return nil }
                args.append(n)
            case "f", "F", "e", "E", "g", "G", "a", "A":
                guard let x = Double(values[i]) else { return nil }
                args.append(x)
            case "@", "s", "S":
                args.append(values[i])
            default:
                return nil
            }
        }
        return locFormat(key, localeCode: code, arguments: args)
    }

    /// The title and body in the language `code`, or `nil` when they cannot be read back (the caller keeps them as
    /// rendered) or hold no catalog key.
    static func texts(title: String, body: String, localeCode code: String) -> NotificationTexts? {
        let parser = NotificationTextParser.shared(localeCode: code)
        let t = parser.parse(title)
        let b = parser.parse(body)
        guard t.hasKey || b.hasKey,
              render(t, localeCode: code) == title,
              render(b, localeCode: code) == body else { return nil }
        return NotificationTexts(title: t, body: b)
    }

    /// Installs the reader into the history: from now on every recorded notification also keeps its text without a language.
    static func install() {
        NotificationHistory.textResolver = { title, body in
            texts(title: title, body: body, localeCode: AppLanguage.activeLocaleCode)
        }
        // The parser is built on first use (the whole catalog); build it now, off the main thread.
        DispatchQueue.global(qos: .utility).async {
            _ = NotificationTextParser.shared(localeCode: AppLanguage.activeLocaleCode)
        }
    }
}

extension NotificationHistoryEntry {
    /// This entry as a reader in the language `code` sees it: title and body rendered from `text`. An entry without
    /// `text` (older ones), or whose text cannot be rendered, is unchanged. `text` is left out, so what a reader of
    /// the JSON gets has the same keys as before (`timestamp`, `title`, `body`).
    func inLanguage(_ code: String) -> NotificationHistoryEntry {
        var e = NotificationHistoryEntry(timestamp: timestamp, title: title, body: body)
        if let text,
           let title = NotificationTextLocalization.render(text.title, localeCode: code),
           let body = NotificationTextLocalization.render(text.body, localeCode: code) {
            e.title = title
            e.body = body
        }
        return e
    }

    /// `inLanguage` in the language the app uses now.
    var inCurrentLanguage: NotificationHistoryEntry { inLanguage(AppLanguage.activeLocaleCode) }
}

/// Reads a text rendered in one language back into catalog keys and values (see `NotificationTextLocalization`).
final class NotificationTextParser {
    private struct Format {
        let key: String
        let regex: NSRegularExpression
        /// For each capture group in order, the argument it is.
        let arguments: [Int]
        let argumentCount: Int
        /// Characters of fixed text: the match with the most is the most specific.
        let weight: Int
        /// The longest piece of fixed text; a format is tried only on a text that contains it.
        let anchor: String
        /// Whether the format's own text has a line break. A one-line format never takes a value across lines: "%lld
        /// more" matched a whole multi-line body (score line, list, "3 more") as one value (2026-11-10, VM).
        let spansLines: Bool
        /// Arguments taken by a plural substitution (`%1$#@n1@`): the capture is the count with its words ("55 pts"),
        /// and the value is the one number in it.
        let pluralArguments: Set<Int>
        /// The fixed text between the values, in order (first: before the first value, last: after the last).
        let chunks: [String]

        /// Whether the regex can match at all, read without it: the text starts with the first piece, ends with the last,
        /// and has the others in order. The regex (`^a(.*?)b(.*?)c\z`) is tried only then. 2026-12-21 (9265): tried on every span of lines of a long notice, the regexes of formats that
        /// could not match took 4 s of the main thread per notice (twice: the history and the identical-alert gate).
        func mayMatch(_ text: String) -> Bool {
            let t = text as NSString
            guard let first = chunks.first, let last = chunks.last else { return true }
            guard t.hasPrefixLiteral(first), t.hasSuffixLiteral(last) else { return false }
            var from = (first as NSString).length
            let stop = t.length - (last as NSString).length
            // The first and last pieces would overlap: no room for them both.
            guard from <= stop else { return false }
            for chunk in chunks.dropFirst().dropLast() where !chunk.isEmpty {
                let r = t.range(of: chunk, options: .literal, range: NSRange(location: from, length: stop - from))
                guard r.location != NSNotFound else { return false }
                from = r.location + r.length
            }
            return true
        }
    }

    private let exact: [String: String]
    private let formats: [Format]
    /// The bullet in front of a line of a list in this language (`locBulletKey`: 「・」 in Japanese, "• " in the
    /// others). Its format is nearly all value, so it is not one of `formats`; a line that starts with it is read as
    /// the bullet and the rest, and drawn with the reader's bullet.
    private let bullet: String?
    private let localeCode: String
    /// `exact` の文のうち、いちばん行の多いものの行数。
    private let exactLines: Int

    /// `entries` are the catalog's keys with their values in one language.
    init(entries: [(key: String, value: String)], localeCode: String) {
        self.localeCode = localeCode
        var exact: [String: String] = [:]
        var formats: [Format] = []
        for (key, value) in entries {
            let specs = NotificationText.specifiers(in: value)
            if specs.isEmpty {
                let plain = value.replacingOccurrences(of: "%%", with: "%")
                guard !plain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { continue }
                // Two keys with one value render the same here; keep one, the same one every time.
                if let other = exact[plain], other < key { continue }
                exact[plain] = key
                continue
            }
            var pattern = "^"
            var chunks: [String] = []
            var cursor = value.startIndex
            var arguments: [Int] = []
            var pluralArguments = Set<Int>(), numberArguments = Set<Int>()
            for spec in specs {
                if spec.isPlural { pluralArguments.insert(spec.argument) } else if "dDiuUfF".contains(spec.conversion) { numberArguments.insert(spec.argument) }
                let chunk = value[cursor..<spec.range.lowerBound].replacingOccurrences(of: "%%", with: "%")
                chunks.append(chunk)
                // 数の場所は、数だけを取る。文も取れる形にすると、「%2$#@n2@ %3$d-mal」のように値が空白だけで隣り合うとき、
                // 前の値の言葉(「300 Sekunden」)の途中で切れて読めない。
                pattern += NSRegularExpression.escapedPattern(for: chunk) + (numberArguments.contains(spec.argument) ? Self.numberCapture : "(.*?)")
                arguments.append(spec.argument)
                cursor = spec.range.upperBound
            }
            let tail = value[cursor...].replacingOccurrences(of: "%%", with: "%")
            chunks.append(tail)
            pattern += NSRegularExpression.escapedPattern(for: tail) + "\\z"
            let weight = chunks.joined().filter { !$0.isWhitespace }.count
            // A format that is nearly all values ("%@: %@") would match almost anything.
            guard weight >= 2,
                  let anchor = chunks.max(by: { $0.count < $1.count }), !anchor.isEmpty,
                  let regex = try? NSRegularExpression(pattern: pattern, options: [.dotMatchesLineSeparators]) else { continue }
            formats.append(Format(key: key, regex: regex, arguments: arguments,
                                  argumentCount: (arguments.max() ?? -1) + 1, weight: weight, anchor: anchor,
                                  spansLines: chunks.contains { $0.contains("\n") }, pluralArguments: pluralArguments, chunks: chunks))
        }
        self.exact = exact
        exactLines = exact.keys.reduce(1) { max($0, $1.utf8.reduce(1) { $0 + ($1 == 10 ? 1 : 0) }) }
        // 固定の文字の多いものから試す。
        self.formats = formats.sorted { ($1.weight, $0.key) < ($0.weight, $1.key) }
        self.bullet = entries.first(where: { $0.key == locBulletKey }).flatMap { entry -> String? in
            guard entry.value.hasSuffix("%@") else { return nil }
            let prefix = String(entry.value.dropLast(2))
            return prefix.trimmingCharacters(in: .whitespaces).isEmpty ? nil : prefix
        }
    }

    private static let cacheLock = NSLock()
    private static var cache: [String: NotificationTextParser] = [:]

    /// The parser for the catalog in the language `code` (built once per language).
    static func shared(localeCode code: String) -> NotificationTextParser {
        cacheLock.lock()
        defer { cacheLock.unlock() }
        if let cached = cache[code] { return cached }
        let parser = NotificationTextParser(entries: AppLanguage.catalogKeys.map { ($0, loc($0, localeCode: code)) }, localeCode: code)
        cache[code] = parser
        return parser
    }

    // MARK: - Reading

    /// Arguments are read again this many levels down (a translated reason inside a sentence inside a body).
    private static let maxDepth = 2

    func parse(_ text: String) -> NotificationText {
        let candidates = formats.filter { text.contains($0.anchor) }
        return block(text, candidates)
    }

    /// これより行の多い本文は、1 行ずつ読む。
    static let mostLinesReadTogether = 400

    /// A text of one or more lines: the whole, or else the longest run of lines from the top that matches, then the rest.
    private func block(_ text: String, _ candidates: [Format], depth: Int = 0) -> NotificationText {
        let lines = text.components(separatedBy: "\n")
        guard lines.count > 1 else { return line(text, candidates, depth: depth) }
        // 何行かにわたって当たる書式は、書式の文に改行のあるものだけ(`spansLines`)。
        let tall = lines.count > Self.mostLinesReadTogether ? [] : candidates.filter(\.spansLines)
        let together = lines.count > Self.mostLinesReadTogether ? 1 : exactLines
        var starts: [String.Index] = [], ends: [String.Index] = []
        var at = text.startIndex
        for l in lines {
            starts.append(at)
            // 「\r\n」は 1 文字と数えられるので、文字ではなく符号の数で進める。
            ends.append(text.utf8.index(at, offsetBy: l.utf8.count))
            if ends.count < lines.count { at = text.utf8.index(after: ends[ends.count - 1]) }
        }
        var parts: [NotificationText] = []
        var i = 0
        while i < lines.count {
            if i > 0 { parts.append(.literal("\n")) }
            var matched: (NotificationText, Int)?
            let rest = text[starts[i]...].utf8
            let here = tall.filter { rest.starts(with: ($0.chunks.first ?? "").utf8) }
            var j = here.isEmpty ? min(lines.count, i + together) : lines.count
            while j > i + 1 {
                if let t = match(String(text[starts[i]..<ends[j - 1]]), here, depth: depth, within: candidates) { matched = (t, j); break }
                j -= 1
            }
            if let (t, end) = matched {
                parts.append(t)
                i = end
            } else {
                parts.append(line(lines[i], candidates, depth: depth))
                i += 1
            }
        }
        return Self.merged(parts)
    }

    /// One line: the whole line, the bullet of a list (`bullet`) and the rest, or a marker in front of it ("🚨 ",
    /// "⚠️ ") and the rest.
    private func line(_ text: String, _ candidates: [Format], depth: Int) -> NotificationText {
        if text.isEmpty { return .literal(text) }
        if let whole = match(text, candidates, depth: depth) {
            // 「原因: %@」のような短い書式は、続けて書いた文をまるごと値にする。文に分けたほうが多く読めれば、そちらを取る。
            if Self.unread(whole) * 2 > text.count, let split = sentences(text, candidates, depth: depth, whole: false),
               Self.unread(split) < Self.unread(whole) { return split }
            return whole
        }
        if let bullet, text.hasPrefix(bullet), text.count > bullet.count {
            let rest = String(text.dropFirst(bullet.count))
            return .key(locBulletKey, args: [line(rest, candidates, depth: depth)], table: .app)
        }
        if let space = text.firstIndex(of: " "), space > text.startIndex {
            let marker = text[..<space]
            let rest = String(text[text.index(after: space)...])
            if !marker.contains(where: { $0.isLetter || $0.isNumber }), !rest.isEmpty,
               let t = match(rest, candidates, depth: depth) ?? sentences(rest, candidates, depth: depth) {
                return .parts([.literal(String(marker) + " "), t])
            }
        }
        return sentences(text, candidates, depth: depth) ?? .literal(text)
    }

    /// 1 行に続けて書いた文。文の切れ目で分け、前から、いちばん長く読めるところまでを 1 つとする。読めた文がなければ nil。
    private func sentences(_ text: String, _ candidates: [Format], depth: Int, whole: Bool = true) -> NotificationText? {
        let cuts = Self.sentenceEnds(in: text)
        guard !cuts.isEmpty else { return nil }
        var parts: [NotificationText] = [], start = text.startIndex, found = false
        while start < text.endIndex {
            if text[start] == " " {
                parts.append(.literal(" "))
                start = text.index(after: start)
                continue
            }
            let ends = cuts.filter { $0 > start } + (whole || start > text.startIndex ? [text.endIndex] : [])
            var next = ends[0]
            if let (t, end) = ends.reversed().lazy.compactMap({ end in self.match(String(text[start..<end]), candidates, depth: depth).map { ($0, end) } }).first {
                parts.append(t)
                next = end
                found = true
            } else {
                parts.append(.literal(String(text[start..<next])))
            }
            start = next
        }
        return found ? Self.merged(parts) : nil
    }

    /// キーとして読めずに、そのまま残った文字の数。
    private static func unread(_ t: NotificationText) -> Int {
        switch t {
        case .literal(let s): return s.count
        case .parts(let parts): return parts.reduce(0) { $0 + unread($1) }
        case .key(_, let args, _): return args.reduce(0) { $0 + unread($1) }
        }
    }

    /// 文の終わりの、すぐ後ろの場所(文字列の終わりは含まない)。
    private static func sentenceEnds(in text: String) -> [String.Index] {
        text.indices.compactMap { i in
            let next = text.index(after: i)
            guard next < text.endIndex else { return nil }
            return "。！？".contains(text[i]) || (".!?".contains(text[i]) && text[next] == " ") ? next : nil
        }
    }

    /// `within`: 値の中を読むときに試す書式。値は `text` の一部なので、`text` に当たりうるものだけでよい。
    private func match(_ text: String, _ candidates: [Format], depth: Int, within: [Format]? = nil) -> NotificationText? {
        if let key = exact[text] { return .key(key) }
        let range = NSRange(text.startIndex..., in: text)
        for f in candidates where text.contains(f.anchor) {
            guard f.mayMatch(text), let m = f.regex.firstMatch(in: text, options: [], range: range) else { continue }
            if !f.spansLines, text.contains("\n"), Self.capturesLineBreak(m, in: text) { continue }
            if let t = read(f, m, in: text, depth: depth, within: within ?? candidates) { return t }
        }
        return nil
    }

    /// 当たった書式の値を読む。元の文に戻らない読み方(2 度出る値が食い違う、複数形の言い方が違う)なら nil。
    private func read(_ format: Format, _ m: NSTextCheckingResult, in text: String, depth: Int, within: [Format]) -> NotificationText? {
        var values: [Int: String] = [:]
        for (group, argument) in format.arguments.enumerated() {
            guard let r = Range(m.range(at: group + 1), in: text) else { return nil }
            let value = String(text[r])
            if let first = values[argument], first != value { return nil }
            values[argument] = value
        }
        var args = [NotificationText](repeating: .literal(""), count: format.argumentCount)
        for (argument, value) in values {
            if format.pluralArguments.contains(argument) {
                // "55 pts" → "55".
                guard let n = Self.onlyNumber(in: value) else { return nil }
                args[argument] = .literal(n)
            } else if depth < Self.maxDepth, !value.isEmpty {
                let inner = within.filter { value.contains($0.anchor) }
                // 値の中に、何行か、何文か続くことがある。
                args[argument] = block(value, inner, depth: depth + 1)
            } else {
                args[argument] = .literal(value)
            }
        }
        let read = NotificationText.key(format.key, args: args, table: .app)
        guard format.pluralArguments.isEmpty || NotificationTextLocalization.render(read, localeCode: localeCode) == text else { return nil }
        return read
    }

    /// 数を書く値(`%d` など)。数でない文は当てない。
    private static let numberCapture = "(-?[0-9](?:[0-9.,'’\\u00A0\\u202F]*[0-9])?)"

    private static let numberPattern = try! NSRegularExpression(pattern: "-?[0-9]+(?:[.,'’\\u00A0\\u202F][0-9]{3})*")

    /// The one number in `phrase` ("1.024 Ports" → "1024"), or nil when there is none or more than one.
    static func onlyNumber(in phrase: String) -> String? {
        let matches = numberPattern.matches(in: phrase, range: NSRange(phrase.startIndex..., in: phrase))
        guard matches.count == 1, let r = Range(matches[0].range, in: phrase) else { return nil }
        return phrase[r].filter { $0 == "-" || $0.isNumber }
    }

    private static func capturesLineBreak(_ m: NSTextCheckingResult, in text: String) -> Bool {
        (1..<max(m.numberOfRanges, 1)).contains { i in
            guard let r = Range(m.range(at: i), in: text) else { return false }
            return text[r].contains("\n")
        }
    }

    /// Neighbouring literals as one.
    private static func merged(_ parts: [NotificationText]) -> NotificationText {
        var out: [NotificationText] = []
        for part in parts {
            if case .literal(let s) = part, case .literal(let prev)? = out.last {
                out[out.count - 1] = .literal(prev + s)
            } else {
                out.append(part)
            }
        }
        if out.count == 1 { return out[0] }
        return .parts(out)
    }
}

private extension NSString {
    func hasPrefixLiteral(_ p: String) -> Bool {
        let n = (p as NSString).length
        return n <= length && compare(p, options: .literal, range: NSRange(location: 0, length: n)) == .orderedSame
    }

    func hasSuffixLiteral(_ p: String) -> Bool {
        let n = (p as NSString).length
        return n <= length && compare(p, options: .literal, range: NSRange(location: length - n, length: n)) == .orderedSame
    }
}
