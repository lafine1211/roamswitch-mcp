// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.17 (build 253).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// The person's own pf configuration (`/etc/pf.conf`), read so that it keeps working while RoamSwitch's ruleset is loaded.
///
/// RoamSwitch loads one main ruleset (`PFRulesetCoordinator`), which used to carry only the four `com.apple/*` translation
/// calls of the stock file, so anchors and rules the person had added to `/etc/pf.conf` stopped working while RoamSwitch
/// enforced anything. The statements of that file are now sorted into pf's own sections and put into the composed ruleset:
///
///   options, normalization, queueing, translation, filtering
///
/// RoamSwitch's own filter rules come first in the filtering section and every one that must win is `quick`, so a `pass` of the
/// person's (even `pass quick all`) cannot open what RoamSwitch refuses. The person's filter rules follow them.
///
/// What is not taken over:
/// - `set skip on ...`: it would switch filtering off on an interface (RoamSwitch writes its own `set skip on lo0`), as would
///   `set reassemble` and `set syncookies`. Only the options of the allow-list below (`allowedOptions`) are kept.
/// - `include`: the included file cannot be checked with the rest and may bring any of the above.
/// Both are reported by name (`dropped`).
///
/// The postures that are `block drop all` (the boot gate, the air-gap, the kill-switches) never take the person's rules: their
/// `block drop all` is not `quick`, the last matching rule wins, and a `pass` below it would reopen what they close. They keep
/// only the four `com.apple/*` translation calls they always had (virtual machine NAT, Internet Sharing).
struct UserPFConf: Equatable {
    var options: [String] = []
    var definitions: [String] = []
    var normalization: [String] = []
    var queueing: [String] = []
    var translation: [String] = []
    var dummynet: [String] = []
    var filtering: [String] = []
    /// Statements left out, as written, with the reason.
    var dropped: [(line: String, reason: String)] = []

    static func == (a: UserPFConf, b: UserPFConf) -> Bool {
        a.options == b.options && a.definitions == b.definitions && a.normalization == b.normalization && a.queueing == b.queueing
            && a.translation == b.translation && a.dummynet == b.dummynet && a.filtering == b.filtering
            && a.dropped.map(\.line) == b.dropped.map(\.line)
    }

    static let allowedOptions: Set<String> = ["limit", "timeout", "optimization", "loginterface", "debug", "fingerprints",
                                              "state-policy", "ruleset-optimization", "hostid", "block-policy"]
    static let maxBytes = 256 * 1024

    var isEmpty: Bool { options.isEmpty && definitions.isEmpty && normalization.isEmpty && queueing.isEmpty && translation.isEmpty && dummynet.isEmpty && filtering.isEmpty }

    /// Splits the text into statements (a trailing `\` joins the next line; a `{` ... `}` block is one statement) and sorts them.
    static func parse(_ text: String) -> UserPFConf {
        var conf = UserPFConf()
        for statement in statements(text) {
            let tokens = statement.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard let first = tokens.first else { continue }
            let second = tokens.dropFirst().first ?? ""
            if isMacro(statement) || first == "table" {
                conf.definitions.append(statement)
            } else if first == "include" {
                conf.dropped.append((statement, "include"))
            } else if first == "set" {
                if allowedOptions.contains(second) { conf.options.append(statement) } else { conf.dropped.append((statement, "set \(second)")) }
            } else if first == "scrub" || first == "scrub-anchor" || (first == "no" && second == "scrub") {
                conf.normalization.append(statement)
            } else if first == "altq" || first == "queue" {
                conf.queueing.append(statement)
            } else if ["nat", "rdr", "binat", "nat-anchor", "rdr-anchor", "binat-anchor"].contains(first)
                        || (first == "no" && ["nat", "rdr", "binat"].contains(second)) {
                conf.translation.append(statement)
            } else if first == "dummynet-anchor" || first == "dnpipe" || first == "dnqueue" {
                conf.dummynet.append(statement)
            } else {
                conf.filtering.append(statement)
            }
        }
        return conf
    }

    private static func isMacro(_ s: String) -> Bool {
        guard let eq = s.firstIndex(of: "=") else { return false }
        let name = s[..<eq].trimmingCharacters(in: .whitespaces)
        guard let f = name.unicodeScalars.first, f == "_" || CharacterSet.letters.contains(f), !name.contains(" ") else { return false }
        return name.unicodeScalars.allSatisfy { $0 == "_" || CharacterSet.alphanumerics.contains($0) }
    }

    static func statements(_ text: String) -> [String] {
        var out: [String] = []
        var current = ""
        var depth = 0
        for rawLine in text.components(separatedBy: "\n") {
            var line = rawLine
            // a comment runs from `#` to the end of the line (outside quotes)
            var inQuote = false
            var cut: String.Index?
            for i in line.indices {
                let c = line[i]
                if c == "\"" { inQuote.toggle() }
                if c == "#", !inQuote { cut = i; break }
            }
            if let cut { line = String(line[..<cut]) }
            line = line.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }
            var continued = false
            if line.hasSuffix("\\") { line.removeLast(); continued = true }
            // Inside `anchor "x" { ... }` the rules are separated by line ends, which pf needs; elsewhere a statement is one line.
            let separator = current.hasPrefix("anchor ") && depth > 0 ? "\n" : " "
            current += (current.isEmpty ? "" : separator) + line.trimmingCharacters(in: .whitespaces)
            var quote = false
            for c in line {
                if c == "\"" { quote.toggle() }
                if quote { continue }
                if c == "{" { depth += 1 } else if c == "}" { depth = max(0, depth - 1) }
            }
            if continued || depth > 0 { continue }
            out.append(current)
            current = ""
        }
        if !current.isEmpty { out.append(current) }
        return out
    }

    private static func normalized(_ s: String) -> String { s.split(whereSeparator: { $0 == " " || $0 == "\t" }).joined(separator: " ") }

    /// The part of the composed ruleset that goes right after `set skip on lo0`: the person's options, macros and tables,
    /// normalization, queueing, translation and dummynet, with the stock `com.apple/*` calls added where the person's file has
    /// none of its own (so Internet Sharing and virtual machine NAT keep working whatever the file holds).
    func header() -> String {
        func has(_ list: [String], _ line: String) -> Bool { list.contains { Self.normalized($0) == line } }
        var out = ""
        func add(_ lines: [String]) { for l in lines { out += l + "\n" } }
        add(options)
        add(definitions)
        add(normalization)
        if !has(normalization, "scrub-anchor \"com.apple/*\"") { out += "scrub-anchor \"com.apple/*\"\n" }
        add(queueing)
        add(translation)
        if !has(translation, "nat-anchor \"com.apple/*\"") { out += "nat-anchor \"com.apple/*\"\n" }
        if !has(translation, "rdr-anchor \"com.apple/*\"") { out += "rdr-anchor \"com.apple/*\"\n" }
        add(dummynet)
        if !has(dummynet, "dummynet-anchor \"com.apple/*\"") { out += "dummynet-anchor \"com.apple/*\"\n" }
        return out
    }

    /// The person's filter rules, to be put after every rule of RoamSwitch's.
    func filterText() -> String {
        filtering.isEmpty ? "" : "# the person's own filter rules (/etc/pf.conf), after RoamSwitch's\n" + filtering.joined(separator: "\n") + "\n"
    }

    /// All of the person's statements in pf's order, as a file `pfctl -n` can check on its own.
    func standaloneText() -> String {
        var s = ""
        for l in options + definitions + normalization + queueing + translation + dummynet + filtering { s += l + "\n" }
        return s
    }

    /// What is told when something was left out: "set skip" and the like, named.
    var droppedSummary: String? {
        dropped.isEmpty ? nil : dropped.map { "\($0.line) (\($0.reason))" }.joined(separator: "; ")
    }
}
