// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.23 (build 263).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation
import AppKit

enum AppLanguage: String, CaseIterable, Identifiable {
    case system
    case japanese = "ja"
    case english = "en"
    case simplifiedChinese = "zh-Hans"
    case traditionalChinese = "zh-Hant"
    case korean = "ko"
    case german = "de"
    case french = "fr"
    case spanish = "es"
    case italian = "it"
    case portuguese = "pt-PT"

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .system: return loc("システム設定に従う")
        case .japanese: return "日本語"
        case .english: return "English"
        case .simplifiedChinese: return "简体中文"
        case .traditionalChinese: return "繁體中文"
        case .korean: return "한국어"
        case .german: return "Deutsch"
        case .french: return "Français"
        case .spanish: return "Español"
        case .italian: return "Italiano"
        case .portuguese: return "Português"
        }
    }

    private static let selectedLangKey = "RoamSwitch.appLanguage"

    /// `suiteName` equal to the main app's own bundle ID (`com.tetsuharu.RoamSwitch`)
    /// resolves to the exact same preferences domain as `UserDefaults.standard` when
    /// read from the main app itself, but — unlike `.standard` — is also readable from
    /// `RoamSwitchMCPServer`, a separate process under its own bundle ID
    /// (`com.tetsuharu.RoamSwitch.MCPServer`). Without this, the MCP server could never
    /// see the language the user picked in the app's own settings and every `loc(_:)`
    /// call there (including this file's own `activeBundle`) silently fell back to the
    /// OS system locale instead — same cross-process pitfall already fixed for
    /// `ActiveVulnScan.isEnabled` (see `MCPServer.swift`'s `sharedDefaults`). No data
    /// migration needed: existing values written via `.standard` from the main app are
    /// already sitting in this exact same domain.
    ///
    /// Anything the app writes and the MCP server also reads or writes (the notification history, the
    /// log-template baseline, the incident-timeline damage mark) uses this too, never `UserDefaults.standard`:
    /// in the MCP process `.standard` is an empty domain of its own.
    ///
    /// A unit-test run is hosted by the app built with another bundle ID (the `Test` configuration: `com.tetsuharu.RoamSwitch.UnitTestHost`),
    /// so that `UserDefaults.standard` of the test process is not the installed app's domain. This domain follows the host there;
    /// a literal `com.tetsuharu.RoamSwitch` would be the installed app's real preferences.
    static let preferencesDomain: String = {
        let own = "com.tetsuharu.RoamSwitch"
        guard NSClassFromString("XCTestCase") != nil, let host = Bundle.main.bundleIdentifier, host != own else { return own }
        return host
    }()
    /// A process whose own bundle ID is the domain (the app, and the command `RoamSwitch frozen …`, which is the app's executable) reads it as
    /// `.standard`, the same domain: a suite named like the process's own bundle ID is refused by the system with a warning on every run.
    static let sharedDefaults: UserDefaults = preferencesDomain == Bundle.main.bundleIdentifier ? .standard : (UserDefaults(suiteName: preferencesDomain) ?? .standard)

    /// Under the unit tests, what this process set last. The tests' domain (`preferencesDomain`) is one for every test run on the Mac, so
    /// a run in another worktree at the same time changed the language under this one (a Korean text read where Japanese was set).
    private static var setInThisTestProcess: AppLanguage?
    /// The same check as `RuntimeEnvironment.isRunningUnitTests` (this file is in the MCP server's target too, which does not have it).
    private static let underUnitTests = NSClassFromString("XCTestCase") != nil

    static var current: AppLanguage {
        get {
            if underUnitTests, let own = setInThisTestProcess { return own }
            guard let raw = sharedDefaults.string(forKey: selectedLangKey),
                  let lang = AppLanguage(rawValue: raw) else {
                return .system
            }
            return lang
        }
        set {
            if underUnitTests { setInThisTestProcess = newValue }
            if newValue == .system {
                sharedDefaults.removeObject(forKey: selectedLangKey)
                UserDefaults.standard.removeObject(forKey: "AppleLanguages")
            } else {
                sharedDefaults.set(newValue.rawValue, forKey: selectedLangKey)
                // AppKit's own locale-selection key — only meaningful for (and only
                // read by) the process that sets it, so this one stays process-local
                // on `.standard` rather than moving to the shared suite.
                UserDefaults.standard.set([newValue.rawValue], forKey: "AppleLanguages")
            }
            NotificationCenter.default.post(name: .languageDidChange, object: nil)
        }
    }

    /// 画面と通知の日時、大きさ、相対の時刻の書き方。macOS の言語ではなく、アプリの言語に合わせる。
    static var locale: Locale { Locale(identifier: activeLocaleCode) }

    static var activeLocaleCode: String {
        let cur = AppLanguage.current
        if cur != .system {
            return cur.rawValue
        }
        for pref in Locale.preferredLanguages {
            if let code = supportedLocaleCode(forPreferredLanguage: pref) {
                return code
            }
        }
        // No supported language anywhere in the user's preference list: English
        // is far more likely to be readable than the Japanese source strings.
        return AppLanguage.english.rawValue
    }

    /// Maps one `Locale.preferredLanguages` entry (e.g. "pt-BR", "zh-Hant-TW",
    /// "zh-HK", "en-JP") to the `.lproj` code this app ships, or `nil` if the
    /// language isn't supported. A plain `hasPrefix(rawValue)` match missed
    /// every regional variant whose raw value carries its own region/script
    /// ("pt-BR" never starts with "pt-PT", "zh-TW"/"zh-HK" never start with
    /// "zh-Hant"), silently dropping those users to the fallback language.
    static func supportedLocaleCode(forPreferredLanguage pref: String) -> String? {
        let parts = pref.replacingOccurrences(of: "_", with: "-")
            .split(separator: "-")
            .map { $0.lowercased() }
        guard let base = parts.first else { return nil }
        let rest = parts.dropFirst()

        switch base {
        case "zh":
            if rest.contains("hans") { return AppLanguage.simplifiedChinese.rawValue }
            if rest.contains("hant") { return AppLanguage.traditionalChinese.rawValue }
            // Script-less regional tags: Taiwan / Hong Kong / Macau use
            // Traditional characters; everything else (CN, SG, bare "zh") Simplified.
            if rest.contains(where: { ["tw", "hk", "mo"].contains($0) }) {
                return AppLanguage.traditionalChinese.rawValue
            }
            return AppLanguage.simplifiedChinese.rawValue
        case "pt":
            return AppLanguage.portuguese.rawValue
        case "ja": return AppLanguage.japanese.rawValue
        case "en": return AppLanguage.english.rawValue
        case "ko": return AppLanguage.korean.rawValue
        case "de": return AppLanguage.german.rawValue
        case "fr": return AppLanguage.french.rawValue
        case "es": return AppLanguage.spanish.rawValue
        case "it": return AppLanguage.italian.rawValue
        default: return nil
        }
    }

    /// `RoamSwitchMCPServer` is a bare Mach-O executable embedded at
    /// `RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer` — it has no `.app` bundle
    /// of its own, so `Bundle.main` there carries none of the compiled
    /// `Localizable.xcstrings` `.lproj` resources (they live in the *enclosing* app's
    /// `Contents/Resources`), and every `loc(_:)` call from that process silently fell
    /// back to the raw (Japanese) key regardless of the user's language setting. This
    /// climbs from the running executable's own path to the nearest ancestor
    /// directory ending in `.app` and returns a `Bundle` for that instead, which does
    /// have the real resources. For the main app itself, `Bundle.main` already has
    /// them directly, so this is a no-op there (the loop below never runs).
    /// Every key of the catalog, or none in a build without the `.lproj` resources. `en.lproj/Localizable.strings`
    /// holds them all but the ones with plural variations, which are only in `Localizable.stringsdict` (the score
    /// warning's sentence was missing, so the notification history could not read it back: 2026-11-10, VM).
    static let catalogKeys: [String] = {
        var keys = Set<String>()
        for type in ["strings", "stringsdict"] {
            guard let path = resourceBundle.path(forResource: "Localizable", ofType: type, inDirectory: nil, forLocalization: english.rawValue),
                  let dict = NSDictionary(contentsOfFile: path) as? [String: Any] else { continue }
            keys.formUnion(dict.keys)
        }
        return keys.sorted()
    }()

    /// Whether `key` is in the catalog (a key written by a newer version, or removed since, is not).
    static func catalogHasKey(_ key: String) -> Bool {
        bundle(forLocaleCode: english.rawValue).localizedString(forKey: key, value: catalogMissingSentinel, table: nil) != catalogMissingSentinel
    }

    private static let catalogMissingSentinel = "\u{0}RoamSwitch.catalog.missing\u{0}"

    private static var resourceBundle: Bundle {
        if Bundle.main.path(forResource: "ja", ofType: "lproj") != nil {
            return Bundle.main
        }
        var dir = Bundle.main.executableURL?.deletingLastPathComponent()
        for _ in 0..<8 {
            guard let candidate = dir else { break }
            if candidate.pathExtension == "app", let appBundle = Bundle(url: candidate) {
                return appBundle
            }
            dir = candidate.pathComponents.count > 1 ? candidate.deletingLastPathComponent() : nil
        }
        return Bundle.main
    }

    // `Bundle(path:)` re-parses Info.plist and rescans resources on every call —
    // cheap once, but `loc(_:)` (below) is called per-row in views like
    // SecurityLogAuditView's event list, where thousands of rows each call it
    // several times; without this cache that reconstruction cost multiplies
    // into a multi-second-to-frozen UI hang. Keyed by locale code, not
    // invalidated: a given code always resolves to the same on-disk bundle for
    // the life of the process, so stale entries aren't possible.
    //
    // `loc(_:)` is called from background queues too (e.g. `PortSecurityAuditor`'s
    // completion handler) as well as the main thread, so this cache must be
    // synchronized: a plain, unguarded `[String: Bundle]` mutated from two
    // threads at once corrupts Swift's Dictionary storage — observed in
    // practice as a crash inside the Dictionary setter with an unrelated
    // "-[__NSCFNumber count]: unrecognized selector" exception (classic
    // symptom of concurrent-mutation heap corruption, not an actual NSNumber
    // bug). The lock is held only around the dictionary access itself, not
    // the `Bundle(path:)` construction, so a rare concurrent cache-miss on
    // the same locale just redoes that (idempotent, harmless) work once.
    private static let activeBundleCacheLock = NSLock()
    private static var activeBundleCache: [String: Bundle] = [:]

    static var activeBundle: Bundle {
        bundle(forLocaleCode: activeLocaleCode)
    }

    /// Resolves (and caches) the `.lproj` bundle for `code`, falling back to the
    /// resource bundle itself when no such `.lproj` exists (e.g. the standalone
    /// roamswitch-mcp build, which ships no localization resources at all).
    static func bundle(forLocaleCode code: String) -> Bundle {
        activeBundleCacheLock.lock()
        let cached = activeBundleCache[code]
        activeBundleCacheLock.unlock()
        if let cached { return cached }

        let resolved: Bundle
        if let path = resourceBundle.path(forResource: code, ofType: "lproj"),
           let bundle = Bundle(path: path) {
            resolved = bundle
        } else {
            resolved = resourceBundle
        }

        activeBundleCacheLock.lock()
        activeBundleCache[code] = resolved
        activeBundleCacheLock.unlock()
        return resolved
    }
}

extension Notification.Name {
    static let languageDidChange = Notification.Name("RoamSwitch.languageDidChange")
}

/// Sentinel passed as `value:` so a missing translation is distinguishable from
/// a translation that happens to equal its key. Contains a NUL, so it can never
/// collide with a real catalog value.
private let locMissingSentinel = "\u{0}RoamSwitch.loc.missing\u{0}"

func loc(_ key: String) -> String {
    loc(key, localeCode: AppLanguage.activeLocaleCode)
}

/// `String(format: loc(key), args…)` for a sentence whose words follow a count ("1 hour" / "3 hours").
///
/// Such keys carry plural variations in Localizable.xcstrings. Foundation picks the variation while formatting, by the
/// plural rules of the locale it is given, so the locale must be the display language: French counts 0 as singular,
/// English does not, and `String(format:)` without a locale (or with the system locale) would use the wrong rules.
func locFormat(_ key: String, _ args: CVarArg...) -> String {
    locFormat(key, localeCode: AppLanguage.activeLocaleCode, arguments: args)
}

/// `locFormat(_:_:)` in the language `code` (one of `AppLanguage`'s raw values) instead of the active one.
func locFormat(_ key: String, localeCode code: String, _ args: CVarArg...) -> String {
    locFormat(key, localeCode: code, arguments: args)
}

func locFormat(_ key: String, localeCode code: String, arguments args: [CVarArg]) -> String {
    let numbers = PlainNumbers.positions(in: key)
    guard !numbers.isEmpty else { return String(format: loc(key, localeCode: code), locale: Locale(identifier: code), arguments: args) }
    return String(format: PlainNumbers.asText(loc(key, localeCode: code), numbers), locale: Locale(identifier: code),
                  arguments: args.enumerated().map { numbers.contains($0.offset + 1) ? "\($0.element)" : $0.element })
}

/// ポート番号と PID は数量ではないので、桁の区切り(8,080)を入れない。
enum PlainNumbers {
    private static let spec = try! NSRegularExpression(pattern: "%(?:(\\d+)\\$)?(@|d|ld|lld|[.\\d]*f|%)")
    private static let label = try! NSRegularExpression(pattern: "(?:PID|ポート|TCP|UDP|番号)[:： ]*$")
    private static let lock = NSLock()
    nonisolated(unsafe) private static var known: [String: Set<Int>] = [:]

    /// 日本語の文(キー)の中で、番号を入れる引数の順番(1 から)。
    static func positions(in key: String) -> Set<Int> {
        lock.lock(); defer { lock.unlock() }
        if let p = known[key] { return p }
        var out: Set<Int> = []
        each(key) { index, kind, range in
            let before = (key as NSString).substring(to: range.location)
            if kind.hasSuffix("d"), label.firstMatch(in: before, range: NSRange(before.startIndex..., in: before)) != nil { out.insert(index) }
        }
        known[key] = out
        return out
    }

    /// 訳文の中の同じ引数を、文字列として入れる形に替える。
    static func asText(_ template: String, _ numbers: Set<Int>) -> String {
        let out = NSMutableString(string: template)
        var shift = 0
        each(template) { index, kind, range in
            guard numbers.contains(index), kind.hasSuffix("d") else { return }
            let tail = NSRange(location: range.location + range.length - (kind as NSString).length + shift, length: (kind as NSString).length)
            out.replaceCharacters(in: tail, with: "@")
            shift += 1 - tail.length
        }
        return out as String
    }

    private static func each(_ text: String, _ body: (Int, String, NSRange) -> Void) {
        let ns = text as NSString
        var next = 1
        for m in spec.matches(in: text, range: NSRange(location: 0, length: ns.length)) {
            let kind = ns.substring(with: m.range(at: 2))
            guard kind != "%" else { continue }
            let explicit = m.range(at: 1).location == NSNotFound ? nil : Int(ns.substring(with: m.range(at: 1)))
            body(explicit ?? next, kind, m.range)
            if explicit == nil { next += 1 }
        }
    }
}

/// Text handed to an LLM (MCP results: errors, caveats, finding explanations) is English whatever the display
/// language is; what the app shows on screen stays in the display language (`loc`).
func locLLM(_ key: String) -> String {
    loc(key, localeCode: AppLanguage.english.rawValue)
}

/// `loc(_:)` in the language `code` (one of `AppLanguage`'s raw values) instead of the active one.
func loc(_ key: String, localeCode code: String) -> String {
    let value = AppLanguage.bundle(forLocaleCode: code)
        .localizedString(forKey: key, value: locMissingSentinel, table: nil)
    if value != locMissingSentinel {
        return value
    }
    // Keys are the Japanese source strings, so for Japanese the key itself is
    // the correct text. For any other language, a missing translation reads
    // better in English than in raw Japanese — try `en.lproj` before giving up.
    // (Without any `.lproj` resources, as in the standalone roamswitch-mcp
    // build, both lookups miss and this still returns the key, as before.)
    let english = AppLanguage.english.rawValue
    if code != AppLanguage.japanese.rawValue, code != english {
        let fallback = AppLanguage.bundle(forLocaleCode: english)
            .localizedString(forKey: key, value: locMissingSentinel, table: nil)
        if fallback != locMissingSentinel {
            return fallback
        }
    }
    return key
}

/// Items of a list inside a sentence ("理由: A、B"), joined with the display language's separator: 「、」 in Japanese,
/// "; " in English. Joining with a literal 「、」 put the Japanese comma into every language.
func locList(_ items: [String], localeCode code: String = AppLanguage.activeLocaleCode) -> String {
    items.joined(separator: loc("、", localeCode: code))
}

/// The catalog key of a bulleted line: 「・」 in Japanese, "• " in the other languages.
let locBulletKey = "・%@"

/// `text` as a line of a list, with the display language's bullet: 「・」 in Japanese, "• " in the other languages.
/// A literal 「・」 in front of the line put the Japanese bullet into every language.
func locBullet(_ text: String, localeCode code: String = AppLanguage.activeLocaleCode) -> String {
    String(format: loc(locBulletKey, localeCode: code), text)
}

/// 箇条の続きの行の字下げ。日本語は全角の空白、ほかの言語は ASCII の空白 2 つ(英語などに全角の空白を出さない)。
func locIndent(localeCode code: String = AppLanguage.activeLocaleCode) -> String {
    code == "ja" ? "\u{3000}" : "  "
}

extension Date {
    /// アプリの言語で書いた日時。CSV、JSON、記録の決まった形には使わない。
    func shown(date: Date.FormatStyle.DateStyle = .numeric, time: Date.FormatStyle.TimeStyle = .shortened, localeCode: String = AppLanguage.activeLocaleCode) -> String {
        formatted(Date.FormatStyle(date: date, time: time, locale: Locale(identifier: localeCode)))
    }
}

/// アプリの言語で書いたファイルや容量の大きさ。
func shownSize(_ bytes: Int64, localeCode: String = AppLanguage.activeLocaleCode) -> String {
    bytes.formatted(.byteCount(style: .file).locale(Locale(identifier: localeCode)))
}
