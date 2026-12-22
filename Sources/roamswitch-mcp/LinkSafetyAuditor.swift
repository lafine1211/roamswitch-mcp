// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.17 (build 253).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

public enum LinkRiskLevel: String, Codable, Equatable {
    case safe = "safe"
    case caution = "caution"
    case dangerous = "dangerous"

    public var label: String {
        switch self {
        case .safe: return loc("明らかな危険なし (Low Risk)")
        case .caution: return loc("注意 (Suspicious)")
        case .dangerous: return loc("危険 (High Risk)")
        }
    }
}

/// Language-independent identity of a risk factor. `title`/`detail` are
/// localized at analysis time, so any enforcement decision (see
/// `LinkAuditReport.verdict`) must key off this, never off the display text —
/// matching on the translated title silently broke `.block` for every UI
/// language except Japanese and English.
public enum LinkRiskFactorKind: String, Codable, Equatable {
    case invalidURL
    case plaintextHTTP
    case ipAddressHost
    case homograph
    case brandSubdomainSpoofing
    case highRiskTLD
    case nonStandardPort
    case phishingPathKeyword
    /// `https://apple.com@evil.example/`: the text before `@` is credentials, not the destination.
    case urlUserInfo
    /// bit.ly などの短縮URL。行き先は、接続しないと分からない。
    case urlShortener
    /// ブランド名に secure / login などの語を足した非公式ドメイン(paypa1-secure-login のように、似た文字へ置き換えたものも含む)。
    case brandComboSquat
    /// ホスト(または親ドメイン)が、端末内の脅威フィード(リンク保護と同じもの)に載っている。
    case threatFeed
    /// 公開のURLが、リダイレクトで、この端末や社内のアドレス(ループバック、プライベート、メタデータ)を指している。
    case redirectToInternal
    /// リダイレクトを追跡できなかった(接続できない、プロキシが必須の環境、名前が引けない)。安全とは言えない。
    case redirectNotTraced
    /// 使い捨てメールアドレス（Disposable Email）のドメイン。
    case disposableEmailDomain
    /// 自動生成・ボット風のメールアドレスのローカル部（末尾にランダム数字など）。
    case suspiciousEmailLocalPart
    /// メールドメインに MX レコードがない。
    case emailNoMX
    /// メールドメインに SPF レコード（v=spf1）がない。
    case emailNoSPF
    /// メールドメインに DMARC レコード（v=dmarc1）がない。
    case emailNoDMARC
    /// 発行から7日以内の新しいTLS証明書（他のリスク要因と重なる場合の補助シグナル）。
    case recentlyIssuedCertificate
    /// メールドメインのDNS問い合わせ（MX・SPF・DMARC）が失敗し、評価していない。「記録がない」とは別。
    case emailDNSNotChecked
}

public struct LinkRiskFactor: Identifiable, Codable, Equatable {
    public var id: String { title }
    public let title: String
    public let detail: String
    public let isSevere: Bool
    /// Optional so previously-encoded factors (no `kind` key) still decode.
    public let kind: LinkRiskFactorKind?

    public init(title: String, detail: String, isSevere: Bool, kind: LinkRiskFactorKind? = nil) {
        self.title = title
        self.detail = detail
        self.isSevere = isSevere
        self.kind = kind
    }
}

public struct LinkAuditReport: Equatable {
    public let originalURLString: String
    public let finalURLString: String
    public let redirectChain: [String]
    public let domain: String
    public let score: Int
    public let riskLevel: LinkRiskLevel
    public let riskFactors: [LinkRiskFactor]
    public let isHTTPS: Bool
    /// Why the redirect trace stopped at an address it refuses to connect to (an internal address, or a host that
    /// can be read two ways). Nil when it did not. The chain then ends with a `blocked:...` marker.
    public var redirectBlockedReason: String? = nil
}

/// Enforcement decision for the passive link guard — mirrors
/// `roamswitch-core::link_guard::Verdict` on Linux. `riskLevel` is for display;
/// this is what an interception layer would actually do.
public enum LinkGuardVerdict: String, Codable, Equatable {
    case allow, warn, block

    public var label: String {
        switch self {
        case .allow: return loc("リンク保護では問題として扱いません")
        case .warn: return loc("リンク保護なら警告を表示します")
        case .block: return loc("リンク保護ならこのサイトへの接続を遮断します")
        }
    }

    public var icon: String {
        switch self {
        case .allow: return "✓"
        case .warn: return "⚠️"
        case .block: return "🚫"
        }
    }
}

/// The user-selectable link-guard mode (menu picker + `LinkGuardManager`).
/// Lives here, not in `LinkGuardManager.swift`, so the roamswitch-mcp mirror and
/// its tests compile without that file's AppKit/Combine dependencies.
/// `off` removes the managed `/etc/hosts` section; `warn` pauses each matching
/// flow and asks allow/block, FAIL-CLOSED (blocked) when unanswered — see
/// `LinkGuardManager`; `block` sinkholes (Linux parity, the 1.7.2 default).
public enum LinkGuardMode: String, CaseIterable, Codable {
    case off, warn, block

    public var displayName: String {
        switch self {
        case .off: return loc("オフ")
        case .warn: return loc("確認してから通す (答えがなければ遮断)")
        case .block: return loc("明らかな詐欺サイトは自動でブロック (推奨)")
        }
    }
}

public extension LinkAuditReport {
    /// True when the diagnosed input was an email address (`mailto:local@domain`).
    var isEmailAddress: Bool {
        finalURLString.lowercased().hasPrefix("mailto:")
    }

    /// True when static checks found no issues, but redirect tracing could not connect,
    /// so safety is genuinely unknown rather than scored.
    var isUnverifiedRedirectOnly: Bool {
        !riskFactors.isEmpty && riskFactors.allSatisfy { $0.kind == .redirectNotTraced || $0.kind == .emailDNSNotChecked }
    }

    /// Only a Unicode/Punycode **homograph** host is ever `.block` from
    /// heuristics alone (matching Linux: feed hit OR brand homograph).
    /// Brand-in-subdomain impersonation, high-risk TLDs, etc. are `.warn`.
    var verdict: LinkGuardVerdict {
        let homograph = riskFactors.contains { factor in
            guard factor.isSevere else { return false }
            if let kind = factor.kind { return kind == .homograph }
            // Legacy factors encoded before `kind` existed.
            return factor.title.contains("ホモグラフ") || factor.title.lowercased().contains("homograph")
        }
        // The passive guard blocks a feed hit as well as a homograph (Linux: `Signals::clear_phishing`).
        let feedHit = riskFactors.contains { $0.kind == .threatFeed }
        if homograph || feedHit { return .block }
        if riskLevel == .dangerous || riskLevel == .caution || score < 60 { return .warn }
        return .allow
    }
}

public final class LinkSafetyAuditor {
    public static let shared = LinkSafetyAuditor()

    /// Whether a host (or a parent domain of it) is on the threat feed. The default reads the feed file this
    /// Mac already holds (see `localThreatFeedContains`); tests pass their own.
    public typealias ThreatFeedLookup = (String) -> Bool
    private let threatFeedLookup: ThreatFeedLookup

    public init(threatFeedLookup: @escaping ThreatFeedLookup = LinkSafetyAuditor.localThreatFeedContains) {
        self.threatFeedLookup = threatFeedLookup
    }

    // MARK: - Threat feed (the one the passive link guard uses; read from a local file, nothing is fetched)

    /// The host and each parent domain above the public suffix (a bare TLD is never a candidate), as
    /// `LinkFilterEngine.matches` walks them.
    static func threatFeedCandidates(_ host: String) -> Set<String> {
        var h = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while h.hasSuffix(".") { h.removeLast() }
        guard !h.isEmpty else { return [] }
        var out: Set<String> = [h]
        var rest = h[...]
        while let dot = rest.firstIndex(of: ".") {
            rest = rest[rest.index(after: dot)...]
            if !rest.contains(".") { break }
            out.insert(String(rest))
        }
        return out
    }

    /// The same answer as parsing the whole feed into a set and asking `LinkFilterEngine.matches`, without
    /// keeping the set: a manual check asks about one host now and then, so the file is read and dropped.
    /// One host per line, `#` starts a comment, `0.0.0.0 host` lines are tolerated. The feed is lower-case by
    /// construction (`build_threatfeed.sh`), so the search is for the lower-case name.
    ///
    /// The real feed is tens of megabytes, so this does not walk it line by line: it searches the bytes for
    /// each candidate name and parses only the few lines that contain one.
    static func threatFeedData(_ data: Data, contains host: String) -> Bool {
        let candidates = threatFeedCandidates(host)
        guard !candidates.isEmpty, !data.isEmpty else { return false }
        return data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> Bool in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return false }
            let count = raw.count
            for candidate in candidates {
                let needle = Array(candidate.utf8)
                var from = 0
                while from < count {
                    guard let found = needle.withUnsafeBufferPointer({ n in memmem(base + from, count - from, n.baseAddress, n.count) }) else { break }
                    let at = base.distance(to: found.assumingMemoryBound(to: UInt8.self))
                    // Most hits are the tail of a longer name (`x.<candidate>`): the byte before must start a
                    // token and the byte after must end one, or the line is not looked at.
                    func endsToken(_ b: UInt8) -> Bool { b == 10 || b == 13 || b == 32 || b == 9 }
                    let before: UInt8 = at == 0 ? 10 : base[at - 1]
                    let afterIndex = at + needle.count
                    let after: UInt8 = afterIndex < count ? base[afterIndex] : 10
                    guard endsToken(before), endsToken(after) || after == 35 || after == 46 else { from = at + 1; continue }
                    var lineStart = at
                    while lineStart > 0, base[lineStart - 1] != 10 { lineStart -= 1 }
                    var lineEnd = at + needle.count
                    while lineEnd < count, base[lineEnd] != 10 { lineEnd += 1 }
                    let line = String(decoding: UnsafeBufferPointer(start: base + lineStart, count: lineEnd - lineStart), as: UTF8.self)
                    if threatFeedEntry(ofLine: line) == candidate { return true }
                    from = lineEnd
                }
            }
            return false
        }
    }

    static func threatFeedText(_ text: String, contains host: String) -> Bool {
        threatFeedData(Data(text.utf8), contains: host)
    }

    /// The host a feed line names (lower-case, no trailing dot), nil for a blank or comment-only line.
    static func threatFeedEntry(ofLine raw: String) -> String? {
        let line = raw.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
        guard let token = line.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\r" }).last else { return nil }
        var entry = token.lowercased()
        while entry.hasSuffix(".") { entry.removeLast() }
        return entry.isEmpty ? nil : entry
    }

    /// The feed files this Mac can hold, newest source first: the copy the app refreshes every day, the seed
    /// inside the app, then the copy the helper publishes for the filter extension.
    static func threatFeedPaths() -> [String] {
        var paths: [String] = []
        if let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first {
            paths.append(support.appendingPathComponent("RoamSwitch/threatfeed/feed.txt").path)
        }
        if let bundled = Bundle.main.path(forResource: "feed", ofType: "txt") { paths.append(bundled) }
        paths.append("/Applications/RoamSwitch.app/Contents/Resources/feed.txt")
        paths.append("/Library/Application Support/RoamSwitch/linkfilter/feed.txt")
        return paths
    }

    /// `threatFeedText(_:contains:)` against the first feed file that can be read (false when there is none).
    public static func localThreatFeedContains(_ host: String) -> Bool {
        for path in threatFeedPaths() where FileManager.default.isReadableFile(atPath: path) {
            if let data = try? Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe) {
                return threatFeedData(data, contains: host)
            }
        }
        return false
    }

    private let highRiskTLDs: Set<String> = [
        "xyz", "top", "work", "click", "tk", "ml", "ga", "cf", "gq",
        "buzz", "fit", "rest", "surf", "casa", "bar", "icu", "cam",
        "online", "site", "shop", "cfd", "sbs", "vip"
    ]

    private let targetBrandKeywords: [String] = [
        "apple", "icloud", "google", "microsoft", "paypal", "amazon",
        "netflix", "line", "yahoo", "rakuten", "smbc", "mufg", "mizuho",
        "chase", "wellsfargo", "bankofamerica", "binance", "coinbase"
    ]

    /// 行き先を隠す短縮URLのサービス。接続せずに、行き先を読むことはできない。
    /// Also the names the check before a link opens looks up once (`ShortLink`). The Linux edition has the same (`URL_SHORTENERS`).
    /// What a short link takes off the score while its target is not known.
    static let shortenerPenalty = 25

    static let urlShorteners: [String] = [
        "bit.ly", "t.co", "tinyurl.com", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at",
        "t.ly", "rb.gy", "lnkd.in", "s.id", "tiny.cc", "bl.ink", "v.gd", "x.gd", "qr.ae", "shorte.st", "adf.ly",
        // The short links of QR Code Generator's dynamic QR codes (q-r.to resolves to the same addresses as qrco.de).
        "qrco.de", "q-r.to"
    ]

    private let suspiciousPathKeywords: [String] = [
        "verify", "login", "signin", "account-update", "secure-login",
        "confirm-identity", "password-reset", "auth-check", "billing-update"
    ]

    private let disposableEmailDomains: Set<String> = [
        "mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com",
        "temp-mail.org", "yopmail.com", "throwaway.email", "sharklasers.com",
        "trashmail.com", "getnada.com", "maildrop.cc", "dispostable.com",
        "mohmal.com", "burnermail.io", "mailnesia.com", "fakeinbox.com",
        "tempr.email", "emailondeck.com"
    ]

    private let highRiskSecondLevelDomains: Set<String> = [
        "my.id", "biz.id", "web.id"
    ]

    // MARK: - Synchronous Analysis (Offline / Fast)

    /// Restores an indicator that a threat report wrote in defanged form (`hxxps://evil[.]example/x`,
    /// `evil(dot)example`, `hxxp[:]//evil[.]example`) so it is analysed as the address it stands for.
    /// Only the common bracket / word spellings are undone; nothing else in the string is touched.
    /// The Linux `LinkSafetyAuditor::refang` does the same with the same cases.
    public static func refang(_ input: String) -> String {
        var s = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let rules: [(pattern: String, template: String)] = [
            (#"[\[\(\{]\s*(?:\.|dot)\s*[\]\)\}]"#, "."),
            (#"[\[\(\{]\s*(?:@|at)\s*[\]\)\}]"#, "@"),
            (#"[\[\(\{]\s*://\s*[\]\)\}]"#, "://"),
            (#"[\[\(\{]\s*:\s*[\]\)\}]"#, ":"),
            (#"^h(?:xx|x)ps://"#, "https://"),
            (#"^h(?:xx|x)p://"#, "http://"),
        ]
        for rule in rules {
            s = s.replacingOccurrences(of: rule.pattern, with: rule.template, options: [.regularExpression, .caseInsensitive])
        }
        return s
    }

    static func parseEmailAddress(_ input: String) -> (local: String, domain: String)? {
        var s = Self.refang(input)
        if s.lowercased().hasPrefix("mailto:") {
            s = String(s.dropFirst(7))
            if let q = s.firstIndex(of: "?") {
                s = String(s[..<q])
            }
        } else if s.contains("://") || s.contains("/") {
            return nil
        }
        let parts = s.split(separator: "@", omittingEmptySubsequences: false)
        guard parts.count == 2 else { return nil }
        let local = String(parts[0])
        let domain = String(parts[1]).lowercased()
        guard !local.isEmpty, !domain.isEmpty,
              !local.contains(where: \.isWhitespace),
              !domain.contains(where: \.isWhitespace),
              domain.contains("."),
              !domain.contains(":") else {
            return nil
        }
        return (local, domain)
    }

    static func isSuspiciousEmailLocalPart(_ local: String) -> Bool {
        let chars = Array(local)
        var idx = chars.count
        while idx > 0, chars[idx - 1].isASCII && chars[idx - 1].isNumber {
            idx -= 1
        }
        let trailingDigitsCount = chars.count - idx
        if trailingDigitsCount >= 4 && idx > 0 {
            let prefixHasLetter = chars[..<idx].contains { $0.isASCII && $0.isLetter }
            if prefixHasLetter {
                if trailingDigitsCount == 4, let year = Int(String(chars[idx...])), (1940...2029).contains(year) {
                    // Likely a birth or calendar year, not a random suffix.
                } else {
                    return true
                }
            }
        }
        let digitCount = chars.filter { $0.isASCII && $0.isNumber }.count
        if chars.count >= 8 && digitCount * 2 > chars.count {
            return true
        }
        let hasSep = chars.contains { $0 == "." || $0 == "-" || $0 == "_" }
        let hasLetter = chars.contains { $0.isASCII && $0.isLetter }
        if chars.count >= 20 && !hasSep && hasLetter && digitCount > 0 {
            return true
        }
        return false
    }

    public func analyzeURL(_ urlString: String) -> LinkAuditReport {
        if let email = Self.parseEmailAddress(urlString) {
            return analyzeEmail(original: urlString, local: email.local, domain: email.domain)
        }
        let trimmed = Self.refang(urlString)
        let normalized = trimmed.hasPrefix("http://") || trimmed.hasPrefix("https://") ? trimmed : "https://" + trimmed

        guard let url = URL(string: normalized), let host = url.host?.lowercased() else {
            return LinkAuditReport(
                originalURLString: urlString,
                finalURLString: urlString,
                redirectChain: [],
                domain: loc("無効なURL"),
                score: 0,
                riskLevel: .dangerous,
                riskFactors: [LinkRiskFactor(title: loc("不正なURL形式"), detail: loc("URLの構造が無効または解析不能です。"), isSevere: true, kind: .invalidURL)],
                isHTTPS: false
            )
        }

        var riskFactors: [LinkRiskFactor] = []
        var penaltyScore = 0

        // 1. Check Protocol (HTTPS vs HTTP)
        let isHTTPS = url.scheme?.lowercased() == "https"
        if !isHTTPS {
            penaltyScore += 25
            riskFactors.append(LinkRiskFactor(
                title: loc("暗号化なし (HTTP通信)"),
                detail: loc("通信が暗号化されていないため、盗聴や改ざんのリスクがあります。"),
                isSevere: false,
                kind: .plaintextHTTP
            ))
        }

        // 2. Check for IP address instead of domain name
        if isIPAddress(host) {
            penaltyScore += 45
            if Self.isObfuscatedIPv4Host(host) {
                riskFactors.append(LinkRiskFactor(
                    title: loc("IPアドレス直打ちURL（数値表記で偽装）"),
                    detail: loc("接続先が 2130706433 や 0x7f.1 のような10進・16進・省略形の数値で書かれています。ブラウザはこれを IP アドレスとして解釈するため、ドメイン名に見せかけて接続先を隠す手口で使われます。"),
                    isSevere: true,
                    kind: .ipAddressHost
                ))
            } else {
                riskFactors.append(LinkRiskFactor(
                    title: loc("IPアドレス直打ちURL"),
                    detail: loc("ドメイン名ではなくIPアドレス（例: http://45.33.x.x）を直接指定している不審な接続先です。"),
                    isSevere: true,
                    kind: .ipAddressHost
                ))
            }
        }

        // 2a'. The host (or a parent domain) is on the threat feed the passive link guard also uses. A raw IP is
        // not looked up: the feed lists domains, and an address would only match through its trailing octets.
        if !isIPAddress(host), threatFeedLookup(host) {
            penaltyScore += 60
            riskFactors.append(LinkRiskFactor(
                title: loc("脅威フィードに載っているドメイン"),
                detail: loc("このドメイン（または親ドメイン）は、このMacにあるフィッシング・脅威フィードに載っています。開かないでください。照合はMac内のファイルを読むだけで、URLを外部へ送信することはありません。"),
                isSevere: true,
                kind: .threatFeed
            ))
        }

        // 2b. Credentials in the authority: what precedes "@" is not the destination.
        if let userInfo = url.user, !userInfo.isEmpty {
            // "apple.com@evil.example" reads as apple.com at a glance; a dotted user part is the lookalike case.
            let looksLikeHost = userInfo.contains(".")
            penaltyScore += looksLikeHost ? 45 : 30
            riskFactors.append(LinkRiskFactor(
                title: looksLikeHost ? loc("URLの@より前にドメイン名風の文字列（接続先の偽装）") : loc("URLにユーザー情報（@）が含まれています"),
                detail: loc("「https://正規サイト@別のサイト/」の形では、@より前は認証情報であり接続先は@より後ろです。正規サイトのURLに見せかけて別のサイトへ誘導する手口で使われます。"),
                isSevere: looksLikeHost,
                kind: .urlUserInfo
            ))
        }

        // 3. Check for Homograph / Punycode Attacks (e.g. xn--...)
        if host.hasPrefix("xn--") || containsNonASCII(host) {
            penaltyScore += 50
            riskFactors.append(LinkRiskFactor(
                title: loc("ホモグラフ攻撃の疑い (Unicode偽装ドメイン)"),
                detail: loc("見た目が正規ドメインに酷似したキリル文字やPunycode（xn--）が使用されている詐欺ドメインの疑いがあります。"),
                isSevere: true,
                kind: .homograph
            ))
        }

        // 4. Check for Subdomain Spoofing (e.g. apple.com.secure-auth.xyz)
        if let spoofedBrand = detectSubdomainSpoofing(host: host) {
            penaltyScore += 50
            riskFactors.append(LinkRiskFactor(
                title: String(format: loc("ブランド名偽装の疑い (%@)"), spoofedBrand),
                detail: String(format: loc("「%@」の正規ドメインではなく、サブドメインにブランド名を含めたフィッシングドメインです。"), spoofedBrand),
                isSevere: true,
                kind: .brandSubdomainSpoofing
            ))
        }

        // 4b. 短縮URL(行き先が分からない)。The analysis here does not follow it; the redirect-following variant
        // (`analyzeURLWithRedirects`) drops this factor once the target is known, or says the target could not be traced.
        if Self.urlShorteners.contains(where: { host == $0 || host.hasSuffix("." + $0) }) {
            penaltyScore += Self.shortenerPenalty
            riskFactors.append(LinkRiskFactor(
                title: loc("短縮URLです(行き先が分かりません)"),
                detail: loc("短縮URLの行き先はURLからは分かりません(この確認は行き先を追いません)。短縮URLは危険なサイトへの誘導にも使われます。送り主に心当たりがなければ、開かないでください。"),
                isSevere: false,
                kind: .urlShortener
            ))
        }

        // 4c. ブランド名に secure / login などの語を足した非公式ドメイン(paypa1-secure-login など)
        if LinkFilterEngine.isBrandComboSquat(host) {
            penaltyScore += 45
            riskFactors.append(LinkRiskFactor(
                title: loc("ブランド名に「secure」「login」などの語を足した非公式ドメイン"),
                detail: loc("ブランド名を、そのまま、または数字や似た文字に置き換えて書き、「secure」「login」などの語を足した形です。フィッシング詐欺サイトの可能性が高いです。"),
                isSevere: true,
                kind: .brandComboSquat
            ))
        }

        // 5. Check High-Risk TLDs (.xyz, .top, etc.)
        let tld = (host as NSString).pathExtension.lowercased()
        if highRiskTLDs.contains(tld) {
            penaltyScore += 30
            riskFactors.append(LinkRiskFactor(
                title: String(format: loc("高リスクTLD (.%@)"), tld),
                detail: String(format: loc("フィッシング詐欺やスパムメールで頻繁に悪用されるドメイン末尾（.%@）です。"), tld),
                isSevere: false,
                kind: .highRiskTLD
            ))
        }

        // 6. Check for Non-standard Ports (e.g. :8080, :4444)
        if let port = url.port, port != 80, port != 443, port != 8080, port != 8443 {
            penaltyScore += 25
            riskFactors.append(LinkRiskFactor(
                title: String(format: loc("非標準ポート指定 (Port %d)"), port),
                detail: loc("Web標準（80/443）以外の特殊ポートへの通信を要求しています。"),
                isSevere: false,
                kind: .nonStandardPort
            ))
        }

        // 7. Check for Phishing Path Keywords
        let pathAndQuery = (url.path + (url.query ?? "")).lowercased()
        for kw in suspiciousPathKeywords {
            if pathAndQuery.contains(kw) && (tld.isEmpty || highRiskTLDs.contains(tld) || isIPAddress(host)) {
                penaltyScore += 20
                riskFactors.append(LinkRiskFactor(
                    title: String(format: loc("認証・アカウント詐取キーワード (%@)"), kw),
                    detail: loc("アカウント認証や決済情報を詐取するためのページURL構造が見られます。"),
                    isSevere: true,
                    kind: .phishingPathKeyword
                ))
                break
            }
        }

        let calculatedScore = max(0, 100 - penaltyScore)
        let hasSevere = riskFactors.contains { $0.isSevere }
        let riskLevel: LinkRiskLevel
        if calculatedScore >= 80 && riskFactors.isEmpty {
            riskLevel = .safe
        } else if hasSevere || calculatedScore < 50 {
            riskLevel = .dangerous
        } else {
            riskLevel = .caution
        }

        return LinkAuditReport(
            originalURLString: urlString,
            finalURLString: normalized,
            redirectChain: [],
            domain: host,
            score: calculatedScore,
            riskLevel: riskLevel,
            riskFactors: riskFactors,
            isHTTPS: isHTTPS
        )
    }

    private func analyzeEmail(original: String, local: String, domain: String) -> LinkAuditReport {
        var riskFactors: [LinkRiskFactor] = []
        var penaltyScore = 0

        if !isIPAddress(domain), threatFeedLookup(domain) {
            penaltyScore += 60
            riskFactors.append(LinkRiskFactor(
                title: loc("脅威フィードに載っているドメイン"),
                detail: loc("このドメイン（または親ドメイン）は、このMacにあるフィッシング・脅威フィードに載っています。開かないでください。照合はMac内のファイルを読むだけで、URLを外部へ送信することはありません。"),
                isSevere: true,
                kind: .threatFeed
            ))
        }

        if domain.hasPrefix("xn--") || containsNonASCII(domain) {
            penaltyScore += 50
            riskFactors.append(LinkRiskFactor(
                title: loc("ホモグラフ攻撃の疑い (Unicode偽装ドメイン)"),
                detail: loc("見た目が正規ドメインに酷似したキリル文字やPunycode（xn--）が使用されている詐欺ドメインの疑いがあります。"),
                isSevere: true,
                kind: .homograph
            ))
        }

        if let spoofedBrand = detectSubdomainSpoofing(host: domain) {
            penaltyScore += 50
            riskFactors.append(LinkRiskFactor(
                title: String(format: loc("ブランド名偽装の疑い (%@)"), spoofedBrand),
                detail: String(format: loc("「%@」の正規ドメインではなく、サブドメインにブランド名を含めたフィッシングドメインです。"), spoofedBrand),
                isSevere: true,
                kind: .brandSubdomainSpoofing
            ))
        }

        if LinkFilterEngine.isBrandComboSquat(domain) {
            penaltyScore += 45
            riskFactors.append(LinkRiskFactor(
                title: loc("ブランド名に「secure」「login」などの語を足した非公式ドメイン"),
                detail: loc("ブランド名を、そのまま、または数字や似た文字に置き換えて書き、「secure」「login」などの語を足した形です。フィッシング詐欺サイトの可能性が高いです。"),
                isSevere: true,
                kind: .brandComboSquat
            ))
        }

        if disposableEmailDomains.contains(where: { domain == $0 || domain.hasSuffix("." + $0) }) {
            penaltyScore += 35
            riskFactors.append(LinkRiskFactor(
                title: loc("使い捨てメールアドレスのドメイン"),
                detail: loc("一時的な使い捨てメールサービスとして知られるドメインです。正規の法人連絡先としては不自然で、スパムやフィッシングで悪用されます。"),
                isSevere: false,
                kind: .disposableEmailDomain
            ))
        }

        let tld = (domain as NSString).pathExtension.lowercased()
        if let sld = highRiskSecondLevelDomains.first(where: { domain == $0 || domain.hasSuffix("." + $0) }) {
            penaltyScore += 30
            riskFactors.append(LinkRiskFactor(
                title: String(format: loc("高リスクドメイン (.%@)"), sld),
                detail: String(format: loc("スパム・使い捨てメール・フィッシングで頻繁に悪用されるドメインゾーン（.%@）です。"), sld),
                isSevere: false,
                kind: .highRiskTLD
            ))
        } else if highRiskTLDs.contains(tld) {
            penaltyScore += 30
            riskFactors.append(LinkRiskFactor(
                title: String(format: loc("高リスクTLD (.%@)"), tld),
                detail: String(format: loc("フィッシング詐欺やスパムメールで頻繁に悪用されるドメイン末尾（.%@）です。"), tld),
                isSevere: false,
                kind: .highRiskTLD
            ))
        }

        if Self.isSuspiciousEmailLocalPart(local) {
            penaltyScore += 15
            riskFactors.append(LinkRiskFactor(
                title: loc("自動生成・ボット風のメールアドレス（ローカル部）"),
                detail: loc("ユーザー名末尾の連続した数字やランダムな文字列など、使い捨てアカウントや自動生成ボットに多いパターンです。"),
                isSevere: false,
                kind: .suspiciousEmailLocalPart
            ))
        }

        let calculatedScore = max(0, 100 - penaltyScore)
        let hasSevere = riskFactors.contains { $0.isSevere }
        let riskLevel: LinkRiskLevel
        if calculatedScore >= 80 && riskFactors.isEmpty {
            riskLevel = .safe
        } else if hasSevere || calculatedScore < 50 {
            riskLevel = .dangerous
        } else {
            riskLevel = .caution
        }

        return LinkAuditReport(
            originalURLString: original,
            finalURLString: "mailto:\(local)@\(domain)",
            redirectChain: [],
            domain: domain,
            score: calculatedScore,
            riskLevel: riskLevel,
            riskFactors: riskFactors,
            isHTTPS: false
        )
    }

    // The redirect-following variant (`analyzeURLWithRedirects`) lives in LinkRedirectTrace.swift: it needs the
    // address classifier and the connection pin of the event forwarder, which the MCP server does not link.

    // MARK: - Helper Algorithms

    private func isIPAddress(_ host: String) -> Bool {
        if host.contains(":") { return true } // IPv6
        return Self.isNumericIPv4Host(host)
    }

    /// Whether a host is made only of numbers the way `inet_aton` reads them: one to four
    /// dot-separated labels, each decimal (`2130706433`, `0177`) or `0x`-hex. A real domain
    /// always ends in a letter TLD, so an all-numeric host is an IP address even when it is
    /// not written as dotted decimal (`http://2130706433/`, `http://0x7f.1/`).
    static func isNumericIPv4Host(_ host: String) -> Bool {
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard (1...4).contains(labels.count) else { return false }
        return labels.allSatisfy { label in
            let l = label.lowercased()
            if l.hasPrefix("0x") { return l.count > 2 && l.dropFirst(2).allSatisfy(\.isHexDigit) }
            return !l.isEmpty && l.allSatisfy { $0.isASCII && $0.isNumber }
        }
    }

    /// An all-numeric host that is not plain dotted decimal (`192.168.1.1`): decimal/hex
    /// integers, hex or octal labels, or fewer than four labels.
    static func isObfuscatedIPv4Host(_ host: String) -> Bool {
        guard isNumericIPv4Host(host) else { return false }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        if labels.count != 4 { return true }
        return labels.contains { label in
            let l = label.lowercased()
            if l.hasPrefix("0x") { return true }
            if l.count > 1 && l.hasPrefix("0") { return true } // octal
            guard let n = Int(l) else { return true }
            return n > 255
        }
    }

    private func containsNonASCII(_ str: String) -> Bool {
        str.unicodeScalars.contains { !$0.isASCII }
    }

    /// 名前が日常語でもあるブランド(`line`)。それだけでは根拠にならない(`line-art.example.com`)ので、
    /// フィッシングページが添える語(`login-line.example.net`)と一緒のときだけ数える。
    private let ambiguousBrandKeywords: Set<String> = ["line"]

    /// ブランド名が、本物の名前の中に入っている置き場(ブランド自身が作る名前だけを入れる)。
    private let officialBrandInfrastructure: [String] = ["push-apple.com.akadns.net", "dual-s-msedge.net"]

    /// ブランド名の隣に、フィッシングページが置く語。
    private let phishingPageWords: Set<String> = [
        "security", "secure", "support", "verify", "verification", "login", "signin", "account", "update",
        "confirm", "alert", "service", "help", "billing", "password", "unlock", "suspended", "restore", "recover",
    ]

    /// サブドメインの部分に、ブランド名が「1つの語として」あるか。語は ASCII の英字の連なりで、`.` や `-` や数字で区切る。
    /// `online` や `pipeline` は `line` を含むだけで、ブランドではない(部分一致にしない)。
    private static let countrySecondLevelLabels: Set<String> = ["co", "com", "net", "org", "ac", "or", "ne", "go", "gov", "edu", "ltd"]

    private func detectSubdomainSpoofing(host: String) -> String? {
        let parts = host.split(separator: ".")
        guard parts.count >= 3 else { return nil }
        // Apple の名前を、Akamai の DNS に置いたもの。誰でも登録できる名前ではなく、Apple と Akamai が作る。
        // `webcourier-vs.push-apple.com.akadns.net` は、Apple のプッシュ通知、Web の通知、パスキーの中継に使われる。
        // `dual-s-msedge.net` は Microsoft の配信網で、`teams.office.com` の CNAME の行き先
        // (`teams-office-com.s-0005.dual-s-msedge.net`)。Teams の会議で `teams-cloud-microsoft.s-0005.dual-s-msedge.net` が出る。
        if officialBrandInfrastructure.contains(where: { host == $0 || host.hasSuffix("." + $0) }) { return nil }

        // 国が国コードの下に置く 2 段目(`co.jp`、`com.au`、`co.uk`)があるときは、登録された名前は 3 つ目までになる。
        // 2 つ目までとすると、`screen.rakuten.co.jp` や `jobs.amazon.co.za` の `rakuten` や `amazon` が、
        // 公式のドメインの名前ではなく、`co.jp` の下のサブドメインの語に数えられる(Umbrella 上位 100 万の名前で 1,800 件近く)。
        let isCountrySecondLevel = parts.count >= 3
            && parts[parts.count - 1].count == 2
            && Self.countrySecondLevelLabels.contains(String(parts[parts.count - 2]))
        let registeredLabelCount = isCountrySecondLevel ? 3 : 2
        let actualDomainAndTLD = parts.suffix(registeredLabelCount).joined(separator: ".")
        var words = Set<String>()
        for label in parts.dropLast(registeredLabelCount) {
            for word in label.split(whereSeparator: { !($0.isASCII && $0.isLetter) }) {
                words.insert(word.lowercased())
            }
        }
        let hasPhishingWord = !words.isDisjoint(with: phishingPageWords)

        for brand in targetBrandKeywords {
            guard words.contains(brand), !actualDomainAndTLD.contains(brand) else { continue }
            if ambiguousBrandKeywords.contains(brand) && !hasPhishingWord { continue }
            return brand
        }
        return nil
    }
}
