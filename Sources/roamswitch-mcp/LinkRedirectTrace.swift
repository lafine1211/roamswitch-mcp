// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.19 (build 255).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// Follows the redirects of a link for the URL safety check (HEAD only, at most 5 hops), connecting only to
/// addresses that passed the address classifier of the event forwarder (`FwdEgress`, the macOS port of Linux
/// `webhook_guard.rs`).
///
/// Every hop, the first URL included, is vetted before anything connects:
///   - a host written as an address in any form `inet_aton` reads (`2130706433`, `0x7f000001`, `127.1`,
///     `::ffff:127.0.0.1`) is classified as the address it stands for;
///   - a name is resolved here and EVERY address it returns must be public (loopback, RFC 1918, link-local,
///     CGNAT 100.64/10, ULA fc00::/7, the cloud metadata addresses 169.254.169.254, fd00:ec2::254 and
///     100.100.100.200 are all refused);
///   - the connection is then pinned to the addresses that were checked (`curl --resolve`), so a DNS answer that
///     changes between the check and the connection (DNS rebinding) is not used;
///   - a host that could be read two ways (a `\`, a second `@`, non-ASCII, percent-encoded) is refused, because
///     the pin applies only to the host curl itself sees.
/// A refused hop ends the trace and leaves a `blocked:...` entry at the end of the chain.
struct LinkRedirectTracer {
    static let maxHops = 5
    static let blockedInternalMarker = "blocked:internal"
    static let blockedAmbiguousMarker = "blocked:ambiguous"

    /// Why a hop was refused.
    enum Block: Equatable {
        /// `host` points at `address`, which is not a public address.
        case internalAddress(host: String, address: String, category: FwdEgress.Category)
        case ambiguousHost(String)

        var marker: String {
            switch self {
            case .internalAddress: return LinkRedirectTracer.blockedInternalMarker
            case .ambiguousHost: return LinkRedirectTracer.blockedAmbiguousMarker
            }
        }

        var reason: String {
            switch self {
            case .internalAddress(let host, let address, let category):
                return String(format: loc("%1$@ は内部のアドレス %2$@（%3$@）を指しているため、接続して調べるのをここでやめました。"),
                              host, address, category.label)
            case .ambiguousHost(let host):
                return String(format: loc("%@ のホストは、読み方によって違う宛先になる書き方のため、接続して調べるのをここでやめました。"), host)
            }
        }
    }

    enum Vetting: Equatable {
        /// Connect. `pinConfig` is the curl config line that pins the verified addresses (empty for a literal address).
        case ok(pinConfig: String)
        case blocked(Block)
        /// Nothing to connect to (not http(s), no host): the trace just ends.
        case stop
        /// The name did not resolve: the trace ends, and the report says the redirects could not be traced.
        case unresolved
    }

    enum Response: Equatable {
        case redirect(location: String)
        case final(status: Int)
        case finalWithCert(status: Int, issuedAt: Date)
        case failed
    }

    struct Trace: Equatable {
        /// The URLs in order; a refused hop ends it with a `blocked:...` entry.
        var chain: [String]
        var block: Block?
        /// A hop could not be reached (no connection, a proxy that is required, a name that did not resolve), so what
        /// the link redirects to is not known. The report says so and does not call the link safe.
        var untraced = false
        /// TLS certificate `NotBefore` date observed on the final hop, if HTTPS.
        var certIssuedAt: Date? = nil

        /// The chain without the marker: the URLs that were (or would have been) reached.
        var urls: [String] { chain.filter { !$0.hasPrefix("blocked:") } }
    }

    typealias Fetch = (_ url: URL, _ pinConfig: String) async -> Response

    var resolve: FwdEgress.Resolver = FwdEgress.systemResolve
    var fetch: Fetch = LinkRedirectTracer.curlHead

    // MARK: Vetting

    /// `dns: false` classifies only a host written as an address (used for a URL that will not be fetched).
    func vet(_ url: URL, dns: Bool = true) -> Vetting {
        let text = url.absoluteString
        guard let c = URLComponents(string: text), let scheme = c.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let rawHost = c.host, !rawHost.isEmpty else { return .stop }
        if FwdEgress.isAmbiguousHost(text, parsedHost: rawHost) { return .blocked(.ambiguousHost(rawHost)) }
        let bare = rawHost.hasPrefix("[") ? String(rawHost.dropFirst().dropLast()) : rawHost
        let port = UInt16(exactly: c.port ?? (scheme == "https" ? 443 : 80)) ?? 0

        if let literal = FwdEgress.parseHostIP(bare) {
            if let cat = FwdEgress.classify(literal) {
                return .blocked(.internalAddress(host: bare, address: literal.description, category: cat))
            }
            return .ok(pinConfig: "")
        }
        if FwdEgress.metadataHosts.contains(bare.lowercased()) {
            return .blocked(.internalAddress(host: bare, address: bare, category: .metadata))
        }
        guard dns else { return .ok(pinConfig: "") }
        guard case .success(let addrs) = resolve(bare, port), !addrs.isEmpty else { return .unresolved }
        for ip in addrs {
            if let cat = FwdEgress.classify(ip) {
                return .blocked(.internalAddress(host: bare, address: ip.description, category: cat))
            }
        }
        let list = addrs.map(\.bracketed).joined(separator: ",")
        return .ok(pinConfig: "resolve = \(FwdCurl.quote("\(bare):\(port):\(list)"))\n")
    }

    // MARK: Trace

    func trace(from initialURL: URL) async -> Trace {
        var trace = Trace(chain: [initialURL.absoluteString], block: nil)
        var current = initialURL
        switch vet(current) {
        case .blocked(let b):
            trace.chain.append(b.marker)
            trace.block = b
            return trace
        case .stop:
            return trace
        case .unresolved:
            trace.untraced = true
            return trace
        case .ok(let pin):
            var pinConfig = pin
            for hop in 0..<Self.maxHops {
                let response = await fetch(current, pinConfig)
                if response == .failed { trace.untraced = true }
                if case .finalWithCert(_, let issuedAt) = response {
                    trace.certIssuedAt = issuedAt
                }
                guard case .redirect(let location) = response,
                      let next = URL(string: location, relativeTo: current)?.absoluteURL else { break }
                trace.chain.append(next.absoluteString)
                current = next
                // The URL after the last fetched hop is only shown, never connected to: no DNS for it.
                switch vet(next, dns: hop < Self.maxHops - 1) {
                case .blocked(let b):
                    trace.chain.append(b.marker)
                    trace.block = b
                    return trace
                case .stop:
                    return trace
                case .unresolved:
                    trace.untraced = true
                    return trace
                case .ok(let p):
                    pinConfig = p
                }
            }
            return trace
        }
    }

    // MARK: Fetch (curl HEAD, pinned)

    /// HEAD through `/usr/bin/curl`: no redirect is followed, only http(s), no proxy (the pin would not apply
    /// through one), no `.curlrc`. The URL stays out of argv (it is read from stdin as a config).
    static let curlHead: Fetch = { url, pinConfig in
        let cfg = "proto = \"=http,https\"\nhead\nsilent\nverbose\nconnect-timeout = 3\nmax-time = 3\nnoproxy = \"*\"\n"
            + "header = \"User-Agent: roamswitch-link-check\"\nurl = \(FwdCurl.quote(url.absoluteString))\n" + pinConfig
        return await Task.detached(priority: .utility) { () -> Response in
            // curl's own limits are `connect-timeout = 3` and `max-time = 3`; 8 s is those plus the start. One that does not
            // end by itself is ended with what it started (TimedProcess) and the hop is "failed". The config goes in on stdin.
            guard let r = TimedProcess.run("/usr/bin/curl", ["-q", "--config", "-"], environment: ["PATH": "/usr/bin:/bin"],
                                           input: Data(cfg.utf8), timeout: 8, outputLimit: 64 * 1024), !r.timedOut else { return .failed }
            let parsed = LinkRedirectTracer.parseHeaders(r.stdoutText)
            if case .final(let status) = parsed, let issuedAt = LinkRedirectTracer.parseCertStartDate(r.stderrText) {
                return .finalWithCert(status: status, issuedAt: issuedAt)
            }
            return parsed
        }.value
    }

    static func parseCertStartDate(_ stderrText: String) -> Date? {
        for rawLine in stderrText.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let range = line.range(of: "start date:", options: .caseInsensitive) else { continue }
            let dateStr = line[range.upperBound...].trimmingCharacters(in: .whitespaces)
            for format in ["MMM d HH:mm:ss yyyy 'GMT'", "MMM dd HH:mm:ss yyyy 'GMT'", "yyyy-MM-dd HH:mm:ss 'GMT'"] {
                let df = DateFormatter()
                df.locale = Locale(identifier: "en_US_POSIX")
                df.timeZone = TimeZone(secondsFromGMT: 0)
                df.dateFormat = format
                if let d = df.date(from: dateStr) {
                    return d
                }
            }
        }
        return nil
    }

    /// The last status line and its `Location` header, from the header block curl printed for the HEAD.
    static func parseHeaders(_ text: String) -> Response {
        var status: Int?
        var location: String?
        for rawLine in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.uppercased().hasPrefix("HTTP/") {
                let parts = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
                status = parts.count >= 2 ? Int(parts[1]) : nil
                location = nil
            } else if let colon = line.firstIndex(of: ":"), line[..<colon].lowercased() == "location" {
                location = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            }
        }
        guard let status else { return .failed }
        if [301, 302, 303, 307, 308].contains(status), let location, !location.isEmpty { return .redirect(location: location) }
        return .final(status: status)
    }
}

struct EmailDNSChecker {
    enum QueryResult: Equatable {
        case records([String])
        case unavailable
    }

    typealias Query = (_ recordType: String, _ name: String) async -> QueryResult

    var query: Query = EmailDNSChecker.digQuery

    static func isValidDNSName(_ name: String) -> Bool {
        guard !name.isEmpty, !name.hasPrefix("-"), !name.hasPrefix("+") else { return false }
        return name.unicodeScalars.allSatisfy { s in
            (s >= "a" && s <= "z") || (s >= "A" && s <= "Z") || (s >= "0" && s <= "9") || s == "." || s == "_" || s == "-"
        }
    }

    static let digQuery: Query = { recordType, name in
        guard isValidDNSName(name) else { return .unavailable }
        return await Task.detached(priority: .utility) { () -> QueryResult in
            // `+short` prints nothing for a name that has no such record, for NXDOMAIN and for SERVFAIL or REFUSED alike,
            // and dig ends with 0 in all of them: a failed lookup would read as "no record". The header's status says which.
            guard let r = TimedProcess.run(
                "/usr/bin/dig",
                ["+noall", "+comments", "+answer", "+time=2", "+tries=1", recordType, name],
                environment: ["PATH": "/usr/bin:/bin"],
                timeout: 5,
                outputLimit: 16 * 1024
            ), !r.timedOut, r.status == 0 else {
                return .unavailable
            }
            return parseDig(r.stdoutText)
        }.value
    }

    /// Only NOERROR (the record is there, or the name has none) and NXDOMAIN (no such name) are answers. SERVFAIL, REFUSED,
    /// anything else, and an output with no status line (a timeout, "connection timed out") mean the lookup did not happen.
    static func parseDig(_ text: String) -> QueryResult {
        var status: String?
        var answers: [String] = []
        for raw in text.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if let r = line.range(of: "status: ") {
                status = String(line[r.upperBound...].prefix { $0.isLetter })
            } else if !line.isEmpty, !line.hasPrefix(";") {
                answers.append(line)
            }
        }
        guard let status, status == "NOERROR" || status == "NXDOMAIN" else { return .unavailable }
        return .records(answers)
    }
}

extension LinkSafetyAuditor {
    static var shortenerNotTracedDetail: String {
        loc("この短縮URLの行き先を追えませんでした(オフライン、プロキシが必須の環境、転送を返さないサービスなど)。短縮URLは危険なサイトへの誘導にも使われます。送り主に心当たりがなければ、開かないでください。")
    }

    /// The static analysis of `urlString`, plus the redirect chain it leads to (HEAD, at most 5 hops),
    /// or MX/SPF/DMARC DNS checks when `urlString` is an email address.
    public func analyzeURLWithRedirects(_ urlString: String) async -> LinkAuditReport {
        await analyzeURLWithRedirects(urlString, tracer: LinkRedirectTracer(), emailDNS: EmailDNSChecker())
    }

    func analyzeURLWithRedirects(_ urlString: String, tracer: LinkRedirectTracer, emailDNS: EmailDNSChecker = EmailDNSChecker(), now: Date = Date()) async -> LinkAuditReport {
        let baseReport = analyzeURL(urlString)
        if baseReport.isEmailAddress, !baseReport.isUnreadable {
            return await analyzeEmailWithDNS(baseReport, emailDNS: emailDNS)
        }
        guard !baseReport.isUnreadable, let url = URL(string: baseReport.finalURLString) else { return baseReport }

        // Safely trace redirects without executing page content or downloading full payload
        let trace = await tracer.trace(from: url)
        let urls = trace.urls
        let shortLink = baseReport.riskFactors.contains { $0.kind == .urlShortener }
        let hasCertSignal = trace.certIssuedAt != nil && !baseReport.riskFactors.isEmpty
        guard urls.count > 1 || trace.block != nil || trace.untraced || shortLink || hasCertSignal else { return baseReport }

        var factors = baseReport.riskFactors
        var score = baseReport.score
        var finalURL = baseReport.finalURLString
        var domain = baseReport.domain
        var isHTTPS = baseReport.isHTTPS, schemeGiven = baseReport.schemeGiven
        // A short link: once the trace knows where it leads, the target is judged below and "target unknown" no longer holds
        // (its penalty is given back). When the trace could not get there, the factor says so instead of the offline wording.
        if factors.contains(where: { $0.kind == .urlShortener }) {
            if urls.count > 1 {
                factors.removeAll { $0.kind == .urlShortener }
                score = min(100, score + LinkSafetyAuditor.shortenerPenalty)
            } else {
                factors = factors.map { f in
                    f.kind == .urlShortener
                        ? LinkRiskFactor(title: f.title, detail: Self.shortenerNotTracedDetail, isSevere: f.isSevere, kind: f.kind)
                        : f
                }
            }
        }
        // 転送先がアプリなどを開くアドレスなら、Web のリンクとしては調べない。その手前までの Web の宛先を調べる。
        let schemes = urls.map { URL(string: $0)?.scheme?.lowercased() ?? String($0.prefix { $0 != ":" }) }
        let web = zip(urls, schemes).filter { ["http", "https"].contains($0.1) }.map(\.0)
        if urls.count > 1, let last = urls.last, let scheme = schemes.last, last != web.last {
            let shown = String(scheme.filter { $0.isASCII && ($0.isLetter || $0.isNumber || "+.-".contains($0)) }.prefix(40)) + ":"
            score = min(score, 75)
            factors.append(LinkRiskFactor(title: loc("Webページ以外を開くアドレスに転送されます"),
                                          detail: String(format: loc("このリンクは、アプリなど、Webページ以外を開くアドレス(%@)に転送されます。開く先に心当たりがなければ、開かないでください。"), shown),
                                          isSevere: false, kind: .redirectToApp))
            finalURL = last
        }
        if web.count > 1, let lastURL = web.last {
            let finalReport = analyzeURL(lastURL)
            for factor in finalReport.riskFactors where !factors.contains(where: { $0.title == factor.title }) {
                factors.append(factor)
            }
            score = min(score, finalReport.score)
            if lastURL == urls.last { finalURL = lastURL }
            domain = URL(string: lastURL)?.host ?? finalReport.domain
            isHTTPS = URL(string: lastURL)?.scheme?.lowercased() == "https"
            schemeGiven = true   // 転送先の URL には種類が書いてある
        }
        // A public link that sends you to an internal address (a request-forgery trick, or a lure into a local service).
        if urls.count > 1, case .internalAddress? = trace.block {
            score = max(0, score - 30)
            factors.append(LinkRiskFactor(
                title: loc("リダイレクト先が内部のアドレス"),
                detail: loc("このリンクは、リダイレクトで、この端末や社内のネットワークのアドレスへ誘導します。外部のサイトが内部のサービスへ接続させる手口で使われます。"),
                isSevere: false,
                kind: .redirectToInternal
            ))
        }

        // The check connects directly (the connection is pinned to the checked addresses), never through a proxy. Where
        // that is not possible (a required proxy, offline, a host that does not answer) the redirects are not known:
        // the report says so, and a link that could not be checked is not shown as safe.
        if trace.untraced {
            score = min(score, 75)
            factors.append(LinkRiskFactor(
                title: loc("リダイレクト先を確認できませんでした"),
                detail: loc("このMacからリンク先へ直接つなげなかったため、リダイレクトを追跡できていません。プロキシが必須の環境やオフラインでは、追跡できません（この診断は、プロキシを通さず、確かめたアドレスへ直接つなぎます）。リンクが安全かどうかは、判断できていません。")
                    + " " + loc("インターネットにつながっているか確かめて、もう一度診断してください。"),
                isSevere: false,
                kind: .redirectNotTraced
            ))
        }

        if let issuedAt = trace.certIssuedAt, !factors.isEmpty {
            let ageDays = now.timeIntervalSince(issuedAt) / 86400.0
            if (0.0...7.0).contains(ageDays) {
                score = max(0, score - 15)
                factors.append(LinkRiskFactor(
                    title: loc("発行から7日以内の新しいTLS証明書"),
                    detail: loc("このサイトのTLS証明書は発行から間もなく、他のリスク要因と重なっています。立ち上げ直後のフィッシングサイトでよく見られる特徴です。"),
                    isSevere: false,
                    kind: .recentlyIssuedCertificate
                ))
            }
        }

        let hasSevere = factors.contains { $0.isSevere }
        let riskLevel: LinkRiskLevel
        if score >= 80 && factors.isEmpty {
            riskLevel = .safe
        } else if hasSevere || score < 50 {
            riskLevel = .dangerous
        } else {
            riskLevel = .caution
        }

        return LinkAuditReport(
            originalURLString: urlString,
            finalURLString: finalURL,
            redirectChain: trace.chain,
            domain: domain,
            score: score,
            riskLevel: riskLevel,
            riskFactors: factors,
            isHTTPS: isHTTPS,
            redirectBlockedReason: trace.block?.reason,
            schemeGiven: schemeGiven
        )
    }

    private func analyzeEmailWithDNS(_ base: LinkAuditReport, emailDNS: EmailDNSChecker) async -> LinkAuditReport {
        let domain = base.domain
        async let mxRes = emailDNS.query("MX", domain)
        async let spfRes = emailDNS.query("TXT", domain)
        async let dmarcRes = emailDNS.query("TXT", "_dmarc.\(domain)")

        let (mx, spf, dmarc) = await (mxRes, spfRes, dmarcRes)
        var factors = base.riskFactors
        var penalty = 0
        var notChecked = 0   // lookups that failed: not judged, and said so

        if case .unavailable = mx { notChecked += 1 }
        if case .unavailable = spf { notChecked += 1 }
        if case .unavailable = dmarc { notChecked += 1 }
        if case .records(let recs) = mx, recs.isEmpty {
            penalty += 20
            factors.append(LinkRiskFactor(
                title: loc("MXレコードが見つかりません"),
                detail: loc("このドメインにはメール受信サーバー（MXレコード）が登録されていません。送信専用や使い捨てドメインの可能性があります。"),
                isSevere: false,
                kind: .emailNoMX
            ))
        }
        if case .records(let recs) = spf, !recs.contains(where: { $0.lowercased().contains("v=spf1") }) {
            penalty += 15
            factors.append(LinkRiskFactor(
                title: loc("SPFレコード（送信元認証）が未設定"),
                detail: loc("送信サーバーの正当性を検証するSPF（v=spf1）レコードがDNSに設定されていません。"),
                isSevere: false,
                kind: .emailNoSPF
            ))
        }
        if case .records(let recs) = dmarc, !recs.contains(where: { $0.lowercased().contains("v=dmarc1") }) {
            penalty += 10
            factors.append(LinkRiskFactor(
                title: loc("DMARCレコード（なりすまし対策）が未設定"),
                detail: loc("なりすましメールを防ぐDMARC（v=dmarc1）ポリシーがDNSに設定されていません。"),
                isSevere: false,
                kind: .emailNoDMARC
            ))
        }

        var score = max(0, base.score - penalty)
        if notChecked > 0 {
            // A failed lookup (no network, SERVFAIL, REFUSED) is not "no record": it takes no points, but the address is not
            // shown as checked, and not as safe.
            score = min(score, 75)
            factors.append(LinkRiskFactor(
                title: loc("メールのDNS記録を確認できませんでした"),
                detail: loc("DNSの問い合わせに失敗した（オフライン、DNSの応答がない、または拒否された）ため、MX・SPF・DMARCの一部または全部を評価していません。記録がないという意味ではありません。メールの安全かどうかは、判断できていません。")
                    + " " + loc("インターネットにつながっているか確かめて、もう一度診断してください。"),
                isSevere: false,
                kind: .emailDNSNotChecked
            ))
        }
        let hasSevere = factors.contains { $0.isSevere }
        let riskLevel: LinkRiskLevel
        if score >= 80 && factors.isEmpty {
            riskLevel = .safe
        } else if hasSevere || score < 50 {
            riskLevel = .dangerous
        } else {
            riskLevel = .caution
        }

        return LinkAuditReport(
            originalURLString: base.originalURLString,
            finalURLString: base.finalURLString,
            redirectChain: [],
            domain: domain,
            score: score,
            riskLevel: riskLevel,
            riskFactors: factors,
            isHTTPS: false
        )
    }
}

/// The network half of `audit_url_safety` (MCP). Off until the person turns it on (`enabledDefaultsKey`, default off):
/// with it on, the tool follows the redirects of the link and reads the certificate date (HEAD only), and looks up the
/// MX, SPF and DMARC records for an email address, through the same code as the "Check a link manually" window
/// (`analyzeURLWithRedirects`), so both give the same result. That code connects only to addresses that passed the
/// internal-address check (loopback, private, link-local, CGNAT, ULA, cloud metadata; the first URL included), pins the
/// connection to the checked addresses, goes through no proxy, sends no cookie or Referer, follows at most 5 hops with
/// 3 s for the connection and 3 s for the transfer each, and reads no page body.
/// The MCP caller adds limits the window does not need, because the URL is chosen by an AI agent, not typed by the person:
/// a URL longer than `maxURLLength` is not fetched, at most `maxChecksPerWindow` checks run in `windowSeconds`, and one
/// call ends after `deadlineSeconds` (the local result is returned then).
enum LinkAuditNetwork {
    static let enabledDefaultsKey = "RoamSwitch.MCPLinkAuditNetworkEnabled"
    static let maxURLLength = 2048
    static let maxChecksPerWindow = 10
    static let windowSeconds: TimeInterval = 60
    static let deadlineSeconds: TimeInterval = 30

    /// What happened to the network part, as the tool reports it in `networkChecks`.
    enum Status: String {
        /// The redirect trace (or the email DNS lookup) ran. A hop that could not be reached is in `riskFactors`.
        case performed
        /// The switch is off: only the local analysis ran, and nothing was sent.
        case disabled
        case rateLimited = "rate_limited"
        case urlTooLong = "url_too_long"
        /// The checks did not end in time: the local analysis is returned, and the link is not shown as checked.
        case timedOut = "timed_out"
    }

    struct Outcome {
        var report: LinkAuditReport
        var status: Status
    }

    /// At most `limit` calls in the last `window` seconds.
    final class RateLimiter: @unchecked Sendable {
        private let lock = NSLock()
        private var stamps: [Date] = []
        let limit: Int
        let window: TimeInterval
        init(limit: Int = LinkAuditNetwork.maxChecksPerWindow, window: TimeInterval = LinkAuditNetwork.windowSeconds) {
            self.limit = limit
            self.window = window
        }
        func allow(now: Date = Date()) -> Bool {
            lock.lock(); defer { lock.unlock() }
            stamps.removeAll { now.timeIntervalSince($0) >= window }
            guard stamps.count < limit else { return false }
            stamps.append(now)
            return true
        }
    }

    static let sharedLimiter = RateLimiter()

    private final class Box: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: LinkAuditReport?
        var value: LinkAuditReport? {
            get { lock.lock(); defer { lock.unlock() }; return stored }
            set { lock.lock(); stored = newValue; lock.unlock() }
        }
    }

    /// Blocks the calling thread for at most `deadline` seconds. The analysis itself is bounded (curl and dig are ended by
    /// `TimedProcess`), so one that outlives the deadline ends by itself shortly after.
    static func run(_ urlString: String, enabled: Bool, tracer: LinkRedirectTracer = LinkRedirectTracer(),
                    emailDNS: EmailDNSChecker = EmailDNSChecker(), limiter: RateLimiter = sharedLimiter,
                    deadline: TimeInterval = deadlineSeconds, now: Date = Date()) -> Outcome {
        let auditor = LinkSafetyAuditor.shared
        let local = auditor.analyzeURL(urlString)
        guard enabled else { return Outcome(report: local, status: .disabled) }
        guard urlString.count <= maxURLLength else { return Outcome(report: local, status: .urlTooLong) }
        guard limiter.allow(now: now) else { return Outcome(report: local, status: .rateLimited) }
        let box = Box()
        let done = DispatchSemaphore(value: 0)
        Task.detached(priority: .utility) {
            box.value = await auditor.analyzeURLWithRedirects(urlString, tracer: tracer, emailDNS: emailDNS, now: now)
            done.signal()
        }
        if done.wait(timeout: .now() + deadline) == .timedOut { return Outcome(report: local, status: .timedOut) }
        return Outcome(report: box.value ?? local, status: .performed)
    }
}
