// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.16 (build 252).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation
import CryptoKit

/// Opt-in event forwarding (SIEM / syslog / webhook): the event, its wire formats and the escaping that
/// keeps an attacker-controlled string (a process name, a command line) from breaking out of them.
///
/// The macOS counterpart of `crates/roamswitch-core/src/event_forward.rs` on Linux, and meant to produce
/// the same bytes for the same event: the formats are written once in the Linux file's tests
/// (`rfc5424_vector`, `cef_vector`, `syslog_injection_is_neutralised`) and repeated in
/// `EventForwardFormatTests`. This file has no I/O.

// MARK: - Severity

/// Internal severity. Mapping (faithful, monotonic):
///
/// | severity | RFC 5424  | CEF |
/// |----------|-----------|-----|
/// | critical | 2 (crit)  | 10  |
/// | high     | 3 (err)   | 8   |
/// | medium   | 4 (warn)  | 5   |
/// | low      | 5 (notice)| 3   |
/// | info     | 6 (info)  | 1   |
enum FwdSeverity: String, Codable, Comparable, CaseIterable {
    case info, low, medium, high, critical

    private var rank: Int { Self.allCases.firstIndex(of: self) ?? 0 }
    static func < (a: FwdSeverity, b: FwdSeverity) -> Bool { a.rank < b.rank }

    /// Accepts our own labels plus syslog / Falco / Tetragon priority words, like the Linux parser.
    static func parse(_ s: String) -> FwdSeverity {
        switch s.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "emergency", "emerg", "alert", "critical", "crit": return .critical
        case "error", "err", "high": return .high
        case "warning", "warn", "medium": return .medium
        case "notice", "low": return .low
        default: return .info
        }
    }

    var syslog: Int {
        switch self {
        case .critical: return 2
        case .high: return 3
        case .medium: return 4
        case .low: return 5
        case .info: return 6
        }
    }

    var cef: Int {
        switch self {
        case .critical: return 10
        case .high: return 8
        case .medium: return 5
        case .low: return 3
        case .info: return 1
        }
    }
}

// MARK: - Event

enum FwdLimits {
    static let maxSummary = 1024
    static let maxField = 256
}

/// The structured event. The webhook body and a line of the JSON Lines file are exactly this as JSON,
/// with the same keys in the same order as the Linux `FwdEvent`.
struct FwdEvent: Codable, Equatable {
    var host: String
    var eventID: String
    /// RFC 3339, UTC, millisecond precision, `Z` suffix.
    var ts: String
    var source: String
    var severity: FwdSeverity
    var rule: String
    var action: String
    var pid: UInt32?
    var proc: String?
    var summary: String

    enum CodingKeys: String, CodingKey {
        case host
        case eventID = "event_id"
        case ts, source, severity, rule, action, pid, proc, summary
    }

    init(host: String, eventID: String, ts: String, source: String, severity: FwdSeverity, rule: String,
         action: String, pid: UInt32? = nil, proc: String? = nil, summary: String) {
        self.host = host
        self.eventID = eventID
        self.ts = ts
        self.source = source
        self.severity = severity
        self.rule = rule
        self.action = action
        self.pid = pid
        self.proc = proc
        self.summary = summary
    }

    /// A new event stamped now, with the free-text fields cut to their limits.
    init(source: String, severity: FwdSeverity, rule: String, action: String, summary: String,
         host: String = FwdEvent.defaultHost(), pid: UInt32? = nil, proc: String? = nil,
         eventID: String? = nil, ts: String? = nil) {
        self.init(host: host,
                  eventID: eventID.map { fwdClip($0, FwdLimits.maxField) } ?? FwdEvent.newEventID(),
                  ts: ts ?? FwdEvent.nowTimestamp(),
                  source: fwdClip(source, FwdLimits.maxField),
                  severity: severity,
                  rule: fwdClip(rule, FwdLimits.maxField),
                  action: fwdClip(action, FwdLimits.maxField),
                  pid: pid,
                  proc: proc.map { fwdClip($0, FwdLimits.maxField) },
                  summary: fwdClip(summary, FwdLimits.maxSummary))
    }

    static func testEvent() -> FwdEvent {
        FwdEvent(source: "forward_test", severity: .info, rule: "FWD-TEST", action: "none",
                 summary: "RoamSwitch event-forwarding test message")
    }

    /// The host name from the kernel (`gethostname`). `ProcessInfo.hostName` can wait on a reverse DNS lookup,
    /// which must not happen every time an incident is recorded.
    static let cachedHost: String = {
        var buf = [CChar](repeating: 0, count: 256)
        guard gethostname(&buf, buf.count) == 0 else { return "unknown" }
        let name = String(cString: buf)
        return name.isEmpty ? "unknown" : name
    }()

    static func defaultHost() -> String { cachedHost }

    private static let counter = NSLock()
    private static var counterValue: UInt64 = 0

    static func newEventID() -> String {
        counter.lock()
        let n = counterValue
        counterValue += 1
        counter.unlock()
        let ms = Int64((Date().timeIntervalSince1970 * 1000).rounded())
        return "\(String(ms, radix: 16))-\(String(ProcessInfo.processInfo.processIdentifier, radix: 16))-\(String(n, radix: 16))"
    }

    static func nowTimestamp(_ date: Date = Date()) -> String {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        f.timeZone = TimeZone(identifier: "UTC")
        return f.string(from: date)
    }
}

/// Truncation on a character boundary, in UTF-8 bytes (what the Linux `clip` measures).
func fwdClip(_ s: String, _ maxBytes: Int) -> String {
    if s.utf8.count <= maxBytes { return s }
    var out = ""
    var used = 0
    for ch in s {
        let n = String(ch).utf8.count
        if used + n > maxBytes { break }
        out.append(ch)
        used += n
    }
    return out
}

// MARK: - Escaping

/// Visible escape of control characters (NUL, CR, LF, ESC, DEL, C1 ...) as `\xNN`. Applied to every
/// free-text value before format-specific escaping, so a hostile process name can never inject a
/// newline or a second record.
func fwdEscapeControls(_ s: String) -> String {
    var out = ""
    for u in s.unicodeScalars {
        let cp = u.value
        if cp < 0x20 || cp == 0x7F || (0x80..<0xA0).contains(cp) || cp == 0x2028 || cp == 0x2029 {
            out += String(format: "\\x%02x", Swift.min(cp, 0xFF))
        } else {
            out.unicodeScalars.append(u)
        }
    }
    return out
}

private func escapeSet(_ s: String, _ special: Set<Character>) -> String {
    var out = ""
    for c in fwdEscapeControls(s) {
        if special.contains(c) { out.append("\\") }
        out.append(c)
    }
    return out
}

/// RFC 5424 SD-PARAM value: `"`, `\` and `]` are backslash-escaped.
func fwdSDEscape(_ s: String) -> String { escapeSet(s, ["\"", "\\", "]"]) }

/// CEF header field (`|` and `\` escaped, controls neutralised).
func fwdCEFHeaderEscape(_ s: String) -> String { escapeSet(s, ["|", "\\"]) }

/// CEF extension value (`=` and `\` escaped). Controls are already visible `\xNN` escapes, so no raw
/// newline can survive.
func fwdCEFExtEscape(_ s: String) -> String { escapeSet(s, ["=", "\\"]) }

/// Header token restricted to printable US-ASCII (33...126) with a length cap (HOSTNAME, APP-NAME,
/// MSGID); anything else becomes `_`. Empty becomes `-`.
func fwdHeaderToken(_ s: String, _ max: Int) -> String {
    var out = ""
    for u in s.unicodeScalars.prefix(max) {
        out.unicodeScalars.append((33...126).contains(u.value) ? u : "_")
    }
    return out.isEmpty ? "-" : out
}

// MARK: - Formats

enum FwdFormat {
    /// RFC 5612 documentation enterprise number, used as the RFC 5424 structured-data id suffix.
    static let sdID = "roamswitch@32473"
    static let appName = "roamswitch"
    /// Facility 4 (security / authorization messages).
    static let facility = 4

    private static func prefix(_ ev: FwdEvent, procID: Int32) -> String {
        "<\(facility * 8 + ev.severity.syslog)>1 \(fwdHeaderToken(ev.ts, 32)) \(fwdHeaderToken(ev.host, 255)) \(appName) \(procID) \(fwdHeaderToken(ev.source, 32))"
    }

    /// RFC 5424 message (no framing).
    static func rfc5424(_ ev: FwdEvent, procID: Int32) -> String {
        var sd = "[\(sdID) event_id=\"\(fwdSDEscape(ev.eventID))\" rule=\"\(fwdSDEscape(ev.rule))\" action=\"\(fwdSDEscape(ev.action))\" severity=\"\(ev.severity.rawValue)\""
        if let p = ev.pid { sd += " pid=\"\(p)\"" }
        if let n = ev.proc { sd += " proc=\"\(fwdSDEscape(n))\"" }
        sd += "]"
        return "\(prefix(ev, procID: procID)) \(sd) \(fwdEscapeControls(ev.summary))"
    }

    /// Milliseconds since the epoch of an event's RFC 3339 timestamp (0 when it does not parse).
    static func epochMillis(_ ts: String) -> Int64 {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = f.date(from: ts) { return Int64((d.timeIntervalSince1970 * 1000).rounded()) }
        f.formatOptions = [.withInternetDateTime]
        if let d = f.date(from: ts) { return Int64((d.timeIntervalSince1970 * 1000).rounded()) }
        return 0
    }

    /// CEF line (without the syslog wrapper).
    static func cefBody(_ ev: FwdEvent, version: String) -> String {
        let sig = ev.rule.isEmpty ? ev.source : ev.rule
        let name = fwdClip(ev.summary, 120)
        var ext = "rt=\(epochMillis(ev.ts)) dvchost=\(fwdCEFExtEscape(ev.host)) externalId=\(fwdCEFExtEscape(ev.eventID)) act=\(fwdCEFExtEscape(ev.action)) cs1Label=source cs1=\(fwdCEFExtEscape(ev.source))"
        if let p = ev.pid { ext += " spid=\(p)" }
        if let n = ev.proc { ext += " sproc=\(fwdCEFExtEscape(n))" }
        ext += " msg=\(fwdCEFExtEscape(ev.summary))"
        return "CEF:0|Lafine|RoamSwitch|\(fwdCEFHeaderEscape(version))|\(fwdCEFHeaderEscape(sig))|\(fwdCEFHeaderEscape(name))|\(ev.severity.cef)|\(ext)"
    }

    /// CEF carried in an RFC 5424 syslog envelope (no structured data).
    static func cefSyslog(_ ev: FwdEvent, procID: Int32, version: String) -> String {
        "\(prefix(ev, procID: procID)) - \(cefBody(ev, version: version))"
    }

    /// One JSON object, single line, no trailing newline. The key order is the Linux one.
    static func json(_ ev: FwdEvent) -> String {
        func str(_ s: String) -> String {
            var out = "\""
            for u in s.unicodeScalars {
                switch u {
                case "\"": out += "\\\""
                case "\\": out += "\\\\"
                case "\n": out += "\\n"
                case "\r": out += "\\r"
                case "\t": out += "\\t"
                default:
                    if u.value < 0x20 { out += String(format: "\\u%04x", u.value) } else { out.unicodeScalars.append(u) }
                }
            }
            return out + "\""
        }
        let pid = ev.pid.map(String.init) ?? "null"
        let proc = ev.proc.map(str) ?? "null"
        return "{\"host\":\(str(ev.host)),\"event_id\":\(str(ev.eventID)),\"ts\":\(str(ev.ts)),\"source\":\(str(ev.source)),\"severity\":\(str(ev.severity.rawValue)),\"rule\":\(str(ev.rule)),\"action\":\(str(ev.action)),\"pid\":\(pid),\"proc\":\(proc),\"summary\":\(str(ev.summary))}"
    }

    /// TCP / TLS framing: RFC 6587 octet counting, or newline.
    static func frame(_ msg: String, octet: Bool) -> Data {
        if octet { return Data("\(msg.utf8.count) \(msg)".utf8) }
        return Data((msg + "\n").utf8)
    }

    /// `X-RoamSwitch-Signature` value for a webhook body: HMAC-SHA256, hex.
    static func signature(key: Data, body: Data) -> String {
        let mac = HMAC<SHA256>.authenticationCode(for: body, using: SymmetricKey(data: key))
        return "sha256=" + mac.map { String(format: "%02x", $0) }.joined()
    }
}

// MARK: - Destinations

enum FwdProto: Equatable { case udp, tcp, tls }

enum FwdURL {
    /// Parses `udp://host[:port]`, `tcp://...`, `tls://...` (IPv6 as `[::1]:514`).
    static func parseSyslog(_ s: String) -> Result<(proto: FwdProto, host: String, port: UInt16), FwdConfigError> {
        guard let r = s.range(of: "://") else { return .failure(FwdConfigError(loc("udp://、tcp://、tls:// のどれかで始まる「ホスト[:ポート]」にしてください。"))) }
        let scheme = s[..<r.lowerBound].lowercased()
        let rest = String(s[r.upperBound...])
        let proto: FwdProto, defaultPort: UInt16
        switch scheme {
        case "udp": (proto, defaultPort) = (.udp, 514)
        case "tcp": (proto, defaultPort) = (.tcp, 514)
        case "tls": (proto, defaultPort) = (.tls, 6514)
        default: return .failure(FwdConfigError(loc("スキームは udp、tcp、tls のどれかにしてください。")))
        }
        if rest.isEmpty || rest.unicodeScalars.contains(where: { CharacterSet.whitespacesAndNewlines.contains($0) || CharacterSet.controlCharacters.contains($0) || $0 == "/" || $0 == "@" }) {
            return .failure(FwdConfigError(loc("ホストが正しくありません。")))
        }
        let host: String, port: UInt16
        if rest.hasPrefix("[") {
            guard let close = rest.firstIndex(of: "]") else { return .failure(FwdConfigError(loc("IPv6 の ] が閉じられていません。"))) }
            host = String(rest[rest.index(after: rest.startIndex)..<close])
            let tail = rest[rest.index(after: close)...]
            if tail.isEmpty {
                port = defaultPort
            } else if tail.hasPrefix(":") {
                guard let p = UInt16(tail.dropFirst()) else { return .failure(FwdConfigError(loc("ポートが正しくありません。"))) }
                port = p
            } else {
                return .failure(FwdConfigError(loc("ホストが正しくありません。")))
            }
        } else if let colon = rest.lastIndex(of: ":") {
            host = String(rest[..<colon])
            guard let p = UInt16(rest[rest.index(after: colon)...]) else { return .failure(FwdConfigError(loc("ポートが正しくありません。"))) }
            port = p
        } else {
            host = rest
            port = defaultPort
        }
        let allowed: (Character) -> Bool = { $0.isASCII && ($0.isLetter || $0.isNumber || ".-:_".contains($0)) }
        if host.isEmpty || port == 0 || !host.allSatisfy(allowed) { return .failure(FwdConfigError(loc("ホストまたはポートが正しくありません。"))) }
        return .success((proto, host, port))
    }

    static func validateWebhook(_ s: String) -> FwdConfigError? {
        guard let c = URLComponents(string: s), let scheme = c.scheme?.lowercased() else { return FwdConfigError(loc("URLが正しくありません。")) }
        guard scheme == "http" || scheme == "https" else { return FwdConfigError(loc("Webhook の URL は http:// か https:// で始めてください。")) }
        guard let host = c.host, !host.isEmpty else { return FwdConfigError(loc("Webhook の URL にホストがありません。")) }
        return nil
    }
}

/// A config problem as a message (a `String` so it can be a `Result` failure).
struct FwdConfigError: Error, Equatable, ExpressibleByStringLiteral, CustomStringConvertible {
    let message: String
    init(stringLiteral value: String) { message = value }
    init(_ value: String) { message = value }
    var description: String { message }
}

// MARK: - curl

enum FwdCurl {
    /// Quotes a value for a curl config line (`key = "value"`): curl interprets `\\ \" \t \n \r \v` inside
    /// double quotes; any other byte is literal.
    static func quote(_ v: String) -> String {
        var out = "\""
        for c in v.unicodeScalars {
            switch c {
            case "\\": out += "\\\\"
            case "\"": out += "\\\""
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            case "\u{0B}": out += "\\v"
            default: out.unicodeScalars.append(c)
            }
        }
        return out + "\""
    }

    /// curl config for the structured webhook POST. The URL (which may embed a token) and the HMAC
    /// signature live in this config (stdin), never in argv. Only http(s) is allowed, and no redirect is
    /// followed, so a typed URL cannot make curl read `file://` or speak another protocol.
    static func webhookConfig(url: String, body: String, secret: Data?, contentType: String = "application/json", extraHeaders: [String] = []) -> String {
        var cfg = "request = \"POST\"\nproto = \"=http,https\"\nurl = \(quote(url))\nheader = \(quote("Content-Type: " + contentType))\nheader = \"User-Agent: roamswitch-forward\"\n"
        for h in extraHeaders { cfg += "header = \(quote(h))\n" }
        cfg += "silent\noutput = \"/dev/null\"\nwrite-out = \"%{http_code}\"\ndata = \(quote(body))\n"
        if let k = secret {
            cfg += "header = \(quote("X-RoamSwitch-Signature: " + FwdFormat.signature(key: k, body: Data(body.utf8))))\n"
        }
        return cfg
    }
}

// MARK: - Webhook body format

/// The format of the webhook body, the same values and default as the Linux Server, the Sensor and PulseGuard: `auto` (plain text for an
/// ntfy URL, JSON for any other), `json`, `text`.
enum FwdWebhookFormat {
    static let values = ["auto", "json", "text"]
    static let defaultValue = "auto"
    /// ntfy's message size limit (4096 bytes). A longer message becomes an attachment there.
    static let ntfyMessageLimit = 4096

    /// An ntfy server: ntfy.sh (or a subdomain), or a host that has "ntfy" as a whole label, or a part of one split at `-`
    /// (a self-hosted ntfy.example.org, push-ntfy.lan).
    static func isNtfyURL(_ url: String) -> Bool {
        let rest = url.range(of: "://").map { String(url[$0.upperBound...]) } ?? url
        var host = String(rest.split(omittingEmptySubsequences: false, whereSeparator: { "/?#".contains($0) }).first ?? "")
        if let at = host.lastIndex(of: "@") { host = String(host[host.index(after: at)...]) }
        host = (host.split(separator: ":", omittingEmptySubsequences: false).first.map(String.init) ?? "").lowercased()
        return host == "ntfy.sh" || host.hasSuffix(".ntfy.sh") || host.split(whereSeparator: { $0 == "." || $0 == "-" }).contains("ntfy")
    }

    /// The URL's query turns ntfy's message templating on: `tpl`, `template` or `x-template` (any case) with a value other than an
    /// off value (`0`, `no`, `false`, empty). ntfy then refuses a plain-text body (400), so `auto` sends JSON there. The same rule
    /// as RoamSwitch Server, Sensor and PulseGuard.
    static func ntfyTemplating(_ url: String) -> Bool {
        guard let q = url.firstIndex(of: "?") else { return false }
        let query = url[url.index(after: q)...].split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
        return query.split(separator: "&").contains { pair in
            let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            let key = parts[0].lowercased()
            let value = parts.count > 1 ? parts[1].lowercased() : "yes"
            return ["tpl", "template", "x-template"].contains(key) && !["", "0", "no", "false"].contains(value)
        }
    }

    /// `json` or `text` for this URL: `auto` (or anything unknown) is text for an ntfy URL and JSON for the others, and for an
    /// ntfy URL that turns templating on (`ntfyTemplating`).
    static func effective(_ setting: String, url: String) -> String {
        switch setting.trimmingCharacters(in: .whitespaces).lowercased() {
        case "json": return "json"
        case "text": return "text"
        default: return isNtfyURL(url) && !ntfyTemplating(url) ? "text" : "json"
        }
    }

    /// The title line, then the message.
    static func text(_ ev: FwdEvent) -> String {
        let what = ev.rule.isEmpty ? ev.source : ev.rule
        let title = "[\(ev.host)] RoamSwitch \(ev.severity.rawValue.uppercased()): \(what)"
        return cut(fwdEscapeControlsKeepingNewlines(title) + "\n" + fwdEscapeControlsKeepingNewlines(ev.summary), limit: ntfyMessageLimit)
    }

    /// `body` cut to `limit` bytes: whole lines while they fit, then "\n…".
    static func cut(_ body: String, limit: Int) -> String {
        let bytes = Array(body.utf8)
        if bytes.count <= limit { return body }
        let more = "\n…"
        var end = limit - more.utf8.count
        while end > 0 && (bytes[end] & 0xC0) == 0x80 { end -= 1 }
        let head = bytes[..<end]
        let cutAt = head.lastIndex(of: 0x0A).flatMap { $0 > 0 ? $0 : nil } ?? end
        return String(decoding: bytes[..<cutAt], as: UTF8.self) + more
    }

    /// ntfy's priority and tag for a severity: critical 5 `rotating_light`, high 4 `warning`, the rest 3 `information_source`.
    static func ntfyPriorityAndTag(_ s: FwdSeverity) -> (priority: Int, tag: String) {
        switch s {
        case .critical: return (5, "rotating_light")
        case .high: return (4, "warning")
        case .medium, .low, .info: return (3, "information_source")
        }
    }

    /// The content type, the body and the extra headers of one webhook POST.
    static func payload(_ ev: FwdEvent, setting: String, url: String) -> (contentType: String, body: String, headers: [String]) {
        let isText = effective(setting, url: url) == "text"
        var headers: [String] = []
        if isNtfyURL(url) {
            let p = ntfyPriorityAndTag(ev.severity)
            headers = ["Priority: \(p.priority)", "Tags: \(p.tag)"]
        }
        return isText ? ("text/plain; charset=utf-8", text(ev), headers) : ("application/json", FwdFormat.json(ev), headers)
    }
}

/// Control characters other than the line break are written out as in the syslog message; the message keeps its own lines.
func fwdEscapeControlsKeepingNewlines(_ s: String) -> String {
    var out = ""
    for u in s.unicodeScalars {
        if u == "\n" { out.unicodeScalars.append(u) }
        else if u.value < 0x20 || u.value == 0x7F { out += " " }
        else { out.unicodeScalars.append(u) }
    }
    return out
}
