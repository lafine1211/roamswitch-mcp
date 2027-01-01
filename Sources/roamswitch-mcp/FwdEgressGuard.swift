// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.20 (build 256).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation


/// Why an address is internal, in words for the person (the classes are in `Shared/FwdEgressClassifier.swift`).
extension FwdEgress.Category {
    var label: String {
        switch self {
        case .unspecified: return loc("未指定のアドレス(0.0.0.0/8、::)")
        case .loopback: return loc("ループバック")
        case .privateRFC1918: return loc("プライベートアドレス(RFC1918)")
        case .linkLocal: return loc("リンクローカル")
        case .cgnat: return loc("CGNAT(100.64.0.0/10)")
        case .uniqueLocal: return loc("ユニークローカル(fc00::/7)")
        case .multicast: return loc("マルチキャスト")
        case .reserved: return loc("予約済み・ブロードキャスト")
        case .metadata: return loc("クラウドのメタデータの宛先")
        }
    }
}

/// Destination guard for event forwarding (webhook and syslog): the macOS port of
/// `crates/roamswitch-core/src/webhook_guard.rs` on Linux, with the same address classes.
///
/// A destination that points at an internal address (loopback, RFC 1918, link-local including the
/// cloud metadata endpoint 169.254.169.254, ULA, CGNAT, ...) is refused while
/// `FwdConfig.destinationBlockPrivate` is on, unless a CIDR in `FwdConfig.destinationAllowAddresses`
/// (an internal SIEM) covers it. A host name is resolved first and EVERY address it resolves to must
/// pass. The verified addresses are then pinned: the webhook's curl config carries
/// `resolve = "host:port:addr,..."`, and the syslog connection is opened to the verified address,
/// so a DNS answer that changes between the check and the connection (DNS rebinding) is not used.
///
/// With the guard off nothing is refused (the historical behaviour), and a literal or well-known
/// cloud metadata destination is logged, as on Linux.
extension FwdEgress {
    /// Parses a comma / space separated CIDR list. `.failure` names the first entry that is not an
    /// address or CIDR.
    static func parseCidrList(_ s: String) -> Result<[Cidr], FwdConfigError> {
        var out: [Cidr] = []
        for p in s.split(whereSeparator: { $0 == "," || $0.isWhitespace }) where !p.isEmpty {
            guard let c = Cidr.parse(String(p)) else {
                return .failure(FwdConfigError(String(format: loc("「%@」はアドレスでもCIDRでもありません。"), String(p))))
            }
            out.append(c)
        }
        return .success(out)
    }

    // MARK: Policy

    struct Policy: Equatable {
        var blockPrivate: Bool
        var allow: [Cidr] = []

        /// The historical behaviour: nothing refused.
        static let compat = Policy(blockPrivate: false)

        init(blockPrivate: Bool, allow: [Cidr] = []) {
            self.blockPrivate = blockPrivate
            self.allow = allow
        }

        func check(_ ip: IP) -> FwdConfigError? {
            guard blockPrivate, let cat = FwdEgress.classify(ip), !allow.contains(where: { $0.contains(ip) }) else { return nil }
            return FwdConfigError(String(format: loc("%1$@ は%2$@のため、送りません。送ってよい社内の宛先なら、「内部のアドレスでも送ってよい宛先」に加えてください。"),
                                         ip.description, cat.label))
        }
    }

    // MARK: Resolution

    typealias Resolver = (_ host: String, _ port: UInt16) -> Result<[IP], FwdConfigError>

    /// The system resolver (getaddrinfo), every address it returns.
    static let systemResolve: Resolver = { host, port in
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        let rc = getaddrinfo(host, String(port), &hints, &res)
        guard rc == 0, let first = res else {
            return .failure(FwdConfigError(String(format: loc("宛先のホスト「%@」の名前を引けませんでした。"), host)))
        }
        defer { freeaddrinfo(first) }
        var out: [IP] = []
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let ai = cur {
            if ai.pointee.ai_family == AF_INET, let sa = ai.pointee.ai_addr {
                let a = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                let ip = IP.v4(withUnsafeBytes(of: a) { Array($0) })
                if !out.contains(ip) { out.append(ip) }
            } else if ai.pointee.ai_family == AF_INET6, let sa = ai.pointee.ai_addr {
                let a = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
                let ip = IP.v6(withUnsafeBytes(of: a) { Array($0) })
                if !out.contains(ip) { out.append(ip) }
            }
            cur = ai.pointee.ai_next
        }
        return .success(out)
    }

    static let metadataHosts: Set<String> = [
        "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal",
    ]

    /// Checks one host. `.success([])` when nothing has to be pinned (guard off, or a literal
    /// address that passed); otherwise the verified addresses to connect to.
    static func guardHost(_ host: String, port: UInt16, policy: Policy, resolve: Resolver = systemResolve) -> Result<[IP], FwdConfigError> {
        let literal = parseHostIP(host)
        guard policy.blockPrivate else {
            if (literal.map(isMetadata) ?? false) || metadataHosts.contains(host.lowercased()) {
                PublicLogText.log(String(format: "RoamSwitch EventForwarder: destination %@ is a cloud metadata endpoint; turn on the internal-address guard to refuse it", host))
            }
            return .success([])
        }
        if let literal {
            if let e = policy.check(literal) { return .failure(e) }
            return .success([])
        }
        if metadataHosts.contains(host.lowercased()) {
            return .failure(FwdConfigError(String(format: loc("%1$@ は%2$@のため、送りません。送ってよい社内の宛先なら、「内部のアドレスでも送ってよい宛先」に加えてください。"),
                                                  host, Category.metadata.label)))
        }
        let addrs: [IP]
        switch resolve(host, port) {
        case .failure(let e): return .failure(e)
        case .success(let a): addrs = a
        }
        if addrs.isEmpty {
            return .failure(FwdConfigError(String(format: loc("宛先のホスト「%@」の名前から、アドレスが返りませんでした。"), host)))
        }
        for ip in addrs {
            if let e = policy.check(ip) { return .failure(e) }
        }
        return .success(addrs)
    }

    // MARK: Webhook URL

    /// The host part of the authority exactly as written (after the last `@`, before the port),
    /// lower-cased, brackets kept for IPv6. curl splits the authority the same way.
    static func writtenHost(_ url: String) -> String? {
        guard let r = url.range(of: "://") else { return nil }
        let rest = url[r.upperBound...]
        let authority = rest.prefix { $0 != "/" && $0 != "?" && $0 != "#" }
        let hostPort = authority.split(separator: "@", omittingEmptySubsequences: false).last.map(String.init) ?? ""
        if hostPort.hasPrefix("[") {
            guard let close = hostPort.firstIndex(of: "]") else { return nil }
            return String(hostPort[...close]).lowercased()
        }
        return String(hostPort.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false).first ?? "").lowercased()
    }

    /// Whether the host of a URL could be read two ways (a `\`, white space or control characters, more than one
    /// `@`, non-ASCII, or a host that differs from the one written). An address pin applies only to the host curl
    /// itself sees, so such a URL is refused. `parsedHost` is the host `URLComponents` read.
    static func isAmbiguousHost(_ url: String, parsedHost rawHost: String) -> Bool {
        let authority = url.range(of: "://").map { url[$0.upperBound...].prefix { $0 != "/" && $0 != "?" && $0 != "#" } } ?? ""
        let ambiguous = url.contains("\\")
            || url.unicodeScalars.contains { CharacterSet.whitespacesAndNewlines.contains($0) || CharacterSet.controlCharacters.contains($0) }
            || authority.filter({ $0 == "@" }).count > 1
            || !rawHost.allSatisfy({ $0.isASCII })
        let expected = rawHost.contains(":") && !rawHost.hasPrefix("[") ? "[\(rawHost)]" : rawHost
        return ambiguous || writtenHost(url) != expected.lowercased()
    }

    struct Guarded: Equatable {
        /// Extra curl config lines pinning the verified addresses (`resolve = ...`).
        var extraConfig = ""
    }

    /// Checks a webhook URL. With the guard on, a URL whose host could be read two ways (a `\`,
    /// white space or control characters, more than one `@`, non-ASCII) is refused, because the
    /// address pin applies only to the host curl itself sees.
    static func guardWebhook(_ url: String, policy: Policy, resolve: Resolver = systemResolve) -> Result<Guarded, FwdConfigError> {
        guard let c = URLComponents(string: url), let rawHost = c.host, !rawHost.isEmpty else {
            return policy.blockPrivate ? .failure(FwdConfigError(loc("Webhook の URL にホストがありません。"))) : .success(Guarded())
        }
        let scheme = c.scheme?.lowercased() ?? ""
        let port = UInt16(exactly: c.port ?? (scheme == "https" ? 443 : 80)) ?? 0
        if policy.blockPrivate, isAmbiguousHost(url, parsedHost: rawHost) {
            return .failure(FwdConfigError(loc("Webhook の URL のホストが、読み方によって違う宛先になる書き方です。")))
        }
        let bare = rawHost.hasPrefix("[") ? String(rawHost.dropFirst().dropLast()) : rawHost
        switch guardHost(bare, port: port, policy: policy, resolve: resolve) {
        case .failure(let e): return .failure(e)
        case .success(let addrs):
            guard !addrs.isEmpty else { return .success(Guarded()) }
            let list = addrs.map(\.bracketed).joined(separator: ",")
            return .success(Guarded(extraConfig: "resolve = \(FwdCurl.quote("\(bare):\(port):\(list)"))\n"))
        }
    }

    /// Config-time check of a webhook URL without DNS (Linux `check_literal`): the ambiguity check
    /// and a literal internal address. A host name stands in as a public address here.
    static func webhookConfigProblem(_ url: String, policy: Policy) -> FwdConfigError? {
        guard policy.blockPrivate else { return nil }
        if case .failure(let e) = guardWebhook(url, policy: policy, resolve: { _, _ in .success([.v4([8, 8, 8, 8])]) }) { return e }
        return nil
    }

    /// Config-time check without DNS: a literal internal address that the policy refuses is
    /// reported when the setting is saved. Host names are checked at send time (their answer can change).
    static func checkLiteral(host: String, policy: Policy) -> FwdConfigError? {
        guard policy.blockPrivate else { return nil }
        let bare = host.hasPrefix("[") && host.hasSuffix("]") ? String(host.dropFirst().dropLast()) : host
        guard let ip = parseHostIP(bare) else { return nil }
        return policy.check(ip)
    }
}
