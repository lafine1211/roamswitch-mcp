// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.20 (build 256).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

public enum PortSecurityRiskLevel: String, Equatable {
    /// 問題がない(確認して、良い状態だったもの)。
    case safe
    /// 参考。脅威ではない、あるいは強化の余地だけの項目。全体のリスクを上げない。
    case info
    case warning
    case critical

    public var badge: String {
        switch self {
        case .safe: return "🟢 " + loc("安全")
        case .info: return "ℹ️ " + loc("参考")
        case .warning: return "🟡 " + loc("注意")
        case .critical: return "🔴 " + loc("高リスク")
        }
    }
}

public struct PortAuditFinding: Identifiable, Equatable {
    public var id: String { title }
    public let title: String
    public let riskLevel: PortSecurityRiskLevel
    public let description: String
    public let recommendation: String
}

public struct PortSecurityAuditResult: Identifiable, Equatable {
    public var id: String { "\(portInfo.port):\(portInfo.pid)" }
    public let portInfo: ListeningPortInfo
    public let overallRisk: PortSecurityRiskLevel
    public let isFirewallShielded: Bool
    public let findings: [PortAuditFinding]
    public let httpHeaders: [String: String]?
    /// Local AI runtimes recognised from the port and headers (see `LocalAIRuntime`).
    var aiRuntimes: [LocalAIRuntime.Match] = []
}

final class PortSecurityAuditor {
    static let shared = PortSecurityAuditor()

    /// UserDefaults(アプリと MCP サーバーが共有)に、RoamSwitch が「外部LANから隔離」したポートを保存するキー。
    static let isolatedPortsDefaultsKey = "RoamSwitch.IsolatedDevPorts"

    /// `rules`: いま効いている受信の規則。RoamSwitch が隔離しているポートは、アプリがファイアウォールの許可リストにいても外からは届かない
    /// (LAN の別の機械から接続を試して、タイムアウトになることを確かめた)。隔離がなければ、許可リストのアプリには届く。
    func auditPort(
        portInfo: ListeningPortInfo,
        rules: PortReach.Rules,
        completion: @escaping (PortSecurityAuditResult) -> Void
    ) {
        DispatchQueue.global(qos: .userInitiated).async {
            var findings: [PortAuditFinding] = []
            let reach = PortReach.of(portInfo, rules)
            let isFirewallBlocking = reach.isKeptOut

            // 1. Binding Interface Exposure Audit (0.0.0.0 vs 127.0.0.1)
            if portInfo.isGloballyExposed {
                if isFirewallBlocking {
                    findings.append(PortAuditFinding(
                        title: loc("0.0.0.0 バインド（全LAN公開設定）"),
                        riskLevel: .warning,
                        description: loc("プロセスが0.0.0.0（全インターフェース）で待ち受けています。RoamSwitchのファイアウォールにより外部遮断中ですが、設定自体を見直してください。"),
                        recommendation: loc("開発サーバーの起動オプションでホストを 127.0.0.1 (localhost) に限定してください（例: --host 127.0.0.1 または app.listen(port, '127.0.0.1')）。")
                    ))
                } else if reach == .unknown {
                    findings.append(PortAuditFinding(
                        title: loc("0.0.0.0 バインド（全LAN公開設定）"),
                        riskLevel: .warning,
                        description: reach.statusText,
                        recommendation: reach.advice(for: portInfo) ?? ""
                    ))
                } else if reach == .tailscaleOnly {
                    findings.append(PortAuditFinding(
                        title: loc(Self.tailscaleTitleKey),
                        riskLevel: .warning,
                        description: loc(Self.tailscaleBodyKey),
                        recommendation: reach.advice(for: portInfo) ?? ""
                    ))
                } else {
                    findings.append(PortAuditFinding(
                        title: loc("0.0.0.0 バインド（同一Wi-Fi・LANに完全露出中）"),
                        riskLevel: .critical,
                        description: reach == .allowListed ? loc(Self.allowListedBodyKey) : loc("同一ネットワーク（Wi-Fi）に接続している他のPCやスマホから、このポートへのアクセスが可能です。"),
                        recommendation: reach.advice(for: portInfo) ?? loc("直ちにバインド先を 127.0.0.1 (localhost) に変更するか、RoamSwitchでファイアウォール（標準保護または最大ロックダウン）を有効にしてください。")
                    ))
                }
            } else {
                findings.append(PortAuditFinding(
                    title: loc("ローカル限定バインド (127.0.0.1)"),
                    riskLevel: .safe,
                    description: loc("このポートは自分自身のMac (localhost) からのみアクセス可能です。同一LANの他端末からは隔離されています。"),
                    recommendation: loc("現在の設定を維持してください。")
                ))
            }

            // 2. Known Dangerous / Unauthenticated Ports Audit
            if Self.namesTheService(portInfo),
               let knownRisk = self.checkKnownDangerousPort(port: portInfo.port, isGlobal: portInfo.isGloballyExposed, isFirewallBlocking: isFirewallBlocking) {
                findings.append(knownRisk)
            }

            // 2b. Process-identity signature fallback: catches a known service
            // (Redis/MongoDB/dockerd/etc.) remapped to a non-standard port, which
            // the port-number-only check above would silently miss. Skipped for
            // ports already covered above to avoid a duplicate finding for the
            // common case. See ServiceSignatures.swift.
            findings.append(contentsOf: self.checkServiceSignatures(
                processName: portInfo.processName,
                executablePath: portInfo.executablePath,
                port: portInfo.port,
                isGlobal: portInfo.isGloballyExposed,
                isFirewallBlocking: isFirewallBlocking
            ))

            // 3. HTTP / CORS / Security Header Probe (for HTTP-like ports)
            let (headers, httpFindings) = self.probeHTTPService(port: portInfo.port)
            findings.append(contentsOf: httpFindings)

            // 4. Local AI runtime identification (port + response headers already read above).
            let aiRuntimes = LocalAIRuntime.identify(port: portInfo.port, headers: headers)
            // Port 8000 without a vLLM process has no plain finding above, so its port-only "likely" match is kept.
            var plain = LocalAIRuntime.portsWithPlainFinding
            if !Self.namesTheService(portInfo) { plain.remove(portInfo.port) }
            findings.append(contentsOf: self.aiRuntimeFindings(aiRuntimes, port: portInfo.port, isGlobal: portInfo.isGloballyExposed, isFirewallBlocking: isFirewallBlocking, portsWithPlainFinding: plain))

            // 5. Debug and proxy ports (JDWP, the Node.js inspector, PHP-FPM / Xdebug, SOCKS): unauthenticated, and a
            // loopback listener is the intended setup, so only one reachable from the network is reported.
            if portInfo.isNetworkReachable,
               let debug = DebugPortRisk.identify(port: portInfo.port, processName: portInfo.processName, executablePath: portInfo.executablePath) {
                findings.append(DebugPortRisk.finding(for: debug, isGlobal: portInfo.isNetworkReachable, isFirewallBlocking: isFirewallBlocking))
            }

            // Calculate Overall Risk
            let overall: PortSecurityRiskLevel
            if findings.contains(where: { $0.riskLevel == .critical }) {
                overall = .critical
            } else if findings.contains(where: { $0.riskLevel == .warning }) {
                overall = .warning
            } else {
                overall = .safe
            }

            let result = PortSecurityAuditResult(
                portInfo: portInfo,
                overallRisk: overall,
                isFirewallShielded: isFirewallBlocking,
                findings: findings,
                httpHeaders: headers,
                aiRuntimes: aiRuntimes
            )

            completion(result)
        }
    }

    static let allowListedBodyKey = "同じネットワークのほかの端末から、このポートに接続できます。RoamSwitch の保護レベルは外からの受信を止めていますが、このプログラムは macOS のファイアウォールの許可リストにあるため、遮断されません。"
    static let tailscaleTitleKey = "0.0.0.0 バインド（Tailscale の端末から接続可能）"
    static let tailscaleBodyKey = "標準保護で、Tailscale 経由の受信を通す設定にしているため、Tailscale の端末からこのポートに接続できます。同じ LAN からの接続は遮断しています。"

    // MARK: - Proactive critical-exposure alerting

    /// Port → service name for backend/data services that are unauthenticated
    /// by default and therefore critical the instant they're reachable from
    /// the LAN (e.g. an accidentally 0.0.0.0-bound Redis or MongoDB left
    /// running). Used by `AppState` to proactively notify the moment one is
    /// seen globally exposed, rather than waiting for the user to think to
    /// open the port audit sheet themselves. Deliberately a narrower list
    /// than `checkKnownDangerousPort` below (which also covers ports that
    /// are only ever "warning" level, like FTP/Telnet) — this one is only
    /// for ports worth an unprompted alert.
    static let criticalUnauthenticatedServicePorts: [Int: String] = [
        6379: "Redis",
        27017: "MongoDB",
        9200: "Elasticsearch",
        9300: "Elasticsearch",
        2375: "Docker",
        11211: "Memcached",
        11434: "Ollama",
        1234: "LM Studio",
        7860: "Gradio",
        8000: "vLLM",
    ]

    /// Port 8000 is the default of vLLM, but also of Django, FastAPI/uvicorn, `python -m http.server`, and of many
    /// containers' published backends, so the number alone does not say vLLM (measured 2026-11-03: Docker Desktop's
    /// backend on 8000 was reported as "vLLM exposed"). The vLLM finding and the unprompted alert need the process
    /// or its executable path to say so; any other listener on 8000 gets only the product's own "likely" tier (a
    /// warning at most, see `LocalAIRuntime`).
    static func isVLLMProcess(processName: String, executablePath: String?) -> Bool {
        processName.lowercased().contains("vllm") || (executablePath ?? "").lowercased().contains("vllm")
    }

    /// Whether the service named for `port` in `criticalUnauthenticatedServicePorts` is shown by the process itself:
    /// every port but 8000 is that service's own default, 8000 needs `isVLLMProcess`.
    static func namesTheService(_ port: ListeningPortInfo) -> Bool {
        port.port != 8000 || isVLLMProcess(processName: port.processName, executablePath: port.executablePath)
    }

    /// Common local dev-server ports — the target set for `ActiveVulnScan`'s Phase 3
    /// checks (CORS misconfiguration / path traversal), which are endpoint-agnostic and
    /// so apply to any of these rather than a specific known service. Mirrors the Linux
    /// client's `PortScanner::is_known_dev_server_port`.
    static func isKnownDevServerPort(_ port: Int) -> Bool {
        [3000, 3001, 4200, 5000, 5173, 5174, 8000, 8080, 8081, 8888, 11434, 1234, 7860].contains(port)
    }

    // MARK: - Known Ports Database

    private func checkKnownDangerousPort(port: Int, isGlobal: Bool, isFirewallBlocking: Bool) -> PortAuditFinding? {
        let riskLevel: PortSecurityRiskLevel = (isGlobal && !isFirewallBlocking) ? .critical : .warning

        switch port {
        case 6274, 6277:
            return PortAuditFinding(
                title: loc("MCP Inspector（MCP サーバー検証ツール）のポート露出リスク"),
                riskLevel: riskLevel,
                description: loc("MCP Inspector の画面（6274）とプロキシ（6277）の既定ポートです。このプロキシは、指定された MCP サーバーの起動コマンドを子プロセスとして実行します。ネットワークから到達でき、認証トークンが無効または漏えいしていると、同じネットワークの相手がこの Mac 上でコマンドを実行できます。"),
                recommendation: loc("起動時に表示される認証トークンを無効にせず、待ち受けを 127.0.0.1 に限定し、使い終わったらプロセスを停止してください。")
            )
        case 11434:
            return PortAuditFinding(
                title: loc("Ollama ローカルLLM API 露出リスク"),
                riskLevel: riskLevel,
                description: loc("Ollamaはデフォルトで未認証のHTTP APIを提供します。外部露出時に同一ネットワークから勝手にAIモデルを実行・ダウンロード・削除される危険があります。"),
                recommendation: loc("環境変数 OLLAMA_HOST=127.0.0.1 を指定して起動するか、RoamSwitchのファイアウォールで外部遮断してください。")
            )
        case 1234:
            return PortAuditFinding(
                title: loc("LM Studio ローカル推論サーバー露出リスク"),
                riskLevel: riskLevel,
                description: loc("LM Studioのローカルサーバー機能が外部公開されており、未認証でAPI呼び出しや推論リソースを不正利用される恐れがあります。"),
                recommendation: loc("LM StudioのDeveloper設定でローカルネットワーク共有をオフにし、localhost (127.0.0.1) 限定に設定してください。")
            )
        case 7860:
            return PortAuditFinding(
                title: loc("Gradio / AI WebUI 露出リスク"),
                riskLevel: riskLevel,
                description: loc("GradioやAI WebUIが外部公開されており、未認証で推論実行やファイル操作を行われる危険があります。"),
                recommendation: loc("起動オプションで --share や 0.0.0.0 バインドを控え、127.0.0.1 限定にするか認証を有効にしてください。")
            )
        case 8000:
            return PortAuditFinding(
                title: loc("vLLM / ローカルAI推論エンドポイント露出リスク"),
                riskLevel: riskLevel,
                description: loc("vLLM等の推論サーバーが未認証で外部公開されている場合、GPUリソースの不正利用や機密プロンプトの盗聴リスクがあります。"),
                recommendation: loc("--host 127.0.0.1 を指定して起動するか、APIキー認証を有効にしてください。")
            )
        case 6379:
            return PortAuditFinding(
                title: loc("Redis キャッシュ/データベース露出リスク"),
                riskLevel: riskLevel,
                description: loc("Redisはデフォルトで認証なしで動作することが多く、外部露出時に不正コマンド実行やデータ改ざんの対象になりやすいポートです。"),
                recommendation: loc("redis.conf で bind 127.0.0.1 および requirepass (認証パスワード) を設定してください。")
            )
        case 27017:
            return PortAuditFinding(
                title: loc("MongoDB データベース露出リスク"),
                riskLevel: riskLevel,
                description: loc("開発用MongoDBが認証無効のまま外部公開されていると、ランサムウェアや全データ窃取のリスクがあります。"),
                recommendation: loc("mongod.conf で bindIp: 127.0.0.1 を指定し、--auth を有効にしてください。")
            )
        case 9200, 9300:
            return PortAuditFinding(
                title: loc("Elasticsearch REST API 露出リスク"),
                riskLevel: riskLevel,
                description: loc("ElasticsearchのHTTP REST APIは未認証でインデックスの全読み書きが可能な場合があります。"),
                recommendation: loc("elasticsearch.yml で network.host: 127.0.0.1 を指定し、xpack.security を有効にしてください。")
            )
        case 2375:
            return PortAuditFinding(
                title: loc("Docker デーモン未暗号化TCPソケット (極めて危険)"),
                riskLevel: .critical,
                description: loc("未認証のDocker TCPソケットにアクセスできる攻撃者は、ホストOSに対するroot権限の奪取が可能です。"),
                recommendation: loc("TCPソケット 0.0.0.0:2375 の開放を停止し、UnixドメインソケットまたはTLS認証付き(2376)を使用してください。")
            )
        case 11211:
            return PortAuditFinding(
                title: loc("Memcached 露出リスク"),
                riskLevel: riskLevel,
                description: loc("Memcachedは認証なしで動作し、キャッシュ改ざんやDDoSリフレクション攻撃の踏み台にされる危険があります。"),
                recommendation: loc("-l 127.0.0.1 オプションを指定して起動してください。")
            )
        case 21, 23:
            return PortAuditFinding(
                title: loc("旧式平文プロトコル (FTP / Telnet) の検出"),
                riskLevel: .warning,
                description: loc("通信が暗号化されないため、同一Wi-Fi上の攻撃者によりパスワードや転送データが平文で盗聴されます。"),
                recommendation: loc("SFTP / SSH などの暗号化された安全なプロトコルへ移行してください。")
            )
        case 5900...5905:
            return PortAuditFinding(
                title: loc("VNC / 画面共有ポートの露出"),
                riskLevel: isGlobal ? .warning : .safe,
                description: loc("画面共有サービスが待ち受けています。強固なパスワードを使うか、SSHトンネル経由で接続してください。"),
                recommendation: loc("不要な場合はシステム設定から「画面共有」をオフにしてください。")
            )
        default:
            return nil
        }
    }

    // MARK: - Process-Identity Signature Fallback

    /// Ports already covered by `checkKnownDangerousPort`'s port-number
    /// switch, for the known services this module also has a signature for.
    /// Excluded here so a service on its conventional port isn't reported
    /// twice.
    private static let knownSignaturePorts: Set<Int> = [6379, 27017, 2375, 11211]

    private func checkServiceSignatures(
        processName: String,
        executablePath: String?,
        port: Int,
        isGlobal: Bool,
        isFirewallBlocking: Bool
    ) -> [PortAuditFinding] {
        guard !Self.knownSignaturePorts.contains(port) else { return [] }

        let riskLevel: PortSecurityRiskLevel = (isGlobal && !isFirewallBlocking) ? .critical : .warning
        return ServiceSignatures.match(processName: processName, executablePath: executablePath)
            .filter { !$0.probeOnly && (isGlobal || !$0.requiresNetworkExposure) }
            .map { signature in
                PortAuditFinding(
                    title: signature.title,
                    riskLevel: riskLevel,
                    description: signature.description,
                    recommendation: signature.recommendation
                )
            }
    }

    // MARK: - Local AI runtime identification

    /// A finding for each recognised AI runtime, except a port-only match on a port the plain port audit
    /// already reports (that would be the same finding twice). `confirmed` follows the exposure risk
    /// (critical when reachable and unshielded); `likely` is at most `warning` and is skipped when the
    /// port is not reachable from the network, so a guess never outranks the plain port finding.
    func aiRuntimeFindings(_ matches: [LocalAIRuntime.Match], port: Int, isGlobal: Bool, isFirewallBlocking: Bool,
                           portsWithPlainFinding: Set<Int> = LocalAIRuntime.portsWithPlainFinding) -> [PortAuditFinding] {
        matches.compactMap { match in
            if match.basis == ["port"], portsWithPlainFinding.contains(port) { return nil }
            switch match.confidence {
            case .confirmed:
                let risk: PortSecurityRiskLevel = isGlobal ? (isFirewallBlocking ? .warning : .critical) : .safe
                return PortAuditFinding(
                    title: String(format: loc("ローカルAI実行基盤を検出: %@"), match.product),
                    riskLevel: risk,
                    description: String(format: loc("ヘッダーや既定ポートの照合で、このポートで %@ が動いていると判断しました。認証を付けていない状態でネットワークから届くと、推論の実行やモデルの操作を第三者に使われる恐れがあります。"), match.product),
                    recommendation: loc("待ち受けを 127.0.0.1 だけにするか、認証付きのリバースプロキシや VPN の内側に置いてください。どのソフトか分からない場合は、このポートを使っているプロセスを確認してください。")
                )
            case .likely:
                guard isGlobal else { return nil }
                return PortAuditFinding(
                    title: String(format: loc("ローカルAI実行基盤の可能性: %@"), match.product),
                    riskLevel: .warning,
                    description: String(format: loc("ヘッダーまたは既定ポートが %@ と一致しました。別のソフトが同じポートやヘッダーを使うこともあるため、推定です。そのとおりなら、認証を付けていない状態でネットワークから届くと、推論の実行やモデルの操作を第三者に使われる恐れがあります。"), match.product),
                    recommendation: loc("待ち受けを 127.0.0.1 だけにするか、認証付きのリバースプロキシや VPN の内側に置いてください。どのソフトか分からない場合は、このポートを使っているプロセスを確認してください。")
                )
            }
        }
    }

    // MARK: - Non-destructive HTTP Probe

    private func probeHTTPService(port: Int) -> ([String: String]?, [PortAuditFinding]) {
        guard let url = URL(string: "http://127.0.0.1:\(port)/") else {
            return (nil, [])
        }

        var request = URLRequest(url: url, timeoutInterval: 1.2)
        request.httpMethod = "GET"
        request.setValue("RoamSwitch-Security-Auditor/1.0", forHTTPHeaderField: "User-Agent")

        let semaphore = DispatchSemaphore(value: 0)
        var responseHeaders: [String: String]? = nil
        var findings: [PortAuditFinding] = []

        // Ephemeral session: zero cookie leakage, zero shared cache, strictly isolated audit probe
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.httpCookieAcceptPolicy = .never
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.timeoutIntervalForRequest = 1.2
        config.timeoutIntervalForResource = 1.5
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }

        let task = session.dataTask(with: request) { _, response, _ in
            if let http = response as? HTTPURLResponse {
                var headerMap: [String: String] = [:]
                for (k, v) in http.allHeaderFields {
                    if let key = k as? String, let val = v as? String {
                        // Header names and values are chosen by whatever listens on the port.
                        headerMap[MCPUntrustedText.sanitize(key.lowercased(), maxLength: 100)] = MCPUntrustedText.sanitize(val)
                    }
                }
                responseHeaders = headerMap

                // Check CORS Wildcard
                if let cors = headerMap["access-control-allow-origin"], cors.trimmingCharacters(in: .whitespaces) == "*" {
                    findings.append(PortAuditFinding(
                        title: loc("CORS 全ドメイン許可 (*) の検出"),
                        riskLevel: .warning,
                        description: loc("Access-Control-Allow-Origin: * が設定されています。ブラウザで閲覧中の悪意あるWebサイトから、このローカルAPIへクロスオリジン通信が送信されるリスクがあります。"),
                        recommendation: loc("開発時であっても信頼できるオリジン（例: http://localhost:5173）のみを明示的に許可してください。")
                    ))
                }

                // Check Server banner information disclosure
                if let server = headerMap["server"], !server.isEmpty {
                    findings.append(PortAuditFinding(
                        title: String(format: loc("サーバー製品情報ヘッダーの露出 (%@)"), server),
                        riskLevel: .warning,
                        description: loc("Server ヘッダーにより使用中のWebサーバーソフトウェアやバージョンが外部に漏洩しています。"),
                        recommendation: loc("本番設定では Server ヘッダーや X-Powered-By ヘッダーの出力を無効化（隠蔽）してください。")
                    ))
                }

                if let poweredBy = headerMap["x-powered-by"], !poweredBy.isEmpty {
                    findings.append(PortAuditFinding(
                        title: String(format: loc("フレームワーク情報ヘッダーの露出 (%@)"), poweredBy),
                        riskLevel: .warning,
                        description: loc("X-Powered-By ヘッダーにより使用中のバックエンドフレームワークが露出しています。"),
                        recommendation: loc("app.disable('x-powered-by') などでヘッダーを削除してください。")
                    ))
                }

                // Check Missing basic security headers
                if headerMap["x-content-type-options"] == nil {
                    findings.append(PortAuditFinding(
                        title: loc("MIMEスニッフィング防止ヘッダー (X-Content-Type-Options) の欠落"),
                        riskLevel: .info,
                        description: loc("X-Content-Type-Options: nosniff が設定されていません。"),
                        recommendation: loc("レスポンスヘッダーに X-Content-Type-Options: nosniff を追加してください。")
                    ))
                }
            }
            semaphore.signal()
        }

        task.resume()
        _ = semaphore.wait(timeout: .now() + 1.5)

        return (responseHeaders, findings)
    }
}
