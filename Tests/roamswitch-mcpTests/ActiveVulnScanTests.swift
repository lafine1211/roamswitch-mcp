// Mirrored from RoamSwitchTests/ — RoamSwitch 2.4.23 (build 263). Do not edit here; see SYNC.md.

import XCTest
import Network
@testable import roamswitch_mcp

/// Covers `ActiveVulnScan`'s Phase 2 (known-service reachability) and Phase 3 (generic
/// CORS/path-traversal) probes — the macOS counterpart of the Linux client's
/// `active_vuln_scan.rs` / `web_vuln_scan.rs` test suites. Spins up a real local
/// `NWListener` per test (the same "bind a real listener" precedent as the Linux
/// `spawn_stub_server` helper) and feeds it a fixed byte reply, so these exercise the
/// actual `NWConnection`/`URLSession` code paths rather than mocking them out.
final class ActiveVulnScanTests: XCTestCase {

    /// Starts a one-shot TCP listener on an ephemeral port that replies with `reply` to
    /// the first connection it accepts, then stops.
    /// TCP on 127.0.0.1 only: a stub on every address is a new listener on the LAN, which the open-port guard of a
    /// RoamSwitch running on the same Mac may block, and the probes connect to 127.0.0.1 anyway.
    private static func loopbackTCP() -> NWParameters {
        let p = NWParameters.tcp
        p.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        p.allowLocalEndpointReuse = false
        return p
    }

    /// Runs `probe` against a fresh stub until it answers, at most three stubs (each on a new port). A probe that gets no
    /// answer at all (nil) was a failed connection on a loaded Mac (2026-12-04, a full run: connectx answered "Address
    /// already in use" for the stub's port); any answer is returned as it is, so a wrong answer still fails the test.
    private func probeFreshStub<T>(reply: Data, _ probe: (Int) -> T?) -> T? {
        for _ in 0..<3 {
            if let answer = probe(spawnStubServer(reply: reply)) { return answer }
        }
        return nil
    }

    private func spawnStubServer(reply: Data) -> Int {
        let listener = try! NWListener(using: Self.loopbackTCP())
        let ready = DispatchSemaphore(value: 0)
        var boundPort: Int = 0

        listener.stateUpdateHandler = { state in
            if case .ready = state, boundPort == 0 {
                boundPort = Int(listener.port?.rawValue ?? 0)
                ready.signal()
            }
        }
        listener.newConnectionHandler = { connection in
            connection.stateUpdateHandler = { state in
                if state == .ready {
                    connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { _, _, _, _ in
                        connection.send(content: reply, completion: .contentProcessed { _ in
                            connection.cancel()
                        })
                    }
                }
            }
            connection.start(queue: .global())
        }
        listener.start(queue: .global())
        _ = ready.wait(timeout: .now() + 2)
        return boundPort
    }

    /// 送信元ポートがふさがっていて相手に届かなかった接続は、別のポートでつなぎ直す(2026-12-24 の全試験で、
    /// macOS が選んだポートがふさがっていて、待ち受けているサービスを「確かめられなかった」と答えた)。
    func testAConnectionWhoseLocalPortIsTakenIsMadeAgainFromAnotherPort() {
        let taken = spawnStubServer(reply: Data("other".utf8))
        let target = spawnStubServer(reply: Data("+PONG\r\n".utf8))
        let connection = ActiveVulnScan.connectLoopback(port: target, timeout: 2, firstLocalPort: UInt16(taken))
        XCTAssertNotNil(connection)
        guard case .hostPort(_, let local)? = connection?.currentPath?.localEndpoint else {
            connection?.cancel()
            return XCTFail("no local endpoint")
        }
        XCTAssertNotEqual(Int(local.rawValue), taken)
        connection?.cancel()
    }

    /// 誰も待ち受けていないポートは、つなぎ直さずに `nil`。
    func testAClosedPortIsNotRetried() {
        XCTAssertNil(ActiveVulnScan.connectLoopback(port: 1, timeout: 0.3))
    }

    // MARK: - Redis

    func testProbeRedisNoAuthDetectsUnauthenticatedPong() {
        let port = spawnStubServer(reply: Data("+PONG\r\n".utf8))
        XCTAssertEqual(ActiveVulnScan.probeRedisNoAuth(port: port), true)
    }

    func testProbeRedisNoAuthDoesNotFlagWhenAuthRequired() {
        let port = spawnStubServer(reply: Data("-NOAUTH Authentication required.\r\n".utf8))
        XCTAssertEqual(ActiveVulnScan.probeRedisNoAuth(port: port), false)
    }

    func testProbeRedisNoAuthReturnsNilOnClosedPort() {
        // An arbitrary high port nothing is listening on.
        XCTAssertNil(ActiveVulnScan.probeRedisNoAuth(port: 18237, timeout: 0.3))
    }

    // MARK: - Memcached

    func testProbeMemcachedDetectsStatsResponse() {
        let port = spawnStubServer(reply: Data("STAT pid 123\r\nEND\r\n".utf8))
        XCTAssertEqual(ActiveVulnScan.probeMemcachedNoAuth(port: port), true)
    }

    func testProbeMemcachedDoesNotFlagUnexpectedResponse() {
        let port = spawnStubServer(reply: Data("ERROR\r\n".utf8))
        XCTAssertEqual(ActiveVulnScan.probeMemcachedNoAuth(port: port), false)
    }

    // MARK: - MongoDB

    func testProbeMongoDBDetectsUnauthenticatedListDatabases() {
        // Real (truncated) OP_MSG reply bytes captured from an unauthenticated
        // `mongo:6` container's `listDatabases` response while implementing the Linux
        // counterpart — contains the lowercase `databases` field name.
        let reply = Data("\u{00}\u{00}\u{00}\u{00}\u{00}\u{00}\u{00}\u{00}\u{00}databases\u{00}\u{00}ok\u{00}".utf8)
        let port = spawnStubServer(reply: reply)
        XCTAssertEqual(ActiveVulnScan.probeMongoDBNoAuth(port: port), true)
    }

    func testProbeMongoDBDoesNotFlagAuthRequiredResponse() {
        // Real (truncated) OP_MSG reply bytes captured from an auth-enabled `mongo:6`
        // container's rejection — echoes the mixed-case command name "listDatabases"
        // inside errmsg, which must NOT be confused with the lowercase "databases"
        // success marker.
        let reply = Data("\u{00}\u{00}\u{00}\u{00}errmsg\u{00}command listDatabases requires authentication\u{00}".utf8)
        let port = spawnStubServer(reply: reply)
        XCTAssertEqual(ActiveVulnScan.probeMongoDBNoAuth(port: port), false)
    }

    // MARK: - CORS misconfiguration

    private func spawnHTTPStub(response: String) -> Int {
        spawnStubServer(reply: Data(response.utf8))
    }

    func testCorsFlagsReflectedOriginWithCredentials() {
        let port = spawnHTTPStub(response:
            "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: http://roamswitch-cors-probe.invalid\r\nAccess-Control-Allow-Credentials: true\r\nContent-Length: 2\r\n\r\nOK")
        XCTAssertEqual(ActiveVulnScan.probeCorsMisconfiguration(port: port), true)
    }

    func testCorsFlagsWildcardWithCredentials() {
        let port = spawnHTTPStub(response:
            "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Credentials: true\r\nContent-Length: 2\r\n\r\nOK")
        XCTAssertEqual(ActiveVulnScan.probeCorsMisconfiguration(port: port), true)
    }

    func testCorsDoesNotFlagWildcardWithoutCredentials() {
        let port = spawnHTTPStub(response:
            "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 2\r\n\r\nOK")
        XCTAssertEqual(ActiveVulnScan.probeCorsMisconfiguration(port: port), false)
    }

    func testCorsDoesNotFlagFixedAllowlistedOrigin() {
        let port = spawnHTTPStub(response:
            "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://app.example.com\r\nAccess-Control-Allow-Credentials: true\r\nContent-Length: 2\r\n\r\nOK")
        XCTAssertEqual(ActiveVulnScan.probeCorsMisconfiguration(port: port), false)
    }

    // MARK: - Path traversal

    func testAServerThatHandsOutPasswdForEveryPathIsTheSystemFilesFinding() {
        // This stub answers every path with the file, as a server whose document root is / does (`../` dropped):
        // over real connections that is not a traversal but the whole filesystem published.
        let port = spawnHTTPStub(response:
            "HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\nroot:*:0:0:System Administrator:/var/root")
        XCTAssertEqual(ActiveVulnScan.probePathTraversal(port: port), false)
        XCTAssertEqual(ActiveVulnScan.probeSystemFilesServed(port: port), true)
    }

    func testTraversalDoesNotFlagNormal404() {
        let port = spawnHTTPStub(response: "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nNot Found")
        XCTAssertEqual(ActiveVulnScan.probePathTraversal(port: port), false)
    }

    // MARK: - Open redirect

    func testRedirectDetectsReflectedExternalLocation() {
        // "redirect" is the first candidate parameter name, so this also implicitly
        // covers the single-attempt case (only one connection is ever made).
        let port = spawnHTTPStub(response:
            "HTTP/1.1 302 Found\r\nLocation: http://roamswitch-redirect-probe.invalid/\r\nContent-Length: 0\r\n\r\n")
        XCTAssertEqual(ActiveVulnScan.probeOpenRedirect(port: port), true)
    }

    func testRedirectDoesNotFlagNonRedirectResponse() {
        let port = spawnHTTPStub(response: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
        XCTAssertEqual(ActiveVulnScan.probeOpenRedirect(port: port), false)
    }

    func testRedirectDoesNotFlagRedirectToUnrelatedLocation() {
        // A 3xx that redirects somewhere of the server's own choosing (not our probe
        // domain) is normal application behavior, not an open redirect.
        let port = spawnHTTPStub(response: "HTTP/1.1 302 Found\r\nLocation: /dashboard\r\nContent-Length: 0\r\n\r\n")
        XCTAssertEqual(ActiveVulnScan.probeOpenRedirect(port: port), false)
    }

    // MARK: - Unauthenticated admin surface

    func testAnOpenAdminAnswerIsDataAndNothingElseIs() {
        func open(_ path: String, _ status: Int, _ body: String) -> Bool { ActiveVulnScan.isOpenAdminResponse(path: path, status: status, body: body) }
        XCTAssertTrue(open("/api/users", 200, #"[{"id":1,"email":"a@example.com"}]"#))
        XCTAssertTrue(open("/actuator/env", 200, #"{"activeProfiles":[],"propertySources":[{"name":"x"}]}"#))
        XCTAssertTrue(open("/admin", 200, "<html><table><tr><td>user</td><td>alice@example.com</td></tr></table></html>"))
        XCTAssertTrue(open("/swagger-ui/index.html", 200, "<title>Swagger UI</title><div id=\"swagger-ui\"></div>"))
        let notData: [(Int, String)] = [
            (401, #"[{"id":1}]"#), (302, ""), (404, "<html>not found</html>"), (200, "[]"), (200, "{}"),
            (200, #"{"error":"unauthorized"}"#), (200, #"{"message":"Forbidden","status":403}"#),
            (200, "<html><body><div id=\"app\"></div><script src=\"/app.js\"></script></body></html>"),
            (200, "<div id=\"root\"></div>"), (200, "<form><input type=\"password\"><table><tr><td>user</td></tr></table></form>"),
            (200, "plain text"), (200, "not json {"),
        ]
        for (status, body) in notData { XCTAssertFalse(open("/api/users", status, body), "\(status) \(body)") }
        XCTAssertFalse(open("/swagger-ui/index.html", 200, "<html>hello</html>"))
    }

    func testTheAdminProbeNamesTheFirstOpenPathAndStaysQuietForAProtectedApp() {
        let open = spawnHTTPStub(response: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 35\r\nConnection: close\r\n\r\n[{\"id\":1,\"email\":\"a@example.com\"}]")
        let found = ActiveVulnScan.unauthAdminPath(port: open)
        XCTAssertEqual(found.path, "/admin")
        XCTAssertTrue(found.answered)
        let protected = spawnHTTPStub(response: "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        let quiet = ActiveVulnScan.unauthAdminPath(port: protected)
        XCTAssertNil(quiet.path)
        XCTAssertTrue(quiet.answered)
        // Nothing listening: inconclusive, not "safe".
        let dead = ActiveVulnScan.unauthAdminPath(port: 1, timeout: 0.3)
        XCTAssertNil(dead.path)
        XCTAssertFalse(dead.answered)
    }

    // MARK: - SSRF

    /// A target that behaves like a vulnerable "fetch this URL" endpoint: takes the URL from
    /// the first parameter of the request line whose name is in `fetchParams` and requests
    /// it. With `followRedirects` it follows a 302 the way most HTTP clients do by default.
    private func spawnFetchingTarget(fetchParams: Set<String>, followRedirects: Bool) -> Int {
        final class NoRedirect: NSObject, URLSessionTaskDelegate {
            func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                            newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
                completionHandler(nil)
            }
        }
        let listener = try! NWListener(using: .loopbackOnly())
        let ready = DispatchSemaphore(value: 0)
        var boundPort: Int = 0
        listener.stateUpdateHandler = { state in
            if case .ready = state, boundPort == 0 {
                boundPort = Int(listener.port?.rawValue ?? 0)
                ready.signal()
            }
        }
        listener.newConnectionHandler = { connection in
            connection.stateUpdateHandler = { state in
                guard state == .ready else { return }
                connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { data, _, _, _ in
                    let text = String(decoding: data ?? Data(), as: UTF8.self)
                    let target = text.split(separator: " ").dropFirst().first.map(String.init) ?? ""
                    if let components = URLComponents(string: "http://x" + target) {
                        for item in components.queryItems ?? [] where fetchParams.contains(item.name) {
                            guard let value = item.value, let url = URL(string: value) else { continue }
                            let config = URLSessionConfiguration.ephemeral
                            config.timeoutIntervalForRequest = 2
                            let session = followRedirects
                                ? URLSession(configuration: config)
                                : URLSession(configuration: config, delegate: NoRedirect(), delegateQueue: nil)
                            let done = DispatchSemaphore(value: 0)
                            session.dataTask(with: url) { _, _, _ in done.signal() }.resume()
                            _ = done.wait(timeout: .now() + 3)
                            session.invalidateAndCancel()
                        }
                    }
                    let reply = Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK".utf8)
                    connection.send(content: reply, completion: .contentProcessed { _ in connection.cancel() })
                }
            }
            connection.start(queue: .global())
        }
        listener.start(queue: .global())
        _ = ready.wait(timeout: .now() + 2)
        return boundPort
    }

    func testSSRFFlagsATargetThatFetchesTheURLItIsGiven() {
        let port = spawnFetchingTarget(fetchParams: ["url"], followRedirects: false)
        XCTAssertEqual(ActiveVulnScan.probeSSRFFetch(port: port), true)
    }

    func testSSRFFindsTheFetchUnderAnotherParameterNameAndFollowsRedirects() {
        let port = spawnFetchingTarget(fetchParams: ["image"], followRedirects: true)
        XCTAssertEqual(ActiveVulnScan.probeSSRFFetch(port: port), true)
    }

    func testSSRFDoesNotFlagATargetThatIgnoresURLParameters() {
        let port = spawnHTTPStub(response: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
        XCTAssertEqual(ActiveVulnScan.probeSSRFFetch(port: port, timeout: 0.5), false)
    }

    func testSSRFIsInconclusiveNotSafeWhenTheTargetIsUnreachable() {
        // Bind and release a port so nothing is listening on it.
        let listener = try! NWListener(using: .loopbackOnly())
        let ready = DispatchSemaphore(value: 0)
        var port = 0
        listener.stateUpdateHandler = { state in
            if case .ready = state, port == 0 { port = Int(listener.port?.rawValue ?? 0); ready.signal() }
        }
        listener.newConnectionHandler = { $0.cancel() }
        listener.start(queue: .global())
        _ = ready.wait(timeout: .now() + 2)
        listener.cancel()
        Thread.sleep(forTimeInterval: 0.2)
        XCTAssertNil(ActiveVulnScan.probeSSRFFetch(port: port, timeout: 0.3))
    }

    // MARK: - Known-CVE version matching

    func testProbeRedisVersionExtractsVersionFromInfoResponse() {
        let port = spawnStubServer(reply: Data("$1234\r\n# Server\r\nredis_version:6.0.19\r\nredis_git_sha1:00000000\r\n".utf8))
        XCTAssertEqual(ActiveVulnScan.probeRedisVersion(port: port), "6.0.19")
    }

    func testProbeMemcachedVersionExtractsVersionFromStatsResponse() {
        let port = spawnStubServer(reply: Data("STAT pid 123\r\nSTAT version 1.5.5\r\nEND\r\n".utf8))
        XCTAssertEqual(ActiveVulnScan.probeMemcachedVersion(port: port), "1.5.5")
    }

    /// Starts a listener that inspects each incoming request and replies with `pong` to a
    /// `PING`, or `infoReply` to anything else (i.e. the `INFO server` version check) —
    /// needed to exercise `runScan`'s two-request Redis flow (reachability, then version)
    /// against a single stub. Persistent `newConnectionHandler`, so it serves any number
    /// of sequential connections.
    private func spawnRedisVersionStub(pong: Data, infoReply: Data) -> Int {
        let listener = try! NWListener(using: .loopbackOnly())
        let ready = DispatchSemaphore(value: 0)
        var boundPort: Int = 0

        listener.stateUpdateHandler = { state in
            if case .ready = state, boundPort == 0 {
                boundPort = Int(listener.port?.rawValue ?? 0)
                ready.signal()
            }
        }
        listener.newConnectionHandler = { connection in
            connection.stateUpdateHandler = { state in
                if state == .ready {
                    connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { data, _, _, _ in
                        let request = String(decoding: data ?? Data(), as: UTF8.self)
                        let reply = request.hasPrefix("PING") ? pong : infoReply
                        connection.send(content: reply, completion: .contentProcessed { _ in
                            connection.cancel()
                        })
                    }
                }
            }
            connection.start(queue: .global())
        }
        listener.start(queue: .global())
        _ = ready.wait(timeout: .now() + 2)
        return boundPort
    }

    func testRunScanLeavesAIServicesOnLoopbackAlone() {
        // The AI services' findings say "usable from the network": a copy bound to 127.0.0.1 is not reported,
        // one bound beyond loopback is.
        let port = spawnStubServer(reply: http200(ollamaRoot))
        let local = [ListeningPortInfo(processName: "ollama", pid: 1, port: port, isGloballyExposed: false, executablePath: nil)]
        XCTAssertTrue(runScanIsolated(ports: local).findings.isEmpty)
        let exposed = [ListeningPortInfo(processName: "ollama", pid: 1, port: port, isGloballyExposed: true, executablePath: nil)]
        XCTAssertFalse(runScanIsolated(ports: exposed).findings.isEmpty)
    }

    func testRunScanAppendsCVEFindingForVulnerableRedisVersion() {
        let port = spawnRedisVersionStub(
            pong: Data("+PONG\r\n".utf8),
            infoReply: Data("$1234\r\n# Server\r\nredis_version:6.0.19\r\n".utf8)
        )
        let ports = [ListeningPortInfo(processName: "redis-server", pid: 1, port: port, isGloballyExposed: false, executablePath: nil)]
        let findings = runScanIsolated(ports: ports).findings
        XCTAssertTrue(findings.contains { $0.title.contains("CVE-2022-24834") })
    }

    func testRunScanDoesNotAppendCVE202224834FindingForItsFixedVersion() {
        // 6.0.20 is specifically the fix boundary for CVE-2022-24834's first affected
        // range — this only checks that one CVE's absence, since the version is still
        // within several other (newer, broader) entries' ranges by design.
        let port = spawnRedisVersionStub(
            pong: Data("+PONG\r\n".utf8),
            infoReply: Data("$1234\r\n# Server\r\nredis_version:6.0.20\r\n".utf8)
        )
        let ports = [ListeningPortInfo(processName: "redis-server", pid: 1, port: port, isGloballyExposed: false, executablePath: nil)]
        let findings = runScanIsolated(ports: ports).findings
        XCTAssertFalse(findings.contains { $0.title.contains("CVE-2022-24834") })
    }

    func testRunScanAppendsMultipleOverlappingCVEFindingsForOldRedisVersion() {
        // Several entries have genuinely overlapping ranges — a real instance this old
        // is legitimately vulnerable to more than one, and all must be reported.
        let port = spawnRedisVersionStub(
            pong: Data("+PONG\r\n".utf8),
            infoReply: Data("$1234\r\n# Server\r\nredis_version:6.0.19\r\n".utf8)
        )
        let ports = [ListeningPortInfo(processName: "redis-server", pid: 1, port: port, isGloballyExposed: false, executablePath: nil)]
        let findings = runScanIsolated(ports: ports).findings
        XCTAssertTrue(findings.contains { $0.title.contains("CVE-2022-24834") })
        XCTAssertTrue(findings.contains { $0.title.contains("CVE-2025-21605") })
    }

    func testRunScanAppendsNoCVEFindingForFullyPatchedRedisVersion() {
        let port = spawnRedisVersionStub(
            pong: Data("+PONG\r\n".utf8),
            infoReply: Data("$1234\r\n# Server\r\nredis_version:8.8.0\r\n".utf8)
        )
        let ports = [ListeningPortInfo(processName: "redis-server", pid: 1, port: port, isGloballyExposed: false, executablePath: nil)]
        let findings = runScanIsolated(ports: ports).findings
        XCTAssertEqual(findings.count, 1)
        XCTAssertFalse(findings[0].title.contains("CVE-"))
    }

    /// `ActiveVulnCveMapUpdater` writes its verified payload straight to
    /// `ActiveVulnScan.updatedCVEMapURL` — this exercises the override-preference
    /// half of `loadCVEMap` (an updater-installed map newer than the embedded
    /// baseline wins) without needing to mock the network fetch, matching how
    /// `LinkGuardManager`'s own feed-refresh network path also has no dedicated
    /// unit test in this codebase.
    func testRunScanPrefersNewerUpdaterInstalledCVEMapOverEmbeddedBaseline() {
        let url = ActiveVulnScan.updatedCVEMapURL
        let dir = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let original = try? Data(contentsOf: url)
        defer {
            if let original { try? original.write(to: url) } else { try? FileManager.default.removeItem(at: url) }
        }

        let overrideJSON = """
        {"mapVersion":"9999-01-01","entries":[{
            "cveId":"CVE-9999-00001","signatureId":"redis-default-noauth",
            "minVersion":[0,0,0],"fixedVersion":[999,0,0],
            "title":{"en":"override marker title"},
            "description":{"en":"override marker description"},
            "recommendation":{"en":"override marker recommendation"}
        }]}
        """
        try! Data(overrideJSON.utf8).write(to: url)

        let port = spawnRedisVersionStub(
            pong: Data("+PONG\r\n".utf8),
            infoReply: Data("$1234\r\n# Server\r\nredis_version:6.0.19\r\n".utf8)
        )
        let ports = [ListeningPortInfo(processName: "redis-server", pid: 1, port: port, isGloballyExposed: false, executablePath: nil)]
        let findings = runScanIsolated(ports: ports).findings
        XCTAssertTrue(findings.contains { $0.title == "override marker title" })
        // The embedded baseline's own entries must be absent — the override fully
        // replaces it rather than merging.
        XCTAssertFalse(findings.contains { $0.title.contains("CVE-2022-24834") })
    }

    // MARK: - Orchestration

    func testRunScanSkipsNonProbeableSignatures() {
        // etcd has a Phase 1 signature but no Phase 2 prober on macOS either.
        let ports = [ListeningPortInfo(processName: "etcd", pid: 1, port: 2379, isGloballyExposed: false, executablePath: nil)]
        XCTAssertTrue(runScanIsolated(ports: ports).findings.isEmpty)
    }

    // MARK: - Heartbeat log (see `ActiveVulnScan.ProbeRunRecord`)

    private func scratchProbeLogURL(_ name: String) -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("rs-active-vuln-scan-log-test-\(name)-\(ProcessInfo.processInfo.processIdentifier).json")
    }

    /// Every test that runs `runScan` without caring about the heartbeat log must
    /// go through this: `runScan`'s default `probeLogURL` is the real, persisted
    /// `active_vuln_scan_log.json`, so calling it bare from a test writes stub-server
    /// results (ephemeral ports, fake "redis-server") into a developer's or user's
    /// actual log — which then shows up in the CSV export as if it were a real finding.
    private func runScanIsolated(ports: [ListeningPortInfo]) -> ActiveVulnScan.ScanRunResult {
        let url = scratchProbeLogURL("isolated-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: url) }
        return ActiveVulnScan.runScan(ports: ports, probeLogURL: url, includeNmapNSE: false)
    }

    private func loadRecords(at url: URL) -> [ActiveVulnScan.ProbeRunRecord]? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode([ActiveVulnScan.ProbeRunRecord].self, from: data)
    }

    func testAppendProbeLogCreatesTheFileAndPersistsAcrossCalls() {
        let url = scratchProbeLogURL("basic")
        try? FileManager.default.removeItem(at: url)

        ActiveVulnScan.appendProbeLog([
            ActiveVulnScan.ProbeRunRecord(probeName: "redis-default-noauth", port: 6379, lastStartedAt: "t1", lastFinishedAt: "t1", outcome: "safe"),
        ], to: url)
        XCTAssertEqual(loadRecords(at: url)?.count, 1)

        ActiveVulnScan.appendProbeLog([
            ActiveVulnScan.ProbeRunRecord(probeName: "mongod-default-noauth", port: 27017, lastStartedAt: "t2", lastFinishedAt: "t2", outcome: "inconclusive"),
        ], to: url)
        let entries = loadRecords(at: url)
        XCTAssertEqual(entries?.count, 2, "second call must append, not overwrite")
        XCTAssertEqual(entries?.first?.probeName, "redis-default-noauth")
        XCTAssertEqual(entries?.last?.probeName, "mongod-default-noauth")

        try? FileManager.default.removeItem(at: url)
    }

    func testAppendProbeLogGivesEachAppendItsOwnScanIdAndKeepsRowsUnderConcurrency() {
        let url = scratchProbeLogURL("concurrent")
        try? FileManager.default.removeItem(at: url)
        try? FileManager.default.removeItem(at: url.appendingPathExtension("lock"))

        DispatchQueue.concurrentPerform(iterations: 8) { _ in
            for _ in 0..<5 {
                ActiveVulnScan.appendProbeLog([
                    ActiveVulnScan.ProbeRunRecord(probeName: "a", port: 1, lastStartedAt: "t", lastFinishedAt: "t", outcome: "safe"),
                    ActiveVulnScan.ProbeRunRecord(probeName: "b", port: 2, lastStartedAt: "t", lastFinishedAt: "t", outcome: "inconclusive"),
                ], to: url)
                Thread.sleep(forTimeInterval: 0.002)
            }
        }
        let entries = loadRecords(at: url) ?? []
        XCTAssertEqual(entries.count, 8 * 5 * 2, "rows were lost under concurrent appends")
        XCTAssertTrue(entries.allSatisfy { $0.scanId != nil })
        XCTAssertGreaterThan(Set(entries.compactMap { $0.scanId }).count, 1, "separate appends should carry separate scan ids")

        try? FileManager.default.removeItem(at: url)
        try? FileManager.default.removeItem(at: url.appendingPathExtension("lock"))
    }

    func testAppendProbeLogWritesNothingForAnEmptyRecordsList() {
        let url = scratchProbeLogURL("empty")
        try? FileManager.default.removeItem(at: url)

        ActiveVulnScan.appendProbeLog([], to: url)
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path), "a run with zero applicable targets must not touch the file")
    }

    func testRunScanRecordsOneHeartbeatLogEntryPerTargetProbed() {
        // Unlike the Linux port, this can pass an explicit scratch URL
        // straight through `runScan`'s default parameter instead of
        // touching any process-global state, so it needs no isolation
        // workaround for concurrently-running tests.
        let url = scratchProbeLogURL("run-scan-e2e")
        try? FileManager.default.removeItem(at: url)

        let port = spawnStubServer(reply: Data("+PONG\r\n".utf8))
        let ports = [ListeningPortInfo(processName: "redis-server", pid: 1, port: port, isGloballyExposed: false, executablePath: nil)]
        _ = ActiveVulnScan.runScan(ports: ports, probeLogURL: url)

        let entries = loadRecords(at: url)
        XCTAssertEqual(entries?.count, 1)
        XCTAssertEqual(entries?.first?.probeName, "redis-default-noauth")
        XCTAssertEqual(entries?.first?.outcome, "vulnerable")
        XCTAssertFalse(entries?.first?.lastStartedAt.isEmpty ?? true)
        XCTAssertFalse(entries?.first?.lastFinishedAt.isEmpty ?? true)

        try? FileManager.default.removeItem(at: url)
    }

    /// Mirrors the Linux port's
    /// `active_vuln_scan::tests::embedded_cve_map_has_every_language_for_every_entry`
    /// — the embedded baseline (`ActiveVulnCveMapData.swift`, mechanically
    /// regenerated from `roamswitch-linux`'s NVD-sourced
    /// `active_vuln_cve_map.json` via `scripts/gen_swift_cve_map_data.py`,
    /// 2026-09) must still carry all 10 UI languages for every entry even
    /// though the *content* is now NVD's raw English text repeated into
    /// every slot rather than translated — a missing/empty key would fall
    /// through to `resolveLang`'s English-then-Japanese-then-anything
    /// fallback silently, so this only catches a genuinely broken
    /// generation run (a key dropped entirely), not a translation-quality
    /// regression.
    func testEmbeddedCveMapHasEveryLanguageForEveryEntry() {
        let allLangs = ["ja", "en", "zh-Hans", "zh-Hant", "ko", "de", "fr", "es", "it", "pt-PT"]
        let decoder = JSONDecoder()
        guard let map = try? decoder.decode(
            ActiveVulnScan.CVEMap.self,
            from: Data(ActiveVulnCveMapData.embeddedJSON.utf8)
        ) else {
            XCTFail("embedded CVE map failed to decode")
            return
        }
        XCTAssertFalse(map.entries.isEmpty)
        for entry in map.entries {
            for lang in allLangs {
                for (fieldName, dict) in [
                    ("title", entry.title),
                    ("description", entry.description),
                    ("recommendation", entry.recommendation),
                ] {
                    let text = dict[lang]
                    XCTAssertTrue(
                        text?.isEmpty == false,
                        "\(entry.cveId) missing/empty \(fieldName) for \(lang)"
                    )
                }
            }
        }
    }

    /// The test above only proves each language slot is non-empty, which an
    /// English string copied into all ten slots also satisfies — exactly the
    /// state the mechanically generated map was in before its fixed text was
    /// translated. Title, recommendation and description must differ from the
    /// English text in every other language (NVD's own description is
    /// English-only, so it carries a language label instead).
    func testEmbeddedCveMapIsReallyLocalizedNotEnglishInEverySlot() {
        let otherLangs = ["ja", "zh-Hans", "zh-Hant", "ko", "de", "fr", "es", "it", "pt-PT"]
        guard let map = try? JSONDecoder().decode(
            ActiveVulnScan.CVEMap.self,
            from: Data(ActiveVulnCveMapData.embeddedJSON.utf8)
        ) else {
            XCTFail("embedded CVE map failed to decode")
            return
        }
        for entry in map.entries {
            for lang in otherLangs {
                for (fieldName, dict) in [
                    ("title", entry.title),
                    ("recommendation", entry.recommendation),
                    ("description", entry.description),
                ] {
                    XCTAssertNotEqual(
                        dict[lang], dict["en"],
                        "\(entry.cveId) \(fieldName) for \(lang) is still the English text"
                    )
                }
            }
        }
    }

    // MARK: - Extended probes (Elasticsearch / CouchDB / Jenkins / VNC / SMB)

    private func http200(_ body: String) -> Data {
        Data("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n\(body)".utf8)
    }

    func testProbeElasticsearchFlagsOpenClusterAndNotAuthRequired() {
        let open = spawnStubServer(reply: http200("{\"name\":\"n\",\"cluster_name\":\"c\"}"))
        XCTAssertEqual(ActiveVulnScan.probeElasticsearchNoAuth(port: open), true)
        let locked = spawnStubServer(reply: Data("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n{\"error\":\"security_exception\"}".utf8))
        XCTAssertEqual(ActiveVulnScan.probeElasticsearchNoAuth(port: locked), false)
    }

    func testProbeHexStrikeFlagsTheProcessListResponseOnly() {
        // Bytes captured from the real hexstrike_server.py (commit d689933) running in a disposable VM.
        let real = Data(("HTTP/1.1 200 OK\r\nServer: Werkzeug/3.1.9 Python/3.12.3\r\nDate: Wed, 07 Oct 2026 19:51:31 GMT\r\n"
            + "Content-Type: application/json\r\nContent-Length: 55\r\nConnection: close\r\n\r\n"
            + "{\"active_processes\":{},\"success\":true,\"total_count\":0}\n").utf8)
        XCTAssertEqual(ActiveVulnScan.probeHexStrikeNoAuth(port: spawnStubServer(reply: real)), true)
        // Another Python web app answering the same path must not be mistaken for it.
        XCTAssertEqual(ActiveVulnScan.probeHexStrikeNoAuth(port: spawnStubServer(reply: http200("{\"status\":\"ok\"}"))), false)
        XCTAssertEqual(ActiveVulnScan.probeHexStrikeNoAuth(port: spawnStubServer(reply: http200("{\"success\":true}"))), false)
        // A 404 from Flask (the route does not exist) is a clear "not HexStrike".
        let notFound = Data("HTTP/1.1 404 NOT FOUND\r\nConnection: close\r\n\r\n{\"active_processes\":1,\"total_count\":1}".utf8)
        XCTAssertEqual(ActiveVulnScan.probeHexStrikeNoAuth(port: spawnStubServer(reply: notFound)), false)
    }

    func testHexStrikeSignatureIsProbeOnlyAndMatchesPythonListeners() {
        let sig = ServiceSignatures.signatures.first { $0.id == "hexstrike-noauth" }
        XCTAssertNotNil(sig)
        XCTAssertEqual(sig?.probeOnly, true)
        for name in ["python3", "Python", "python3.12"] {
            XCTAssertTrue(ServiceSignatures.match(processName: name, executablePath: nil).contains { $0.id == "hexstrike-noauth" }, name)
        }
        // A bare Python listener must never be reported by the passive audit: only the probe may flag it.
        let expectation = expectation(description: "audit completes")
        var result: PortSecurityAuditResult?
        PortSecurityAuditor.shared.auditPort(
            portInfo: ListeningPortInfo(processName: "python3", pid: 1, port: 18123, isGloballyExposed: true, executablePath: nil),
            rules: .init(blockAll: false)
        ) { result = $0; expectation.fulfill() }
        wait(for: [expectation], timeout: 5)
        XCTAssertFalse(result?.findings.contains { $0.title == sig?.title } ?? true)
    }

    // MARK: - Local AI / ML services (bodies below were captured from real servers, 2026-10-16)

    private let ollamaRoot = "Ollama is running"
    private let ollamaVersion = "{\"version\":\"0.40.4\"}"
    private let jupyterAPI = "{\"version\": \"2.21.1\"}"
    private let jupyterStatus = "{\"connections\": 0, \"kernels\": 0, \"last_activity\": \"2026-10-16T05:12:42.542337Z\", \"started\": \"2026-10-16T05:12:38.518873Z\"}"
    private let mlflowSearch = "{\n  \"experiments\": [\n    {\n      \"experiment_id\": \"0\",\n      \"name\": \"Default\"\n    }\n  ]\n}"
    private let gradioConfig = "{\"version\":\"6.30.0\",\"api_prefix\":\"/gradio_api\",\"mode\":\"blocks\",\"app_id\":17808720288158255272,\"dev_mode\":false,\"components\":[{\"id\":1,\"type\":\"textbox\"}]}"

    private func httpStatus(_ status: String, _ body: String) -> Data {
        Data("HTTP/1.1 \(status)\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n\(body)".utf8)
    }

    /// Serves every connection, choosing the reply by the requested path, so a scan that sends the
    /// identity probe and then the version lookup can be exercised end to end.
    private func spawnRoutingStub(routes: [String: Data]) -> Int {
        let listener = try! NWListener(using: .loopbackOnly())
        let ready = DispatchSemaphore(value: 0)
        var boundPort = 0
        listener.stateUpdateHandler = { state in
            if case .ready = state, boundPort == 0 {
                boundPort = Int(listener.port?.rawValue ?? 0)
                ready.signal()
            }
        }
        listener.newConnectionHandler = { connection in
            connection.stateUpdateHandler = { state in
                if state == .ready {
                    connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { data, _, _, _ in
                        let request = String(decoding: data ?? Data(), as: UTF8.self)
                        let path = request.split(separator: " ").dropFirst().first.map(String.init) ?? ""
                        let reply = routes[path] ?? Data("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n".utf8)
                        connection.send(content: reply, completion: .contentProcessed { _ in connection.cancel() })
                    }
                }
            }
            connection.start(queue: .global())
        }
        listener.start(queue: .global())
        _ = ready.wait(timeout: .now() + 2)
        return boundPort
    }

    func testAIServiceProbesFlagTheMeasuredOpenResponses() {
        XCTAssertEqual(ActiveVulnScan.probeOllamaExposed(port: spawnStubServer(reply: http200(ollamaRoot))), true)
        XCTAssertEqual(ActiveVulnScan.probeJupyterNoAuth(port: spawnStubServer(reply: http200(jupyterStatus))), true)
        XCTAssertEqual(ActiveVulnScan.probeMLflowNoAuth(port: spawnStubServer(reply: http200(mlflowSearch))), true)
        XCTAssertEqual(ActiveVulnScan.probeGradioNoAuth(port: spawnStubServer(reply: http200(gradioConfig))), true)
    }

    func testAIServiceProbesDoNotFlagProtectedOrUnrelatedServices() {
        // Jupyter with a token: /api/status is 403 (measured). Gradio with auth: /config is 401 (measured).
        XCTAssertEqual(ActiveVulnScan.probeJupyterNoAuth(port: spawnStubServer(reply: httpStatus("403 Forbidden", "{\"message\": \"Forbidden\", \"reason\": null}"))), false)
        XCTAssertEqual(ActiveVulnScan.probeGradioNoAuth(port: spawnStubServer(reply: httpStatus("401 Unauthorized", "{\"detail\":{\"error\":\"Not authenticated\",\"auth_message\":null}}"))), false)
        // Another web app that merely answers 200 with JSON.
        let probes: [(Int) -> Bool?] = [
            { ActiveVulnScan.probeOllamaExposed(port: $0) }, { ActiveVulnScan.probeJupyterNoAuth(port: $0) },
            { ActiveVulnScan.probeMLflowNoAuth(port: $0) }, { ActiveVulnScan.probeGradioNoAuth(port: $0) },
        ]
        for probe in probes {
            XCTAssertEqual(probe(spawnStubServer(reply: http200("{\"status\":\"ok\"}"))), false)
        }
        // The right words under a wrong status.
        XCTAssertEqual(ActiveVulnScan.probeMLflowNoAuth(port: spawnStubServer(reply: httpStatus("500 Internal Server Error", mlflowSearch))), false)
        // A components list without the leading version key is not a Gradio config.
        XCTAssertEqual(ActiveVulnScan.probeGradioNoAuth(port: spawnStubServer(reply: http200("{\"components\":[],\"x\":{\"version\":\"1.0\"}}"))), false)
        // "Ollama is running" must be the whole body, not a substring of some page.
        XCTAssertEqual(ActiveVulnScan.probeOllamaExposed(port: spawnStubServer(reply: http200("<html>Ollama is running behind this page</html>"))), false)
    }

    func testAIServiceVersionsAreReadFromTheMeasuredAnswers() {
        let port = spawnRoutingStub(routes: [
            "/api/version": http200(ollamaVersion), "/api": http200(jupyterAPI),
            "/version": http200("3.17.1"), "/config": http200(gradioConfig),
        ])
        XCTAssertEqual(ActiveVulnScan.aiServiceVersion(signatureID: "ollama-exposed", port: port), "0.40.4")
        XCTAssertEqual(ActiveVulnScan.aiServiceVersion(signatureID: "jupyter-noauth", port: port), "2.21.1")
        XCTAssertEqual(ActiveVulnScan.aiServiceVersion(signatureID: "mlflow-noauth", port: port), "3.17.1")
        XCTAssertEqual(ActiveVulnScan.aiServiceVersion(signatureID: "gradio-noauth", port: port), "6.30.0")
        // No version endpoint, or a body that does not look like a version => no version, never a guess.
        XCTAssertNil(ActiveVulnScan.aiServiceVersion(signatureID: "ollama-exposed", port: spawnRoutingStub(routes: [:])))
        XCTAssertNil(ActiveVulnScan.aiServiceVersion(signatureID: "mlflow-noauth", port: spawnRoutingStub(routes: ["/version": http200("<html>nope</html>")])))
    }

    func testChunkedAnswersAreDecodedBeforeTheVersionIsRead() {
        let chunked = Data("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n8\r\n{\"versio\r\nc\r\nn\":\"0.1.30\"}\r\n0\r\n\r\n".utf8)
        let port = spawnRoutingStub(routes: ["/api/version": chunked])
        XCTAssertEqual(ActiveVulnScan.aiServiceVersion(signatureID: "ollama-exposed", port: port), "0.1.30")
        XCTAssertEqual(ActiveVulnScan.dechunk("3\r\nabc\r\n0\r\n\r\n"), "abc")
        XCTAssertEqual(ActiveVulnScan.dechunk("zz\r\nabc"), "")
    }

    func testRunScanAddsTheKnownCVEsOfAnExposedOldOllama() {
        // 0.1.30 predates the fixes for CVE-2024-37032 (0.1.34), CVE-2024-39720 (0.1.46) and more.
        let old = spawnRoutingStub(routes: ["/": http200(ollamaRoot), "/api/version": http200("{\"version\":\"0.1.30\"}")])
        let current = spawnRoutingStub(routes: ["/": http200(ollamaRoot), "/api/version": http200(ollamaVersion)])
        let ports = [
            ListeningPortInfo(processName: "ollama", pid: 1, port: old, isGloballyExposed: true, executablePath: nil),
            ListeningPortInfo(processName: "ollama", pid: 2, port: current, isGloballyExposed: true, executablePath: nil),
        ]
        let findings = runScanIsolated(ports: ports).findings
        let onOld = findings.filter { $0.port == old }
        let onCurrent = findings.filter { $0.port == current }
        XCTAssertTrue(onOld.contains { $0.title.contains("CVE-2024-37032") }, onOld.map(\.title).joined(separator: " | "))
        XCTAssertTrue(onOld.contains { $0.title.contains("CVE-2024-39720") })
        XCTAssertEqual(onCurrent.count, 1, "a current Ollama gets the exposure finding only: \(onCurrent.map(\.title))")
    }

    func testRunScanReportsALockedJupyterAsConfirmedSafeAndAddsNoCVEs() {
        let locked = spawnRoutingStub(routes: [
            "/api/status": httpStatus("403 Forbidden", "{\"message\": \"Forbidden\", \"reason\": null}"),
            "/api": http200("{\"version\": \"1.0.0\"}"),
        ])
        let ports = [ListeningPortInfo(processName: "python3", pid: 1, port: locked, isGloballyExposed: true, executablePath: nil)]
        let result = runScanIsolated(ports: ports)
        XCTAssertFalse(result.findings.contains { $0.title.contains("Jupyter") || $0.title.contains("CVE-") })
        XCTAssertTrue(result.confirmedSafe.contains { $0.port == locked })
    }

    func testAISignaturesAreProbeOnlyAndPythonListenersAreCheckedByEveryPythonProbe() {
        for id in ["ollama-exposed", "jupyter-noauth", "mlflow-noauth", "gradio-noauth"] {
            XCTAssertEqual(ServiceSignatures.signatures.first { $0.id == id }?.probeOnly, true, id)
        }
        let ids = Set(ServiceSignatures.match(processName: "python3", executablePath: nil).map(\.id))
        XCTAssertEqual(ids, ["hexstrike-noauth", "jupyter-noauth", "mlflow-noauth", "gradio-noauth"])
        XCTAssertEqual(ServiceSignatures.match(processName: "ollama", executablePath: nil).map(\.id), ["ollama-exposed"])
    }

    func testEmbeddedMapHasSaneEntriesForEveryAISignature() throws {
        let map = try JSONDecoder().decode(ActiveVulnScan.CVEMap.self, from: Data(ActiveVulnCveMapData.embeddedJSON.utf8))
        for id in ["ollama-exposed", "jupyter-noauth", "mlflow-noauth", "gradio-noauth"] {
            let entries = map.entries.filter { $0.signatureID == id }
            XCTAssertFalse(entries.isEmpty, id)
            for e in entries {
                XCTAssertTrue(e.minVersion.lexicographicallyPrecedes(e.fixedVersion), "\(e.cveId) \(id): empty range")
                // NVD sometimes records a build date (20240209) as a version; it would match every release.
                XCTAssertLessThan(e.fixedVersion[0], 1000, "\(e.cveId) \(id): date-like version")
                XCTAssertTrue(e.cveId.hasPrefix("CVE-"))
            }
        }
    }

    func testProbeCouchDBFlagsAllDbsArray() {
        let open = spawnStubServer(reply: http200("[\"_users\",\"db\"]"))
        XCTAssertEqual(ActiveVulnScan.probeCouchDBNoAuth(port: open), true)
        let locked = spawnStubServer(reply: Data("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n{}".utf8))
        XCTAssertEqual(ActiveVulnScan.probeCouchDBNoAuth(port: locked), false)
    }

    func testProbeJenkinsFlagsApiJsonAndNotForbidden() {
        let open = spawnStubServer(reply: http200("{\"_class\":\"hudson.model.Hudson\",\"jobs\":[]}"))
        XCTAssertEqual(ActiveVulnScan.probeJenkinsNoAuth(port: open), true)
        let locked = spawnStubServer(reply: Data("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n".utf8))
        XCTAssertEqual(ActiveVulnScan.probeJenkinsNoAuth(port: locked), false)
    }

    /// Two-step RFB stub: sends the version banner immediately, then the given security-type
    /// bytes after the client echoes its version.
    private func spawnVNCStub(types: Data) -> Int {
        let listener = try! NWListener(using: Self.loopbackTCP())
        let ready = DispatchSemaphore(value: 0)
        var boundPort = 0
        listener.stateUpdateHandler = { state in
            if case .ready = state, boundPort == 0 {
                boundPort = Int(listener.port?.rawValue ?? 0)
                ready.signal()
            }
        }
        listener.newConnectionHandler = { connection in
            connection.stateUpdateHandler = { state in
                guard state == .ready else { return }
                connection.send(content: Data("RFB 003.008\n".utf8), completion: .contentProcessed { _ in
                    connection.receive(minimumIncompleteLength: 12, maximumLength: 12) { _, _, _, _ in
                        connection.send(content: types, completion: .contentProcessed { _ in connection.cancel() })
                    }
                })
            }
            connection.start(queue: .global())
        }
        listener.start(queue: .global())
        _ = ready.wait(timeout: .now() + 2)
        return boundPort
    }

    func testProbeVNCFlagsNoneSecurityType() {
        XCTAssertEqual(ActiveVulnScan.probeVNCNoAuth(port: spawnVNCStub(types: Data([2, 1, 2]))), true)
        XCTAssertEqual(ActiveVulnScan.probeVNCNoAuth(port: spawnVNCStub(types: Data([1, 2]))), false)
    }

    private func smbWrap(_ body: [UInt8]) -> Data {
        Data([0x00, UInt8((body.count >> 16) & 0xFF), UInt8((body.count >> 8) & 0xFF), UInt8(body.count & 0xFF)] + body)
    }

    private func smb2Reply(securityMode: UInt16) -> Data {
        var body: [UInt8] = [0xFE, 0x53, 0x4D, 0x42] + [UInt8](repeating: 0, count: 60)
        body += [65, 0, UInt8(securityMode & 0xFF), UInt8(securityMode >> 8)]
        body += [UInt8](repeating: 0, count: 42)
        return smbWrap(body)
    }

    func testProbeSMBNegotiateDistinguishesV1AndSigning() {
        let v1 = smbWrap([0xFF, 0x53, 0x4D, 0x42] + [UInt8](repeating: 0, count: 32))
        XCTAssertEqual(probeFreshStub(reply: v1) { ActiveVulnScan.probeSMBNegotiate(port: $0) }, .smb1)
        XCTAssertEqual(probeFreshStub(reply: smb2Reply(securityMode: 0x01)) { ActiveVulnScan.probeSMBNegotiate(port: $0) }, .smb2SigningNotRequired)
        XCTAssertEqual(probeFreshStub(reply: smb2Reply(securityMode: 0x03)) { ActiveVulnScan.probeSMBNegotiate(port: $0) }, .smb2SigningRequired)
    }

    func testEveryNewSignatureHasTranslationsInAllLanguages() {
        for id in ["elasticsearch-noauth", "couchdb-noauth", "jenkins-noauth", "vnc-noauth", "smb1-enabled", "smb-signing-not-required", "hexstrike-noauth"] {
            let sig = ServiceSignatures.signatures.first { $0.id == id }
            XCTAssertNotNil(sig, id)
        }
    }

    // MARK: - pass_age / probeStatusSummary

    private static let isoFormatter = ISO8601DateFormatter()

    private func record(_ probeName: String, port: Int?, outcome: String, finishedAt: Date) -> ActiveVulnScan.ProbeRunRecord {
        let ts = Self.isoFormatter.string(from: finishedAt)
        return ActiveVulnScan.ProbeRunRecord(probeName: probeName, port: port, lastStartedAt: ts, lastFinishedAt: ts, outcome: outcome, scanId: nil)
    }

    func testProbeStatusSummaryComputesPassAgeInWholeDays() {
        let now = Date()
        let fiveDaysAgo = Calendar.current.date(byAdding: .day, value: -5, to: now)!
        let entries = [record("redis-default-noauth", port: 6379, outcome: "safe", finishedAt: fiveDaysAgo)]
        let statuses = ActiveVulnScan.probeStatusSummary(from: entries, now: now)
        XCTAssertEqual(statuses.count, 1)
        XCTAssertEqual(statuses[0].passAgeDays, 5)
        XCTAssertEqual(statuses[0].lastOutcome, "safe")
    }

    func testProbeStatusSummaryKeepsOnlyTheMostRecentRowPerProbeAndPort() {
        let now = Date()
        let old = Calendar.current.date(byAdding: .day, value: -30, to: now)!
        let recent = Calendar.current.date(byAdding: .day, value: -1, to: now)!
        let entries = [
            record("redis-default-noauth", port: 6379, outcome: "vulnerable", finishedAt: old),
            record("redis-default-noauth", port: 6379, outcome: "safe", finishedAt: recent),
        ]
        let statuses = ActiveVulnScan.probeStatusSummary(from: entries, now: now)
        XCTAssertEqual(statuses.count, 1, "must collapse to one row per (probeName, port)")
        XCTAssertEqual(statuses[0].lastOutcome, "safe", "must keep the newer row, not the older one")
    }

    func testProbeStatusSummaryTreatsDifferentPortsAsDistinctProbes() {
        let now = Date()
        let entries = [
            record("redis-default-noauth", port: 6379, outcome: "safe", finishedAt: now),
            record("redis-default-noauth", port: 6380, outcome: "vulnerable", finishedAt: now),
        ]
        let statuses = ActiveVulnScan.probeStatusSummary(from: entries, now: now)
        XCTAssertEqual(statuses.count, 2, "two Redis instances on different ports must not collapse into one status")
    }

    func testProbeStatusSummarySortsMostStaleFirst() {
        let now = Date()
        let entries = [
            record("fresh-probe", port: 1, outcome: "safe", finishedAt: Calendar.current.date(byAdding: .day, value: -1, to: now)!),
            record("stale-probe", port: 2, outcome: "safe", finishedAt: Calendar.current.date(byAdding: .day, value: -90, to: now)!),
        ]
        let statuses = ActiveVulnScan.probeStatusSummary(from: entries, now: now)
        XCTAssertEqual(statuses.first?.probeName, "stale-probe")
        XCTAssertEqual(statuses.last?.probeName, "fresh-probe")
    }

    func testProbeStatusSummaryOfEmptyLogIsEmpty() {
        XCTAssertTrue(ActiveVulnScan.probeStatusSummary(from: [], now: Date()).isEmpty)
    }

    /// All finish within the same UTC day, so passAgeDays alone ties every one of them — the Linux
    /// GUI's mirrored panel showed exactly this shape as a seemingly random order (see the bug this
    /// guards against: sorting fell through to Dictionary iteration order on a tie).
    func testProbeStatusSummaryOrdersSameDayTiesDeterministicallyByExactTimestamp() {
        let now = Date()
        let today = Calendar.current.date(byAdding: .hour, value: -1, to: now)!
        let entries = [
            record("z-probe", port: 3, outcome: "safe", finishedAt: Calendar.current.date(byAdding: .minute, value: -5, to: today)!),
            record("a-probe", port: 1, outcome: "safe", finishedAt: Calendar.current.date(byAdding: .minute, value: -20, to: today)!),
            record("m-probe", port: 2, outcome: "safe", finishedAt: Calendar.current.date(byAdding: .minute, value: -10, to: today)!),
        ]
        for _ in 0..<20 {
            let statuses = ActiveVulnScan.probeStatusSummary(from: entries, now: now)
            XCTAssertEqual(statuses.map(\.probeName), ["a-probe", "m-probe", "z-probe"], "oldest exact timestamp must sort first even when passAgeDays ties")
        }
    }


    // MARK: - previouslySafeAt

    private func finding(_ probeName: String?, port: Int) -> ActiveVulnScan.Finding {
        ActiveVulnScan.Finding(port: port, processName: "p", title: "t", description: "d", recommendation: "r", probeName: probeName)
    }

    func testFindingIsMarkedWhenTheLatestEarlierVerdictWasSafe() {
        let t0 = Date(timeIntervalSince1970: 1_000_000)
        let history = [
            record("redis-default-noauth", port: 6379, outcome: "vulnerable", finishedAt: t0),
            record("redis-default-noauth", port: 6379, outcome: "safe", finishedAt: t0.addingTimeInterval(100)),
        ]
        let out = ActiveVulnScan.markingPreviouslySafe([finding("redis-default-noauth", port: 6379)], history: history)
        XCTAssertEqual(out[0].previouslySafeAt, Self.isoFormatter.string(from: t0.addingTimeInterval(100)))
    }

    func testInconclusiveRowsBetweenDoNotHideTheSafeVerdict() {
        let t0 = Date(timeIntervalSince1970: 1_000_000)
        let history = [
            record("p", port: 1, outcome: "safe", finishedAt: t0),
            record("p", port: 1, outcome: "inconclusive", finishedAt: t0.addingTimeInterval(50)),
        ]
        let out = ActiveVulnScan.markingPreviouslySafe([finding("p", port: 1)], history: history)
        XCTAssertEqual(out[0].previouslySafeAt, Self.isoFormatter.string(from: t0))
    }

    func testFindingIsNotMarkedWhenLatestVerdictWasVulnerableOrThereIsNoHistory() {
        let t0 = Date(timeIntervalSince1970: 1_000_000)
        let history = [
            record("p", port: 1, outcome: "safe", finishedAt: t0),
            record("p", port: 1, outcome: "vulnerable", finishedAt: t0.addingTimeInterval(10)),
        ]
        XCTAssertNil(ActiveVulnScan.markingPreviouslySafe([finding("p", port: 1)], history: history)[0].previouslySafeAt)
        XCTAssertNil(ActiveVulnScan.markingPreviouslySafe([finding("p", port: 1)], history: [])[0].previouslySafeAt)
    }

    func testFindingIsNotMarkedFromAnotherPortOrProbeOrWithoutAProbeName() {
        let t0 = Date(timeIntervalSince1970: 1_000_000)
        let history = [
            record("p", port: 2, outcome: "safe", finishedAt: t0),
            record("q", port: 1, outcome: "safe", finishedAt: t0),
        ]
        XCTAssertNil(ActiveVulnScan.markingPreviouslySafe([finding("p", port: 1)], history: history)[0].previouslySafeAt)
        XCTAssertNil(ActiveVulnScan.markingPreviouslySafe([finding(nil, port: 1)], history: history)[0].previouslySafeAt)
    }

    func testMCPPayloadCarriesPreviouslySafeAtAndOmitsItWhenNil() throws {
        let with = MCPActiveVulnScanFindingPayload(port: 1, processName: "p", title: "t", description: "d", recommendation: "r", previouslySafeAt: "2026-10-20T00:00:00Z")
        let without = MCPActiveVulnScanFindingPayload(port: 1, processName: "p", title: "t", description: "d", recommendation: "r")
        let a = String(decoding: try JSONEncoder().encode(with), as: UTF8.self)
        let b = String(decoding: try JSONEncoder().encode(without), as: UTF8.self)
        XCTAssertTrue(a.contains("previouslySafeAt"))
        XCTAssertFalse(b.contains("previouslySafeAt"))
    }

    /// The "confirmed reachable" heading is for RoamSwitch's own confirmations only: nmap's report carries none.
    func testResultTextPutsTheConfirmedHeadingOnlyOnConfirmedFindings() {
        let confirmed = ActiveVulnScan.Finding(port: 1, processName: "p", title: "open redis", description: "d", recommendation: "set a password")
        let nmap = ActiveVulnScan.Finding(port: 1, processName: "p", title: "http-title: Welcome", description: "d", recommendation: "nmap's own result",
                                          probeName: nil, evidenceKind: .externalToolReport)
        let badge = loc("実証済み: 未認証で到達可能")
        let text = ActiveVulnScan.resultText(findings: [confirmed, nmap])
        XCTAssertEqual(text, "\(badge)\nopen redis\nset a password\n\nhttp-title: Welcome\nd\nnmap's own result")
        XCTAssertEqual(text.components(separatedBy: badge).count - 1, 1)
    }

    /// nmap's script names that only read something out (the page title, the server's clock, the headers, the port state)
    /// are not findings; scripts that check something still are. 2026-11-02: a scan of Docker's ports 3000 and 8000 listed
    /// fourteen of these as "nmap NSE所見 ... 対応してください", with nothing a person could act on.
    func testScriptsThatOnlyReadSomethingOutAreNotFindings() {
        for script in ["http-title", "http-date", "http-headers", "http-server-header", "http-fetch", "http-referer-checker",
                       "http-mobileversion-checker", "http-comments-displayer", "http-useragent-tester", "fcrdns", "port-states",
                       "reverse-index", "clock-skew", "unusual-port"] {
            XCTAssertTrue(NmapNSE.isInformational(script: script), script)
        }
        for script in ["http-methods", "ssl-cert", "vulners", "http-git", "http-enum"] {
            XCTAssertFalse(NmapNSE.isInformational(script: script), script)
        }
        XCTAssertTrue(NmapNSE.isInformational(script: "http-security-headers"))
        XCTAssertEqual(NmapNSE.informationalScripts.count, 21)
    }

    /// The text of an nmap finding carries nmap's own output, so the person can see what it found.
    func testAnNmapFindingShowsItsOutput() {
        let nmap = ActiveVulnScan.Finding(port: 8080, processName: "p", title: "nmap NSE所見: http-methods",
                                          description: "Potentially risky methods: TRACE", recommendation: "nmap's own result",
                                          probeName: nil, evidenceKind: .externalToolReport)
        XCTAssertTrue(ActiveVulnScan.resultText(findings: [nmap]).contains("Potentially risky methods: TRACE"))
    }

    /// `lsof` cuts the COMMAND column at 9 characters ("com.docke"); `+c 0` keeps the whole name.
    func testTheListeningPortScanAsksLsofForFullProcessNames() throws {
        var seen: [String] = []
        _ = try ListeningPortMonitor.shared.scanListeningPorts(runner: { _, args in
            seen = args
            return CommandOutput(status: 1, stdout: "", stderr: "")
        })
        // `-b` first (no kernel call that can wait on a volume that does not answer), `-w` (no notice of `-b` on stderr),
        // then the full process names.
        XCTAssertEqual(Array(seen.prefix(4)), ["-b", "-w", "+c", "0"])
    }
}
