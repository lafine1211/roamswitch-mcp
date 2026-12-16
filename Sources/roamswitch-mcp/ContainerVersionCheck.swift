// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.14 (build 250).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// The container version check: the running containers' upstream versions against an upstream advisory map
/// (`UpstreamAdvisoryMap`), plus two hygiene notes that need no CVE data. The same behaviour as roamswitch-linux's
/// `container_inventory.rs` and `container_cve_check.rs`.
///
/// Reads `docker ps`, `docker inspect` and `docker image inspect` only: nothing runs inside a container (no `docker exec`) and no
/// layer is read. `docker inspect` prints **every** environment variable of a container, secrets included. Only the names in
/// `allowedEnv` are kept; every other variable is dropped the moment the JSON is parsed and appears in no output, no log and no error text.
///
/// What it cannot do, it says: an image whose environment has no version (distroless, scratch, a hand-built image) is "not checked",
/// never "safe"; "no advisory found" means none in the map of its date.
enum ContainerVersionCheck {
    /// The environment variables that are read, by exact name.
    static let allowedEnv = ["NGINX_VERSION", "PG_VERSION"]
    /// An image older than this many days gets a note (one tier; the owner's choice, 2026-11-24).
    static let oldImageDays = 90

    struct Container: Equatable {
        var id = ""
        var name = ""
        var image = ""
        var imageID = ""
        var created = ""
        var imageCreated = ""
        /// `(name, value)` of the allowed variables the container has, in `allowedEnv` order.
        var env: [(String, String)] = []

        static func == (a: Container, b: Container) -> Bool {
            a.id == b.id && a.name == b.name && a.image == b.image && a.imageID == b.imageID && a.created == b.created
                && a.imageCreated == b.imageCreated && a.env.elementsEqual(b.env) { $0 == $1 }
        }

        func envValue(_ name: String) -> String? { env.first { $0.0 == name }?.1 }
    }

    enum Unavailable: Error, Equatable { case noDocker, notAnswering }

    // MARK: - docker

    /// Where a `docker` CLI is usually installed, in the order tried. A GUI app's PATH is short, so the user's own places
    /// (OrbStack, Docker Desktop's per-user folder, Colima, Rancher Desktop) are listed too.
    nonisolated static func dockerCandidates(home: String) -> [String] {
        [
            "/usr/local/bin/docker",
            "/opt/homebrew/bin/docker",
            "/Applications/Docker.app/Contents/Resources/bin/docker",
            "\(home)/.docker/bin/docker",
            "\(home)/.orbstack/bin/docker",
            "/Applications/OrbStack.app/Contents/MacOS/xbin/docker",
            "\(home)/.colima/bin/docker",
            "\(home)/.rd/bin/docker",
            "/usr/bin/docker",
        ]
    }

    /// The sockets a Docker daemon listens on for a user, in the order tried (Docker Desktop, OrbStack, Colima, the classic path).
    nonisolated static func dockerSocketCandidates(home: String) -> [String] {
        [
            "\(home)/.docker/run/docker.sock",
            "\(home)/.orbstack/run/docker.sock",
            "\(home)/.colima/default/docker.sock",
            "\(home)/.rd/docker.sock",
            "/var/run/docker.sock",
        ]
    }

    /// The first existing socket of `dockerSocketCandidates`.
    nonisolated static func dockerSocket(home: String = NSHomeDirectory(), exists: (String) -> Bool = { FileManager.default.fileExists(atPath: $0) }) -> String? {
        dockerSocketCandidates(home: home).first(where: exists)
    }

    /// "No docker" is remembered for a few minutes: the guard asks every 20 seconds, and `which` can take up to 10.
    final class NotFoundCache: @unchecked Sendable {
        private let lock = NSLock()
        private var at: Date?
        func isFresh(now: Date, ttl: TimeInterval) -> Bool {
            lock.lock(); defer { lock.unlock() }
            guard let at else { return false }
            return now.timeIntervalSince(at) < ttl && now >= at
        }
        func mark(now: Date) { lock.lock(); at = now; lock.unlock() }
        func clear() { lock.lock(); at = nil; lock.unlock() }
    }

    nonisolated static let dockerNotFoundTTL: TimeInterval = 300
    nonisolated static let sharedNotFound = NotFoundCache()

    /// Locates the `docker` CLI: the usual places first (`dockerCandidates`), then `which`. A miss is cached for `dockerNotFoundTTL`.
    nonisolated static func dockerPath(home: String = NSHomeDirectory(), now: Date = Date(), cache: NotFoundCache = sharedNotFound,
                                       isExecutable: (String) -> Bool = { FileManager.default.isExecutableFile(atPath: $0) },
                                       which: () -> String? = {
        guard let r = TimedProcess.run("/usr/bin/which", ["docker"], timeout: 10), !r.timedOut else { return nil }
        let out = r.stdoutText.trimmingCharacters(in: .whitespacesAndNewlines)
        return out.isEmpty ? nil : out
    }) -> String? {
        if let found = dockerCandidates(home: home).first(where: isExecutable) { cache.clear(); return found }
        if cache.isFresh(now: now, ttl: dockerNotFoundTTL) { return nil }
        if let w = which(), isExecutable(w) { cache.clear(); return w }
        cache.mark(now: now)
        return nil
    }

    /// Whether a failed `docker` call is worth one more try with `DOCKER_HOST` at a user-location socket. Not when the first call
    /// timed out (a second wait would double it), when no such socket exists, or when the caller chose a daemon itself
    /// (`DOCKER_HOST` or `DOCKER_CONTEXT`).
    nonisolated static func shouldRetryWithSocket(firstTimedOut: Bool, environment: [String: String], socket: String?) -> Bool {
        guard !firstTimedOut, socket != nil else { return false }
        return environment["DOCKER_HOST"] == nil && environment["DOCKER_CONTEXT"] == nil
    }

    /// Runs `docker` with `arguments`. When it fails and a Docker socket exists in a user location the CLI's default context may miss
    /// (Colima without a context, OrbStack or Docker Desktop with the classic path absent), it is run once more with `DOCKER_HOST`
    /// pointing at that socket (see `shouldRetryWithSocket`).
    nonisolated static func runDocker(_ docker: String, _ arguments: [String], timeout: TimeInterval) -> TimedProcess.Result? {
        let first = TimedProcess.run(docker, arguments, timeout: timeout)
        if let first, first.succeeded { return first }
        let env = ProcessInfo.processInfo.environment
        guard shouldRetryWithSocket(firstTimedOut: first?.timedOut ?? false, environment: env, socket: dockerSocket()),
              let sock = dockerSocket() else { return first }
        var withHost = env
        withHost["DOCKER_HOST"] = "unix://" + sock
        return TimedProcess.run(docker, arguments, environment: withHost, timeout: timeout) ?? first
    }

    private nonisolated(unsafe) static var streamingEnvCache: (at: Date, env: [String: String]?)?
    private nonisolated static let streamingEnvLock = NSLock()
    nonisolated static let streamingEnvTTL: TimeInterval = 120

    /// The environment for a long-running docker call (`docker save`): `DOCKER_HOST` set to a user-location socket only when the default
    /// does not answer. nil means: use the process's own environment. Resolved once per `streamingEnvTTL` (an image scan saves many
    /// images in a row), not with a `docker version` before each one.
    nonisolated static func dockerEnvironmentForStreaming(_ docker: String, now: Date = Date()) -> [String: String]? {
        streamingEnvLock.lock()
        if let c = streamingEnvCache, now >= c.at, now.timeIntervalSince(c.at) < streamingEnvTTL { streamingEnvLock.unlock(); return c.env }
        streamingEnvLock.unlock()
        let resolved = resolveStreamingEnvironment(docker)
        streamingEnvLock.lock(); streamingEnvCache = (now, resolved); streamingEnvLock.unlock()
        return resolved
    }

    private nonisolated static func resolveStreamingEnvironment(_ docker: String) -> [String: String]? {
        let first = TimedProcess.run(docker, ["version", "--format", "{{.Server.Version}}"], timeout: 10)
        if let first, first.succeeded { return nil }
        let env = ProcessInfo.processInfo.environment
        guard shouldRetryWithSocket(firstTimedOut: first?.timedOut ?? false, environment: env, socket: dockerSocket()),
              let sock = dockerSocket() else { return nil }
        var withHost = env
        withHost["DOCKER_HOST"] = "unix://" + sock
        return withHost
    }

    /// Docker Desktop that is starting or stuck leaves `docker` waiting on its socket: ended with what it started when time is up.
    private nonisolated static let dockerTimeout: TimeInterval = 15

    nonisolated static func running() -> Result<[Container], Unavailable> {
        guard let docker = dockerPath() else { return .failure(.noDocker) }
        guard let ps = runDocker(docker, ["ps", "-q", "--no-trunc"], timeout: dockerTimeout), ps.succeeded else {
            return .failure(.notAnswering)
        }
        let ids = ps.stdoutText.split(whereSeparator: { $0 == "\n" || $0 == " " || $0 == "\t" || $0 == "\r" })
            .map(String.init).filter { !$0.isEmpty && $0.allSatisfy { $0.isHexDigit } }.prefix(200)
        if ids.isEmpty { return .success([]) }
        guard let insp = runDocker(docker, ["inspect", "--type", "container"] + ids, timeout: dockerTimeout), insp.succeeded else {
            return .failure(.notAnswering)
        }
        var list = parseInspect(insp.stdout)
        // When each image was built: one more read-only call. A failure leaves it blank.
        let imageIDs = Array(Set(list.map(\.imageID).filter { $0.hasPrefix("sha256:") && $0.dropFirst(7).allSatisfy { $0.isHexDigit } })).sorted()
        if !imageIDs.isEmpty,
           let img = runDocker(docker, ["image", "inspect", "--format", "{{.Id}} {{.Created}}"] + imageIDs, timeout: dockerTimeout) {
            for line in img.stdoutText.split(separator: "\n") {
                let pair = line.split(separator: " ", maxSplits: 1).map(String.init)
                guard pair.count == 2 else { continue }
                for i in list.indices where list[i].imageID == pair[0] { list[i].imageCreated = String(pair[1].prefix(40)) }
            }
        }
        return .success(list)
    }

    /// The containers out of the JSON of `docker inspect <ids>`. Unreadable entries are skipped. Only `allowedEnv` is read out of
    /// `Config.Env`; the rest of it is never copied.
    nonisolated static func parseInspect(_ data: Data) -> [Container] {
        guard let arr = (try? JSONSerialization.jsonObject(with: data)) as? [[String: Any]] else { return [] }
        var out: [Container] = []
        for c in arr {
            guard let id = c["Id"] as? String else { continue }
            let config = c["Config"] as? [String: Any]
            var env: [(String, String)] = []
            if let list = config?["Env"] as? [String] {
                for name in allowedEnv {
                    let prefix = name + "="
                    if let line = list.first(where: { $0.hasPrefix(prefix) }) { env.append((name, String(line.dropFirst(prefix.count).prefix(64)))) }
                }
            }
            var name = (c["Name"] as? String) ?? ""
            if name.hasPrefix("/") { name.removeFirst() }
            out.append(Container(id: String(id.prefix(64)), name: String(name.prefix(128)),
                                 image: String(((config?["Image"] as? String) ?? "").prefix(256)),
                                 imageID: String(((c["Image"] as? String) ?? "").prefix(80)),
                                 created: String(((c["Created"] as? String) ?? "").prefix(40)),
                                 imageCreated: "", env: env))
        }
        return out
    }

    // MARK: - report

    enum Hygiene: Equatable { case floatingTag, oldImage(Int) }
    enum Status: Equatable { case checked, notCovered, unreadableVersion(String) }

    /// `component`: what the advisory is about when the project says (`core server`, `client`, `contrib module`); empty for nginx.
    struct Finding: Equatable { let cve: String; let severity: String; let summary: String; let component: String; let fixedIn: [String] }

    struct Item: Equatable {
        /// The product whose map the container was checked against; nil for a container no map covers.
        let product: String?
        let container: String
        let image: String
        let version: String?
        let status: Status
        let findings: [Finding]
        let hygiene: [Hygiene]
    }

    /// One map the report was made with.
    struct MapInfo: Equatable { let product: String; let mapVersion: String; let source: String }

    struct Report {
        /// The first map's product, map version and source: kept so that a reader of the older single-product report still finds
        /// them. Every map the report used is in `maps`.
        let product: String
        let mapVersion: String
        let source: String
        let maps: [MapInfo]
        let items: [Item]
        var checked: Int { items.filter { $0.status == .checked }.count }
        var affected: Int { items.filter { !$0.findings.isEmpty }.count }

        /// The same JSON as the Linux tool's (`containersChecked`, `containers[].status` ...).
        func json() -> [String: Any] {
            [
                "product": product,
                "mapVersion": mapVersion,
                "source": source,
                "maps": maps.map { ["product": $0.product, "mapVersion": $0.mapVersion, "source": $0.source] },
                "containersChecked": checked,
                "containersAffected": affected,
                "containers": items.map { i -> [String: Any] in
                    [
                        "name": i.container,
                        "product": i.product as Any,
                        "image": i.image,
                        "version": i.version as Any,
                        "status": { () -> String in
                            switch i.status { case .checked: return "checked"; case .notCovered: return "not_covered"; case .unreadableVersion: return "unreadable_version" }
                        }(),
                        "advisories": i.findings.map { ["cve": $0.cve, "severity": $0.severity, "summary": $0.summary, "component": $0.component, "fixedIn": $0.fixedIn] },
                        "hygiene": i.hygiene.map { h -> [String: Any] in
                            switch h { case .floatingTag: return ["kind": "floating_tag"]; case .oldImage(let d): return ["kind": "old_image", "days": d] }
                        },
                    ]
                },
                "limits": "Only the version the image's own environment states is checked, against the project's published advisories up to mapVersion. No advisory found is not 'safe'. Containers without a version variable are not covered.",
            ]
        }
    }

    /// Whether an image reference does not fix a version: no digest, and no tag, `latest`, or a tag with no digit in it.
    nonisolated static func isFloatingTag(_ image: String) -> Bool {
        if image.contains("@sha256:") { return false }
        let last = image.split(separator: "/", omittingEmptySubsequences: false).last.map(String.init) ?? image
        guard let colon = last.lastIndex(of: ":") else { return true }
        let tag = last[last.index(after: colon)...]
        return tag == "latest" || !tag.contains(where: { $0.isASCII && $0.isNumber })
    }

    /// Seconds since 1970 out of docker's RFC 3339 text (`2026-11-20T10:00:00.123456789Z`); only the UTC form docker prints.
    nonisolated static func unix(of text: String) -> Int? {
        let b = Array(text.utf8)
        guard b.count >= 19, b[4] == UInt8(ascii: "-"), b[7] == UInt8(ascii: "-"), b[10] == UInt8(ascii: "T"),
              b[13] == UInt8(ascii: ":"), b[16] == UInt8(ascii: ":") else { return nil }
        func n(_ r: Range<Int>) -> Int? { Int(String(decoding: b[r], as: UTF8.self)) }
        guard let y = n(0..<4), let mo = n(5..<7), let d = n(8..<10), let h = n(11..<13), let mi = n(14..<16), let s = n(17..<19),
              (1...12).contains(mo), (1...31).contains(d), h <= 23, mi <= 59, s <= 60, y >= 1970 else { return nil }
        if b.count > 19 { guard b[19] == UInt8(ascii: "Z") || b[19] == UInt8(ascii: ".") else { return nil } }
        // days from civil
        let yy = mo <= 2 ? y - 1 : y
        let era = (yy >= 0 ? yy : yy - 399) / 400
        let yoe = yy - era * 400
        let doy = (153 * (mo > 2 ? mo - 3 : mo + 9) + 2) / 5 + d - 1
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
        let days = era * 146_097 + doe - 719_468
        return days * 86_400 + h * 3600 + mi * 60 + s
    }

    nonisolated static func ageDays(_ text: String, now: Int) -> Int? {
        guard let t = unix(of: text), now >= t else { return nil }
        return (now - t) / 86_400
    }

    /// The report for `containers` against `maps` (one per product), at `now` (unix seconds). A container is checked against the first
    /// map whose version variable it has; a container with none is not covered.
    nonisolated static func build(maps: [UpstreamAdvisoryMap], containers: [Container], now: Int) -> Report {
        let items = containers.map { c -> Item in
            var status = Status.notCovered
            var version: String?
            var findings: [Finding] = []
            var product: String?
            for map in maps {
                guard let raw = c.envValue(map.versionEnv) else { continue }
                product = map.product
                if let v = map.readVersion(raw) {
                    status = .checked
                    version = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                    findings = map.affected(v).map {
                        Finding(cve: $0.cve, severity: $0.severity ?? "", summary: $0.summary ?? "", component: $0.component ?? "", fixedIn: $0.fixedIn)
                    }
                } else {
                    let shown = String(raw.prefix(40))
                    status = .unreadableVersion(shown)
                    version = shown
                }
                break
            }
            var hygiene: [Hygiene] = []
            if isFloatingTag(c.image) { hygiene.append(.floatingTag) }
            if let d = ageDays(c.imageCreated, now: now), d > oldImageDays { hygiene.append(.oldImage(d)) }
            return Item(product: product, container: c.name, image: c.image, version: version, status: status, findings: findings, hygiene: hygiene)
        }
        let infos = maps.map { MapInfo(product: $0.product, mapVersion: $0.mapVersion, source: $0.source) }
        let first = infos.first ?? MapInfo(product: "", mapVersion: "", source: "")
        return Report(product: first.product, mapVersion: first.mapVersion, source: first.source, maps: infos, items: items)
    }
}
