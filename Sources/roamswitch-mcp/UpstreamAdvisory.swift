// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.10 (build 246).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// Upstream security advisories for software a container image carries, checked against the version the image says it
/// carries (nginx: the `NGINX_VERSION` variable of the official image). The same rules as roamswitch-linux's
/// `upstream_advisory.rs`, checked against the same golden cases (RoamSwitchTests/Fixtures/upstream_advisory_golden_nginx.json).
///
/// A distribution's package database cannot say which upstream version an image carries. The map comes from the project's own
/// page (nginx.org) and keeps the versions that fixed an advisory **per release series**: a plain "older than the fixed
/// version" test is wrong across the mainline and stable series. A version that cannot be read is "not checked", never "safe".
struct UpstreamAdvisoryMap: Decodable, Equatable {
    struct Range: Decodable, Equatable { let from: String; let to: String }
    struct Advisory: Decodable, Equatable {
        let cve: String
        let summary: String?
        let severity: String?
        let vulnerable: [Range]
        let fixedIn: [String]
        /// What the advisory is about when the project says (PostgreSQL: `core server`, `client`, `contrib module`).
        let component: String?
    }

    let schema: Int
    let product: String
    let versionEnv: String
    let source: String
    let mapVersion: String
    /// How many leading numbers of a version name its release series: 2 for nginx (`1.31`), 1 for PostgreSQL (`17`).
    let seriesDepth: Int?
    /// When the image's version has a build suffix after this text (`17.12-1.pgdg13+1`), the suffix is dropped before it is read.
    let suffixSeparator: String?
    let advisories: [Advisory]

    /// The products this build knows, in the order a report lists them (the same as Linux's `PRODUCTS`).
    static let products = ["nginx", "postgresql"]
    var depth: Int { seriesDepth ?? 2 }

    /// A dotted numeric version: two to four numbers. A `v` or `nginx/` in front is allowed; anything else (a suffix, a hash, a
    /// date) is not a version this check reads.
    struct Version: Comparable, Equatable {
        let parts: [UInt32]   // always four, padded with zeros
        let count: Int

        init?(_ raw: String) {
            var s = Substring(raw.trimmingCharacters(in: .whitespacesAndNewlines))
            if s.hasPrefix("nginx/") { s = s.dropFirst(6) }
            if s.hasPrefix("v") { s = s.dropFirst() }
            guard !s.isEmpty, s.count <= 40 else { return nil }
            var nums: [UInt32] = []
            for piece in s.split(separator: ".", omittingEmptySubsequences: false) {
                guard nums.count < 4, !piece.isEmpty, piece.count <= 9, piece.allSatisfy({ $0.isASCII && $0.isNumber }),
                      let n = UInt32(piece) else { return nil }
                nums.append(n)
            }
            guard nums.count >= 2 else { return nil }
            count = nums.count
            parts = nums + Array(repeating: 0, count: 4 - nums.count)
        }

        func series(_ depth: Int) -> [UInt32] { Array(parts[0..<min(max(depth, 1), 4)]) }
        static func < (a: Version, b: Version) -> Bool { a.parts.lexicographicallyPrecedes(b.parts) }
    }

    enum MapError: Error, Equatable { case notJSON, schema(Int), empty, badCVE(String), badVersion(String) }

    private static func validCVE(_ c: String) -> Bool {
        guard c.hasPrefix("CVE-") else { return false }
        let rest = c.dropFirst(4).split(separator: "-", omittingEmptySubsequences: false)
        guard rest.count == 2, rest[0].count == 4, rest[0].allSatisfy({ $0.isASCII && $0.isNumber }),
              (4...7).contains(rest[1].count), rest[1].allSatisfy({ $0.isASCII && $0.isNumber }) else { return false }
        return true
    }

    /// Parses and checks a map: schema 1, at least one advisory, every CVE id and every version well formed.
    static func parse(_ data: Data) throws -> UpstreamAdvisoryMap {
        guard let m = try? JSONDecoder().decode(UpstreamAdvisoryMap.self, from: data) else { throw MapError.notJSON }
        guard m.schema == 1 else { throw MapError.schema(m.schema) }
        guard !m.advisories.isEmpty else { throw MapError.empty }
        guard (1...3).contains(m.depth) else { throw MapError.badVersion("seriesDepth \(m.depth)") }
        for a in m.advisories {
            guard validCVE(a.cve) else { throw MapError.badCVE(a.cve) }
            guard !a.fixedIn.isEmpty, !a.vulnerable.isEmpty else { throw MapError.badVersion(a.cve) }
            for v in a.fixedIn + a.vulnerable.flatMap({ [$0.from, $0.to] }) where Version(v) == nil {
                throw MapError.badVersion(v)
            }
        }
        return m
    }

    static func embeddedNginx() -> UpstreamAdvisoryMap { embedded("nginx")! }

    /// The map this build ships for `product`, or nil for a product it does not know.
    static func embedded(_ product: String) -> UpstreamAdvisoryMap? {
        let json: String
        switch product {
        case "nginx": json = embeddedNginxJSON
        case "postgresql": json = embeddedPostgresqlJSON
        default: return nil
        }
        // The embedded map is checked by the tests; a failure here would be a build mistake.
        return (try? parse(Data(json.utf8))) ?? UpstreamAdvisoryMap(schema: 1, product: product, versionEnv: "", source: "", mapVersion: "",
                                                                    seriesDepth: nil, suffixSeparator: nil, advisories: [])
    }

    /// Where `PackageCveMapUpdater` installs a fresher signed map of `product` (the app, not the system extension).
    static func installedURL(_ product: String) -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("RoamSwitch", isDirectory: true)
        return base.appendingPathComponent("upstream_advisories_\(product).json")
    }

    static let installedNginxURL = installedURL("nginx")

    /// The map to use: the installed one when it is valid, for the same product and at least as new as the embedded one
    /// (`mapVersion` compared as a date string), else the embedded one.
    static func choose(embedded: UpstreamAdvisoryMap, installed: Data?) -> UpstreamAdvisoryMap {
        if let data = installed, let m = try? parse(data), m.product == embedded.product,
           m.versionEnv == embedded.versionEnv, m.mapVersion >= embedded.mapVersion {
            return m
        }
        return embedded
    }

    static func currentNginx() -> UpstreamAdvisoryMap { current("nginx")! }

    /// The map in force for `product`: `choose` of the embedded map and what is installed.
    static func current(_ product: String) -> UpstreamAdvisoryMap? {
        guard let e = embedded(product) else { return nil }
        return choose(embedded: e, installed: try? Data(contentsOf: installedURL(product)))
    }

    /// The maps in force for every product, in the order of `products`.
    static func currentAll() -> [UpstreamAdvisoryMap] { products.compactMap { current($0) } }

    /// The version a container's variable states: the build suffix of the product (`-1.pgdg13+1`) is dropped first.
    func readVersion(_ raw: String) -> Version? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if let sep = suffixSeparator, !sep.isEmpty, let r = trimmed.range(of: sep) { return Version(String(trimmed[..<r.lowerBound])) }
        return Version(trimmed)
    }

    /// The advisories `version` is affected by. Fixed first: `version` is fixed when it is at or above the highest fixed version, or
    /// at or above the fixed version of its own series (`major.minor`). Otherwise it is affected when it lies in a vulnerable range
    /// (both ends included).
    func affected(_ v: Version) -> [Advisory] { advisories.filter { Self.affects($0, v, depth) } }

    private static func affects(_ a: Advisory, _ v: Version, _ depth: Int) -> Bool {
        let fixed = a.fixedIn.compactMap(Version.init)
        if let top = fixed.max(), v >= top { return false }
        if fixed.contains(where: { $0.series(depth) == v.series(depth) && v >= $0 }) { return false }
        return a.vulnerable.contains { r in
            guard let lo = Version(r.from), let hi = Version(r.to) else { return false }
            return lo <= v && v <= hi
        }
    }
}
