// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.17 (build 253).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// Package CVE Scan (see `roamswitch-linux/docs/PACKAGE_CVE_SCAN_SPEC.ja.md`): a
/// purely local, zero-network inventory check — the macOS counterpart of the Linux
/// client's `package_cve_scan.rs`. Covers Homebrew (`brew list --versions`), the
/// macOS equivalent of the Linux client's dpkg/pacman OS-package scans.
///
/// Two confidence tiers (see the spec's §7): entries whose `confidence` field is
/// `"confirmed"` come from a hand-curated formula→CPE allowlist (real, verified
/// vendor:product pairs — never guessed); entries tagged `"gray"` come from an
/// exact-keyword CPE-dictionary match that was never hand-verified per formula, so
/// findings from those are explicitly labeled as possibly a false positive. Both
/// tiers are generated once via `scripts/gen_package_cve_map_homebrew.py` (NVD's
/// real CVE API — see the script for how CVSS/version-range data is pulled) and
/// shipped the same way as every other package-CVE map: an empty embedded seed,
/// refreshed by the daily updater — never a live query from the app itself.
enum PackageCveScan {

    // MARK: - Homebrew version comparison

    /// A single parsed version segment, mirroring Homebrew's own `Version::Token`
    /// hierarchy (`/opt/homebrew/Library/Homebrew/version.rb`) closely enough to
    /// match its real `<=>` behavior on realistic version strings — verified
    /// against the real `Version` class (`brew ruby`) across 595 comparison pairs.
    private enum Segment: Equatable {
        case numeric(Int)
        case alpha(Int)   // alphaN / aN
        case beta(Int)    // betaN / bN
        case pre(Int)      // preN
        case rc(Int)        // rcN
        case patch(Int)   // pN
        case post(Int)     // .postN
        case string(String) // any other alphabetic run

        /// Homebrew's real tier order for the composite "release stage" tokens:
        /// alpha < beta < pre < rc < post < patch (the post/patch order is a real
        /// quirk of Homebrew's own source — `PatchToken`/`PostToken` don't compare
        /// against each other explicitly and fall back to raw string comparison of
        /// their captured text, which happens to sort ".post1" before "p1").
        var stageRank: Int? {
            switch self {
            case .alpha: return 0
            case .beta: return 1
            case .pre: return 2
            case .rc: return 3
            case .post: return 4
            case .patch: return 5
            default: return nil
            }
        }

        var stageRev: Int? {
            switch self {
            case .alpha(let n), .beta(let n), .pre(let n), .rc(let n), .patch(let n), .post(let n): return n
            default: return nil
            }
        }
    }

    /// Splits a version string into segments the same way Homebrew's `SCAN_PATTERN`
    /// does: alpha/beta/pre/rc/patch tokens are recognized first (longest-priority
    /// keyword match), post requires a literal preceding '.', everything else is a
    /// plain digit run or letter run. Non-alphanumeric separators (`.`, `-`, `_`,
    /// `+`) are skipped between tokens, mirroring the real scan.
    private static func tokenize(_ version: String) -> [Segment] {
        var segments: [Segment] = []
        let chars = Array(version.lowercased())
        var i = 0

        func matchKeyword(_ kw: String, at pos: Int) -> Int? {
            guard pos + kw.count <= chars.count else { return nil }
            guard String(chars[pos..<(pos + kw.count)]) == kw else { return nil }
            return pos + kw.count
        }
        func readDigits(from pos: Int) -> (Int, Int) {
            var j = pos
            while j < chars.count, chars[j].isNumber { j += 1 }
            let n = j > pos ? (Int(String(chars[pos..<j])) ?? 0) : 0
            return (n, j)
        }

        while i < chars.count {
            let c = chars[i]
            if !c.isLetter && !c.isNumber {
                i += 1
                continue
            }
            // ".postN" — the leading dot is part of the token itself.
            if c == "." { /* unreachable: dots are filtered by the isLetter/isNumber check above */ }
            if i > 0, chars[i - 1] == ".", let after = matchKeyword("post", at: i) {
                let (n, end) = readDigits(from: after)
                segments.append(.post(n))
                i = end
                continue
            }
            if let after = matchKeyword("alpha", at: i) {
                let (n, end) = readDigits(from: after)
                segments.append(.alpha(n))
                i = end
                continue
            }
            if c == "a", i + 1 < chars.count, chars[i + 1].isNumber {
                let (n, end) = readDigits(from: i + 1)
                segments.append(.alpha(n))
                i = end
                continue
            }
            if let after = matchKeyword("beta", at: i) {
                let (n, end) = readDigits(from: after)
                segments.append(.beta(n))
                i = end
                continue
            }
            if c == "b", i + 1 < chars.count, chars[i + 1].isNumber {
                let (n, end) = readDigits(from: i + 1)
                segments.append(.beta(n))
                i = end
                continue
            }
            if let after = matchKeyword("pre", at: i) {
                let (n, end) = readDigits(from: after)
                segments.append(.pre(n))
                i = end
                continue
            }
            if let after = matchKeyword("rc", at: i) {
                let (n, end) = readDigits(from: after)
                segments.append(.rc(n))
                i = end
                continue
            }
            if c == "p" {
                // Unlike alpha/beta's bare-letter shorthand (`a[0-9]+`/`b[0-9]+`,
                // which require at least one digit), Homebrew's real PatchToken
                // pattern is `p[0-9]*` — bare "p" alone matches too, with zero
                // digits (verified: "patch1" tokenizes as Patch(0)+"atch"+1, NOT
                // as a recognized "patch" keyword — there is no such keyword).
                let (n, end) = readDigits(from: i + 1)
                segments.append(.patch(n))
                i = end
                continue
            }
            if c.isNumber {
                let (n, end) = readDigits(from: i)
                segments.append(.numeric(n))
                i = end
                continue
            }
            // A plain letter run (not matching any keyword above).
            var j = i
            while j < chars.count, chars[j].isLetter { j += 1 }
            segments.append(.string(String(chars[i..<j])))
            i = j
        }
        return segments
    }

    /// Compares one segment against "nothing" (Homebrew's `NullToken`): `nil`
    /// on either side means that side's token list ran out at this position.
    private static func compareSegment(_ a: Segment?, _ b: Segment?) -> Int {
        switch (a, b) {
        case (nil, nil):
            return 0
        case (nil, .some(let sb)):
            // NullToken vs other: alpha/beta/pre/rc lose to "nothing" (1, i.e.
            // null wins / a bare release beats a pre-release suffix); a numeric
            // zero ties; everything else (post/patch/generic string/nonzero
            // numeric) beats "nothing".
            if case .numeric(let n) = sb { return n == 0 ? 0 : -1 }
            if let rank = sb.stageRank, rank <= 3 { return 1 } // alpha/beta/pre/rc
            return -1
        case (.some(let sa), nil):
            return -compareSegment(nil, sa)
        case (.some(let sa), .some(let sb)):
            return compareSegmentPair(sa, sb)
        }
    }

    private static func isNumeric(_ s: Segment?) -> Bool {
        if case .numeric = s { return true }
        return false
    }

    private static func compareSegmentPair(_ a: Segment, _ b: Segment) -> Int {
        switch (a, b) {
        case (.numeric(let x), .numeric(let y)):
            return x == y ? 0 : (x < y ? -1 : 1)
        case (.numeric, _):
            return 1 // numeric always outranks a non-numeric segment
        case (_, .numeric):
            return -1
        default:
            break
        }
        // Both non-numeric: if both are recognized "stage" tokens (alpha/beta/
        // pre/rc/patch/post), use Homebrew's real tier order; a plain string
        // segment (or a stage token compared against a plain string) falls
        // back to raw lexical comparison of the segment's own text, mirroring
        // the real `StringToken#<=>` fallback path.
        if let ra = a.stageRank, let rb = b.stageRank {
            if ra != rb { return ra < rb ? -1 : 1 }
            let reva = a.stageRev ?? 0
            let revb = b.stageRev ?? 0
            return reva == revb ? 0 : (reva < revb ? -1 : 1)
        }
        let sa = segmentText(a)
        let sb = segmentText(b)
        return sa == sb ? 0 : (sa < sb ? -1 : 1)
    }

    private static func segmentText(_ s: Segment) -> String {
        switch s {
        case .numeric(let n): return String(n)
        case .alpha(let n): return "a\(n)"
        case .beta(let n): return "b\(n)"
        case .pre(let n): return "pre\(n)"
        case .rc(let n): return "rc\(n)"
        case .patch(let n): return "p\(n)"
        case .post(let n): return ".post\(n)"
        case .string(let s): return s
        }
    }

    /// Compares two Homebrew formula version strings the same way Homebrew's own
    /// `Version#<=>` does. `-1` = `a` older, `0` = equal, `1` = `a` newer.
    ///
    /// This is NOT simple positional token comparison: a trailing `_N` "revision"
    /// (Homebrew's own rebuild counter, e.g. `"3.8.13_2"`) tokenizes as just
    /// another plain numeric segment — verified directly against the real
    /// `Version#tokens` (`brew ruby`) rather than assumed. The real algorithm
    /// instead walks both token lists with two independently-advancing cursors:
    /// when one side's token at the current position is numeric and the other
    /// isn't, a numeric **zero** is treated as insignificant and skipped
    /// (advancing only that side's cursor, not both) rather than immediately
    /// deciding the comparison — this is what makes `"1.0.0"` and `"1.0a"`
    /// compare *equal* (the trailing `.0` is invisible against the following
    /// non-numeric `"a"`). Ported directly from `Version#<=>`
    /// (`/opt/homebrew/Library/Homebrew/version.rb`) and verified against the
    /// real class across 595 comparison pairs.
    static func homebrewVersionCompare(_ a: String, _ b: String) -> Int {
        if a == b { return 0 }
        let ltokens = tokenize(a)
        let rtokens = tokenize(b)
        let maxLen = max(ltokens.count, rtokens.count)
        var l = 0
        var r = 0
        // The real loop's termination isn't structurally obvious (only `l` is
        // bounded by `max`, `r` advances independently) — bound total steps
        // defensively so a mistranslation here can never hang instead of
        // just reporting a wrong (but bounded) answer.
        var guard_ = 0
        while l < maxLen, guard_ < 4 * maxLen + 16 {
            guard_ += 1
            let ta: Segment? = l < ltokens.count ? ltokens[l] : nil
            let tb: Segment? = r < rtokens.count ? rtokens[r] : nil
            if compareSegment(ta, tb) == 0 {
                l += 1
                r += 1
                continue
            }
            if isNumeric(ta), !isNumeric(tb) {
                if compareSegment(ta, nil) > 0 { return 1 }
                l += 1
            } else if !isNumeric(ta), isNumeric(tb) {
                if compareSegment(tb, nil) > 0 { return -1 }
                r += 1
            } else {
                return compareSegment(ta, tb)
            }
        }
        return 0
    }

    // MARK: - CVE map model

    /// One known-vulnerable version range for one package. Mirrors
    /// `roamswitch-core`'s `PackageCveRange` exactly (same field names, same JSON
    /// shape) so the same generator/updater architecture applies unchanged.
    struct CveRange: Decodable {
        let introduced: String
        let fixed: String
    }

    struct CveEntry: Decodable {
        let cveId: String
        let package: String
        let cvssScore: Double
        let ranges: [CveRange]
        let summary: String
        /// `"confirmed"` (hand-curated formula→CPE allowlist) or `"gray"`
        /// (exact-keyword CPE match, never hand-verified — findings from these
        /// are labeled as possibly a false positive). Absent/unrecognized values
        /// default to `"gray"` — the safer direction if a future map version
        /// ever ships a value this build doesn't know about.
        let confidence: String
        /// EPSS (0...1) from the signed feed, if it carried one. See `PackageCveEpss`.
        let epss: Double?
        /// CISA lists the CVE in its Known Exploited Vulnerabilities catalog (exploitation in the wild is
        /// confirmed), as of the map's `kevDate`. Absent = not listed.
        let kev: Bool

        enum CodingKeys: String, CodingKey {
            case cveId, package, cvssScore, ranges, summary, confidence, epss, kev
        }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            cveId = try c.decode(String.self, forKey: .cveId)
            package = try c.decode(String.self, forKey: .package)
            cvssScore = try c.decode(Double.self, forKey: .cvssScore)
            ranges = try c.decode([CveRange].self, forKey: .ranges)
            summary = try c.decodeIfPresent(String.self, forKey: .summary) ?? ""
            let raw = try c.decodeIfPresent(String.self, forKey: .confidence) ?? "gray"
            confidence = raw == "confirmed" ? "confirmed" : "gray"
            epss = PackageCveEpss.validated(try? c.decodeIfPresent(Double.self, forKey: .epss))
            kev = (try? c.decodeIfPresent(Bool.self, forKey: .kev)) ?? false
        }

        init(cveId: String, package: String, cvssScore: Double, ranges: [CveRange], summary: String,
             confidence: String, epss: Double?, kev: Bool) {
            self.cveId = cveId; self.package = package; self.cvssScore = cvssScore; self.ranges = ranges
            self.summary = summary; self.confidence = confidence; self.epss = epss; self.kev = kev
        }

        /// The same entry, marked as listed by CISA (from the daily KEV list, see `KevCatalog`).
        func withKev() -> CveEntry {
            CveEntry(cveId: cveId, package: package, cvssScore: cvssScore, ranges: ranges, summary: summary,
                     confidence: confidence, epss: epss, kev: true)
        }
    }

    struct CveMap: Decodable {
        let mapVersion: String
        let ecosystem: String
        let entries: [CveEntry]
        /// The day (`YYYY-MM-DD`) the entries' EPSS values were taken, if the feed said.
        var epssDate: String? = nil
        /// The day of the CISA KEV catalog the entries' `kev` flags were taken from, if the feed said.
        var kevDate: String? = nil

        static let empty = CveMap(mapVersion: "", ecosystem: "Homebrew", entries: [])

        enum CodingKeys: String, CodingKey { case mapVersion, ecosystem, entries, epssDate, kevDate }
        init(mapVersion: String, ecosystem: String, entries: [CveEntry], epssDate: String? = nil, kevDate: String? = nil) {
            self.mapVersion = mapVersion
            self.ecosystem = ecosystem
            self.entries = entries
            self.epssDate = epssDate
            self.kevDate = kevDate
        }
        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            mapVersion = try c.decode(String.self, forKey: .mapVersion)
            ecosystem = try c.decode(String.self, forKey: .ecosystem)
            entries = try c.decode([CveEntry].self, forKey: .entries)
            epssDate = PackageCveEpss.validatedDate(try? c.decodeIfPresent(String.self, forKey: .epssDate))
            kevDate = PackageCveEpss.validatedDate(try? c.decodeIfPresent(String.self, forKey: .kevDate))
        }
    }

    /// Where `PackageCveMapUpdater` installs a fresher signed copy (desktop client
    /// only). Preferred over the bundled baseline when present and its
    /// `mapVersion` is newer — mirrors `ActiveVulnScan.updatedCVEMapURL` and
    /// `roamswitch-core::package_cve_scan::load_cve_map_for_ecosystem` exactly.
    static let updatedCVEMapURL: URL = {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("RoamSwitch", isDirectory: true)
        return base.appendingPathComponent("package_cve_map_homebrew.json")
    }()

    static func loadCVEMap() -> CveMap {
        let decoder = JSONDecoder()
        // Compiled in via `PackageCveMapData.swift` rather than a bundle resource
        // — same reasoning as `ActiveVulnScan.loadCVEMap`: `RoamSwitchMCPServer`
        // is a bare `tool` target with no `.app` bundle, so a real resource file
        // would silently leave it with zero baseline data.
        let bundled = (try? decoder.decode(CveMap.self, from: Data(PackageCveMapData.embeddedJSON.utf8))) ?? .empty
        if let data = try? Data(contentsOf: updatedCVEMapURL),
           let updated = try? decoder.decode(CveMap.self, from: data),
           updated.mapVersion >= bundled.mapVersion {
            return updated.applyingKev(KevCatalog.loadInstalled())
        }
        return bundled.applyingKev(KevCatalog.loadInstalled())
    }

    /// Returns every map entry whose package name matches and whose range
    /// contains `installedVersion`. Mirrors `roamswitch-core::package_cve_scan::
    /// find_known_cves` in returning *all* matches, not just the first.
    static func findKnownCVEs(map: CveMap, package: String, installedVersion: String) -> [CveEntry] {
        map.entries.filter { entry in
            entry.package == package && entry.ranges.contains { range in
                homebrewVersionCompare(installedVersion, range.introduced) >= 0
                    && homebrewVersionCompare(installedVersion, range.fixed) < 0
            }
        }
    }

    /// Picks the tightest (lowest) `fixed` version strictly above
    /// `installedVersion` among a CVE entry's ranges — the version the user
    /// actually needs to upgrade to.
    private static func tightestFixedVersion(installedVersion: String, entry: CveEntry) -> String {
        entry.ranges
            .map(\.fixed)
            .filter { homebrewVersionCompare(installedVersion, $0) < 0 }
            .min { homebrewVersionCompare($0, $1) < 0 } ?? ""
    }

    // MARK: - Package enumeration

    struct InstalledPackage {
        let name: String
        let version: String
    }

    /// Runs `brew list --versions` and parses the `<name> <version> [<version> ...]`
    /// output (one line per formula; a formula can have multiple versions
    /// installed side by side, e.g. `"ripgrep 15.1.0 15.2.0"` — every installed
    /// version is checked, not just the latest, since an older side-by-side
    /// install is just as real a target). Returns an empty array (never throws)
    /// on any failure — Homebrew may simply not be installed.
    static func enumerateHomebrewPackages() -> [InstalledPackage] {
        enumerateHomebrewInventory().packages
    }

    /// What the inventory step could do. "Nothing found" is only true when the inventory was read: with no Homebrew,
    /// or a `brew` that failed, nothing was checked, and the window must not say "no vulnerable package found".
    enum InventoryState: Equatable {
        /// Homebrew is not installed (no `brew` at either path).
        case brewMissing
        /// `brew list` could not be run or ended with an error.
        case brewFailed
        /// Read, and `packages` is what it listed (possibly none).
        case read(count: Int)

        /// Something was actually looked at.
        var checkedSomething: Bool {
            if case .read(let count) = self { return count > 0 }
            return false
        }
    }

    /// Pure: how the pieces of the inventory step become a state.
    static func classifyInventory(brewPath: String?, exitStatus: Int32?, packageCount: Int) -> InventoryState {
        guard brewPath != nil else { return .brewMissing }
        guard let exitStatus, exitStatus == 0 else { return .brewFailed }
        return .read(count: packageCount)
    }

    /// The Homebrew inventory plus the Node.js and PHP binaries Homebrew does not own (the official installer, a version
    /// manager, MAMP, a tarball; see `NodeRuntimeScan` and `PhpRuntimeScan`), which the same `node` and `php` rows of the
    /// map judge.
    static func enumerateHomebrewInventory() -> (packages: [InstalledPackage], state: InventoryState) {
        let withNode = addingNodeRuntimes(to: enumerateBrewOnly(), nodes: NodeRuntimeScan.discover())
        return addingPhpRuntimes(to: withNode, php: PhpRuntimeScan.discover())
    }

    /// Pure: the Node.js binaries join the inventory as `node <release>`. With no Homebrew at all, finding some of
    /// them still means something was looked at; a `brew` that failed stays a failure (its part was not read).
    static func addingNodeRuntimes(to brew: (packages: [InstalledPackage], state: InventoryState),
                                   nodes: [NodeRuntimeScan.Install]) -> (packages: [InstalledPackage], state: InventoryState) {
        addingRuntimes(to: brew, name: "node", versions: nodes.map(\.version))
    }

    /// Pure: the PHP binaries join the inventory as `php <release>`, under the same rules as the Node.js ones.
    static func addingPhpRuntimes(to brew: (packages: [InstalledPackage], state: InventoryState),
                                  php: [PhpRuntimeScan.Install]) -> (packages: [InstalledPackage], state: InventoryState) {
        addingRuntimes(to: brew, name: "php", versions: php.map(\.version))
    }

    private static func addingRuntimes(to brew: (packages: [InstalledPackage], state: InventoryState),
                                       name: String, versions: [String]) -> (packages: [InstalledPackage], state: InventoryState) {
        guard !versions.isEmpty else { return brew }
        let extra = versions.map { InstalledPackage(name: name, version: $0) }
        let state: InventoryState
        switch brew.state {
        case .brewMissing: state = .read(count: extra.count)
        case .brewFailed: state = .brewFailed
        case .read(let count): state = .read(count: count + extra.count)
        }
        return (brew.packages + extra, state)
    }

    /// `brew list --versions` reads a folder and finishes in a second or two; this is for a `brew` that is stuck.
    static let brewListTimeout: TimeInterval = 90

    private static func enumerateBrewOnly() -> (packages: [InstalledPackage], state: InventoryState) {
        let brewPath = resolveBrewPath()
        guard let brewPath else { return ([], classifyInventory(brewPath: nil, exitStatus: nil, packageCount: 0)) }
        // A `brew` that does not answer in time is ended with the Ruby and git it started and counts as failed (`.brewFailed`),
        // not as an empty list.
        guard let result = TimedProcess.run(brewPath, ["list", "--versions"], timeout: brewListTimeout) else {
            return ([], classifyInventory(brewPath: brewPath, exitStatus: nil, packageCount: 0))
        }
        guard result.succeeded else { return ([], classifyInventory(brewPath: brewPath, exitStatus: result.timedOut || result.truncated ? nil : result.status, packageCount: 0)) }
        let data = result.stdout

        var packages: [InstalledPackage] = []
        for line in String(decoding: data, as: UTF8.self).split(separator: "\n") {
            let parts = line.split(separator: " ")
            guard parts.count >= 2 else { continue }
            let name = String(parts[0])
            for version in parts.dropFirst() {
                packages.append(InstalledPackage(name: name, version: String(version)))
            }
        }
        return (packages, classifyInventory(brewPath: brewPath, exitStatus: 0, packageCount: packages.count))
    }

    /// `brew` lives at a different path on Apple Silicon (`/opt/homebrew/bin/brew`)
    /// vs Intel (`/usr/local/bin/brew`) Macs — checked directly rather than
    /// relying on `PATH`, since a GUI app's environment often doesn't include the
    /// shell's `PATH` additions.
    private static func resolveBrewPath() -> String? {
        for candidate in ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"] {
            if FileManager.default.isExecutableFile(atPath: candidate) { return candidate }
        }
        return nil
    }

    // MARK: - Scan

    struct Finding: Identifiable {
        let cveId: String
        let package: String
        let installedVersion: String
        let cvssScore: Double
        let fixedVersion: String
        let summary: String
        let confidence: String
        /// EPSS (0...1) and the day it was taken, when the signed feed carried them; nil otherwise.
        var epss: Double? = nil
        var epssDate: String? = nil
        /// CISA lists the CVE as exploited in the wild (KEV). Listed first.
        var kev: Bool = false

        var id: String { "\(cveId)|\(package)|\(installedVersion)" }

        /// What an acceptance is matched on (see `VulnerabilityAcceptance`).
        var acceptanceSubject: VulnerabilityAcceptance.Subject {
            VulnerabilityAcceptance.Subject(ecosystem: "Homebrew", package: package, cveId: cveId, version: installedVersion)
        }
    }

    /// Enumerates installed Homebrew packages and checks each against the local
    /// Homebrew package-CVE map. Purely local — no network, no subprocess beyond
    /// `brew list --versions` itself.
    static func runScan() -> [Finding] {
        let map = loadCVEMap()
        guard !map.entries.isEmpty else { return [] }
        return scan(installed: enumerateHomebrewPackages(), map: map)
    }

    /// The matching step of `runScan`, on a given inventory and map (so a test can supply both).
    static func scan(installed: [InstalledPackage], map: CveMap) -> [Finding] {
        var findings: [Finding] = []
        for pkg in installed {
            for cve in findKnownCVEs(map: map, package: pkg.name, installedVersion: pkg.version) {
                findings.append(Finding(
                    cveId: cve.cveId,
                    package: pkg.name,
                    installedVersion: pkg.version,
                    cvssScore: cve.cvssScore,
                    fixedVersion: tightestFixedVersion(installedVersion: pkg.version, entry: cve),
                    summary: cve.summary,
                    confidence: cve.confidence,
                    epss: cve.epss,
                    epssDate: cve.epss == nil ? nil : map.epssDate,
                    kev: cve.kev
                ))
            }
        }
        return ordered(mergeDuplicateFindings(findings))
    }

    /// One finding per (package, installed version, CVE). A CVE that the map lists in two rows matches twice; the
    /// person sees one finding with the nearest fix (the smallest fixed version). Keeps the first-seen order.
    static func mergeDuplicateFindings(_ findings: [Finding]) -> [Finding] {
        var out: [Finding] = []
        var index: [String: Int] = [:]
        for f in findings {
            let key = [f.package, f.installedVersion, f.cveId.lowercased()].joined(separator: "\u{1F}")
            guard let i = index[key] else {
                index[key] = out.count
                out.append(f)
                continue
            }
            let e = out[i]
            let nearer = e.fixedVersion.isEmpty
                || (!f.fixedVersion.isEmpty && homebrewVersionCompare(f.fixedVersion, e.fixedVersion) < 0)
            out[i] = Finding(
                cveId: e.cveId, package: e.package, installedVersion: e.installedVersion,
                cvssScore: max(e.cvssScore, f.cvssScore),
                fixedVersion: nearer ? f.fixedVersion : e.fixedVersion,
                summary: e.summary, confidence: e.confidence,
                epss: e.epss ?? f.epss, epssDate: e.epss != nil ? e.epssDate : f.epssDate,
                kev: e.kev || f.kev)
        }
        return out
    }

    /// CISA KEV first, then severity band, then EPSS (higher first), then CVSS and CVE id. See `PackageCveEpss.precedes`.
    static func ordered(_ findings: [Finding]) -> [Finding] {
        findings.sorted {
            PackageCveEpss.precedes(cvssA: $0.cvssScore, epssA: $0.epss, idA: $0.id,
                                    cvssB: $1.cvssScore, epssB: $1.epss, idB: $1.id,
                                    kevA: $0.kev, kevB: $1.kev)
        }
    }
}

extension PackageCveScan.InventoryState {
    /// What to say when nothing was inventoried (grey, never the green "nothing found").
    var nothingCheckedText: String {
        switch self {
        case .brewMissing: return loc("Homebrewが見つかりません。何も調べていません。")
        case .brewFailed: return loc("Homebrewのパッケージ一覧を読めませんでした。何も調べていません。")
        case .read: return loc("インストール済みのHomebrewパッケージがありません。何も調べていません。")
        }
    }
}
