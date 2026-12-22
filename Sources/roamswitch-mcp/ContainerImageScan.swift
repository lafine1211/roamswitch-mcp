// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.17 (build 253).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// The container image CVE scan: the packages an image's layers install (`ContainerLayers`), compared with the distribution's package CVE map.
/// A port of roamswitch-linux's `container_image_scan.rs`. Alpine (the `Alpine` map, from OSV.dev, delivered as `packageCveMapLanguages.alpine`),
/// Debian (the `Debian` map, `packageCveMapDebian`) and Ubuntu (its own per-release map, `packageCveMapUbuntuGz`, the image's release only, the kernel
/// sources left out) are covered, with the same feeds as the Linux client's. Any other distribution is "not covered", never "no findings".
///
/// Alpine ranges belong to a release (`rangeReleases`: openssl 3.3.7-r0 is Alpine 3.20's, and the 3.3.7-r1 fix is Alpine 3.21's): an image is compared
/// only with the ranges of its own release (`VERSION_ID` `3.20.10` is `3.20`). A release the map has no range for is "not covered", never "no findings".
///
/// Nothing is run in the image and nothing is written: the image is read as a stream out of `docker save`. What the answer does not say, it says:
/// a package whose version cannot be read is listed as unreadable, an image with no package database is "no list", and "no findings" means none in
/// the map of its date, never "safe". Advisories are written against the *source* package (`o:` in apk), so the source name is matched.
enum ContainerImageScan {
    typealias Limits = ContainerLayers.Limits
    typealias LayerError = ContainerLayers.LayerError
    typealias Map = PackageCveScanLanguages.CveMap

    struct Finding: Equatable {
        var package: String
        var installed: String
        var cveId: String
        var cvss: Double
        var summary: String
        /// The versions that fixed it (for the image's own release).
        var fixedIn: [String]
        var kev: Bool
        var epss: Double?
        /// The product has its own upstream advisories in the container version check: the distribution's data cannot follow the upstream version an
        /// image carries, so that check is the authority for it.
        var upstreamCheckedElsewhere: Bool
    }

    enum Coverage: Equatable {
        /// Compared with the map of this ecosystem.
        case covered
        /// The image is of a distribution or release this scan has no map for.
        case notCovered(String)
        /// The distribution is covered, but its map is not installed (the seed is empty): nothing could be compared.
        case noMap
    }

    struct Scan: Equatable {
        var osId: String?
        var osVersionId: String?
        var db: String
        var layers: Int
        var packages: Int
        /// Packages whose installed version is not a version of its scheme: not compared.
        var unreadable: [String] = []
        var coverage: Coverage = .covered
        var mapVersion = ""
        var findings: [Finding] = []

        var affectedPackages: Int { Set(findings.map(\.package)).count }
    }

    // MARK: - comparison

    /// Products whose upstream advisories the container version check follows, by distribution package name.
    private static func upstreamProduct(_ pkg: String) -> Bool {
        pkg == "nginx" || pkg.hasPrefix("nginx-") || pkg == "postgresql" || pkg.hasPrefix("postgresql-") || pkg.hasPrefix("postgresql1")
    }

    /// The release of an Alpine `VERSION_ID` (`3.20.10` is `3.20`); nil for `edge` or anything else.
    static func alpineRelease(_ versionId: String) -> String? {
        let parts = versionId.split(separator: ".", maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count >= 2 else { return nil }
        let a = String(parts[0])
        var b = String(parts[1])
        func digits(_ s: String) -> Bool { !s.isEmpty && s.utf8.allSatisfy { $0 >= 48 && $0 <= 57 } }
        while let l = b.last, !l.isASCII || !l.isNumber { b.removeLast() }
        guard digits(a), digits(b) else { return nil }
        return "\(a).\(b)"
    }

    /// Markdown to one line of plain text, at most 240 characters (what the host scan shows as a summary).
    static func plainSummary(_ text: String) -> String {
        var pieces: [String] = []
        for raw in text.split(separator: "\n", omittingEmptySubsequences: true) {
            var l = raw.trimmingCharacters(in: .whitespaces)
            while l.hasPrefix("#") { l.removeFirst() }
            l = l.trimmingCharacters(in: .whitespaces)
            if l.hasPrefix("- ") || l.hasPrefix("* ") { l = String(l.dropFirst(2)) }
            if l.isEmpty { continue }
            l = l.replacingOccurrences(of: #"\[([^\]]*)\]\([^)]*\)"#, with: "$1", options: .regularExpression)
            pieces.append(l.replacingOccurrences(of: "**", with: "").replacingOccurrences(of: "__", with: "").replacingOccurrences(of: "`", with: ""))
        }
        let out = pieces.joined(separator: " ").split(whereSeparator: { $0.isWhitespace }).joined(separator: " ")
        if out.count > 240 { return String(out.prefix(240)).trimmingCharacters(in: .whitespaces) + "…" }
        return out
    }

    private static func sortFindings(_ f: inout [Finding]) {
        // KEV first, then the score, then the package: the same order the host scan uses.
        f.sort {
            if $0.kev != $1.kev { return $0.kev }
            if $0.cvss != $1.cvss { return $0.cvss > $1.cvss }
            if $0.package != $1.package { return $0.package < $1.package }
            return $0.cveId < $1.cveId
        }
    }

    /// The Alpine findings: the entries' ranges of `release` only. An entry with no `rangeReleases` (a map from before they were kept) is compared
    /// with all its ranges.
    private static func compareAlpine(_ map: Map, _ pkgs: [ContainerLayers.Package], release: String?) -> (findings: [Finding], unreadable: [String]) {
        var findings: [Finding] = []
        var unreadable: [String] = []
        var byPackage: [String: [PackageCveScanLanguages.CveEntry]] = [:]
        for e in map.entries { byPackage[e.package, default: []].append(e) }
        for p in pkgs {
            guard ApkVersion.parse(p.version) != nil else { unreadable.append("\(p.name) \(p.version)"); continue }
            let src = p.source ?? p.name
            var seen = Set<String>()
            for name in [src, p.name] {
                for e in byPackage[name] ?? [] {
                    var fixedHere: [String] = []
                    for (i, r) in e.ranges.enumerated() {
                        let relOk: Bool
                        if let release, i < e.rangeReleases.count, !e.rangeReleases[i].isEmpty { relOk = e.rangeReleases[i] == release } else { relOk = true }
                        if relOk, ApkVersion.compareLossy(p.version, r.introduced) >= 0, ApkVersion.compareLossy(p.version, r.fixed) < 0 {
                            fixedHere.append(r.fixed)
                        }
                    }
                    if fixedHere.isEmpty || !seen.insert(e.cveId).inserted { continue }
                    findings.append(Finding(package: p.name, installed: p.version, cveId: e.cveId, cvss: e.cvssScore,
                                            summary: plainSummary(e.summary), fixedIn: fixedHere, kev: e.kev, epss: e.epss,
                                            upstreamCheckedElsewhere: upstreamProduct(src) || upstreamProduct(p.name)))
                }
            }
        }
        sortFindings(&findings)
        return (findings, unreadable)
    }

    /// The Debian findings: the entries' ranges (`introduced` <= version < `fixed`, in dpkg order), by the source package name and then the binary name.
    private static func compareDebian(_ map: Map, _ pkgs: [ContainerLayers.Package]) -> (findings: [Finding], unreadable: [String]) {
        var findings: [Finding] = []
        var unreadable: [String] = []
        var byPackage: [String: [PackageCveScanLanguages.CveEntry]] = [:]
        for e in map.entries { byPackage[e.package, default: []].append(e) }
        for p in pkgs {
            if p.version.trimmingCharacters(in: .whitespaces).isEmpty { unreadable.append("\(p.name) \(p.version)"); continue }
            let src = p.source ?? p.name
            var seen = Set<String>()
            for name in [src, p.name] {
                for e in byPackage[name] ?? [] {
                    let hit = e.ranges.contains { DpkgVersion.compare(p.version, $0.introduced) >= 0 && DpkgVersion.compare(p.version, $0.fixed) < 0 }
                    if !hit || !seen.insert(e.cveId).inserted { continue }
                    findings.append(Finding(package: p.name, installed: p.version, cveId: e.cveId, cvss: e.cvssScore,
                                            summary: plainSummary(e.summary), fixedIn: e.ranges.map(\.fixed), kev: e.kev, epss: e.epss,
                                            upstreamCheckedElsewhere: upstreamProduct(src) || upstreamProduct(p.name)))
                }
            }
        }
        sortFindings(&findings)
        return (findings, unreadable)
    }

    /// The Ubuntu findings of one release: by source package, in dpkg order, with that release's fixed versions. A row with no fix yet applies from
    /// each of its `unfixed` versions on. The kernel sources are left out: an image runs the host's kernel.
    private static func scanUbuntu(_ s: inout Scan, _ pkgs: [ContainerLayers.Package], _ ubuntu: PackageCveScanDpkg.UbuntuMap?) {
        let release = s.osVersionId ?? ""
        guard PackageCveScanDpkg.ubuntuReleases.contains(release) else {
            s.coverage = .notCovered("ubuntu \(release.isEmpty ? "?" : release)")
            return
        }
        guard let map = ubuntu, let entries = map.releases[release]?.entries, !entries.isEmpty else { s.coverage = .noMap; return }
        s.mapVersion = map.mapVersion
        struct Source { var source: String; var version: String }
        var sources: [Source] = []
        for p in pkgs {
            if p.version.trimmingCharacters(in: .whitespaces).isEmpty { s.unreadable.append("\(p.name) \(p.version)"); continue }
            let src = p.source ?? p.name
            if PackageCveScanDpkg.isUbuntuKernelSource(src) { continue }
            if !sources.contains(where: { $0.source == src && $0.version == p.version }) { sources.append(Source(source: src, version: p.version)) }
        }
        var byPackage: [String: [PackageCveScanLanguages.CveEntry]] = [:]
        for e in entries { byPackage[e.package, default: []].append(e) }
        var findings: [Finding] = []
        for src in sources {
            for e in byPackage[src.source] ?? [] {
                let byRange = e.ranges.contains { DpkgVersion.compare(src.version, $0.introduced) >= 0 && DpkgVersion.compare(src.version, $0.fixed) < 0 }
                // This map is already one release's entries, so a row with no fix yet applies to every source package of it.
                let unfixed = !byRange && e.unfixed.contains { DpkgVersion.compare(src.version, $0) >= 0 }
                if !byRange && !unfixed { continue }
                var fixedIn: [String] = []
                if !unfixed {
                    // The tightest (lowest) fixed version above the installed one.
                    let above = e.ranges.map(\.fixed).filter { DpkgVersion.compare(src.version, $0) < 0 }
                    if let lowest = above.min(by: { DpkgVersion.compare($0, $1) < 0 }) { fixedIn = [lowest] }
                }
                findings.append(Finding(package: src.source, installed: src.version, cveId: e.cveId, cvss: e.cvssScore,
                                        summary: plainSummary(e.summary), fixedIn: fixedIn, kev: e.kev, epss: e.epss,
                                        upstreamCheckedElsewhere: upstreamProduct(src.source)))
            }
        }
        sortFindings(&findings)
        s.findings = findings
    }

    /// The scan of an image already read, against the maps given (nil: not installed).
    static func scan(_ img: ContainerLayers.ImageDb, alpine: Map?, debian: Map? = nil, ubuntu: PackageCveScanDpkg.UbuntuMap? = nil) -> Scan {
        let pkgs = img.db == .apk ? ContainerLayers.parseApkInstalled(img.text) : ContainerLayers.parseDpkgStatus(img.text)
        var s = Scan(osId: img.osId, osVersionId: img.osVersionId, db: img.db.label, layers: img.layers, packages: pkgs.count)
        if img.db == .dpkg {
            let os = img.osId ?? ""
            switch os {
            case "ubuntu":
                scanUbuntu(&s, pkgs, ubuntu)
            case "debian":
                guard let m = debian, !m.entries.isEmpty else { s.coverage = .noMap; return s }
                s.mapVersion = m.mapVersion
                let (f, u) = compareDebian(m, pkgs)
                s.findings = f
                s.unreadable = u
            default:
                // Another dpkg distribution: no map. Never "no findings".
                s.coverage = .notCovered(os.isEmpty ? "unknown" : os)
            }
            return s
        }
        guard let m = alpine, !m.entries.isEmpty else { s.coverage = .noMap; return s }
        s.mapVersion = m.mapVersion
        let release = img.osVersionId.flatMap(alpineRelease)
        let hasReleases = m.entries.contains { !$0.rangeReleases.isEmpty }
        switch (release, hasReleases) {
        // A map that keeps the releases, and an image whose release it has no range for (or no release): not covered.
        case (nil, true):
            s.coverage = .notCovered("alpine \(img.osVersionId ?? "?")")
        case let (r?, true) where !m.entries.contains(where: { $0.rangeReleases.contains(r) }):
            s.coverage = .notCovered("alpine \(r)")
        default:
            let (f, u) = compareAlpine(m, pkgs, release: hasReleases ? release : nil)
            s.findings = f
            s.unreadable = u
        }
        return s
    }

    /// Reads an image saved by `docker save` and scans it with the Alpine map in force on this Mac.
    static func scanImage(_ source: ContainerLayers.ByteSource, limits: Limits) throws -> Scan {
        let img = try ContainerLayers.readImage(source, limits: limits)
        // Only the map of the image's own distribution is read (the Ubuntu map is large).
        switch (img.db, img.osId ?? "") {
        case (.apk, _): return scan(img, alpine: PackageCveScanLanguages.loadCVEMap(fileKey: PackageCveScanLanguages.alpineFileKey))
        case (.dpkg, "debian"): return scan(img, alpine: nil, debian: PackageCveScanDpkg.loadDebianMap())
        case (.dpkg, "ubuntu"): return scan(img, alpine: nil, ubuntu: PackageCveScanDpkg.loadUbuntuMap())
        default: return scan(img, alpine: nil)
        }
    }

    // MARK: - docker

    /// An image reference as docker takes it: letters, digits and `. _ - / : @`, not starting with `-`, at most 256 bytes. (Anything else is refused
    /// before docker is started: the name is an argument of a process.)
    static func imageRefOk(_ s: String) -> Bool {
        let b = Array(s.utf8)
        return !b.isEmpty && b.count <= 256 && b[0] != UInt8(ascii: "-")
            && b.allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122) || Array("._-/:@".utf8).contains($0) }
    }

    enum ScanError: Error, Equatable {
        /// The image name is not one docker takes.
        case badName
        case noDocker
        /// docker could not be started, or did not give an image.
        case dockerFailed
        case layer(LayerError)
    }

    /// Reads `docker save <image>` as a stream and scans it. The image must already be on the machine (nothing is pulled). `docker save` is ended when
    /// the read is done or stopped, and when the time limit is up (a docker that does not answer cannot hold the caller).
    static func scanDockerImage(_ image: String, limits: Limits) -> Result<Scan, ScanError> {
        guard imageRefOk(image) else { return .failure(.badName) }
        guard let docker = ContainerVersionCheck.dockerPath() else { return .failure(.noDocker) }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: docker)
        p.arguments = ["save", image]
        if let env = ContainerVersionCheck.dockerEnvironmentForStreaming(docker) { p.environment = env }
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        p.standardInput = FileHandle.nullDevice
        do { try p.run() } catch { return .failure(.dockerFailed) }
        let timer = DispatchSource.makeTimerSource(queue: .global())
        timer.schedule(deadline: .now() + limits.maxTime + 5)
        timer.setEventHandler { if p.isRunning { p.terminate() } }
        timer.resume()
        defer { timer.cancel() }
        let result: Result<Scan, LayerError>
        do { result = .success(try scanImage(ContainerLayers.HandleSource(out.fileHandleForReading), limits: limits)) } catch let e as LayerError { result = .failure(e) } catch { result = .failure(.io("scan")) }
        if p.isRunning { p.terminate() }
        p.waitUntilExit()
        switch result {
        case .success(let s): return .success(s)
        case .failure(.noPackageList) where p.terminationReason == .exit && p.terminationStatus != 0:
            // docker itself failed (no such image, the daemon does not answer): not "an image with no package list".
            return .failure(.dockerFailed)
        case .failure(let e): return .failure(.layer(e))
        }
    }

    // MARK: - JSON

    /// Findings listed in a JSON answer, at most; the rest are counted.
    static let jsonFindingsMax = 300

    static let limitsText = "Only the packages the image's own package database lists are compared, with the distribution's package CVE map of the date given (CVSS 7.0 and above; Alpine, Debian and Ubuntu). No finding is not 'safe'. Software that is not installed as a package (a binary copied in, a language dependency) is not covered; for nginx and PostgreSQL packages the upstream version check is the authority. Nothing was run in the image."

    /// The JSON answer of the MCP tool. Texts that come from the image (package names and versions) are cut to a bounded length.
    static func json(_ s: Scan, image: String) -> [String: Any] {
        func cut(_ x: String, _ n: Int) -> String { String(x.prefix(n)) }
        func orNull(_ v: Any?) -> Any { v ?? NSNull() }
        let coverage: String
        switch s.coverage {
        case .covered: coverage = "covered"
        case .noMap: coverage = "no_map"
        case .notCovered(let d): coverage = "not_covered:\(cut(d, 60))"
        }
        return [
            "available": true,
            "image": cut(image, 256),
            "os": ["id": orNull(s.osId.map { cut($0, 40) }), "versionId": orNull(s.osVersionId.map { cut($0, 40) })] as [String: Any],
            "packageDatabase": s.db,
            "layers": s.layers,
            "packages": s.packages,
            "coverage": coverage,
            "mapVersion": s.mapVersion,
            "packagesAffected": s.affectedPackages,
            "unreadableVersions": s.unreadable.prefix(20).map { cut($0, 120) },
            "unreadableVersionsCount": s.unreadable.count,
            "findingsCount": s.findings.count,
            "findingsTruncated": s.findings.count > jsonFindingsMax,
            "findings": s.findings.prefix(jsonFindingsMax).map { f -> [String: Any] in
                ["package": cut(f.package, 120), "installed": cut(f.installed, 120), "cve": f.cveId, "cvss": f.cvss, "summary": cut(f.summary, 300),
                 "fixedIn": f.fixedIn.prefix(8).map { cut($0, 80) }, "kev": f.kev, "epss": orNull(f.epss),
                 "upstreamCheckedElsewhere": f.upstreamCheckedElsewhere]
            },
            "limits": limitsText,
        ]
    }
}
