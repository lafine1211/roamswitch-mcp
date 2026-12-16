// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.14 (build 250).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// The Debian and Ubuntu package CVE maps, for the container image scan (`ContainerImageScan`). The Mac does not scan its own packages with them: they
/// are delivered (signed) only so that an image of Debian or Ubuntu can be compared. The shapes are the Linux client's (`PackageCveMap` for Debian,
/// `UbuntuCveMap` for Ubuntu), so one feed serves both.
enum PackageCveScanDpkg {
    /// The Ubuntu releases the Ubuntu map covers (roamswitch-linux `UBUNTU_RELEASES`).
    static let ubuntuReleases = ["20.04", "22.04", "24.04", "26.04"]

    /// The most the unpacked Ubuntu map may be (about 15 MB today, with the HWE rows): a gzip payload that unpacks to more is refused, so a small
    /// valid-looking payload cannot fill the disk. The same limit as the Linux updater's.
    static let maxUnpackedUbuntuMap = 96 * 1024 * 1024

    /// `(major, minor)` of an Ubuntu HWE kernel source name: `linux-hwe-6.14` gives `(6, 14)`; `linux-hwe`, `linux-hwe-edge` and other flavours give nil.
    static func hweKernelSeries(_ name: String) -> (Int, Int)? {
        guard name.hasPrefix("linux-hwe-") else { return nil }
        let rest = name.dropFirst("linux-hwe-".count)
        let parts = rest.split(separator: ".", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2, let a = Int(parts[0]), let b = Int(parts[1]),
              parts[0].utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }), parts[1].utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }) else { return nil }
        return (a, b)
    }

    /// A kernel source the Ubuntu map has rows for: the generic kernel and the HWE kernels. (An image runs the host's kernel, so the scan leaves them out.)
    static func isUbuntuKernelSource(_ name: String) -> Bool { name == "linux" || hweKernelSeries(name) != nil }

    // MARK: - the Ubuntu map

    struct UbuntuMap: Decodable {
        struct Release: Decodable {
            let entries: [PackageCveScanLanguages.CveEntry]
            enum CodingKeys: String, CodingKey { case entries }
            init(from decoder: Decoder) throws {
                let c = try decoder.container(keyedBy: CodingKeys.self)
                entries = try c.decodeIfPresent([PackageCveScanLanguages.CveEntry].self, forKey: .entries) ?? []
            }
            init(entries: [PackageCveScanLanguages.CveEntry]) { self.entries = entries }
        }
        let mapVersion: String
        let ecosystem: String
        let epssDate: String?
        let kevDate: String?
        let releases: [String: Release]

        enum CodingKeys: String, CodingKey { case mapVersion, ecosystem, epssDate, kevDate, releases }
        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            mapVersion = try c.decodeIfPresent(String.self, forKey: .mapVersion) ?? ""
            ecosystem = try c.decodeIfPresent(String.self, forKey: .ecosystem) ?? ""
            epssDate = PackageCveEpss.validatedDate(try? c.decodeIfPresent(String.self, forKey: .epssDate))
            kevDate = PackageCveEpss.validatedDate(try? c.decodeIfPresent(String.self, forKey: .kevDate))
            releases = try c.decodeIfPresent([String: Release].self, forKey: .releases) ?? [:]
        }
        init(mapVersion: String, ecosystem: String = "Ubuntu", epssDate: String? = nil, kevDate: String? = nil, releases: [String: Release]) {
            self.mapVersion = mapVersion; self.ecosystem = ecosystem; self.epssDate = epssDate; self.kevDate = kevDate; self.releases = releases
        }
        static var empty: UbuntuMap { UbuntuMap(mapVersion: "", releases: [:]) }

        /// The same map with `kev` set on every entry that `catalog` lists (the daily CISA list).
        func applyingKev(_ catalog: KevCatalog.Loaded?) -> UbuntuMap {
            guard let catalog else { return self }
            var out: [String: Release] = [:]
            for (rel, r) in releases {
                out[rel] = Release(entries: r.entries.map { catalog.contains($0.cveId) && !$0.kev ? $0.withKev() : $0 })
            }
            let date = [kevDate, catalog.date].compactMap { $0 }.max()
            return UbuntuMap(mapVersion: mapVersion, ecosystem: ecosystem, epssDate: epssDate, kevDate: date, releases: out)
        }
    }

    /// The Ubuntu map in force on this Mac: the updater's, unless the (empty) seed is newer; the daily KEV list applied.
    static func loadUbuntuMap() -> UbuntuMap {
        let decoder = JSONDecoder()
        let key = PackageCveScanLanguages.ubuntuFileKey
        let bundled = (try? decoder.decode(UbuntuMap.self, from: Data(PackageCveMapLanguagesData.embeddedJSON(forFileKey: key).utf8))) ?? .empty
        if let data = try? Data(contentsOf: PackageCveScanLanguages.updatedCVEMapURL(fileKey: key)),
           let updated = try? decoder.decode(UbuntuMap.self, from: data),
           updated.ecosystem == "Ubuntu", updated.mapVersion >= bundled.mapVersion {
            return updated.applyingKev(KevCatalog.loadInstalled())
        }
        return bundled.applyingKev(KevCatalog.loadInstalled())
    }

    /// The Debian map in force on this Mac.
    static func loadDebianMap() -> PackageCveScanLanguages.CveMap {
        PackageCveScanLanguages.loadCVEMap(fileKey: PackageCveScanLanguages.debianFileKey)
    }

    // MARK: - gzip payloads

    /// Unpacks a gzip payload, refusing one that unpacks to more than `max` bytes.
    static func gunzipLimited(_ data: Data, max: Int = maxUnpackedUbuntuMap) throws -> Data {
        let src = try ContainerLayers.GzipSource(ContainerLayers.DataSource(Array(data)))
        var out = Data()
        while true {
            let chunk = try src.read(1 << 20)
            if chunk.isEmpty { break }
            out.append(contentsOf: chunk)
            if out.count > max { throw ContainerLayers.LayerError.limitExceeded("unpacked size") }
        }
        return out
    }
}
