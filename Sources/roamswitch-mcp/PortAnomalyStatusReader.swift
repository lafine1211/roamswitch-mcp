// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.18 (build 254).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// Minimal, dependency-free reader for `PortAnomalyGuard`'s on-disk state —
/// used by `RoamSwitchMCPServer`, which can't reuse the full
/// `@MainActor`-isolated `PortAnomalyGuard` class directly. Keys are
/// duplicated from that type rather than shared, same convention as
/// `CanaryStatusReader`, to keep this reader dependency-free.
enum PortAnomalyStatusReader {
    private static let enabledKey = "RoamSwitch.PortAnomalyGuardEnabled"
    private static let baselineCapturedKey = "RoamSwitch.PortAnomalyGuard.BaselineCapturedV2"
    private static let autoIsolatedPortsKey = "RoamSwitch.PortAnomalyGuard.AutoIsolatedPorts" // `PortBlocks.portsKey`: 遮断できたと確かめたものだけ
    private static let persistedIncidentsKey = "RoamSwitch.PortAnomalyGuard.RecentIncidentsV1"

    /// `defaults` must be the app's real shared preferences domain — see
    /// `CanaryStatusReader`'s doc comment for why `RoamSwitchMCPServer` must
    /// pass the shared-suite instance rather than `UserDefaults.standard`.
    /// Whether the baseline was taken is kept by root (`ProtectedSettingsFile`): `protected` is that file as read (absent:
    /// the preferences, as before the settings were copied).
    static func currentStatus(defaults: UserDefaults = .standard, protected: ProtectedSettingsFile.ReadResult = .absent)
        -> (isEnabled: Bool, baselineCaptured: Bool, autoIsolatedPorts: [Int]) {
        let isEnabled = defaults.bool(forKey: enabledKey)
        let baselineCaptured = ProtectedSettingsFile.effectiveValue(baselineCapturedKey, read: protected, legacy: defaults) as? Bool ?? false
        let ports = defaults.array(forKey: autoIsolatedPortsKey) as? [Int] ?? []
        return (isEnabled, baselineCaptured, ports.sorted())
    }

    static func persistedIncidents(defaults: UserDefaults = .standard) -> [PersistedPortAnomalyIncident] {
        persistedIncidentsRead(defaults: defaults).value(or: [])
    }

    /// The same, telling a stored log that cannot be read from one that is empty.
    static func persistedIncidentsRead(defaults: UserDefaults = .standard) -> StoredRecordRead<[PersistedPortAnomalyIncident]> {
        StoredRecordDefaults.peek([PersistedPortAnomalyIncident].self, key: persistedIncidentsKey, defaults: defaults)
    }
}

/// Field-for-field mirror of `PortAnomalyIncident`'s `Codable` shape,
/// duplicated rather than shared to keep this reader dependency-free — see
/// `CanaryStatusReader.PersistedCanaryIncident` for the same convention.
struct PersistedPortAnomalyIncident: Codable {
    let timestamp: Date
    let port: Int
    let processName: String
    let pid: Int
    let executablePath: String?
}
