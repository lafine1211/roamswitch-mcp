// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.14 (build 250).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// Debian package version comparison (Debian Policy 5.6.12: `[epoch:]upstream_version[-debian_revision]`), for the container image scan: a Debian or Ubuntu
/// image's installed packages are compared with the fixed versions of the security tracker. A port of roamswitch-linux's `dpkg_version_compare`, checked
/// against the real `dpkg --compare-versions` (`RoamSwitchTests/Fixtures/dpkg_version_oracle.json`).
enum DpkgVersion {
    /// -1, 0 or 1.
    static func compare(_ a: String, _ b: String) -> Int {
        let (epochA, restA) = splitEpoch(a.trimmingCharacters(in: .whitespaces))
        let (epochB, restB) = splitEpoch(b.trimmingCharacters(in: .whitespaces))
        if epochA != epochB { return epochA < epochB ? -1 : 1 }
        let (upA, revA) = splitRevision(restA)
        let (upB, revB) = splitRevision(restB)
        let c = comparePart(Array(upA.utf8), Array(upB.utf8))
        return c != 0 ? c : comparePart(Array(revA.utf8), Array(revB.utf8))
    }

    /// `epoch:rest`; the epoch is 0 when absent or not a number (as dpkg's own rule for the Rust port).
    private static func splitEpoch(_ v: String) -> (UInt64, String) {
        guard let i = v.firstIndex(of: ":") else { return (0, v) }
        return (UInt64(v[v.startIndex..<i]) ?? 0, String(v[v.index(after: i)...]))
    }

    /// `upstream-revision` at the last hyphen; no hyphen is an empty revision.
    private static func splitRevision(_ v: String) -> (String, String) {
        guard let i = v.lastIndex(of: "-") else { return (v, "") }
        return (String(v[v.startIndex..<i]), String(v[v.index(after: i)...]))
    }

    private static func isDigit(_ c: UInt8) -> Bool { c >= 48 && c <= 57 }
    private static func isAlpha(_ c: UInt8) -> Bool { (c >= 65 && c <= 90) || (c >= 97 && c <= 122) }

    /// `~` sorts before everything (even the end), then the end, then letters, then every other character.
    private static func rank(_ c: UInt8?) -> Int {
        guard let c else { return 0 }
        if c == UInt8(ascii: "~") { return -1 }
        if isAlpha(c) { return Int(c) }
        return Int(c) + 256
    }

    private static func comparePart(_ a: [UInt8], _ b: [UInt8]) -> Int {
        var i = 0, j = 0
        while true {
            // The non-digit run.
            while true {
                let ca: UInt8? = (i < a.count && !isDigit(a[i])) ? a[i] : nil
                let cb: UInt8? = (j < b.count && !isDigit(b[j])) ? b[j] : nil
                if ca == nil && cb == nil { break }
                let ra = rank(ca), rb = rank(cb)
                if ra != rb { return ra < rb ? -1 : 1 }
                if ca != nil { i += 1 }
                if cb != nil { j += 1 }
            }
            // The digit run, compared as a number (leading zeros ignored; no overflow for any length).
            var da: [UInt8] = []
            while i < a.count, isDigit(a[i]) { da.append(a[i]); i += 1 }
            var db: [UInt8] = []
            while j < b.count, isDigit(b[j]) { db.append(b[j]); j += 1 }
            while da.first == 48 { da.removeFirst() }
            while db.first == 48 { db.removeFirst() }
            if da.count != db.count { return da.count < db.count ? -1 : 1 }
            if da != db { return da.lexicographicallyPrecedes(db) ? -1 : 1 }
            if i >= a.count && j >= b.count { return 0 }
        }
    }
}
