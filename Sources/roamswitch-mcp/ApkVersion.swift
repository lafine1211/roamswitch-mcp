// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.12 (build 248).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// Alpine package version comparison (apk-tools `version.c`), for the container image scan: an Alpine image's installed packages are
/// compared with the fixed versions of the Alpine security database. A port of roamswitch-linux's `apk_version.rs`, checked against the
/// same real `apk version -t` file (`RoamSwitchTests/Fixtures/apk_version_oracle.json`, 1,701 pairs).
///
/// A version is `number(.number)*` with an optional letter (`1.1.1w`), then suffixes (`_alpha`, `_beta`, `_pre`, `_rc`, then no suffix,
/// then `_cvs`, `_svn`, `_git`, `_hg`, `_p`), each with an optional number, then a revision (`-r3`). A string that is not a version is
/// `nil` (never equal to anything): a package whose version cannot be read is "not checked".
struct ApkVersion: Equatable {
    /// The dotted numbers, as written (a leading zero after the first matters in the comparison).
    let nums: [[UInt8]]
    /// The letters after the numbers (`w` in `1.1.1w`, `zh` in `0.9.8zh`), compared one by one.
    let letters: [UInt8]
    let suffixes: [(rank: Int, n: UInt64)]
    /// `-r3`. A version written with `-r0` is after the same version with no revision (apk says so).
    let revision: UInt64?

    static func == (a: ApkVersion, b: ApkVersion) -> Bool { compare(a, b) == 0 }

    private static func suffixRank(_ name: [UInt8]) -> Int? {
        switch String(decoding: name, as: UTF8.self) {
        case "alpha": return -4
        case "beta": return -3
        case "pre": return -2
        case "rc": return -1
        case "cvs": return 1
        case "svn": return 2
        case "git": return 3
        case "hg": return 4
        case "p": return 5
        default: return nil
        }
    }

    private static func isDigit(_ b: UInt8) -> Bool { b >= 48 && b <= 57 }
    private static func isLower(_ b: UInt8) -> Bool { b >= 97 && b <= 122 }

    static func parse(_ raw: String) -> ApkVersion? {
        let s = Array(raw.trimmingCharacters(in: .whitespacesAndNewlines).utf8)
        if s.isEmpty || s.count > 128 { return nil }
        var i = 0
        func digits(_ from: Int) -> Int {
            var j = from
            while j < s.count, isDigit(s[j]) { j += 1 }
            return j
        }
        var nums: [[UInt8]] = []
        while true {
            let b = digits(i)
            if b == i || b - i > 18 { return nil }
            nums.append(Array(s[i..<b]))
            i = b
            if i < s.count, s[i] == UInt8(ascii: ".") { i += 1; continue }
            break
        }
        var letters: [UInt8] = []
        while i < s.count, isLower(s[i]), letters.count < 8 { letters.append(s[i]); i += 1 }
        var suffixes: [(rank: Int, n: UInt64)] = []
        while i < s.count, s[i] == UInt8(ascii: "_") {
            i += 1
            let start = i
            while i < s.count, isLower(s[i]) { i += 1 }
            guard let rank = suffixRank(Array(s[start..<i])) else { return nil }
            let b = digits(i)
            if b - i > 18 { return nil }
            let n: UInt64 = b == i ? 0 : (UInt64(String(decoding: s[i..<b], as: UTF8.self)) ?? 0)
            i = b
            suffixes.append((rank, n))
            if suffixes.count > 8 { return nil }
        }
        var revision: UInt64?
        if i < s.count, s[i] == UInt8(ascii: "-") {
            i += 1
            guard i < s.count, s[i] == UInt8(ascii: "r") else { return nil }
            i += 1
            let b = digits(i)
            if b == i || b - i > 18 { return nil }
            revision = UInt64(String(decoding: s[i..<b], as: UTF8.self))
            i = b
        }
        guard i == s.count else { return nil }
        return ApkVersion(nums: nums, letters: letters, suffixes: suffixes, revision: revision)
    }

    private static func cmpBytes(_ a: [UInt8], _ b: [UInt8]) -> Int {
        let n = min(a.count, b.count)
        for k in 0..<n where a[k] != b[k] { return a[k] < b[k] ? -1 : 1 }
        return a.count == b.count ? 0 : (a.count < b.count ? -1 : 1)
    }

    private static func cmpNumPart(_ a: [UInt8], _ b: [UInt8], first: Bool) -> Int {
        // After the first number, a part with a leading zero is compared as text (`1.01` is before `1.1`); otherwise as a number.
        if !first, a.first == 48 || b.first == 48 { return cmpBytes(a, b) }
        let ta = Array(a.drop { $0 == 48 }), tb = Array(b.drop { $0 == 48 })
        if ta.count != tb.count { return ta.count < tb.count ? -1 : 1 }
        return cmpBytes(ta, tb)
    }

    /// -1, 0, 1
    static func compare(_ x: ApkVersion, _ y: ApkVersion) -> Int {
        for i in 0..<max(x.nums.count, y.nums.count) {
            switch (i < x.nums.count ? x.nums[i] : nil, i < y.nums.count ? y.nums[i] : nil) {
            case let (a?, b?):
                let c = cmpNumPart(a, b, first: i == 0)
                if c != 0 { return c }
            case (_?, nil): return 1
            case (nil, _?): return -1
            case (nil, nil): break
            }
        }
        for i in 0..<max(x.letters.count, y.letters.count) {
            let a = i < x.letters.count ? x.letters[i] : 0, b = i < y.letters.count ? y.letters[i] : 0
            if a != b { return a < b ? -1 : 1 }
        }
        for i in 0..<max(x.suffixes.count, y.suffixes.count) {
            let a = i < x.suffixes.count ? x.suffixes[i] : (0, 0), b = i < y.suffixes.count ? y.suffixes[i] : (0, 0)
            if a.0 != b.0 { return a.0 < b.0 ? -1 : 1 }
            if a.1 != b.1 { return a.1 < b.1 ? -1 : 1 }
        }
        switch (x.revision, y.revision) {
        case (nil, nil): return 0
        case (nil, _?): return -1
        case (_?, nil): return 1
        case let (a?, b?): return a == b ? 0 : (a < b ? -1 : 1)
        }
    }

    /// `a` compared with `b`; `nil` when either is not a version.
    static func compare(_ a: String, _ b: String) -> Int? {
        guard let x = parse(a), let y = parse(b) else { return nil }
        return compare(x, y)
    }

    /// For the map's version ordering, which must give an answer for any text: a string that is not a version sorts by its text, after every
    /// version (so a range that cannot be read never makes a package look fixed or vulnerable by accident: the caller checks `parse` first
    /// for the installed version).
    static func compareLossy(_ a: String, _ b: String) -> Int {
        switch (parse(a), parse(b)) {
        case let (x?, y?): return compare(x, y)
        case (_?, nil): return -1
        case (nil, _?): return 1
        case (nil, nil): return cmpBytes(Array(a.utf8), Array(b.utf8))
        }
    }
}
