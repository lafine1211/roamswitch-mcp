// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.12 (build 248).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation
import Darwin

// Who a program is, by what the person's own account cannot forge: what the kernel says about its signature, and a place that
// only root writes. A program's file name, and a folder the person can write to, are chosen by whoever put the file there
// (fix/mac-name-trust-2, 2026-12-04).

/// The program's own name as its signature gives it, independent of the file name: Apple's `com.apple.<name>`, the ad hoc form a
/// linker or `codesign -s -` writes (`<name>` or `<name>-<40 hex digits>`), or the last part of a reverse-DNS identifier
/// (`org.nodejs.node`). A copy of Homebrew's `bash` renamed `upd` keeps `bash-<hash>`.
enum SignedProgramName {
    static func of(signingID sid: String) -> String {
        // The linker's default output name (Go writes it for every program): a name, not a reverse-DNS identifier.
        if sid == "a.out" { return sid }
        if sid.hasPrefix("com.apple.") { return String(sid.dropFirst("com.apple.".count)) }
        if let dash = sid.lastIndex(of: "-") {
            let tail = sid[sid.index(after: dash)...]
            if tail.count == 40, tail.allSatisfy({ $0.isHexDigit }) { return String(sid[..<dash]) }
        }
        if sid.contains("."), let last = sid.split(separator: ".").last { return String(last) }
        return sid
    }
}

/// What the kernel says about a running program's signature (`csops`): its code-signing flags, signing identifier and Team ID.
/// Readable for every process, root's included, without privileges, and cheap (no file is hashed). nil when the process is gone.
struct LiveCodeIdentity: Equatable {
    var flags: UInt32
    var signingID: String?
    var teamID: String?

    static let csValid: UInt32 = 0x0000_0001
    static let csAdhoc: UInt32 = 0x0000_0002
    static let csPlatformBinary: UInt32 = 0x0400_0000

    /// An Apple platform binary. A copy of one moved out of its place does not run on macOS 26 (launch constraints).
    var isPlatformBinary: Bool { flags & Self.csPlatformBinary != 0 }
    /// A Developer ID program whose signature is valid now (not ad hoc, not platform).
    var isTeamSigned: Bool {
        !isPlatformBinary && (teamID?.isEmpty == false) && flags & Self.csAdhoc == 0 && flags & Self.csValid != 0
    }
    var signedName: String? { signingID.flatMap { $0.isEmpty ? nil : SignedProgramName.of(signingID: $0) } }

    private static let opsStatus: UInt32 = 0
    private static let opsIdentity: UInt32 = 11
    private static let opsTeamID: UInt32 = 14

    static func read(pid: Int32) -> LiveCodeIdentity? {
        guard pid > 0 else { return nil }
        var flags: UInt32 = 0
        guard rs_csops(pid, opsStatus, &flags, MemoryLayout<UInt32>.size) == 0 else { return nil }
        return LiveCodeIdentity(flags: flags, signingID: blob(pid: pid, op: opsIdentity), teamID: blob(pid: pid, op: opsTeamID))
    }

    /// `CS_OPS_IDENTITY` and `CS_OPS_TEAMID` answer an 8-byte header (magic, length, both big-endian) and the string.
    private static func blob(pid: Int32, op: UInt32) -> String? {
        var buf = [UInt8](repeating: 0, count: 512)
        let r = buf.withUnsafeMutableBytes { rs_csops(pid, op, $0.baseAddress, 512) }
        guard r == 0 else { return nil }
        let len = Int(buf[4]) << 24 | Int(buf[5]) << 16 | Int(buf[6]) << 8 | Int(buf[7])
        guard len > 8 else { return nil }
        let s = String(decoding: buf[8..<min(len, buf.count)].prefix(while: { $0 != 0 }), as: UTF8.self)
        return s.isEmpty ? nil : s
    }
}

@_silgen_name("csops")
private func rs_csops(_ pid: pid_t, _ ops: UInt32, _ useraddr: UnsafeMutableRawPointer?, _ usersize: Int) -> Int32

/// A program file that was put in its place by something other than the person's account: a file root owns in folders only root
/// can change, or a Homebrew formula's own file (`homebrewKegFile`). Homebrew's folders belong to the person on Apple silicon, so
/// the second is the weaker of the two; it is what tells `brew install`'s files from a file dropped in a Homebrew folder later.
public enum InstalledProgram {
    /// The real path is a regular file root owns that no one else can write, and every folder above it is root's and not writable
    /// by others (so the file cannot be replaced by one of the person's own).
    static func isRootOwned(_ realPath: String) -> Bool { isRootOwned(realPath, groupWritableFolder: nil) }

    /// `groupWritableFolder` is a folder that root owns and the administrators' group may write (`/Applications`), where the walk
    /// up ends: what lies below it is root's all the way (a person's account cannot make a file root owns), and the folder is not
    /// writable by everyone.
    static func isRootOwned(_ realPath: String, groupWritableFolder: String?) -> Bool {
        guard realPath.hasPrefix("/"), !realPath.split(separator: "/").contains("..") else { return false }
        var st = stat()
        guard lstat(realPath, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_uid == 0, st.st_mode & 0o022 == 0 else { return false }
        var dir = (realPath as NSString).deletingLastPathComponent
        while true {
            var ds = stat()
            guard lstat(dir, &ds) == 0, (ds.st_mode & S_IFMT) == S_IFDIR, ds.st_uid == 0 else { return false }
            if dir == groupWritableFolder { return ds.st_mode & 0o002 == 0 }
            guard ds.st_mode & 0o022 == 0 else { return false }
            if dir == "/" { return true }
            dir = (dir as NSString).deletingLastPathComponent
        }
    }

    /// A program file under `/Applications` that root owns, in an application root owns (Xcode's tools, Apple's own apps): judged
    /// where the path ends up. `/Applications` itself is the administrators' (group writable), so `isRootOwned` never passes it.
    public static func rootOwnedBelowApplications(_ path: String) -> Bool {
        guard let real = realPath(path), real.hasPrefix("/Applications/") else { return false }
        return isRootOwned(real, groupWritableFolder: "/Applications")
    }

    static let cellarPrefixes = ["/opt/homebrew/Cellar/", "/usr/local/Cellar/"]
    /// A file of the formula is created before Homebrew writes the formula's record; this much later still counts (a slow disk).
    static let receiptSlackSecs: TimeInterval = 600

    /// The keg (`<prefix>/Cellar/<formula>/<version>`) a real path is in, nil when it is not in one.
    static func keg(of realPath: String) -> String? {
        guard let prefix = cellarPrefixes.first(where: { realPath.hasPrefix($0) }), !realPath.split(separator: "/").contains("..") else { return nil }
        let rest = realPath.dropFirst(prefix.count).split(separator: "/")
        guard rest.count >= 3 else { return nil }
        return prefix + rest[0] + "/" + rest[1]
    }

    /// A file that `brew install` put in a formula's keg: the keg has Homebrew's record (`INSTALL_RECEIPT.json`), and the file was
    /// created no later than the record (plus `receiptSlackSecs`). A bottle's files keep the time they were built, or get the time
    /// they were poured, and the record is written after them; a formula built from source installs its files before the record
    /// too (measured on this Mac's 178 kegs, 2026-12-04). A file put in a keg afterwards is newer than the record. `birth` gives
    /// the creation time of a path, nil when it is not there.
    static func homebrewKegFile(_ realPath: String, birth: (String) -> Date? = { InstalledProgram.birthTime($0) }) -> Bool {
        guard let keg = keg(of: realPath), let receipt = birth(keg + "/INSTALL_RECEIPT.json"), let born = birth(realPath) else { return false }
        return born.timeIntervalSince(receipt) <= receiptSlackSecs
    }

    /// Either of the two, for a path that may be a link (`/opt/homebrew/bin/gh`): judged where it ends up.
    static func vouches(_ path: String, resolve: (String) -> String? = { InstalledProgram.realPath($0) },
                        birth: (String) -> Date? = { InstalledProgram.birthTime($0) },
                        rootOwned: (String) -> Bool = { InstalledProgram.isRootOwned($0) }) -> Bool {
        guard let real = resolve(path) else { return false }
        return rootOwned(real) || homebrewKegFile(real, birth: birth)
    }

    /// `vouches` with the system's own readings, for a public default argument.
    public static func vouchesPath(_ path: String) -> Bool { vouches(path) }

    /// The same for a path already resolved.
    static func vouchesReal(_ realPath: String) -> Bool { isRootOwned(realPath) || homebrewKegFile(realPath) }

    static func realPath(_ path: String) -> String? {
        guard let r = realpath(path, nil) else { return nil }
        defer { free(r) }
        return String(cString: r)
    }

    /// The creation time (the time of the last status change on a file system that keeps no creation time), nil when absent.
    static func birthTime(_ path: String) -> Date? {
        var st = stat()
        guard stat(path, &st) == 0 else { return nil }
        let secs = st.st_birthtimespec.tv_sec > 0 ? st.st_birthtimespec.tv_sec : st.st_ctimespec.tv_sec
        return Date(timeIntervalSince1970: TimeInterval(secs))
    }
}

/// An interpreter told by its code, not by any name. A copy keeps its code when it is renamed and re-signed ad hoc with a chosen
/// identifier (`codesign -f -s - -i com.example.updater`), which leaves no name to go by (fix/mac-name-trust-2). Two marks, both in
/// the Mach-O's load commands and symbol table, which re-signing does not touch (checked on copies re-signed so, 2026-12-04):
/// - it links an interpreter's runtime library (`linksRuntime`): Homebrew's `perl` links `libperl`, `python3` the `Python`
///   framework, `ruby` `libruby`, `node` `libnode`, `lua` `liblua`;
/// - it carries a JavaScript runtime inside one file (`embedsRuntime`): the program itself defines the N-API host entry
///   `_napi_module_register` that native add-ons call (nodejs.org's `node`, `deno`; an add-on imports it, it does not define it), or
///   it has Bun's own `__BUN` segment or JavaScriptCore's `__jsc_opcodes` section (`bun`).
/// A person's own tool (`conv`) has neither. Kept per file (path, size, inode, mtime).
enum InterpreterCode {
    static let runtimePrefixes = ["libperl", "libpython", "libruby", "libnode", "liblua", "libluajit", "libphp", "libtcl", "libjulia"]
    static let napiHostSymbol = "_napi_module_register"
    static let jsRuntimeSegments: Set<String> = ["__BUN"]
    static let jsRuntimeSections: Set<String> = ["__jsc_opcodes"]

    static func isRuntime(dylibPath: String) -> Bool {
        let base = (dylibPath as NSString).lastPathComponent.lowercased()
        if runtimePrefixes.contains(where: { base.hasPrefix($0) }) { return true }
        return base == "python" && dylibPath.contains("/Python.framework/")
    }

    /// What the Mach-O (thin or universal) says of itself: the dylibs it loads, its segment and section names, and whether it
    /// defines `napiHostSymbol` as an external symbol of its own.
    struct Facts: Equatable {
        var dylibs: [String] = []
        var segments: Set<String> = []
        var sections: Set<String> = []
        var definesNapiHost = false

        var linksRuntime: Bool { dylibs.contains(where: InterpreterCode.isRuntime(dylibPath:)) }
        var embedsRuntime: Bool {
            definesNapiHost || !segments.isDisjoint(with: InterpreterCode.jsRuntimeSegments) || !sections.isDisjoint(with: InterpreterCode.jsRuntimeSections)
        }
    }

    static func facts(path: String) -> Facts {
        var out = Facts()
        guard let h = FileHandle(forReadingAtPath: path) else { return out }
        defer { try? h.close() }
        func read(_ off: UInt64, _ n: Int) -> [UInt8]? {
            guard n >= 0, n < 64 << 20 else { return nil }
            do { try h.seek(toOffset: off); let d = try h.read(upToCount: n) ?? Data(); return d.count == n ? Array(d) : nil } catch { return nil }
        }
        func be32(_ b: [UInt8], _ o: Int) -> UInt32 { UInt32(b[o]) << 24 | UInt32(b[o + 1]) << 16 | UInt32(b[o + 2]) << 8 | UInt32(b[o + 3]) }
        func le32(_ b: [UInt8], _ o: Int) -> UInt32 { UInt32(b[o]) | UInt32(b[o + 1]) << 8 | UInt32(b[o + 2]) << 16 | UInt32(b[o + 3]) << 24 }
        func name16(_ b: [UInt8], _ o: Int) -> String { String(decoding: b[o..<(o + 16)].prefix(while: { $0 != 0 }), as: UTF8.self) }
        guard let head = read(0, 8) else { return out }
        var slices: [UInt64] = []
        let magic = be32(head, 0)
        if magic == 0xCAFE_BABE || magic == 0xCAFE_BABF {
            let n = min(Int(be32(head, 4)), 8), size = magic == 0xCAFE_BABE ? 20 : 32
            guard let arch = read(8, n * size) else { return out }
            for i in 0..<n {
                let o = i * size
                slices.append(magic == 0xCAFE_BABE ? UInt64(be32(arch, o + 8)) : UInt64(be32(arch, o + 8)) << 32 | UInt64(be32(arch, o + 12)))
            }
        } else {
            slices = [0]
        }
        let needle = Array((napiHostSymbol + "\0").utf8)
        for start in slices {
            guard let mh = read(start, 32) else { continue }
            let m = le32(mh, 0)
            guard m == 0xFEED_FACF || m == 0xFEED_FACE else { continue }
            let is64 = m == 0xFEED_FACF
            let ncmds = Int(le32(mh, 16)), sizeofcmds = Int(le32(mh, 20))
            guard sizeofcmds > 0, sizeofcmds < 1 << 20, let cmds = read(start + (is64 ? 32 : 28), sizeofcmds) else { continue }
            var o = 0
            var symtab: (symoff: UInt32, nsyms: UInt32, stroff: UInt32, strsize: UInt32)?
            for _ in 0..<ncmds {
                guard o + 12 <= cmds.count else { break }
                let cmd = le32(cmds, o), size = Int(le32(cmds, o + 4))
                guard size >= 8, o + size <= cmds.count else { break }
                switch cmd {
                case 0xC, 0x8000_0018, 0x8000_001F, 0x20, 0x8000_0023:   // LC_LOAD_DYLIB and its kinds
                    let nameOff = Int(le32(cmds, o + 8))
                    if nameOff < size { out.dylibs.append(String(decoding: cmds[(o + nameOff)..<(o + size)].prefix(while: { $0 != 0 }), as: UTF8.self)) }
                case 0x19 where size >= 72:                               // LC_SEGMENT_64
                    out.segments.insert(name16(cmds, o + 8))
                    let nsects = Int(le32(cmds, o + 64))
                    for k in 0..<nsects where 72 + (k + 1) * 80 <= size { out.sections.insert(name16(cmds, o + 72 + k * 80)) }
                case 0x2 where size >= 24:                                // LC_SYMTAB
                    symtab = (le32(cmds, o + 8), le32(cmds, o + 12), le32(cmds, o + 16), le32(cmds, o + 20))
                default:
                    break
                }
                o += size
            }
            // The N-API host entry: its name in the string table first (cheap), then a defined external symbol by it.
            if !out.definesNapiHost, is64, let t = symtab, let strs = read(start + UInt64(t.stroff), Int(t.strsize)),
               let at = firstIndex(of: needle, in: strs), let syms = read(start + UInt64(t.symoff), Int(t.nsyms) * 16) {
                for i in 0..<Int(t.nsyms) {
                    let e = i * 16
                    guard Int(le32(syms, e)) == at else { continue }
                    let type = syms[e + 4]
                    if type & 0x01 != 0, type & 0x0E == 0x0E { out.definesNapiHost = true; break }   // N_EXT, N_SECT
                }
            }
        }
        return out
    }

    /// The offset of `needle` in `hay` where it starts a string (after a NUL), nil when absent.
    private static func firstIndex(of needle: [UInt8], in hay: [UInt8]) -> Int? {
        guard needle.count <= hay.count, let first = needle.first else { return nil }
        var i = 1
        while i + needle.count <= hay.count {
            if hay[i] == first, hay[i - 1] == 0, Array(hay[i..<(i + needle.count)]) == needle { return i }
            i += 1
        }
        return nil
    }

    static func linkedDylibs(path: String) -> [String] { facts(path: path).dylibs }

    private static let lock = NSLock()
    private static var cache: [String: (key: [Int64], value: Facts)] = [:]

    static func cachedFacts(path: String) -> Facts? {
        guard path.hasPrefix("/") else { return nil }
        var st = stat()
        guard stat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { return nil }
        let key: [Int64] = [Int64(st.st_size), Int64(bitPattern: UInt64(st.st_ino)), Int64(st.st_mtimespec.tv_sec), Int64(st.st_mtimespec.tv_nsec)]
        lock.lock()
        if let hit = cache[path], hit.key == key { lock.unlock(); return hit.value }
        lock.unlock()
        let value = facts(path: path)
        lock.lock(); if cache.count > 512 { cache.removeAll() }; cache[path] = (key, value); lock.unlock()
        return value
    }

    static func linksRuntime(path: String) -> Bool { cachedFacts(path: path)?.linksRuntime ?? false }
    static func embedsRuntime(path: String) -> Bool { cachedFacts(path: path)?.embedsRuntime ?? false }
    /// Either mark: the program is an interpreter by its code.
    static func isInterpreterCode(path: String) -> Bool { cachedFacts(path: path).map { $0.linksRuntime || $0.embedsRuntime } ?? false }
}
