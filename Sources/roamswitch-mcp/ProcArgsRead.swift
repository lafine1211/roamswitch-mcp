// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.17 (build 253).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation


/// The command line of a live process, read from `sysctl(KERN_PROCARGS2)`.
///
/// The kernel does not fail when the buffer is smaller than the data: it fills the buffer and returns success with the
/// shorter length (measured on macOS 26, a 40-byte buffer for an 8 KB area: result 0, length 40). A process that executes
/// another program between the size query and the read can leave a buffer that holds a command line cut short, and a reader
/// that keeps the arguments it found would show a rule `sh` for `sh -c <command>`. So: the read has room to spare, a
/// read that fills its buffer is repeated once with the largest size the system allows, and a result with fewer complete
/// arguments than the `argc` the buffer starts with is "not read" (nil), never a part. Complete means `argc` arguments each
/// ended by its NUL; the environment that follows is not needed, so a cut there does not matter.
enum ProcArgsRead {
    /// The raw buffer, read in one call with slack (and once more with `kern.argmax` when the first one came back full).
    static func buffer(pid: Int32) -> [UInt8]? {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return nil }
        let argMax = Self.argMax
        var capacity = min(argMax, size + max(16 * 1024, size / 2))
        for attempt in 0..<2 {
            var buffer = [UInt8](repeating: 0, count: capacity)
            var got = capacity
            guard sysctl(&mib, 3, &buffer, &got, nil, 0) == 0, got > MemoryLayout<Int32>.size else { return nil }
            if got < capacity || capacity >= argMax || attempt == 1 { return Array(buffer.prefix(got)) }
            capacity = argMax
        }
        return nil
    }

    static var argMax: Int {
        var mib: [Int32] = [CTL_KERN, KERN_ARGMAX]
        var value: Int32 = 0
        var size = MemoryLayout<Int32>.size
        guard sysctl(&mib, 2, &value, &size, nil, 0) == 0, value > 0 else { return 1 << 20 }
        return Int(value)
    }

    /// Path, arguments, and whether all `argc` arguments are there. nil when the bytes are not a `KERN_PROCARGS2` buffer.
    static func parse(_ bytes: [UInt8]) -> (path: String, argv: [String], complete: Bool)? {
        guard bytes.count > 8 else { return nil }
        let argc = Int(bytes[0]) | Int(bytes[1]) << 8 | Int(bytes[2]) << 16 | Int(bytes[3]) << 24
        guard argc >= 1, argc <= 4096 else { return nil }
        var i = 4
        while i < bytes.count, bytes[i] != 0 { i += 1 }
        let path = String(decoding: bytes[4..<i], as: UTF8.self)
        while i < bytes.count, bytes[i] == 0 { i += 1 }
        var argv: [String] = []
        var start = i
        while i < bytes.count, argv.count < argc {
            if bytes[i] == 0 {
                argv.append(String(decoding: bytes[start..<i], as: UTF8.self))
                start = i + 1
            }
            i += 1
        }
        return (path, argv, argv.count == argc)
    }

    /// The whole command line, or nil (never a part of it).
    static func arguments(fromBuffer bytes: [UInt8]) -> [String]? {
        guard let parsed = parse(bytes), parsed.complete else { return nil }
        return parsed.argv
    }

    static func arguments(ofPID pid: Int32) -> [String]? {
        buffer(pid: pid).flatMap { arguments(fromBuffer: $0) }
    }
}
