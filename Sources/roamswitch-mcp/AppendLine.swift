// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.22 (build 262).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// Appending a line to a file written line by line, after a power cut. A power cut can leave NUL bytes or half a line
/// at the end of such a file (its size reached the disk, its last bytes did not); a line appended right after them
/// would be joined to them, and a reader that skips what is not a whole line would lose the new line too. So the new
/// line starts on a line of its own: a newline goes first when the file does not end with one.
enum AppendLine {
    /// Whether the file open as `fd` is not empty and its last byte is not a newline. `fd` must be open for reading as
    /// well (`O_RDWR`, `FileHandle(forUpdating:)`): one byte is read at the end. When that read fails, `false` (as before).
    static func needsNewlineFirst(fd: Int32) -> Bool {
        var st = stat()
        guard fstat(fd, &st) == 0, st.st_size > 0 else { return false }
        var last: UInt8 = 0
        return pread(fd, &last, 1, st.st_size - 1) == 1 && last != 0x0A
    }

    /// `data`, with a newline first when the file open as `fd` needs one (see `needsNewlineFirst`).
    static func prefixed(_ data: Data, fd: Int32) -> Data {
        needsNewlineFirst(fd: fd) ? Data([0x0A]) + data : data
    }

    /// Where the whole lines of `data` end: `data.count`, or, when the part after the last newline is not empty and
    /// `isWhole` says it is not a whole line (NUL bytes or half a line a power cut left while that line was written), the
    /// length up to and with that newline (0 when there is none). Only that last part is ever left out: a damaged line
    /// before it stays for the reader to judge.
    static func wholeLinesLength(_ data: Data, isWhole: (Data) -> Bool) -> Int {
        let start = data.lastIndex(of: 0x0A).map { data.index(after: $0) } ?? data.startIndex
        let rest = data[start...]
        if rest.isEmpty || isWhole(Data(rest)) { return data.count }
        return start - data.startIndex
    }

    /// Cuts the rest a power cut left at the end of the file at `url` (see `wholeLinesLength`) before a line is
    /// appended, so the new line follows the last whole one. That rest was a line whose write never finished (it was
    /// never synced, and its writer was never told it was written). Returns whether anything was cut.
    @discardableResult
    static func cutTornTail(of url: URL, isWhole: (Data) -> Bool) -> Bool {
        guard let h = RegularFile.openForUpdating(atPath: url.path) else { return false }
        defer { try? h.close() }
        guard let data = try? h.readToEnd(), !data.isEmpty else { return false }
        let n = wholeLinesLength(data, isWhole: isWhole)
        guard n < data.count else { return false }
        do {
            try h.truncate(atOffset: UInt64(n))
            try h.synchronize()
        } catch { return false }
        return true
    }

    /// Appends `data` to the file open in `handle` (opened with `forUpdating`), a newline first when needed.
    static func append(_ data: Data, to handle: FileHandle) throws {
        _ = try handle.seekToEnd()
        try handle.write(contentsOf: prefixed(data, fd: handle.fileDescriptor))
    }
}
