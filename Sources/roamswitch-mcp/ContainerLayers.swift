// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.20 (build 256).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation
import Compression

/// Reads the installed-package list out of a container image saved by `docker save` (a tar of layer tars), for the image CVE scan. A port of
/// roamswitch-linux's `container_layers.rs`, with the same limits and the same kinds of error.
///
/// Safety first, because the input is an untrusted file:
/// * nothing is written to disk. The image is read as a stream; only the few files that matter (the package database, `os-release` and the
///   whiteout marks that remove them) are kept in memory, each under a size limit;
/// * a name in a tar is only compared with fixed names, never used as a path;
/// * every length is bounded: bytes read in total, entries per tar, the size of a kept file, the length of a name, the time;
/// * a damaged or hostile tar (a size larger than the data, a truncated entry) is an error, never a crash or a hang.
///
/// A layer replaces the whole package database file when it contains it; a whiteout of the file or of its folder removes it. The last layer in
/// the image's order wins. An image with no package database (distroless, scratch) gives `.noPackageList`: "the list could not be taken",
/// never "no vulnerable package".
enum ContainerLayers {

    /// Bounds on one read of an image.
    struct Limits {
        /// Bytes read from the image in total (the uncompressed stream of the outer tar).
        var maxTotalBytes: UInt64 = 4 << 30
        /// Entries in one tar.
        var maxEntries: UInt32 = 500_000
        /// The size of a kept file (the package database).
        var maxKeptBytes: UInt64 = 64 << 20
        /// The length of an entry name.
        var maxName: Int = 4096
        var maxTime: TimeInterval = 300
    }

    enum LayerError: Error, Equatable {
        /// The stream is not a tar (a bad header or checksum), or is cut short.
        case badTar(String)
        /// A limit was reached: the image is too large, has too many entries, or took too long.
        case limitExceeded(String)
        /// The image has no package database (distroless, scratch, a hand-built image): the list could not be taken.
        case noPackageList
        case io(String)
    }

    // MARK: - byte sources

    /// A stream of bytes. `read` gives at most `max` bytes; an empty result is the end.
    class ByteSource {
        func read(_ max: Int) throws -> [UInt8] { [] }
    }

    final class DataSource: ByteSource {
        private let data: [UInt8]
        private var pos = 0
        init(_ d: [UInt8]) { data = d }
        override func read(_ max: Int) throws -> [UInt8] {
            let n = min(max, data.count - pos)
            defer { pos += n }
            return Array(data[pos..<(pos + n)])
        }
    }

    /// `docker save`'s stdout (or a file).
    final class HandleSource: ByteSource {
        private let handle: FileHandle
        init(_ h: FileHandle) { handle = h }
        override func read(_ max: Int) throws -> [UInt8] {
            // `FileHandle.read` returns an autoreleased `Data`: without a pool of its own, a read of gigabytes in one call keeps all of it.
            do { return try autoreleasepool { Array(try handle.read(upToCount: min(max, 1 << 20)) ?? Data()) } } catch { throw LayerError.io("read") }
        }
    }

    final class PrefixedSource: ByteSource {
        private var prefix: [UInt8]
        private let inner: ByteSource
        init(prefix: [UInt8], inner: ByteSource) { self.prefix = prefix; self.inner = inner }
        override func read(_ max: Int) throws -> [UInt8] {
            if !prefix.isEmpty {
                let n = min(max, prefix.count)
                let out = Array(prefix[0..<n])
                prefix.removeFirst(n)
                return out
            }
            return try inner.read(max)
        }
    }

    /// gzip (RFC 1952): the header is parsed here, the deflate stream is inflated by Compression (`COMPRESSION_ZLIB` is raw deflate). The
    /// trailer (CRC) is not checked: a damaged stream ends in an error from the inflater or in a bad tar.
    final class GzipSource: ByteSource {
        private let inner: ByteSource
        private var inBuf: [UInt8] = []
        private var inPos = 0
        private var innerEOF = false
        private var headerDone = false
        private var finished = false
        private var stream: UnsafeMutablePointer<compression_stream>
        private var out: [UInt8] = []
        private var outPos = 0

        init(_ inner: ByteSource) throws {
            self.inner = inner
            stream = UnsafeMutablePointer<compression_stream>.allocate(capacity: 1)
            stream.initialize(to: compression_stream(dst_ptr: UnsafeMutablePointer(bitPattern: 1)!, dst_size: 0,
                                                     src_ptr: UnsafePointer(bitPattern: 1)!, src_size: 0, state: nil))
            guard compression_stream_init(stream, COMPRESSION_STREAM_DECODE, COMPRESSION_ZLIB) == COMPRESSION_STATUS_OK else {
                stream.deallocate()
                throw LayerError.io("gzip")
            }
        }

        deinit {
            compression_stream_destroy(stream)
            stream.deallocate()
        }

        private func nextByte() throws -> UInt8? {
            if inPos >= inBuf.count {
                if innerEOF { return nil }
                inBuf = try inner.read(65536)
                inPos = 0
                if inBuf.isEmpty { innerEOF = true; return nil }
            }
            defer { inPos += 1 }
            return inBuf[inPos]
        }

        private func skipHeader() throws {
            var h: [UInt8] = []
            for _ in 0..<10 { guard let b = try nextByte() else { throw LayerError.io("gzip") }; h.append(b) }
            guard h[0] == 0x1f, h[1] == 0x8b, h[2] == 8 else { throw LayerError.io("gzip") }
            let flg = h[3]
            if flg & 4 != 0 {
                guard let a = try nextByte(), let b = try nextByte() else { throw LayerError.io("gzip") }
                for _ in 0..<(Int(a) | Int(b) << 8) { guard try nextByte() != nil else { throw LayerError.io("gzip") } }
            }
            for bit: UInt8 in [8, 16] where flg & bit != 0 {
                while true { guard let b = try nextByte() else { throw LayerError.io("gzip") }; if b == 0 { break } }
            }
            if flg & 2 != 0 { for _ in 0..<2 { guard try nextByte() != nil else { throw LayerError.io("gzip") } } }
        }

        override func read(_ max: Int) throws -> [UInt8] {
            if !headerDone { try skipHeader(); headerDone = true }
            while outPos >= out.count {
                if finished { return [] }
                if inPos >= inBuf.count, !innerEOF {
                    inBuf = try inner.read(65536)
                    inPos = 0
                    if inBuf.isEmpty { innerEOF = true }
                }
                var dst = [UInt8](repeating: 0, count: 65536)
                let flags: Int32 = (innerEOF && inPos >= inBuf.count) ? Int32(COMPRESSION_STREAM_FINALIZE.rawValue) : 0
                var status = COMPRESSION_STATUS_OK
                var produced = 0
                var consumed = 0
                dst.withUnsafeMutableBufferPointer { d in
                    inBuf.withUnsafeBufferPointer { s in
                        stream.pointee.dst_ptr = d.baseAddress!
                        stream.pointee.dst_size = d.count
                        if let base = s.baseAddress { stream.pointee.src_ptr = base + inPos } else { stream.pointee.src_ptr = UnsafePointer(bitPattern: 1)! }
                        stream.pointee.src_size = s.count - inPos
                        status = compression_stream_process(stream, flags)
                        produced = d.count - stream.pointee.dst_size
                        consumed = (s.count - inPos) - stream.pointee.src_size
                    }
                }
                inPos += consumed
                switch status {
                case COMPRESSION_STATUS_ERROR: throw LayerError.io("gzip")
                case COMPRESSION_STATUS_END: finished = true
                default:
                    if produced == 0 && consumed == 0 && innerEOF && inPos >= inBuf.count { throw LayerError.io("gzip") }
                }
                out = Array(dst[0..<produced])
                outPos = 0
            }
            let n = min(max, out.count - outPos)
            defer { outPos += n }
            return Array(out[outPos..<(outPos + n)])
        }
    }

    // MARK: - tar

    struct Entry {
        var name: String
        var size: UInt64
        var kind: UInt8
    }

    /// A minimal tar reader: ustar, GNU long names (`L`) and PAX paths (`x`, the `path` record). Everything else is skipped by size.
    final class Tar {
        private let src: ByteSource
        private var buf: [UInt8] = []
        private var bufPos = 0
        private var remaining: UInt64 = 0
        private var pad: UInt64 = 0
        private var entries: UInt32 = 0
        private let limits: Limits
        private let started: Date
        private var total: UInt64 = 0

        init(_ src: ByteSource, limits: Limits, started: Date) {
            self.src = src; self.limits = limits; self.started = started
        }

        private func checkBudget() throws {
            if Date().timeIntervalSince(started) > limits.maxTime { throw LayerError.limitExceeded("time") }
        }

        /// Up to `max` bytes; empty at the end.
        private func readSome(_ max: Int) throws -> [UInt8] {
            if bufPos >= buf.count {
                buf = try src.read(65536)
                bufPos = 0
                if buf.isEmpty { return [] }
            }
            let n = min(max, buf.count - bufPos)
            defer { bufPos += n }
            return Array(buf[bufPos..<(bufPos + n)])
        }

        /// nil: the stream ended cleanly before the first byte.
        private func readExactCounted(_ count: Int) throws -> [UInt8]? {
            var out: [UInt8] = []
            out.reserveCapacity(count)
            while out.count < count {
                let chunk = try readSome(count - out.count)
                if chunk.isEmpty {
                    if out.isEmpty { return nil }
                    throw LayerError.badTar("truncated")
                }
                out += chunk
            }
            total += UInt64(count)
            return out
        }

        private func skip(_ n: UInt64) throws {
            var left = n
            while left > 0 {
                let chunk = try readSome(Int(min(left, 8192)))
                if chunk.isEmpty { throw LayerError.badTar("truncated") }
                left -= UInt64(chunk.count)
                total += UInt64(chunk.count)
                if total > limits.maxTotalBytes { throw LayerError.limitExceeded("bytes") }
            }
        }

        private static func octal(_ field: ArraySlice<UInt8>) -> UInt64? {
            // GNU base-256 (high bit set) is for sizes over 8 GiB: not accepted.
            if let f = field.first, f & 0x80 != 0 { return nil }
            let s = field.prefix { $0 != 0 }.filter { $0 != 32 }
            if s.isEmpty { return 0 }
            if s.contains(where: { $0 < 48 || $0 > 55 }) || s.count > 12 { return nil }
            return UInt64(String(decoding: s, as: UTF8.self), radix: 8)
        }

        private static func cstr(_ b: ArraySlice<UInt8>) -> String {
            String(decoding: b.prefix { $0 != 0 }, as: UTF8.self)
        }

        /// Moves to the next entry, skipping what was left unread of the current one. nil at the end of the archive.
        func next() throws -> Entry? {
            try skip(remaining + pad)
            remaining = 0
            pad = 0
            var longName: String?
            while true {
                try checkBudget()
                guard let h = try readExactCounted(512) else { return nil }
                if h.allSatisfy({ $0 == 0 }) { return nil }
                entries += 1
                if entries > limits.maxEntries { throw LayerError.limitExceeded("entries") }
                if total > limits.maxTotalBytes { throw LayerError.limitExceeded("bytes") }
                // The checksum: the sum of the header bytes with the checksum field read as spaces.
                guard let want = Tar.octal(h[148..<156]) else { throw LayerError.badTar("checksum") }
                var sum: UInt64 = 0
                for (i, b) in h.enumerated() { sum += (148..<156).contains(i) ? 32 : UInt64(b) }
                if sum != want { throw LayerError.badTar("checksum") }
                guard let size = Tar.octal(h[124..<136]) else { throw LayerError.badTar("size") }
                let kind = h[156]
                var name = Tar.cstr(h[0..<100])
                let prefix = Tar.cstr(h[345..<500])
                if Array(h[257..<262]) == Array("ustar".utf8), !prefix.isEmpty { name = "\(prefix)/\(name)" }
                switch kind {
                case UInt8(ascii: "L"):
                    // GNU long name: the data is the name of the next entry.
                    if size > UInt64(limits.maxName) { throw LayerError.limitExceeded("name") }
                    let data = try readDataBounded(keep: size, size: size)
                    longName = Tar.cstr(data[...])
                    continue
                case UInt8(ascii: "x"):
                    // PAX extended header: only a `path` record is used.
                    if size > 64 * 1024 { throw LayerError.limitExceeded("pax") }
                    let data = try readDataBounded(keep: size, size: size)
                    if let p = Tar.paxPath(data) { longName = p }
                    continue
                case UInt8(ascii: "g"):
                    _ = try readDataBounded(keep: min(size, 64 * 1024), size: size)
                    continue
                default: break
                }
                if let n = longName { name = n; longName = nil }
                if name.utf8.count > limits.maxName { throw LayerError.limitExceeded("name") }
                remaining = size
                pad = (512 - size % 512) % 512
                return Entry(name: name, size: size, kind: kind)
            }
        }

        private func readDataBounded(keep: UInt64, size: UInt64) throws -> [UInt8] {
            if size > keep {
                // Too large to keep: skip it and report that nothing is kept.
                try skip(size + (512 - size % 512) % 512)
                return []
            }
            var data: [UInt8] = []
            if size > 0 {
                guard let d = try readExactCounted(Int(size)) else { throw LayerError.badTar("truncated") }
                data = d
            }
            try skip((512 - size % 512) % 512)
            return data
        }

        private static func paxPath(_ data: [UInt8]) -> String? {
            // `<length> <key>=<value>\n` records.
            let text = String(decoding: data, as: UTF8.self)
            for line in text.split(separator: "\n") {
                guard let sp = line.firstIndex(of: " ") else { continue }
                let kv = line[line.index(after: sp)...]
                if kv.hasPrefix("path=") { return String(kv.dropFirst(5)) }
            }
            return nil
        }

        /// The data of the current entry (up to its size); empty when it is all read.
        func readEntry(_ max: Int) throws -> [UInt8] {
            if remaining == 0 { return [] }
            let want = Int(min(UInt64(max), remaining))
            let chunk = try readSome(want)
            if chunk.isEmpty { throw LayerError.io("truncated") }
            remaining -= UInt64(chunk.count)
            total += UInt64(chunk.count)
            return chunk
        }
    }

    /// The data of the current entry of an outer tar, as a byte source (for a layer tar inside the image).
    private final class EntrySource: ByteSource {
        let tar: Tar
        init(_ t: Tar) { tar = t }
        override func read(_ max: Int) throws -> [UInt8] { try tar.readEntry(max) }
    }

    // MARK: - what a layer says about the package database

    /// The package databases this reader knows.
    enum Db: Equatable {
        /// Alpine: `lib/apk/db/installed`.
        case apk
        /// Debian and Ubuntu: `var/lib/dpkg/status`.
        case dpkg
        var label: String { self == .apk ? "apk" : "dpkg" }
    }

    private static let dbFiles: [(path: String, db: Db)] = [("lib/apk/db/installed", .apk), ("var/lib/dpkg/status", .dpkg)]
    private static let osRelease = ["etc/os-release", "usr/lib/os-release"]

    private static func clean(_ name: String) -> String {
        var s = Substring(name)
        while s.hasPrefix("./") { s = s.dropFirst(2) }
        while s.hasPrefix("/") { s = s.dropFirst() }
        return String(s)
    }

    private struct LayerFacts {
        /// The database files this layer contains (it replaces the file).
        var dbs: [(Db, [UInt8])] = []
        /// The databases this layer removes (a whiteout of the file, or of its folder).
        var removed: [Db] = []
        var osRelease: [UInt8]?
    }

    private static func readKept(_ t: Tar, size: UInt64, limits: Limits) throws -> [UInt8] {
        if size > limits.maxKeptBytes { throw LayerError.limitExceeded("file") }
        var buf: [UInt8] = []
        buf.reserveCapacity(Int(size))
        while buf.count < Int(size) {
            let chunk: [UInt8]
            do { chunk = try t.readEntry(Int(size) - buf.count) } catch { throw LayerError.badTar("truncated") }
            if chunk.isEmpty { throw LayerError.badTar("truncated") }
            buf += chunk
        }
        return buf
    }

    private static func splitLast(_ s: String) -> (dir: String, base: String) {
        guard let i = s.lastIndex(of: "/") else { return ("", s) }
        return (String(s[..<i]), String(s[s.index(after: i)...]))
    }

    /// Reads one layer tar. Nothing but the kept files and the marks is looked at.
    private static func scanLayer(_ src: ByteSource, limits: Limits, started: Date) throws -> LayerFacts {
        let t = Tar(src, limits: limits, started: started)
        var facts = LayerFacts()
        while let e = try t.next() {
            let name = clean(e.name)
            // A whiteout: `<dir>/.wh.<name>` removes `<dir>/<name>`; `<dir>/.wh..wh..opq` empties `<dir>`.
            let (dir, base) = splitLast(name)
            if base.hasPrefix(".wh.") {
                let gone = String(base.dropFirst(4))
                for f in dbFiles {
                    let (pdir, pbase) = splitLast(f.path)
                    let wholeFolder = gone == ".wh..opq" && dir == pdir
                    if wholeFolder || (gone == pbase && dir == pdir) { facts.removed.append(f.db) }
                }
                continue
            }
            if e.kind != UInt8(ascii: "0") && e.kind != 0 { continue } // directories, links and special files carry no data of interest
            if let f = dbFiles.first(where: { $0.path == name }) {
                let data = try readKept(t, size: e.size, limits: limits)
                facts.dbs.removeAll { $0.0 == f.db }
                facts.dbs.append((f.db, data))
            } else if osRelease.contains(name), e.size <= 64 * 1024 {
                facts.osRelease = try readKept(t, size: e.size, limits: limits)
            }
        }
        return facts
    }

    /// A layer may be gzip-compressed (OCI layout): the magic bytes say.
    private static func scanMaybeGzip(_ r: ByteSource, limits: Limits, started: Date) throws -> LayerFacts {
        var magic: [UInt8] = []
        while magic.count < 2 {
            let n = try r.read(2 - magic.count)
            if n.isEmpty { break }
            magic += n
        }
        let chained = PrefixedSource(prefix: magic, inner: r)
        if magic == [0x1f, 0x8b] {
            return try scanLayer(try GzipSource(chained), limits: limits, started: started)
        }
        return try scanLayer(chained, limits: limits, started: started)
    }

    /// The result of reading an image.
    struct ImageDb: Equatable {
        var db: Db
        /// The text of the package database as the last layer leaves it.
        var text: String
        /// `ID` and `VERSION_ID` of `os-release`, when the image has one.
        var osId: String?
        var osVersionId: String?
        var layers: Int
    }

    private static func osField(_ text: String, _ key: String) -> String? {
        for l in text.split(separator: "\n", omittingEmptySubsequences: true) where l.hasPrefix("\(key)=") {
            return l.dropFirst(key.count + 1).trimmingCharacters(in: .whitespaces).trimmingCharacters(in: CharacterSet(charactersIn: "\""))
        }
        return nil
    }

    /// Reads the package database of an image saved by `docker save`. `image` is the tar stream.
    static func readImage(_ image: ByteSource, limits: Limits = Limits()) throws -> ImageDb {
        let started = Date()
        let outer = Tar(image, limits: limits, started: started)
        var layers: [(String, LayerFacts)] = []
        var manifest: [UInt8]?
        while let e = try outer.next() {
            let name = clean(e.name)
            if e.kind != UInt8(ascii: "0") && e.kind != 0 { continue }
            if name == "manifest.json", e.size <= 1 << 20 {
                manifest = try readKept(outer, size: e.size, limits: limits)
            } else if name.hasSuffix("layer.tar") || name.hasSuffix(".tar") || name.hasSuffix(".tar.gz") || name.hasPrefix("blobs/") {
                // A blob that is not a layer (the image config, a manifest) is not a tar: it fails to read as one and is skipped.
                do {
                    layers.append((name, try scanMaybeGzip(EntrySource(outer), limits: limits, started: started)))
                } catch LayerError.badTar where name.hasPrefix("blobs/") {
                } catch LayerError.io where name.hasPrefix("blobs/") {
                }
            }
        }
        // The order of the layers: the manifest's, else the order they appear in.
        var order: [String] = []
        if let m = manifest {
            do {
                if let v = try OutsideJSON.object(with: Data(m)) as? [[String: Any]], let ls = v.first?["Layers"] as? [Any] {
                    order = ls.compactMap { ($0 as? String).map(clean) }
                }
            } catch is OutsideJSON.TooDeep {
                throw LayerError.limitExceeded("manifest")
            } catch {}
        }
        let ordered: [LayerFacts] = order.isEmpty
            ? layers.map { $0.1 }
            : order.compactMap { n in layers.first(where: { $0.0 == n })?.1 }
        var current: (Db, [UInt8])?
        var os: [UInt8]?
        for f in ordered {
            if let r = f.osRelease { os = r }
            for gone in f.removed where current?.0 == gone { current = nil }
            // A layer that carries a database replaces it (the last one wins).
            if let last = f.dbs.last { current = last }
        }
        guard let (db, data) = current else { throw LayerError.noPackageList }
        let osText = os.map { String(decoding: $0, as: UTF8.self) }
        return ImageDb(db: db, text: String(decoding: data, as: UTF8.self),
                       osId: osText.flatMap { osField($0, "ID") }, osVersionId: osText.flatMap { osField($0, "VERSION_ID") },
                       layers: ordered.count)
    }

    // MARK: - the package databases

    struct Package: Equatable {
        var name: String
        var version: String
        /// The source package (apk `o:`, dpkg `Source:`), when it differs from the name: advisories are written against it.
        var source: String?
    }

    private static func blocks(_ text: String) -> [[Substring]] {
        // Blocks are separated by an empty line.
        var out: [[Substring]] = []
        var cur: [Substring] = []
        for l in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = l.hasSuffix("\r") ? l.dropLast() : l
            if line.isEmpty {
                if !cur.isEmpty { out.append(cur); cur = [] }
            } else {
                cur.append(line)
            }
        }
        if !cur.isEmpty { out.append(cur) }
        return out
    }

    private static func trimmed(_ s: Substring) -> String { s.trimmingCharacters(in: .whitespaces) }

    /// Alpine `lib/apk/db/installed`: blocks of `X:value` lines separated by an empty line (`P` name, `V` version, `o` origin).
    static func parseApkInstalled(_ text: String) -> [Package] {
        var out: [Package] = []
        for block in blocks(text) {
            var name: String?, version: String?, origin: String?
            for l in block {
                guard let c = l.firstIndex(of: ":") else { continue }
                let key = l[..<c], v = trimmed(l[l.index(after: c)...])
                switch key {
                case "P": name = v
                case "V": version = v
                case "o": origin = v
                default: break
                }
            }
            if let name, let version {
                out.append(Package(name: name, version: version, source: (origin?.isEmpty == false && origin != name) ? origin : nil))
            }
        }
        return out
    }

    /// Debian and Ubuntu `var/lib/dpkg/status`: stanzas separated by an empty line; only the installed ones (`Status: ... installed`).
    static func parseDpkgStatus(_ text: String) -> [Package] {
        var out: [Package] = []
        for block in blocks(text) {
            var name: String?, version: String?, source: String?, installed = false
            for l in block {
                if l.hasPrefix(" ") || l.hasPrefix("\t") { continue } // a continuation of the description
                guard let r = l.range(of: ": ") else { continue }
                let key = l[..<r.lowerBound], v = l[r.upperBound...]
                switch key {
                case "Package": name = trimmed(v)
                case "Version": version = trimmed(v)
                case "Source": source = v.split(whereSeparator: { $0 == " " || $0 == "\t" }).first.map(String.init) ?? ""
                case "Status": installed = v.split(whereSeparator: { $0 == " " || $0 == "\t" }).last == "installed"
                default: break
                }
            }
            if let name, let version, installed {
                out.append(Package(name: name, version: version, source: (source?.isEmpty == false && source != name) ? source : nil))
            }
        }
        return out
    }
}
