// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.24 (build 264).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// Symlink-safe directory walking and file reading for the folder scanners that
/// the MCP server (and the app UI) point at user-registered project folders
/// (`PackageCveScanLanguages`, `PackageCveScriptScan`, `TyposquatGuard`,
/// `SecretLeakScanning.auditDirectory`).
///
/// A project folder is attacker-influenced content (a cloned repo, an installed
/// dependency): a symlink inside it such as `node_modules/x -> ~/.ssh` or
/// `notes.txt -> /etc/passwd` must not make a scan read outside the folder the
/// user registered. `FileManager.enumerator`/`contentsOfDirectory` +
/// `resourceValues(.isDirectoryKey)` / `Data(contentsOf:)` all follow links, so
/// every scanner goes through this type instead:
///   * every entry is classified with `lstat`; a symlink is followed only when
///     its `realpath` is still inside the canonical scan root (pnpm-style
///     `node_modules` links stay working), otherwise it is skipped;
///   * only regular files and directories are returned (no FIFO/socket/device);
///   * traversal continues from the *resolved* path, so later components are
///     link-free and `O_NOFOLLOW` on the final component is sufficient;
///   * file reads use `O_NOFOLLOW | O_NONBLOCK`, re-check `S_ISREG` on the open
///     descriptor (`fstat`) and read at most a bounded number of bytes.
enum SafeScanFS {
    /// Default per-file read cap (source / manifest files).
    static let maxFileBytes = 2 * 1024 * 1024
    /// Cap for lockfiles, which can legitimately be far larger than source files.
    static let maxLockfileBytes = 32 * 1024 * 1024

    /// 依存関係の走査で読む JSON。段数の上限を超えたものは「読めなかったもの」に数える。
    /// 書き方が壊れているだけのものは数えない(入れたパッケージの中には、試験用にわざと壊した package.json がある)。
    static func dependencyJSON(_ data: Data, path: String) -> [String: Any]? {
        do { return try OutsideJSON.object(with: data) as? [String: Any] } catch is OutsideJSON.TooDeep { noteUnreadable(path, .shape) } catch {}
        return nil
    }

    /// 依存の一覧の JSON(package-lock.json など)から 1 件も取り出せなかったとき、書き方が壊れているせいなら「読めなかったもの」に数えて true。
    /// 空のファイルと、依存が 1 件もない正しいファイルは数えない。
    static func noteBrokenLockfile(_ text: String, path: String) -> Bool {
        guard text.contains(where: { !$0.isWhitespace }) else { return false }
        if let object = try? OutsideJSON.object(with: Data(text.utf8)), object is [String: Any] { return false }
        noteUnreadable(path, .shape)
        return true
    }

    // MARK: 読めなかったものの数

    /// 読めなかった理由。利用者がすることが違うので分ける。
    enum UnreadableReason {
        /// 開けない・一覧を取れない・起点のフォルダーがない。許可や権限を確かめる。
        case access
        /// 開けたが、大きすぎる・入れ子が深すぎる・書き方が壊れている。許可を直しても読めない。
        case shape
    }

    /// 走査で読めなかったもの。
    struct Unread: Equatable {
        var access: Set<String> = []
        var shape: Set<String> = []
        var count: Int { access.count + shape.count }
        var isEmpty: Bool { access.isEmpty && shape.isEmpty }
        /// 1 つの場所は 1 件。先に分かった理由を残す。
        mutating func insert(_ path: String, _ reason: UnreadableReason) {
            guard !access.contains(path), !shape.contains(path) else { return }
            if reason == .shape { shape.insert(path) } else { access.insert(path) }
        }
        mutating func formUnion(_ other: Unread) {
            for p in other.access { insert(p, .access) }
            for p in other.shape { insert(p, .shape) }
        }
    }

    private final class UnreadableTally { var items = Unread() }
    private static let tallyKey = "RoamSwitch.SafeScanFS.UnreadableTally"

    /// `body` の走査(同じスレッド)で、あるのに読めなかったフォルダーとファイルの数を添えて返す。読めなかったものは結果に出ないため、
    /// 「見つからなかった」と「調べていない」を呼び出し側が区別できるようにする。`roots` は走査の起点で、開けなければ 1 件と数える。
    static func countingUnreadable<T>(roots: [String] = [], _ body: () -> T) -> (value: T, unreadable: Int) {
        let (value, unread) = detailingUnreadable(roots: roots, body)
        return (value, unread.count)
    }

    /// `countingUnreadable` と同じで、読めなかったものの場所を返す。
    static func collectingUnreadable<T>(roots: [String] = [], _ body: () -> T) -> (value: T, paths: Set<String>) {
        let (value, unread) = detailingUnreadable(roots: roots, body)
        return (value, unread.access.union(unread.shape))
    }

    /// `countingUnreadable` と同じで、読めなかったものの場所を理由ごとに返す。
    static func detailingUnreadable<T>(roots: [String] = [], _ body: () -> T) -> (value: T, unreadable: Unread) {
        let dict = Thread.current.threadDictionary
        let outer = dict[tallyKey] as? UnreadableTally
        let tally = UnreadableTally()
        for root in roots where canonicalPath(root) == nil { tally.items.insert(root, .access) }
        dict[tallyKey] = tally
        defer {
            outer?.items.formUnion(tally.items)
            if let outer { dict[tallyKey] = outer } else { dict.removeObject(forKey: tallyKey) }
        }
        let value = body()
        return (value, tally.items)
    }

    /// 数えている間だけ、読めなかったパスを覚える。
    static func noteUnreadable(_ path: String, _ reason: UnreadableReason = .access) {
        (Thread.current.threadDictionary[tallyKey] as? UnreadableTally)?.items.insert(path, reason)
    }

    /// そこに無い(消えた、リンクだった)のは、読めなかったことに数えない。
    private static func isAbsence(_ code: Int32) -> Bool { code == ENOENT || code == ENOTDIR || code == ELOOP }

    private static func names(inDirectory dir: String) -> [String]? {
        do { return try FileManager.default.contentsOfDirectory(atPath: dir) } catch {
            let e = error as NSError
            let posix = (e.userInfo[NSUnderlyingErrorKey] as? NSError).flatMap { $0.domain == NSPOSIXErrorDomain ? Int32($0.code) : nil }
            if e.code != NSFileReadNoSuchFileError, !(posix.map(isAbsence) ?? false) { noteUnreadable(dir) }
            return nil
        }
    }

    enum Kind { case directory, regularFile }

    struct Entry {
        /// Name as it appears in the parent directory (the link's own name for a followed link).
        let name: String
        /// Canonical path (symlink-free when the entry was a followed link).
        let path: String
        let kind: Kind
        /// `st_size` of the resolved item (0 for directories).
        let size: Int64
    }

    /// Fully resolved absolute path, or nil if relative/malformed/overlong/nonexistent.
    static func canonicalPath(_ path: String) -> String? {
        guard path.hasPrefix("/"), !path.contains("\0"), path.utf8.count < Int(PATH_MAX) else { return nil }
        var buffer = [CChar](repeating: 0, count: Int(PATH_MAX))
        guard realpath(path, &buffer) != nil else { return nil }
        return String(cString: buffer)
    }

    static func isWithin(_ path: String, root: String) -> Bool {
        if path == root { return true }
        return path.hasPrefix(root.hasSuffix("/") ? root : root + "/")
    }

    /// Classifies `path` without trusting links: nil unless it is a directory or
    /// regular file located inside `root` (canonical). A symlink is resolved and
    /// re-verified against `root`.
    static func classify(_ path: String, root: String) -> Entry? {
        var wasLink = false
        return classify(path, root: root, wasLink: &wasLink)
    }

    /// `classify` に加えて、そのエントリ自身がシンボリックリンクだったか(`lstat` の結果)を返す。
    static func classify(_ path: String, root: String, wasLink: inout Bool) -> Entry? {
        var st = stat()
        guard lstat(path, &st) == 0 else {
            if !isAbsence(errno) { noteUnreadable(path) }
            return nil
        }
        var resolved = path
        if (st.st_mode & mode_t(S_IFMT)) == mode_t(S_IFLNK) {
            wasLink = true
            guard let real = canonicalPath(path), isWithin(real, root: root),
                  lstat(real, &st) == 0 else { return nil }
            resolved = real
        }
        let name = (path as NSString).lastPathComponent
        switch st.st_mode & mode_t(S_IFMT) {
        case mode_t(S_IFDIR):
            return Entry(name: name, path: resolved, kind: .directory, size: 0)
        case mode_t(S_IFREG):
            return Entry(name: name, path: resolved, kind: .regularFile, size: Int64(st.st_size))
        default:
            return nil
        }
    }

    /// Safe children of `dir` (a canonical path): links leaving `root`, dangling
    /// links and special files are omitted. Sorted by name for stable output.
    static func children(ofDirectory dir: String, root: String) -> [Entry] {
        guard let names = names(inDirectory: dir) else { return [] }
        var out: [Entry] = []
        for name in names.sorted() {
            HeavyScanThrottle.yieldIfNeeded()
            guard let entry = classify((dir as NSString).appendingPathComponent(name), root: root) else { continue }
            out.append(Entry(name: name, path: entry.path, kind: entry.kind, size: entry.size))
        }
        return out
    }

    struct DetailedChildren {
        var entries: [Entry]
        /// `contentsOfDirectory` が返した名前の数(除かれたものも含む)。
        var rawCount: Int
        /// 名前の中に、シンボリックリンクが 1 つでもあったか(行き先の変化がこのディレクトリの印に出ないため、呼び出し側が覚えない判断に使う)。
        var sawSymlink: Bool
    }

    /// `children(ofDirectory:root:)` と同じ結果に、数とシンボリックリンクの有無を添える。ディレクトリを読めなければ nil。
    static func childrenDetailed(ofDirectory dir: String, root: String) -> DetailedChildren? {
        guard let names = names(inDirectory: dir) else { return nil }
        var out: [Entry] = []
        var sawLink = false
        for name in names.sorted() {
            HeavyScanThrottle.yieldIfNeeded()
            var wasLink = false
            let entry = classify((dir as NSString).appendingPathComponent(name), root: root, wasLink: &wasLink)
            if wasLink { sawLink = true }
            guard let entry else { continue }
            out.append(Entry(name: name, path: entry.path, kind: entry.kind, size: entry.size))
        }
        return DetailedChildren(entries: out, rawCount: names.count, sawSymlink: sawLink)
    }

    /// Reads a regular file without following a final-component symlink, with a
    /// hard byte cap (nil when it is not a regular file or exceeds `maxBytes`).
    /// `countOversize` なら、大きさの上限を超えたファイルも「読めなかったもの」に数える。
    static func readRegularFile(atPath path: String, maxBytes: Int = maxFileBytes, countOversize: Bool = false) -> Data? {
        // 前のファイルの解析で使った CPU 分を、ここで休む(周期・起動時の走査の中だけ)。
        HeavyScanThrottle.yieldIfNeeded()
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else {
            if !isAbsence(errno) { noteUnreadable(path) }
            return nil
        }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        defer { try? handle.close() }
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG) else { return nil }
        guard st.st_size <= off_t(maxBytes) else {
            if countOversize { noteUnreadable(path, .shape) }
            return nil
        }
        // Bounded read: a file that grows after the fstat still cannot inflate memory.
        let data: Data
        do { data = try handle.read(upToCount: maxBytes + 1) ?? Data() } catch {
            noteUnreadable(path)
            return nil
        }
        return data.count <= maxBytes ? data : nil
    }

    /// `classify` + `readRegularFile`: the file must lie inside `root` (after
    /// link resolution) and be a regular file. Returns the resolved path too.
    static func readFile(_ path: String, root: String, maxBytes: Int = maxFileBytes, countOversize: Bool = false) -> (path: String, data: Data)? {
        guard let entry = classify(path, root: root), entry.kind == .regularFile,
              let data = readRegularFile(atPath: entry.path, maxBytes: maxBytes, countOversize: countOversize) else { return nil }
        return (entry.path, data)
    }
}
