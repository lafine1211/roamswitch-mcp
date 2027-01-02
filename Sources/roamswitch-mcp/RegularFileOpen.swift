// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.23 (build 263).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// 通常のファイルだけを開く。読む所では、中身が常に空の装置(`/dev/null`)も空のファイルとして開く。
/// シンボリックリンクは、指定がなければたどって、行き先の種類を見る。
enum RegularFile {
    private static func status(of path: String, followSymlinks: Bool) -> stat? {
        var st = stat()
        guard (followSymlinks ? stat(path, &st) : lstat(path, &st)) == 0 else { return nil }
        return st
    }

    private static func type(of path: String, followSymlinks: Bool) -> mode_t? {
        status(of: path, followSymlinks: followSymlinks).map { $0.st_mode & S_IFMT }
    }

    private static func isEmptyDevice(_ st: stat) -> Bool {
        guard (st.st_mode & S_IFMT) == S_IFCHR, let null = status(of: "/dev/null", followSymlinks: true) else { return false }
        return st.st_rdev == null.st_rdev
    }

    /// あって、通常のファイルでもフォルダーでもないもの。改ざんの見張りで使う。
    static func isNotRegularFile(atPath path: String) -> Bool {
        guard let t = type(of: path, followSymlinks: true) else { return false }
        return t != S_IFREG && t != S_IFDIR
    }

    /// 読まないもの。`isNotRegularFile` から、空のファイルとして読めるものを除く。
    static func isSpecial(atPath path: String) -> Bool {
        guard isNotRegularFile(atPath: path), let st = status(of: path, followSymlinks: true) else { return false }
        return !isEmptyDevice(st)
    }

    /// 記述子。開けなければ -1 で、理由は `errno`(通常のファイルでなければ `EFTYPE`)。`forUpdating` は読み書き用。
    static func openDescriptor(atPath path: String, followSymlinks: Bool = true, forUpdating: Bool = false) -> Int32 {
        func allowed(_ st: stat) -> Bool { (st.st_mode & S_IFMT) == S_IFREG || (!forUpdating && isEmptyDevice(st)) }
        if let st = status(of: path, followSymlinks: followSymlinks), (st.st_mode & S_IFMT) != S_IFLNK, !allowed(st) {
            errno = EFTYPE
            return -1
        }
        // 開いた後にも種類を確かめる。
        let fd = open(path, (forUpdating ? O_RDWR : O_RDONLY) | O_NONBLOCK | O_NOCTTY | O_CLOEXEC | (followSymlinks ? 0 : O_NOFOLLOW))
        guard fd >= 0 else { return -1 }
        var st = stat()
        guard fstat(fd, &st) == 0, allowed(st) else {
            close(fd)
            errno = EFTYPE
            return -1
        }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK)
        return fd
    }

    static func openForReading(atPath path: String, followSymlinks: Bool = true) -> FileHandle? {
        let fd = openDescriptor(atPath: path, followSymlinks: followSymlinks)
        return fd >= 0 ? FileHandle(fileDescriptor: fd, closeOnDealloc: true) : nil
    }

    static func openForUpdating(atPath path: String) -> FileHandle? {
        let fd = openDescriptor(atPath: path, forUpdating: true)
        return fd >= 0 ? FileHandle(fileDescriptor: fd, closeOnDealloc: true) : nil
    }

    /// 変化を見張るための記述子(`O_EVTONLY`)。通常のファイルでなければ -1。
    static func openForWatching(atPath path: String) -> Int32 {
        guard !isNotRegularFile(atPath: path) else { return -1 }
        let fd = open(path, O_EVTONLY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return -1 }
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { close(fd); return -1 }
        return fd
    }

    /// 署名を調べる API や外部の命令に渡してよいか。アプリのようなフォルダーは、中で読まれるファイルも見る。
    /// 無いパスは true(渡した先が失敗を返す)。リンクは、置かれた場所と行き先の両方を見る。
    static func isSafeForSignatureCheck(atPath path: String) -> Bool {
        guard isSafeAsNamed(path) else { return false }
        guard let resolved = realpath(path, nil) else { return true }
        defer { free(resolved) }
        let target = String(cString: resolved)
        return target == path || isSafeAsNamed(target)
    }

    private static func isSafeAsNamed(_ path: String) -> Bool {
        guard let t = type(of: path, followSymlinks: true) else { return true }
        let parent = (path as NSString).deletingLastPathComponent
        var signatureFolders: [String]
        if t == S_IFREG {
            signatureFolders = [parent, (parent as NSString).deletingLastPathComponent].map { $0 + "/_CodeSignature" }
        } else if t == S_IFDIR {
            let name = (path as NSString).lastPathComponent
            var programs = [path + "/" + name, path + "/" + (name as NSString).deletingPathExtension]
            if let program = Bundle(path: path)?.executableURL?.path { programs.append(program) }
            if programs.contains(where: { isSpecial(atPath: $0) }) { return false }
            signatureFolders = ["/Contents/_CodeSignature", "/_CodeSignature", "/Versions/Current/_CodeSignature"].map { path + $0 }
        } else {
            return false
        }
        for folder in signatureFolders {
            if isSpecial(atPath: folder) { return false }
            let names = (try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? []
            if names.contains(where: { isSpecial(atPath: folder + "/" + $0) }) { return false }
        }
        return true
    }

    /// 動いているプロセスの署名を調べる前に、実行ファイルの側を確かめる。
    static func isRunningImageSafe(pid: Int32) -> Bool {
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        guard proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 else { return true }
        return isSafeForSignatureCheck(atPath: String(cString: buffer))
    }
}
