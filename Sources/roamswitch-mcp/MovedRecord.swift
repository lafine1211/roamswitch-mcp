// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.19 (build 255).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// 前は設定に置いていて、今は専用のファイルに置く記録。設定は 1 つの値を変えるたびに全体が書き直されるので、大きくなる記録は置かない。
///
/// 前の値は、ファイルへ書いて読み直し、同じと確かめてから設定から消す。途中で止まっても、次に書くときに続きから行う。
/// 読んでから書くまでの排他は、呼び出し元が取る。
enum MovedRecord {
    /// これより大きいファイルは、自分が書いたものではない。
    static let maxFileBytes = 32 << 20

    /// 記録のファイル。試験で設定の区画を渡されたときは、その区画ごとの一時フォルダーに置く。
    static func path(_ name: String, defaults: UserDefaults?) -> String {
        guard let defaults, StorePaths.isRunningUnitTests else { return folder(StorePaths.roamSwitch) + "/" + name }
        let id = defaults.string(forKey: testFolderKey) ?? UUID().uuidString
        defaults.set(id, forKey: testFolderKey)
        return folder(StorePaths.roamSwitch.appendingPathComponent("moved-" + id, isDirectory: true)) + "/" + name
    }
    static let testFolderKey = "RoamSwitch.MovedRecord.TestFolder"

    private static func folder(_ url: URL) -> String {
        try? FileManager.default.createDirectory(atPath: url.path, withIntermediateDirectories: true)
        return url.path
    }

    static func read(_ path: String) -> StoredRecordRead<Data> {
        var st = stat()
        guard lstat(path, &st) == 0 else { return errno == ENOENT || errno == ENOTDIR ? .missing : .unreadable(errno == EACCES || errno == EPERM ? .permissionDenied : .readFailed) }
        guard st.st_mode & S_IFMT == S_IFREG else { return .unreadable(.corrupt) }
        guard st.st_size <= maxFileBytes else { return .unreadable(.tooLarge) }
        do { return .loaded(try Data(contentsOf: URL(fileURLWithPath: path))) } catch {
            return StoredRecordFile.classify(error).map { .unreadable($0) } ?? .missing
        }
    }

    private static let flushQueue = DispatchQueue(label: "com.tetsuharu.RoamSwitch.moved-record-flush", qos: .utility)

    /// 0600 で書く。書けなければ、元のファイルはそのまま。`sync`: ディスクに届くまで待つ。false なら、待たずに別のスレッドで届ける。
    @discardableResult
    static func write(_ data: Data, to path: String, sync: Bool = false) -> Bool {
        do {
            try AtomicFile.write(data, toPath: path, mode: 0o600, sync: sync)
            if !sync {
                flushQueue.async {
                    let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
                    guard fd >= 0 else { return }
                    _ = fsync(fd)
                    close(fd)
                }
            }
            return true
        } catch {
            PublicLogText.log("RoamSwitch: the record \((path as NSString).lastPathComponent) could not be saved: \(error)")
            return false
        }
    }

    /// 設定の `key` にある読めない値を、`path` の隣の写しに移す。写しを読み直して同じなら、設定から消す。
    @discardableResult
    static func moveAside(key: String, defaults: UserDefaults, path: String, now: Date = Date()) -> Bool {
        guard let raw = defaults.object(forKey: key) else { return true }
        guard let bytes = (raw as? Data) ?? (try? PropertyListSerialization.data(fromPropertyList: raw, format: .xml, options: 0)) else { return false }
        let folder = (path as NSString).deletingLastPathComponent, prefix = (path as NSString).lastPathComponent + StoredRecordFile.corruptInfix
        let copies = ((try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? []).compactMap { $0.hasPrefix(prefix) ? Int($0.dropFirst(prefix.count)) : nil }
        let copy = folder + "/" + prefix + String(max(Int(now.timeIntervalSince1970), (copies.max() ?? 0) + 1))
        guard write(bytes, to: copy, sync: true), case .loaded(let back) = read(copy), back == bytes else { return false }
        defaults.removeObject(forKey: key)
        StoredRecordFile.pruneCopies(dir: folder, prefix: prefix)
        return true
    }
}
