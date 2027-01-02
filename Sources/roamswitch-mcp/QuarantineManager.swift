// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.24 (build 264).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// A file ClamAV flagged and moved out of harm's way, kept until the user
/// decides what to do with it. Nothing is ever permanently deleted without
/// the user explicitly choosing "完全に削除" — a false positive should
/// never mean silent, unrecoverable data loss.
public struct QuarantinedFile: Identifiable, Equatable {
    public let id: String  // quarantined file path — unique per file
    public let originalPath: String
    public let quarantinedPath: String
    public let threatName: String
    public let quarantinedAt: Date
    public let fileSize: Int64
    /// Which protection moved it here (nil: a record written before the source was kept).
    public var source: QuarantineSource? = nil
    /// `originalPath` を何から知ったか。
    public var origin: QuarantineOrigin = .recorded

    /// 一覧に出す名前。元の場所が分からないファイルは、隔離フォルダーの中の名前。
    public var displayName: String {
        ((origin == .unknown ? quarantinedPath : originalPath) as NSString).lastPathComponent
    }
}

/// 隔離したファイルの元の場所を、何から知ったか。
public enum QuarantineOrigin: String, Equatable {
    /// 隔離の記録(`.metadata.json`)にある。
    case recorded
    /// 隔離の記録にはなく、動作の記録(`ActionJournal`)から見つけた。
    case journal
    /// どちらからも決められない。`originalPath` は空。
    case unknown
}

/// The protection that moved a file into the vault. Kept in the record so the vault window can say which one found it
/// and what "除外して復元" exempts the path from.
public enum QuarantineSource: String, Codable, Equatable {
    /// The pre-exec block, after the person pressed "隔離する" or "まとめて隔離する".
    case execBlock
    /// The web and mail download guard.
    case download
    /// A ClamAV scan (quick, folder, scheduled).
    case clamScan
    /// The scan of the development web folders (web rules).
    case webRuleScan
}

/// Why the vault's record (`.metadata.json`) could not be read. The list is then empty because nothing was read,
/// not because nothing is quarantined, so no reader may call it "0 files".
/// The files still in the folder are listed from the action journal (`QuarantineManager.unrecordedFiles`).
public enum QuarantineUnreadableReason: String, Equatable {
    /// The file is there but is not a list of records (damaged, cut short, edited by hand).
    case corrupt
    /// This process may not read the file or its folder.
    case permissionDenied = "permission_denied"
    /// Reading failed for another reason (an I/O error, a folder where the file should be).
    case readFailed = "read_failed"

    /// The sentence the window, the menu's tooltip and the MCP answer show, in the app's language.
    var text: String {
        switch self {
        case .corrupt:
            return loc("隔離の記録ファイル(.metadata.json)が壊れています。次に隔離するとき、壊れた記録は消さずに別の名前で残します。") + " " + loc("隔離フォルダーに残っているファイルは、一覧から戻したり削除したりできます。") + " " + loc("前の記録が必要なときは、サポートにお問い合わせください。")
        case .permissionDenied:
            return loc("隔離の記録ファイル(.metadata.json)を読む権限がありません。") + " " + loc("前の記録が必要なときは、サポートにお問い合わせください。")
        case .readFailed:
            return loc("隔離の記録ファイル(.metadata.json)を読み込めませんでした。") + " " + loc("もう一度試してください。続くときは、RoamSwitchを終了して開き直してください。")
        }
    }
}

/// The vault as read now: the files, and why the record of them could not be read, if so (`files` then holds only what is
/// in the folder now, tied to the action journal or with an unknown original place).
public struct QuarantineListing: Equatable {
    public let files: [QuarantinedFile]
    public let unreadable: QuarantineUnreadableReason?
}

final class QuarantineManager {
    static let shared = QuarantineManager()

    /// Where ClamAV moves infected files to instead of leaving them in
    /// place. Kept under Application Support (not /tmp) so it survives
    /// reboots and isn't swept by any cleanup tooling.
    var quarantineDirectory: String { quarantineDirectoryURL.path }

    /// Tests point this at a throwaway folder; the app uses the default under Application Support.
    private let directoryOverride: URL?
    /// Where each move is recorded (`begin`, then `done` or `failed` from the files as they are after the move). The
    /// app's journal by default; none for a test folder unless the test gives one.
    private let journal: ActionJournal?
    /// どの経路の隔離でも、記録したあとに呼ぶ(元の場所のパス)。隔離したファイルの確認の通知を下げるために使う。
    var onQuarantined: ((Set<String>) -> Void)?

    init(directory: URL? = nil, journal: ActionJournal? = nil) {
        directoryOverride = directory
        self.journal = journal ?? (directory == nil ? AppActionJournal.shared : nil)
    }

    private var quarantineDirectoryURL: URL {
        directoryOverride ?? StorePaths.roamSwitch.appendingPathComponent("Quarantine", isDirectory: true)
    }

    /// Reading the vault (MCP `get_quarantine_status`, the menu count) must not create it, so the folder is
    /// made only where a file or the metadata is written.
    @discardableResult
    private func ensureQuarantineDirectory() -> String {
        try? FileManager.default.createDirectory(at: quarantineDirectoryURL, withIntermediateDirectories: true)
        return quarantineDirectory
    }

    /// Sidecar metadata file recording where each quarantined file came
    /// from and why — ClamAV's --move only preserves the file itself, not
    /// its original location or the detected signature name.
    private var metadataPath: String {
        quarantineDirectory + "/.metadata.json"
    }

    private struct MetadataEntry: Codable {
        let id: String?
        let originalPath: String
        let quarantinedFileName: String
        let threatName: String
        let quarantinedAt: Date
        /// 隔離前のパーミッション(下位9bit)。復元時に戻す。古い記録には無い(nil → 0600)。
        var originalPermissions: Int? = nil
        /// Which protection moved it (`QuarantineSource`). Older records have none.
        var source: String? = nil
    }

    /// clamscan の検出行 `<path>: <Signature> FOUND` を分解する。パス自体に ": " が含まれ得るので、
    /// 先頭の ": " ではなく末尾の " FOUND" を外してから「最後の ": "」で分ける(シグネチャ名は空白・コロンを含まない)。
    static func parseFoundLine(_ line: String) -> (path: String, threat: String)? {
        guard let found = ClamFoundLine.split(line), !found.path.isEmpty else { return nil }
        return (found.path, found.signature)
    }

    /// Call right after a clamscan run with --move completes, passing the
    /// "path: Threat.Name FOUND" lines it printed — before the move, those
    /// paths were still the files' original locations. Also called directly
    /// by `WebMailDownloadGuard` for a `StaticSignatureScanner` hit, where
    /// the move below is the only thing that actually relocates the file.
    ///
    /// Returns the `originalPath`s that were genuinely confirmed quarantined
    /// (the file now exists at `destPath` and no longer at `originalPath`)
    /// — a path from `lines` that's missing from the returned set means its
    /// move failed and the malicious file is still sitting untouched at its
    /// original location. Callers that tell the user "quarantined" must
    /// check this per file rather than assuming the whole batch succeeded.
    /// `try?` silently swallowing `moveItem`'s error (permission denied,
    /// locked file, read-only volume, ...) used to mean a failed quarantine
    /// attempt still got recorded and reported as a success. A file whose
    /// `originalPath` no longer exists when this runs (e.g. clamscan's own
    /// `--move` already relocated it) is treated as already-quarantined,
    /// not a failure — there's nothing left to move.
    @discardableResult
    func recordQuarantinedFiles(fromFoundLines lines: [String], source: QuarantineSource? = nil,
                                origin: JournalOrigin = .auto) -> Set<String> {
        // 使われている隔離名を避けるために読む。書くときは、排他を取ってから読み直す(末尾)。ファイルを移す間は排他を持たない。
        let known = loadMetadata()
        var added: [MetadataEntry] = []
        let fileManager = FileManager.default
        let qDir = ensureQuarantineDirectory()
        var quarantinedPaths: Set<String> = []
        // ログは、すべてのファイルを移して記録したあとに書く。
        var logLines: [String] = []
        defer { logLines.forEach(PublicLogText.log) }

        for line in lines {
            guard let parsed = Self.parseFoundLine(line) else { continue }
            let originalPath = parsed.path
            let threatName = parsed.threat
            let originalFileName = (originalPath as NSString).lastPathComponent

            // 既に別の記録が使っている隔離名(=別ファイル)。同名の別ファイルを「隔離済み」と誤認しないために使う。
            let journalID = journal?.begin(.quarantine, target: originalPath, origin: origin, trigger: threatName)
            // Read back after the move: in the folder, and gone from where it was.
            func finishJournal(_ destination: String?) {
                guard let journalID, let journal else { return }
                if let destination, fileManager.fileExists(atPath: destination), !fileManager.fileExists(atPath: originalPath) {
                    journal.finish(journalID, .done, detail: Self.journalKeptPrefix + (destination as NSString).lastPathComponent)
                } else {
                    journal.finish(journalID, .failed, detail: "the file is not in the quarantine folder")
                }
            }
            let entries = known + added
            let takenNames = Set(entries.map { $0.quarantinedFileName })
            var actualQuarantinedName = originalFileName
            var destPath = qDir + "/" + actualQuarantinedName

            if fileManager.fileExists(atPath: originalPath) {
                // 元の場所にまだある(clamscan --move が失敗した、または直接呼ばれた)。空いている名前へ移す。
                // 同時に動く別の隔離が同じ名前を先に使ったときは、次の名前でやり直す。その名前にあるのは別のファイルなので、
                // 「隔離済み」とはしない。
                var counter = 0
                var moved = false
                for _ in 0..<20 where !moved {
                    while fileManager.fileExists(atPath: destPath) || takenNames.contains(actualQuarantinedName) {
                        counter += 1
                        let ext = (originalFileName as NSString).pathExtension
                        let base = (originalFileName as NSString).deletingPathExtension
                        let suffix = "_\(Int(Date().timeIntervalSince1970))" + (counter > 1 ? "_\(counter)" : "")
                        actualQuarantinedName = ext.isEmpty ? "\(base)\(suffix)" : "\(base)\(suffix).\(ext)"
                        destPath = qDir + "/" + actualQuarantinedName
                    }
                    do {
                        moved = try Self.moveWithoutReplacing(originalPath, to: destPath)
                    } catch {
                        logLines.append("RoamSwitch QuarantineManager: failed to move \(originalPath) to quarantine: \(error.localizedDescription)")
                        break
                    }
                }
                guard moved else { finishJournal(nil); continue }
            } else if takenNames.contains(actualQuarantinedName),
                      !entries.contains(where: { $0.quarantinedFileName == actualQuarantinedName && $0.originalPath == originalPath }) {
                // 元ファイルは既に無いが、隔離フォルダの同名ファイルは別の元パスの記録のもの。
                // どちらのファイルか判別できないので「隔離済み」とは記録しない。
                logLines.append("RoamSwitch QuarantineManager: \(originalPath) is gone, but the same-named quarantine file belongs to a different record; not claiming it")
                finishJournal(nil)
                continue
            }

            finishJournal(destPath)
            guard fileManager.fileExists(atPath: destPath) else {
                // The move either failed above, or never ran because
                // `originalPath` was already gone for some other reason —
                // either way, nothing is quarantined at `destPath`, so this
                // path isn't added to `quarantinedPaths`.
                continue
            }
            quarantinedPaths.insert(originalPath)

            // 復元時に戻せるよう、無効化の前に元のパーミッションを控える。
            let originalPermissions = (try? fileManager.attributesOfItem(atPath: destPath)[.posixPermissions] as? NSNumber)?
                .map { $0.intValue & 0o777 }

            // Neutralize threat by removing all execute & read permissions (chmod 000)
            try? fileManager.setAttributes([.posixPermissions: 0o000], ofItemAtPath: destPath)

            // Prevent duplicate records for the same file within a 60-second window
            if entries.contains(where: { $0.originalPath == originalPath && abs($0.quarantinedAt.timeIntervalSinceNow) < 60 }) {
                continue
            }

            added.append(MetadataEntry(
                id: UUID().uuidString,
                originalPath: originalPath,
                quarantinedFileName: actualQuarantinedName,
                threatName: threatName,
                quarantinedAt: Date(),
                originalPermissions: originalPermissions,
                source: source?.rawValue
            ))
        }
        if !added.isEmpty {
            updateMetadata { entries in
                // 移している間に、別の隔離が同じファイルを記録していることがある。
                entries += added.filter { new in !entries.contains { $0.quarantinedFileName == new.quarantinedFileName } }
            }
        }
        if !quarantinedPaths.isEmpty { onQuarantined?(quarantinedPaths) }
        return quarantinedPaths
    }

    func listQuarantinedFiles() -> [QuarantinedFile] {
        listing().files
    }

    /// The quarantined files, or why the record of them could not be read. A record that is not there yet
    /// (nothing was ever quarantined) is an empty, readable vault.
    func listing() -> QuarantineListing {
        let entries: [MetadataEntry]
        switch readMetadata() {
        case .missing: entries = []
        case .entries(let list): entries = list
        case .unreadable(let reason):
            return QuarantineListing(files: unrecordedFiles(recordedNames: []).sorted { $0.quarantinedAt > $1.quarantinedAt }, unreadable: reason)
        }
        let fileManager = FileManager.default
        let recorded: [QuarantinedFile] = entries.compactMap { entry in
            let quarantinedPath = quarantineDirectory + "/" + entry.quarantinedFileName
            guard fileManager.fileExists(atPath: quarantinedPath) else { return nil }
            let size = (try? fileManager.attributesOfItem(atPath: quarantinedPath)[.size] as? Int64) ?? 0
            return QuarantinedFile(
                id: quarantinedPath,
                originalPath: entry.originalPath,
                quarantinedPath: quarantinedPath,
                threatName: entry.threatName,
                quarantinedAt: entry.quarantinedAt,
                fileSize: size ?? 0,
                source: entry.source.flatMap(QuarantineSource.init(rawValue:))
            )
        }
        let files = (recorded + unrecordedFiles(recordedNames: Set(entries.map(\.quarantinedFileName))))
            .sorted { $0.quarantinedAt > $1.quarantinedAt }
        return QuarantineListing(files: files, unreadable: nil)
    }

    // MARK: - 隔離の記録にないファイル

    /// 動作の記録に、隔離フォルダーの中での名前を残すときの書き出し。
    static let journalKeptPrefix = "kept as "
    /// 隔離の途中のファイル(`moveWithoutReplacing`)は、この時間が過ぎても残っていれば、途中で終わったものとして一覧に出す。
    private static let incomingLeftoverSecs: TimeInterval = 600

    /// 隔離フォルダーに今あるのに、隔離の記録にないファイル。記録が壊れたり、別の隔離と重なって失われたりしたファイルが、
    /// 一覧から消えて戻せなくなることを避ける。元の場所は、動作の記録と結び付けられたときだけ示す。
    private func unrecordedFiles(recordedNames: Set<String>) -> [QuarantinedFile] {
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: quarantineDirectory) else { return [] }
        let now = Date()
        var found: [(name: String, size: Int64, changed: Date)] = []
        for name in names where !recordedNames.contains(name) {
            let incoming = name.hasPrefix(".incoming-")
            guard incoming || !name.hasPrefix(".") else { continue }
            var st = stat()
            guard lstat(quarantineDirectory + "/" + name, &st) == 0, (st.st_mode & S_IFMT) != S_IFLNK else { continue }
            let changed = Date(timeIntervalSince1970: TimeInterval(st.st_ctimespec.tv_sec))
            if incoming, now.timeIntervalSince(changed) < Self.incomingLeftoverSecs { continue }
            found.append((name, Int64(st.st_size), changed))
        }
        guard !found.isEmpty else { return [] }
        let records = (journal?.latest() ?? []).filter { $0.action == .quarantine && ($0.phase == .done || $0.phase == .begin) }
        return found.map { item in
            let path = quarantineDirectory + "/" + item.name
            let match = Self.journalMatch(name: item.name, records: records, vault: quarantineDirectory)
            return QuarantinedFile(id: path, originalPath: match?.target ?? "", quarantinedPath: path, threatName: match?.trigger ?? "",
                                   quarantinedAt: match?.at ?? item.changed, fileSize: item.size, origin: match == nil ? .unknown : .journal)
        }
    }

    /// 隔離フォルダーのファイル `name` の動作の記録。1 つの元の場所に決められないときは nil(推測で戻す先を示さない)。
    static func journalMatch(name: String, records: [JournalRecord], vault: String) -> JournalRecord? {
        func single(_ list: [JournalRecord]) -> JournalRecord? {
            let usable = list.filter { isPlausibleOriginalPath($0.target, vault: vault) }
            return Set(usable.map(\.target)).count == 1 ? usable.max { $0.at < $1.at } : nil
        }
        // この版からの記録には、隔離フォルダーの中での名前がある。
        let named = records.filter { $0.detail == journalKeptPrefix + name }
        if !named.isEmpty { return single(named) }
        let unnamed = records.filter { $0.detail?.hasPrefix(journalKeptPrefix) != true }
        let same = unnamed.filter { ($0.target as NSString).lastPathComponent == name }
        if !same.isEmpty { return single(same) }
        // 同じ名前があったときの隔離名は `名前_<時刻>.<拡張子>`(2 回目からは `_<時刻>_<番号>`)。
        let ext = (name as NSString).pathExtension
        let base = ext.isEmpty ? name : (name as NSString).deletingPathExtension
        guard let r = base.range(of: #"_[0-9]{9,11}(_[0-9]{1,3})?$"#, options: .regularExpression),
              let stamp = base[r].split(separator: "_").first.flatMap({ TimeInterval($0) }) else { return nil }
        let original = String(base[..<r.lowerBound]) + (ext.isEmpty ? "" : "." + ext)
        return single(unnamed.filter { ($0.target as NSString).lastPathComponent == original && abs($0.at.timeIntervalSince1970 - stamp) <= 10 })
    }

    /// 動作の記録にある場所を、戻す先として示してよいか。隔離のときに書くのは、`..` などを含まない絶対パスだけ。
    static func isPlausibleOriginalPath(_ path: String, vault: String) -> Bool {
        guard path.hasPrefix("/"), path != "/", !path.contains("\0"), path.utf8.count < Int(PATH_MAX) else { return false }
        let parts = path.split(separator: "/", omittingEmptySubsequences: true)
        guard !parts.contains("."), !parts.contains(".."), !path.hasSuffix("/") else { return false }
        return path != vault && !path.hasPrefix(vault + "/")
    }

    /// 画面(`QuarantineVaultText`)と、MCP サーバーにも入るこのファイルの両方で使う。
    static let unknownPlaceKey = "元の場所が分からない: 隔離の記録に、このファイルの元の場所が残っていません。必要なファイルなら、「場所を選んで戻す…」を押して、戻す場所を選んでください。"

    /// Moves a quarantined file back to its original location. Fails if
    /// something already exists there (never silently overwrites).
    /// `destination`: 元の場所が分からないファイルを、人が選んだ場所へ戻すときの場所。
    @discardableResult
    func restore(_ file: QuarantinedFile, to destination: String? = nil) -> Result<Void, Error> {
        var file = file
        if let destination {
            file = QuarantinedFile(id: file.id, originalPath: destination, quarantinedPath: file.quarantinedPath, threatName: file.threatName,
                                   quarantinedAt: file.quarantinedAt, fileSize: file.fileSize, source: file.source, origin: file.origin)
        }
        // 隔離の記録にない場所は、戻す前にもう一度確かめる(一覧を出した後に、記録も隔離フォルダーも変わりうる)。
        if file.origin != .recorded {
            guard Self.isPlausibleOriginalPath(file.originalPath, vault: quarantineDirectory) else {
                return .failure(NSError(domain: "Quarantine", code: 2, userInfo: [NSLocalizedDescriptionKey: loc(Self.unknownPlaceKey)]))
            }
        }
        let fileManager = FileManager.default
        guard !fileManager.fileExists(atPath: file.originalPath) else {
            return .failure(Self.destinationTaken)
        }
        do {
            let originalDir = (file.originalPath as NSString).deletingLastPathComponent
            try fileManager.createDirectory(atPath: originalDir, withIntermediateDirectories: true)
            // 記録してある元のパーミッションへ戻す(記録がなければ、持ち主だけが読み書きできる 0600)。setuid/setgid は付けない。
            let fileName = (file.quarantinedPath as NSString).lastPathComponent
            let recorded = loadMetadata().first { $0.quarantinedFileName == fileName && $0.originalPath == file.originalPath }?.originalPermissions
            try? fileManager.setAttributes([.posixPermissions: (recorded ?? 0o600) & 0o777], ofItemAtPath: file.quarantinedPath)
            guard try Self.moveWithoutReplacing(file.quarantinedPath, to: file.originalPath) else {
                try? fileManager.setAttributes([.posixPermissions: 0o000], ofItemAtPath: file.quarantinedPath)
                return .failure(Self.destinationTaken)
            }
            removeMetadata(for: file)
            return .success(())
        } catch {
            // 戻せなかったファイルを、読めて実行できる状態のまま隔離フォルダーに残さない。
            try? fileManager.setAttributes([.posixPermissions: 0o000], ofItemAtPath: file.quarantinedPath)
            return .failure(error)
        }
    }

    private static var destinationTaken: NSError {
        NSError(domain: "Quarantine", code: 1, userInfo: [
            NSLocalizedDescriptionKey: loc("復元先に同じ名前のファイルがあるため、復元できませんでした。そのファイルを別の場所へ移すか、名前を変えてから、もう一度復元してください。")
        ])
    }

    @discardableResult
    func deletePermanently(_ file: QuarantinedFile) -> Result<Void, Error> {
        do {
            // Restore write permissions in case 000 permissions impede deletion
            try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: file.quarantinedPath)
            try FileManager.default.removeItem(atPath: file.quarantinedPath)
            removeMetadata(for: file)
            return .success(())
        } catch {
            // 一覧を出したあとに、もう消えている。記録だけを片付ける。
            var st = stat()
            if lstat(file.quarantinedPath, &st) != 0, errno == ENOENT {
                removeMetadata(for: file)
                return .success(())
            }
            // 消せなかったファイルを、読める状態のまま隔離フォルダーに残さない。
            try? FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: file.quarantinedPath)
            return .failure(error)
        }
    }

    // MARK: - Metadata persistence

    private enum MetadataRead {
        case missing
        case entries([MetadataEntry])
        case unreadable(QuarantineUnreadableReason)
    }

    /// `FileManager.contents(atPath:)` returns nil both for a file that is not there and for one that cannot be
    /// read, and a failed decode used to be `[]` as well: a damaged or unreadable record read as "no files".
    private func readMetadata() -> MetadataRead {
        let data: Data
        do {
            data = try Data(contentsOf: URL(fileURLWithPath: metadataPath))
        } catch {
            return Self.classifyReadError(error).map { .unreadable($0) } ?? .missing
        }
        guard let entries = try? JSONDecoder().decode([MetadataEntry].self, from: data) else {
            return .unreadable(.corrupt)
        }
        return .entries(entries)
    }

    /// nil: the file (or its folder) is not there. Otherwise why it could not be read.
    static func classifyReadError(_ error: Error) -> QuarantineUnreadableReason? {
        let ns = error as NSError
        let posix = (ns.userInfo[NSUnderlyingErrorKey] as? NSError).flatMap { $0.domain == NSPOSIXErrorDomain ? $0.code : nil }
            ?? (ns.domain == NSPOSIXErrorDomain ? ns.code : nil)
        if ns.domain == NSCocoaErrorDomain, ns.code == NSFileReadNoSuchFileError || ns.code == NSFileNoSuchFileError { return nil }
        if posix == Int(ENOENT) || posix == Int(ENOTDIR) { return nil }
        if ns.domain == NSCocoaErrorDomain, ns.code == NSFileReadNoPermissionError { return .permissionDenied }
        if posix == Int(EACCES) || posix == Int(EPERM) { return .permissionDenied }
        return .readFailed
    }

    /// The records for a read-modify-write. A record that cannot be read is moved aside
    /// (`.metadata.json.corrupt-<time>-<n>`) and never written over; `nil` when it could not be moved either, and the
    /// caller then must not save (the next save would replace every earlier record with the new ones only).
    private func loadMetadataForUpdate() -> [MetadataEntry]? {
        switch readMetadata() {
        case .missing: return []
        case .entries(let list): return list
        case .unreadable(let reason):
            let stamp: String = {
                let f = DateFormatter()
                f.locale = Locale(identifier: "en_US_POSIX")
                f.dateFormat = "yyyyMMdd_HHmmss"
                return f.string(from: Date())
            }()
            let aside = quarantineDirectory + "/.metadata.json.corrupt-\(stamp)-\(UInt32.random(in: 0...UInt32.max))"
            do {
                try FileManager.default.moveItem(atPath: metadataPath, toPath: aside)
                // The newest three are kept.
                StoredRecordFile.pruneCopies(dir: quarantineDirectory, prefix: ".metadata.json.corrupt-")
                PublicLogText.log("RoamSwitch QuarantineManager: the quarantine record was unreadable (\(reason.rawValue)); kept as \(aside)")
                return []
            } catch {
                PublicLogText.log("RoamSwitch QuarantineManager: the quarantine record was unreadable (\(reason.rawValue)) and could not be moved aside: \(error.localizedDescription); not saving")
                return nil
            }
        }
    }

    /// Lookups only (never saved back): an unreadable record has nothing to find.
    private func loadMetadata() -> [MetadataEntry] {
        if case .entries(let list) = readMetadata() { return list }
        return []
    }

    private func saveMetadata(_ entries: [MetadataEntry]) {
        guard let data = try? JSONEncoder().encode(entries) else { return }
        ensureQuarantineDirectory()
        try? AtomicFile.write(data, to: URL(fileURLWithPath: metadataPath))
    }

    /// `destination` に何もないときだけ移す。先に別のファイルがあれば、何も変えずに `false` を返す。
    /// `FileManager.moveItem` は、「あるかを見る」と「移す」の間に作られたファイルを上書きするので使わない(同時に隔離した同じ名前の
    /// ファイルが失われる)。
    static func moveWithoutReplacing(_ source: String, to destination: String) throws -> Bool {
        if renamex_np(source, destination, UInt32(RENAME_EXCL)) == 0 { return true }
        let code = errno
        if code == EEXIST { return false }
        guard code == EXDEV || code == ENOTSUP else { throw POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO) }
        // 別のボリュームにある。隔離フォルダーの中へ、ほかと重ならない名前で移してから、名前を変える。
        let incoming = (destination as NSString).deletingLastPathComponent + "/.incoming-" + UUID().uuidString
        try FileManager.default.moveItem(atPath: source, toPath: incoming)
        if renamex_np(incoming, destination, UInt32(RENAME_EXCL)) == 0 { return true }
        let second = errno
        try FileManager.default.moveItem(atPath: incoming, toPath: source)
        if second == EEXIST { return false }
        throw POSIXError(POSIXErrorCode(rawValue: second) ?? .EIO)
    }

    private func removeMetadata(for file: QuarantinedFile) {
        let fileName = (file.quarantinedPath as NSString).lastPathComponent
        updateMetadata { entries in
            if let idx = entries.firstIndex(where: { $0.quarantinedFileName == fileName && $0.originalPath == file.originalPath }) {
                entries.remove(at: idx)
            } else {
                entries.removeAll { $0.quarantinedFileName == fileName }
            }
        }
    }

    /// 記録を「読む・変える・書く」。クリックによる隔離、ダウンロードの見張り、ウイルススキャンは別のスレッドで動くので、排他で
    /// 通しで行う。排他が取れなくても、これまでどおり書く(隔離したファイルが一覧に出ないままになることを避ける)。
    /// 記録を読めず、退避もできないときは書かない(前の記録を上書きしないため)。
    private func updateMetadata(_ change: (inout [MetadataEntry]) -> Void) {
        ensureQuarantineDirectory()
        AtomicFile.withLock(metadataPath, waitingUpTo: 5) { _ in
            guard var entries = loadMetadataForUpdate() else { return }
            change(&entries)
            saveMetadata(entries)
        }
    }
}
