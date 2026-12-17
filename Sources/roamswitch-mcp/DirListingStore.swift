// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.16 (build 252).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// ディレクトリごとの「前回の列挙の結果」を、ディレクトリの印とともに覚える。周期・起動時の木の索引(`FolderTreeIndex`)を作るときに、
/// 印が前回と全部同じディレクトリは、`contentsOfDirectory` とエントリごとの `lstat` を省いて、前回の一覧を使う。
///
/// 覚えるもの(ファイルの中身は覚えない):
/// - サブディレクトリの名前。
/// - 検査が名前で探すファイルの名前(`FolderTreeIndex.isScanRelevantFileName`: lockfile、requirements、pip.conf、package.json など)。
/// - 読んだ名前の数(エントリー数の上限の判定を、読み直したときと同じにするため)。
/// それ以外のファイルの名前は、検査が使わないので覚えない(`dropped`)。覚えていないものがあるディレクトリの一覧は「一部」で、
/// 全部のエントリーを要る検査(`FolderTreeIndex.children(... needsAllEntries: true)`)には使わず、その場で読む。
///
/// 使わない条件(使わないときは、これまでどおり自分で読む):
/// - アプリのビルド番号が保存時と違う(ファイルごと捨てる)。
/// - ディレクトリの印(inode、大きさ、リンク数、更新時刻と変更時刻のナノ秒まで)が 1 つでも違う。
/// - 保存から `maxEntryAge` を過ぎた。
/// - ディレクトリの変更時刻が直近の `FolderTreeIndex.racyWindow` 秒以内、更新時刻が未来(`FolderTreeIndex.isCacheable`)。
/// - 木の根と別のファイルシステムにあるディレクトリ、ローカルの APFS/HFS 以外のファイルシステムの根(ディレクトリの更新時刻を信じられない)。
/// - 名前の中にシンボリックリンクがあるディレクトリ(行き先が別の場所で変わっても、このディレクトリの印は変わらない)。
/// - urgent の検査(索引そのものを使わない)。
///
/// ファイルの種類(`SafeScanFS.classify`)の根拠: エントリーの種類(ディレクトリ・通常ファイル・その他)が変わるには、そのディレクトリの
/// 中でエントリーを消して作り直す(または名前を変える)必要があり、ディレクトリの更新時刻と変更時刻が必ず変わる。変更時刻は利用者のプログラムが戻せない。
/// ファイルの中身だけの変更はこの印には出ないが、中身は別の覚え(`FileResultCache`、ファイルごとの印)が見ていて、ここでは使わない
/// (一覧のエントリーの `size` は覚えず 0 を返す。`size` を使う検査は「全部のエントリー」の側で、その場で読む)。
final class DirListingStore: @unchecked Sendable {
    static let shared = DirListingStore()

    nonisolated(unsafe) static var maxEntryAge: TimeInterval = 24 * 3600
    nonisolated(unsafe) static var maxFileBytes = 8 * 1024 * 1024
    static let formatVersion = 1
    /// 書き込みの最小の間隔(秒)。変わったときだけ書く。終了時は間隔を問わない。
    nonisolated(unsafe) static var minWriteInterval: TimeInterval = 300

    static func isFresh(_ savedAt: Date, now: Date) -> Bool {
        let age = now.timeIntervalSince(savedAt)
        return age >= 0 && age < maxEntryAge
    }

    // MARK: 印

    struct DirStamp: Equatable, Codable {
        var inode: UInt64, size: Int64, nlink: UInt64
        var mtimeSec: Int64, mtimeNsec: Int64, ctimeSec: Int64, ctimeNsec: Int64

        init(_ st: stat) {
            inode = UInt64(st.st_ino); size = Int64(st.st_size); nlink = UInt64(st.st_nlink)
            mtimeSec = Int64(st.st_mtimespec.tv_sec); mtimeNsec = Int64(st.st_mtimespec.tv_nsec)
            ctimeSec = Int64(st.st_ctimespec.tv_sec); ctimeNsec = Int64(st.st_ctimespec.tv_nsec)
        }
        init(inode: UInt64, size: Int64, nlink: UInt64, mtimeSec: Int64, mtimeNsec: Int64, ctimeSec: Int64, ctimeNsec: Int64) {
            self.inode = inode; self.size = size; self.nlink = nlink
            self.mtimeSec = mtimeSec; self.mtimeNsec = mtimeNsec; self.ctimeSec = ctimeSec; self.ctimeNsec = ctimeNsec
        }

        /// 覚えてよい印か(更新時刻が未来、変更時刻が直近のものは覚えず、使いもしない)。
        func isUsable(now: Date) -> Bool {
            FolderTreeIndex.isCacheable(FolderTreeIndex.Stamp(inode: inode, size: size, mtimeSec: mtimeSec, mtimeNsec: mtimeNsec,
                                                              ctimeSec: ctimeSec, ctimeNsec: ctimeNsec), now: now)
        }

        // 保存は数字 7 つの配列(場所を取らないため)。
        init(from decoder: Decoder) throws {
            var c = try decoder.unkeyedContainer()
            inode = try c.decode(UInt64.self); size = try c.decode(Int64.self); nlink = try c.decode(UInt64.self)
            mtimeSec = try c.decode(Int64.self); mtimeNsec = try c.decode(Int64.self)
            ctimeSec = try c.decode(Int64.self); ctimeNsec = try c.decode(Int64.self)
        }
        func encode(to encoder: Encoder) throws {
            var c = encoder.unkeyedContainer()
            try c.encode(inode); try c.encode(size); try c.encode(nlink)
            try c.encode(mtimeSec); try c.encode(mtimeNsec); try c.encode(ctimeSec); try c.encode(ctimeNsec)
        }
    }

    static func stamp(ofDirectory path: String) -> (stamp: DirStamp, device: Int32)? {
        var st = stat()
        guard lstat(path, &st) == 0, (st.st_mode & mode_t(S_IFMT)) == mode_t(S_IFDIR) else { return nil }
        return (DirStamp(st), st.st_dev)
    }

    /// 根が、ディレクトリの更新時刻を信じてよいファイルシステム(ローカルの APFS / HFS)にあるか。
    static func isTrustedFilesystem(_ path: String) -> Bool {
        var fs = statfs()
        guard statfs(path, &fs) == 0, (fs.f_flags & UInt32(MNT_LOCAL)) != 0 else { return false }
        let type = withUnsafePointer(to: &fs.f_fstypename) {
            $0.withMemoryRebound(to: CChar.self, capacity: Int(MFSTYPENAMELEN)) { String(cString: $0) }
        }
        return type == "apfs" || type == "hfs"
    }

    // MARK: 件

    struct Record: Codable, Equatable {
        var path: String
        var stamp: DirStamp
        var savedAt: Double
        var dirs: [String]
        var files: [String]
        /// 読んだ名前の数(除かれたものも含む)。
        var rawCount: Int
        /// 検査が使わないため覚えなかった通常ファイルがあるか(あれば、一覧は「一部」)。
        var dropped: Bool

        enum CodingKeys: String, CodingKey { case path = "p", stamp = "s", savedAt = "t", dirs = "d", files = "f", rawCount = "n", dropped = "x" }
    }

    struct Payload: Codable {
        var version = DirListingStore.formatVersion
        var build: String
        var records: [Record] = []
    }

    /// 読んだ結果から件を作る。検査が使う名前だけを残す。
    static func makeRecord(dir: String, stamp: DirStamp, details: SafeScanFS.DetailedChildren, now: Date) -> Record {
        var dirs: [String] = [], files: [String] = []
        var dropped = false
        for entry in details.entries {
            switch entry.kind {
            case .directory: dirs.append(entry.name)
            case .regularFile:
                if FolderTreeIndex.isScanRelevantFileName(entry.name) { files.append(entry.name) } else { dropped = true }
            }
        }
        return Record(path: dir, stamp: stamp, savedAt: now.timeIntervalSince1970, dirs: dirs, files: files,
                      rawCount: details.rawCount, dropped: dropped)
    }

    /// 件から、`SafeScanFS.children` が返したはずの一覧(名前順)を作る。通常ファイルの `size` は 0。
    static func entries(of record: Record) -> [SafeScanFS.Entry] {
        var out: [SafeScanFS.Entry] = []
        out.reserveCapacity(record.dirs.count + record.files.count)
        // 読んだときと同じパス(`appendingPathComponent`)。"/" で終わる親だけは、その関数に任せる。
        let prefix = record.path.hasSuffix("/") ? nil : record.path + "/"
        func path(_ name: String) -> String { prefix.map { $0 + name } ?? (record.path as NSString).appendingPathComponent(name) }
        for name in record.dirs { out.append(.init(name: name, path: path(name), kind: .directory, size: 0)) }
        for name in record.files { out.append(.init(name: name, path: path(name), kind: .regularFile, size: 0)) }
        return out.sorted { $0.name < $1.name }
    }

    // MARK: 書き出し・読み込み(純粋な部分)

    /// 書き出す。大きさの上限を超えるときは、保存時刻の古い順に、収まるまで捨てる。
    static func encode(_ payload: Payload, maxBytes: Int = maxFileBytes) -> Data? {
        var payload = payload
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        while true {
            guard let data = try? encoder.encode(payload) else { return nil }
            if data.count <= maxBytes { return data }
            if payload.records.isEmpty { return nil }
            payload.records.sort { $0.savedAt > $1.savedAt }
            payload.records.removeLast(max(1, payload.records.count / 5))
        }
    }

    /// 形が違う、壊れている、ビルド番号が違う、大きすぎるときは nil(空から始める)。
    static func decode(_ data: Data, build: String, maxBytes: Int = maxFileBytes) -> Payload? {
        guard data.count <= maxBytes + 1024 * 1024,
              let payload = try? JSONDecoder().decode(Payload.self, from: data),
              payload.version == formatVersion, payload.build == build, !build.isEmpty else { return nil }
        return payload
    }

    // MARK: 状態

    private let lock = NSLock()
    private var records: [String: Record] = [:]
    private var dirty = false
    private var loaded = false
    private var lastWrite = Date.distantPast
    /// nil なら何も保存しない・使わない(試験の既定)。
    var url: URL?
    var build: String

    /// 計測用。
    struct Counters: Equatable {
        var hits = 0
        var liveReads = 0
        var directoryLstats = 0
        /// 読み直したディレクトリの、エントリーごとの `lstat`(読んだ名前の数の合計)。
        var entryLstats = 0
    }
    private var counters = Counters()
    var statistics: Counters { lock.lock(); defer { lock.unlock() }; return counters }
    func resetStatistics() { lock.lock(); counters = Counters(); lock.unlock() }

    init(url: URL? = DirListingStore.defaultURL, build: String = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "") {
        self.url = url
        self.build = build
    }

    var isActive: Bool { url != nil }

    static var defaultURL: URL? {
        // 単体試験の中では、利用者の保存先に触らない。
        if ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil { return nil }
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory() + "/Library/Application Support")
        return support.appendingPathComponent("RoamSwitch/scan_dir_index.json")
    }

    /// 試験用。覚えている件数。
    var count: Int { lock.lock(); defer { lock.unlock() }; return records.count }
    var isDirty: Bool { lock.lock(); defer { lock.unlock() }; return dirty }
    func record(forPath path: String) -> Record? { lock.lock(); defer { lock.unlock() }; return records[path] }
    /// 試験用。件を直接入れる / 全部捨てる。
    func put(_ record: Record) { lock.lock(); records[record.path] = record; dirty = true; lock.unlock() }
    func removeAll() { lock.lock(); records.removeAll(); dirty = false; lock.unlock() }
    func resetForTesting() { lock.lock(); loaded = false; lastWrite = .distantPast; lock.unlock() }

    fileprivate func lookup(_ path: String) -> Record? { lock.lock(); defer { lock.unlock() }; return records[path] }
    fileprivate func store(_ record: Record) {
        lock.lock()
        // 中身が同じ(保存時刻だけが違う)ときは、書き直さない。
        var same = false
        if let old = records[record.path] {
            var a = old, b = record
            a.savedAt = 0; b.savedAt = 0
            same = a == b
        }
        if !same { records[record.path] = record; dirty = true }
        lock.unlock()
    }
    fileprivate func remove(_ path: String) {
        lock.lock()
        if records.removeValue(forKey: path) != nil { dirty = true }
        lock.unlock()
    }
    fileprivate func countHit() {
        lock.lock(); counters.directoryLstats += 1; counters.hits += 1; lock.unlock()
    }
    fileprivate func countMiss(directoryLstat: Bool) {
        lock.lock()
        if directoryLstat { counters.directoryLstats += 1 }
        counters.liveReads += 1
        lock.unlock()
    }

    func loadOnce(now: Date = Date()) {
        lock.lock()
        if loaded { lock.unlock(); return }
        loaded = true
        let url = self.url, build = self.build
        lock.unlock()
        guard let url else { return }
        var st = stat()
        guard lstat(url.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size <= Int64(Self.maxFileBytes + 1024 * 1024),
              let data = try? Data(contentsOf: url), let payload = Self.decode(data, build: build) else { return }
        lock.lock()
        for record in payload.records where records[record.path] == nil
            && Self.isFresh(Date(timeIntervalSince1970: record.savedAt), now: now) {
            records[record.path] = record
        }
        lock.unlock()
    }

    /// 変わっていれば 1 回書く。`force` は間隔を問わない(アプリの終了時)。
    func saveIfNeeded(force: Bool = false, now: Date = Date()) {
        lock.lock()
        let url = self.url, build = self.build
        let due = force || now.timeIntervalSince(lastWrite) >= Self.minWriteInterval
        let changed = dirty
        lock.unlock()
        guard let url, due, changed, !build.isEmpty else { return }
        lock.lock()
        records = records.filter { Self.isFresh(Date(timeIntervalSince1970: $0.value.savedAt), now: now) }
        var payload = Payload(build: build)
        payload.records = Array(records.values)
        lock.unlock()
        guard let data = Self.encode(payload), ScanResultStore.writeAtomically(data, to: url) else { return }
        lock.lock(); lastWrite = now; dirty = false; lock.unlock()
    }

    // MARK: 一覧を作る側

    /// 1 つの根の探索の間だけ使う。`FolderTreeIndex.buildListing` の `list` と `count` に渡す。
    final class Lister {
        private let store: DirListingStore
        private let rootDevice: Int32
        private let now: Date
        private(set) var partialDirs: Set<String> = []
        private var rawCounts: [String: Int] = [:]

        fileprivate init(store: DirListingStore, rootDevice: Int32, now: Date) {
            self.store = store; self.rootDevice = rootDevice; self.now = now
        }

        func list(_ dir: String, _ root: String) -> [SafeScanFS.Entry] {
            // 印は読む前に取る。読んでいる間に変わっても、次の印と合わないので読み直される。
            guard let current = DirListingStore.stamp(ofDirectory: dir), current.device == rootDevice else {
                store.countMiss(directoryLstat: true)
                return live(dir, root, stamp: nil)
            }
            if let record = store.lookup(dir), DirListingStore.isFresh(Date(timeIntervalSince1970: record.savedAt), now: now),
               record.stamp == current.stamp, current.stamp.isUsable(now: now) {
                store.countHit()
                rawCounts[dir] = record.rawCount
                if record.dropped { partialDirs.insert(dir) }
                return DirListingStore.entries(of: record)
            }
            store.countMiss(directoryLstat: true)
            return live(dir, root, stamp: current.stamp)
        }

        /// 数える(エントリーの数の上限の判定)ときの数。読み直したときと同じ数。
        func weight(_ dir: String, _ entries: [SafeScanFS.Entry]) -> Int { rawCounts[dir] ?? entries.count }

        private func live(_ dir: String, _ root: String, stamp: DirStamp?) -> [SafeScanFS.Entry] {
            FolderTreeIndex.noteLiveRead()
            guard let details = SafeScanFS.childrenDetailed(ofDirectory: dir, root: root) else {
                store.remove(dir)
                return []
            }
            store.noteDetails(details)
            rawCounts[dir] = details.rawCount
            if let stamp, !details.sawSymlink, stamp.isUsable(now: now) {
                store.store(DirListingStore.makeRecord(dir: dir, stamp: stamp, details: details, now: now))
            } else {
                store.remove(dir)
            }
            return details.entries
        }
    }

    fileprivate func noteDetails(_ details: SafeScanFS.DetailedChildren) {
        lock.lock(); counters.entryLstats += details.rawCount; lock.unlock()
    }

    /// 根が信頼できるファイルシステムにあり、この保存先が有効なときだけ作る(なければ、これまでどおり自分で読む)。
    func makeLister(root: String, now: Date) -> Lister? {
        guard isActive, Self.isTrustedFilesystem(root), let device = Self.stamp(ofDirectory: root)?.device else { return nil }
        return Lister(store: self, rootDevice: device, now: now)
    }
}
