// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.16 (build 252).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// 利用者が登録したプロジェクトのフォルダーの木を、1 回の探索で作って、周期・起動時の重い走査どうしで共有する索引。
/// 走査の総量を減らすための仕組みで、検査の中身は変えない。
///
/// - 各検査は、これまでどおり `children(ofDirectory:root:)` で子を引く。索引の中にあるディレクトリは、メモリから返す。
///   索引にないディレクトリ(`node_modules` の中など)は、`SafeScanFS.children` でそのまま読む。
/// - 索引は `SafeScanFS.children` の結果そのもの。シンボリックリンクを追わない、ルートの外に出ない、特殊ファイルを返さない、の規則は変わらない。
/// - 作るのは、周期・起動時の走査(`withSharedScope`、`HeavyFolderScanGate` の中)だけ。利用者が押した検査と設定変更直後の検査(urgent)は、
///   索引を捨てて、これまでどおり自分で読む。
/// - 捨てる条件: 監視が変更を見たとき(`invalidate`)、作ってから `timeToLive` を過ぎたとき、urgent の検査が動いたとき。
final class FolderTreeIndex: @unchecked Sendable {
    static let shared = FolderTreeIndex()

    /// 下りない名前。検査が下りない名前の和集合の基準(どの検査も、これ以上は下りない)。`node_modules` は一覧には載るが、中は索引に入れない。
    static let skipDirNames: Set<String> =
        [".git", "node_modules", "vendor", "target", ".venv", "venv", "dist", "build", ".tox"]
    static let maxDepth = 6
    /// 1 つのルートの索引に入れるエントリー数の上限。超えた分のディレクトリは、索引に入れず、使うときに直接読む。
    static let maxEntriesPerRoot = 300_000
    /// 索引を作り直すまでの最小の間隔(秒)。変更の通知を取りこぼしても、これ以上は古いままにならない。
    nonisolated(unsafe) static var timeToLive: TimeInterval = 300

    typealias Entry = SafeScanFS.Entry
    typealias Listing = [String: [Entry]]

    // MARK: 純粋な部分

    /// ルート `root`(正規化済み)の下を、`maxDepth` 段まで 1 回だけ探索して、ディレクトリごとの子の一覧を返す。
    /// `skip` の名前の中には下りない。`list` は、ディレクトリの子を返す関数(試験で差し替える)。
    static func buildListing(root: String, maxDepth: Int = maxDepth, skip: Set<String> = skipDirNames,
                             maxEntries: Int = maxEntriesPerRoot,
                             weight: ((String, [Entry]) -> Int)? = nil,
                             list: (String, String) -> [Entry]) -> Listing {
        var out: Listing = [:]
        var total = 0
        var stack: [(dir: String, depth: Int)] = [(root, 0)]
        while let (dir, depth) = stack.popLast() {
            if out[dir] != nil { continue }
            if total >= maxEntries { break }
            let children = list(dir, root)
            out[dir] = children
            total += weight?(dir, children) ?? children.count
            guard depth < maxDepth else { continue }
            // 一覧の順に処理するため、逆順に積む。
            for entry in children.reversed() where entry.kind == .directory && !skip.contains(entry.name) {
                stack.append((entry.path, depth + 1))
            }
        }
        return out
    }

    /// 索引を使う検査が、一覧の中から名前で探す通常ファイル(lockfile、requirements、pip.conf、package.json など)か。
    /// `DirListingStore` は、ここに入らない通常ファイルの名前を覚えない。検査が探す名前を足したときは、ここにも足す(試験が、各検査の名前の集合が入っていることを確かめる)。
    static func isScanRelevantFileName(_ name: String) -> Bool {
        PackageCveScanLanguages.lockfileNames.contains(name)
            || DependencySourceScan.npmLockfiles.contains(name)
            || DependencySourceScan.isRequirementsFile(name)
            // `LockfileTamperGuard.lockfileBasenames`(この索引を共有する MCP 側の対象には、その型がない。試験が、同じ集合であることを確かめる)。
            || ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json"].contains(name)
            || ["bun.lock", "bun.lockb", "uv.lock", "pip.conf", "pyproject.toml", "uv.toml", "package.json"].contains(name)
    }

    /// ファイルの「変わっていない」の判定に使う印。内容を読まずに、読み直すかどうかを決める。
    struct Stamp: Equatable, Codable {
        var inode: UInt64
        var size: Int64
        var mtimeSec: Int64, mtimeNsec: Int64
        var ctimeSec: Int64, ctimeNsec: Int64
    }

    /// `lstat` から印を作る。シンボリックリンクは追わない。
    static func stamp(ofPath path: String) -> Stamp? {
        var st = stat()
        guard lstat(path, &st) == 0 else { return nil }
        return Stamp(inode: UInt64(st.st_ino), size: Int64(st.st_size),
                     mtimeSec: Int64(st.st_mtimespec.tv_sec), mtimeNsec: Int64(st.st_mtimespec.tv_nsec),
                     ctimeSec: Int64(st.st_ctimespec.tv_sec), ctimeNsec: Int64(st.st_ctimespec.tv_nsec))
    }

    /// 結果を覚えてよい印か。更新時刻が未来のもの、変更時刻が直近(`racyWindow` 秒以内)のものは、覚えない
    /// (同じ時刻の目盛りの中でもう一度書かれても見分けられないため)。
    nonisolated(unsafe) static var racyWindow: TimeInterval = 2
    static func isCacheable(_ stamp: Stamp, now: Date) -> Bool {
        let nowSec = now.timeIntervalSince1970
        let mtime = Double(stamp.mtimeSec) + Double(stamp.mtimeNsec) / 1e9
        let ctime = Double(stamp.ctimeSec) + Double(stamp.ctimeNsec) / 1e9
        if mtime > nowSec { return false }
        if ctime > nowSec - racyWindow { return false }
        return true
    }

    /// 印の比較。ctime は利用者のプログラムが戻せないので、更新時刻を戻して中身を替えても一致しない。
    static func isUnchanged(_ cached: Stamp, _ current: Stamp) -> Bool { cached == current }

    // MARK: 状態

    private let lock = NSLock()
    private let buildLock = NSLock()
    private var listings: [String: Listing] = [:]
    /// 根ごとの、一覧が「一部」(検査が使わない通常ファイルの名前を覚えていない)のディレクトリ。
    private var partials: [String: Set<String>] = [:]
    private var builtAt: [String: Date] = [:]
    private var generation = 0

    init() {}

    /// 監視が、木の形や対象のファイルが変わったかもしれない変更を見たとき。次の周期の走査で、索引を作り直す。
    func invalidate() {
        lock.lock()
        generation += 1
        listings.removeAll()
        partials.removeAll()
        builtAt.removeAll()
        lock.unlock()
    }

    /// 試験用。作ってある索引のルートの数。
    var cachedRootCount: Int { lock.lock(); defer { lock.unlock() }; return listings.count }

    /// 読み込みの回数(試験・計測用)。`children` が索引から返せず、ディレクトリを実際に読んだ回数。
    nonisolated(unsafe) private static var liveReads = 0
    private static let counterLock = NSLock()
    static var liveReadCount: Int { counterLock.lock(); defer { counterLock.unlock() }; return liveReads }
    static func resetLiveReadCount() { counterLock.lock(); liveReads = 0; counterLock.unlock() }
    /// 索引を作るときの、ディレクトリを実際に読む処理(`DirListingStore.Lister`)が、読んだ回数に足す。
    static func noteLiveRead() { countLiveRead() }
    private static func countLiveRead() { counterLock.lock(); liveReads += 1; counterLock.unlock() }

    /// ディレクトリを実際に読む(回数を数える)。
    static func liveChildren(ofDirectory dir: String, root: String) -> [Entry] {
        countLiveRead()
        return SafeScanFS.children(ofDirectory: dir, root: root)
    }

    /// `folders` の索引を用意する。有効な索引があればそれを使い、なければ 1 回だけ探索して作る。
    /// `list` を渡したときは、それだけで読む(試験用)。渡さないときは、`dirStore` が有効なら、印が前回と同じディレクトリを読まずに前回の一覧を使う。
    func prepare(folders: [String], now: Date = Date(),
                 list: ((String, String) -> [Entry])? = nil,
                 dirStore: DirListingStore = .shared) -> [String: Listing] {
        prepareDetailed(folders: folders, now: now, list: list, dirStore: dirStore).listings
    }

    func prepareDetailed(folders: [String], now: Date = Date(),
                         list: ((String, String) -> [Entry])? = nil,
                         dirStore: DirListingStore = .shared) -> (listings: [String: Listing], partials: [String: Set<String>]) {
        var roots: [String] = []
        for folder in folders {
            guard let root = SafeScanFS.canonicalPath(folder), !roots.contains(root) else { continue }
            roots.append(root)
        }
        buildLock.lock()
        defer { buildLock.unlock() }
        var result: [String: Listing] = [:]
        var partialResult: [String: Set<String>] = [:]
        for root in roots {
            lock.lock()
            let known = listings[root]
            let knownPartial = partials[root] ?? []
            let fresh = builtAt[root].map { now.timeIntervalSince($0) < Self.timeToLive } ?? false
            let startedGeneration = generation
            lock.unlock()
            if let known, fresh { result[root] = known; partialResult[root] = knownPartial; continue }
            let built: Listing
            var partial: Set<String> = []
            if let list {
                built = Self.buildListing(root: root, list: list)
            } else if let lister = dirStore.makeLister(root: root, now: now) {
                built = Self.buildListing(root: root, weight: { lister.weight($0, $1) }, list: { lister.list($0, $1) })
                partial = lister.partialDirs
            } else {
                built = Self.buildListing(root: root, list: { FolderTreeIndex.liveChildren(ofDirectory: $0, root: $1) })
            }
            result[root] = built
            partialResult[root] = partial
            lock.lock()
            // 作っている間に変更の通知があったときは、この走査では使うが、覚えない。
            if generation == startedGeneration {
                listings[root] = built
                partials[root] = partial
                builtAt[root] = now
            }
            lock.unlock()
        }
        return (result, partialResult)
    }

    // MARK: 走査の範囲(スレッドごと)

    private final class Scope {
        let listings: [String: Listing]
        let partials: [String: Set<String>]
        init(_ listings: [String: Listing], partials: [String: Set<String>]) { self.listings = listings; self.partials = partials }
    }
    private static let scopeKey = "com.tetsuharu.RoamSwitch.FolderTreeIndex.scope"

    private static var currentScope: Scope? { Thread.current.threadDictionary[scopeKey] as? Scope }

    /// 周期・起動時の走査の中か(索引と、ファイルごとの結果の再利用を使ってよい)。
    static var isSharedScopeActive: Bool { currentScope != nil }

    /// 周期・起動時の走査を、共有の索引の上で動かす。`urgent`(利用者が押した検査、設定変更直後)は、索引を捨てて、索引なしで動かす。
    func withSharedScope<T>(folders: [String], urgent: Bool, _ body: () -> T) -> T {
        if urgent {
            invalidate()
            return body()
        }
        // 前回までの検査結果の覚えを、最初の走査の前に 1 回だけ読む。走査の終わりに、変わっていれば 1 回だけ書く。
        ScanResultStore.shared.loadOnce()
        DirListingStore.shared.loadOnce()
        defer { ScanResultStore.shared.saveIfNeeded(); DirListingStore.shared.saveIfNeeded() }
        let prepared = prepareDetailed(folders: folders)
        let dict = Thread.current.threadDictionary
        let previous = dict[Self.scopeKey]
        dict[Self.scopeKey] = Scope(prepared.listings, partials: prepared.partials)
        defer { if let previous { dict[Self.scopeKey] = previous } else { dict.removeObject(forKey: Self.scopeKey) } }
        return body()
    }

    /// 検査が子を引くときの入口。`SafeScanFS.children(ofDirectory:root:)` と同じ結果を返す。
    /// `needsAllEntries` は、一覧の全部のエントリー(検査が使わない名前も、`size` も)を要る検査が付ける。一覧が「一部」のディレクトリは、その場で読む。
    static func children(ofDirectory dir: String, root: String, needsAllEntries: Bool = false) -> [Entry] {
        if let scope = currentScope, let listed = scope.listings[root]?[dir],
           !(needsAllEntries && scope.partials[root]?.contains(dir) == true) { return listed }
        return liveChildren(ofDirectory: dir, root: root)
    }
}

/// ディスクに残す 1 件。印と、保存した時刻(古い結果を信じ続けないための印)と、検査結果の要約。
struct PersistedSlot<Value: Codable>: Codable {
    var stamp: FolderTreeIndex.Stamp
    var savedAt: Double
    var value: Value
}

/// ファイルごとの検査結果の覚え。印(`FolderTreeIndex.Stamp`)が前回と同じなら、内容を読み直さず前回の結果を返す。
/// 使うのは、周期・起動時の走査の中だけ(`FolderTreeIndex.isSharedScopeActive`)。
/// `Value` が `Codable` のものは、`ScanResultStore` を通してディスクにも残せる(再起動後の最初の走査でも読み直しを省く)。
final class FileResultCache<Value>: @unchecked Sendable {
    private struct Slot { var stamp: FolderTreeIndex.Stamp; var value: Value; var savedAt: Date }
    private let lock = NSLock()
    private var slots: [String: Slot] = [:]
    private let capacity: Int
    private var dirty = false
    /// ディスクに残してよい値か(例: 機密になりうる文字列を含む値は残さない)。
    private let persistable: (Value) -> Bool
    nonisolated(unsafe) private(set) var hits = 0
    nonisolated(unsafe) private(set) var misses = 0

    init(capacity: Int = 50_000, persistable: @escaping (Value) -> Bool = { _ in true }) {
        self.capacity = capacity
        self.persistable = persistable
    }

    /// 走査の範囲の外では `compute` をそのまま呼ぶ。範囲の中では、印が同じで、保存から `ScanResultStore.maxEntryAge` 以内なら前回の結果を返す。
    func value(forPath path: String, now: Date = Date(), compute: () -> Value?) -> Value? {
        guard FolderTreeIndex.isSharedScopeActive, let stamp = FolderTreeIndex.stamp(ofPath: path) else { return compute() }
        lock.lock()
        if let slot = slots[path], FolderTreeIndex.isUnchanged(slot.stamp, stamp), ScanResultStore.isFresh(slot.savedAt, now: now) {
            hits += 1
            lock.unlock()
            return slot.value
        }
        misses += 1
        lock.unlock()
        // 印は読む前に取る。読んでいる間に変わっても、次の印と合わないので読み直される。
        guard let value = compute() else { return nil }
        if FolderTreeIndex.isCacheable(stamp, now: now) {
            lock.lock()
            if slots.count >= capacity { slots.removeAll() }
            slots[path] = Slot(stamp: stamp, value: value, savedAt: now)
            dirty = true
            lock.unlock()
        }
        return value
    }

    func removeAll() { lock.lock(); slots.removeAll(); dirty = false; lock.unlock() }

    /// 試験用。覚えている件数。
    var count: Int { lock.lock(); defer { lock.unlock() }; return slots.count }

    var isDirty: Bool { lock.lock(); defer { lock.unlock() }; return dirty }
}

extension FileResultCache where Value: Codable {
    /// ディスクに残す分。今も覚えてよい印(直近に変わったもの、未来の更新時刻は除く)で、残してよい値だけ。
    func exportSlots(now: Date = Date(), clearDirty: Bool = true) -> [String: PersistedSlot<Value>] {
        lock.lock(); defer { lock.unlock() }
        var out: [String: PersistedSlot<Value>] = [:]
        for (path, slot) in slots where FolderTreeIndex.isCacheable(slot.stamp, now: now)
            && ScanResultStore.isFresh(slot.savedAt, now: now) && persistable(slot.value) {
            out[path] = PersistedSlot(stamp: slot.stamp, savedAt: slot.savedAt.timeIntervalSince1970, value: slot.value)
        }
        if clearDirty { dirty = false }
        return out
    }

    /// ディスクから戻す。古いもの、未来の保存時刻のもの、残してはならない値は入れない。今ある覚えは上書きしない。
    func restore(_ saved: [String: PersistedSlot<Value>], now: Date = Date()) {
        lock.lock(); defer { lock.unlock() }
        for (path, item) in saved where slots[path] == nil && slots.count < capacity {
            let at = Date(timeIntervalSince1970: item.savedAt)
            guard ScanResultStore.isFresh(at, now: now), persistable(item.value) else { continue }
            slots[path] = Slot(stamp: item.stamp, value: item.value, savedAt: at)
        }
    }
}

/// 検査結果の覚えを、再起動をまたいで残す。残すのは検査結果の要約だけで、ファイルの中身や scripts の文字列は書かない。
/// 古い結果を信じて検知を見逃さないための条件:
/// - アプリのビルド番号が保存時と違えば、全部捨てる(解析のコードが変わるため)。
/// - 各件は、今の印が保存した印と全部同じときだけ使う(`FileResultCache.value`)。
/// - 保存から `maxEntryAge` を過ぎた件は、使わず、読み直す。
/// - 壊れている、形が違う、大きすぎるファイルは、黙って捨てて空から始める。
final class ScanResultStore: @unchecked Sendable {
    static let shared = ScanResultStore()

    /// 保存した結果を使ってよい時間(秒)。試験で変える。
    nonisolated(unsafe) static var maxEntryAge: TimeInterval = 24 * 3600
    /// ファイル全体の大きさの上限。超えたら古い順に捨てる。
    nonisolated(unsafe) static var maxFileBytes = 8 * 1024 * 1024
    static let formatVersion = 1
    /// 書き込みの最小の間隔(秒)。終了時は間隔を問わない。
    nonisolated(unsafe) static var minWriteInterval: TimeInterval = 30

    static func isFresh(_ savedAt: Date, now: Date) -> Bool {
        let age = now.timeIntervalSince(savedAt)
        return age >= 0 && age < maxEntryAge
    }

    struct Payload: Codable {
        var version = ScanResultStore.formatVersion
        var build: String
        var lockfiles: [String: PersistedSlot<[PackageCveScanLanguages.WatchedDependency]>] = [:]
        var declaredNames: [String: PersistedSlot<Set<String>>] = [:]
        var manifests: [String: PersistedSlot<PackageCveScriptScan.PersistedManifest>] = [:]
        var nativeProbes: [String: PackageCveScriptScan.NativeProbe] = [:]

        var entryCount: Int { lockfiles.count + declaredNames.count + manifests.count + nativeProbes.count }
    }

    // MARK: 純粋な部分

    /// 書き出す。大きさの上限を超えるときは、保存時刻の古い順に、上限に収まるまで捨てる。
    static func encode(_ payload: Payload, maxBytes: Int = maxFileBytes) -> Data? {
        var payload = payload
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        while true {
            guard let data = try? encoder.encode(payload) else { return nil }
            if data.count <= maxBytes { return data }
            if payload.entryCount == 0 { return nil }
            payload = dropOldest(payload, fraction: 0.2)
        }
    }

    private enum Section { case lock, names, manifest, native }

    private static func dropOldest(_ payload: Payload, fraction: Double) -> Payload {
        var times: [(Double, Section, String)] = []
        for (k, v) in payload.lockfiles { times.append((v.savedAt, .lock, k)) }
        for (k, v) in payload.declaredNames { times.append((v.savedAt, .names, k)) }
        for (k, v) in payload.manifests { times.append((v.savedAt, .manifest, k)) }
        for (k, v) in payload.nativeProbes { times.append((v.savedAt, .native, k)) }
        times.sort { $0.0 < $1.0 }
        var out = payload
        for (_, section, key) in times.prefix(max(1, Int(Double(times.count) * fraction))) {
            switch section {
            case .lock: out.lockfiles[key] = nil
            case .names: out.declaredNames[key] = nil
            case .manifest: out.manifests[key] = nil
            case .native: out.nativeProbes[key] = nil
            }
        }
        return out
    }

    /// 読み込む。形が違う、壊れている、版・ビルド番号が違う、大きすぎるときは nil(空から始める)。
    static func decode(_ data: Data, build: String, maxBytes: Int = maxFileBytes) -> Payload? {
        guard data.count <= maxBytes + 1024 * 1024,
              let payload = try? JSONDecoder().decode(Payload.self, from: data),
              payload.version == formatVersion, payload.build == build, !build.isEmpty else { return nil }
        return payload
    }

    // MARK: 状態

    private let lock = NSLock()
    private var loaded = false
    private var lastWrite = Date.distantPast
    /// nil なら何もしない(試験の既定)。
    var url: URL?
    var build: String

    init(url: URL? = ScanResultStore.defaultURL, build: String = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "") {
        self.url = url
        self.build = build
    }

    static var defaultURL: URL? {
        // 単体試験の中では、利用者の保存先に触らない。
        if ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil { return nil }
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory() + "/Library/Application Support")
        return support.appendingPathComponent("RoamSwitch/scan_result_cache.json")
    }

    /// 試験用。読み込み済みの印を戻す(新しい「起動」を模す)。
    func resetForTesting() { lock.lock(); loaded = false; lastWrite = .distantPast; lock.unlock() }

    func loadOnce(now: Date = Date()) {
        lock.lock()
        if loaded { lock.unlock(); return }
        loaded = true
        let url = self.url, build = self.build
        lock.unlock()
        guard let url else { return }
        // 通常のファイルだけ(シンボリックリンクは読まない)。読めない、壊れているときは、黙って空から始める。
        var st = stat()
        guard lstat(url.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size <= Int64(Self.maxFileBytes + 1024 * 1024),
              let data = try? Data(contentsOf: url), let payload = Self.decode(data, build: build) else { return }
        PackageCveScanLanguages.parsedLockfileCache.restore(payload.lockfiles, now: now)
        TyposquatGuard.declaredNamesCache.restore(payload.declaredNames, now: now)
        PackageCveScriptScan.observedManifestCache.restore(payload.manifests, now: now)
        PackageCveScriptScan.restoreNativeProbes(payload.nativeProbes, now: now)
    }

    /// 変わっていれば、まとめて 1 回書く。`force` は間隔を問わない(アプリの終了時)。
    func saveIfNeeded(force: Bool = false, now: Date = Date()) {
        lock.lock()
        let url = self.url, build = self.build
        let due = force || now.timeIntervalSince(lastWrite) >= Self.minWriteInterval
        lock.unlock()
        guard let url, due else { return }
        let changed = PackageCveScanLanguages.parsedLockfileCache.isDirty || TyposquatGuard.declaredNamesCache.isDirty
            || PackageCveScriptScan.observedManifestCache.isDirty || PackageCveScriptScan.nativeProbesDirty
        guard changed else { return }
        var payload = Payload(build: build)
        payload.lockfiles = PackageCveScanLanguages.parsedLockfileCache.exportSlots(now: now)
        payload.declaredNames = TyposquatGuard.declaredNamesCache.exportSlots(now: now)
        payload.manifests = PackageCveScriptScan.observedManifestCache.exportSlots(now: now)
        payload.nativeProbes = PackageCveScriptScan.exportNativeProbes(now: now)
        guard !build.isEmpty, let data = Self.encode(payload) else { return }
        guard Self.writeAtomically(data, to: url) else { return }
        lock.lock(); lastWrite = now; lock.unlock()
    }

    /// 同じフォルダーの一時ファイルに 0600 で書いて、置き換える。途中で止まっても、前のファイルは壊れない。
    static func writeAtomically(_ data: Data, to url: URL) -> Bool {
        let directory = url.deletingLastPathComponent()
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let temporary = directory.appendingPathComponent(".scan_result_cache.\(UUID().uuidString).tmp")
            guard FileManager.default.createFile(atPath: temporary.path, contents: data, attributes: [.posixPermissions: 0o600]) else { return false }
            if FileManager.default.fileExists(atPath: url.path) {
                _ = try FileManager.default.replaceItemAt(url, withItemAt: temporary)
            } else {
                try FileManager.default.moveItem(at: temporary, to: url)
            }
            return true
        } catch { return false }
    }
}
