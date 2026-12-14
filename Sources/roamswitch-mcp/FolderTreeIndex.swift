// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.11 (build 247).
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
                             list: (String, String) -> [Entry]) -> Listing {
        var out: Listing = [:]
        var total = 0
        var stack: [(dir: String, depth: Int)] = [(root, 0)]
        while let (dir, depth) = stack.popLast() {
            if out[dir] != nil { continue }
            if total >= maxEntries { break }
            let children = list(dir, root)
            out[dir] = children
            total += children.count
            guard depth < maxDepth else { continue }
            // 一覧の順に処理するため、逆順に積む。
            for entry in children.reversed() where entry.kind == .directory && !skip.contains(entry.name) {
                stack.append((entry.path, depth + 1))
            }
        }
        return out
    }

    /// ファイルの「変わっていない」の判定に使う印。内容を読まずに、読み直すかどうかを決める。
    struct Stamp: Equatable {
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
    private var builtAt: [String: Date] = [:]
    private var generation = 0

    init() {}

    /// 監視が、木の形や対象のファイルが変わったかもしれない変更を見たとき。次の周期の走査で、索引を作り直す。
    func invalidate() {
        lock.lock()
        generation += 1
        listings.removeAll()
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
    private static func countLiveRead() { counterLock.lock(); liveReads += 1; counterLock.unlock() }

    /// ディレクトリを実際に読む(回数を数える)。
    static func liveChildren(ofDirectory dir: String, root: String) -> [Entry] {
        countLiveRead()
        return SafeScanFS.children(ofDirectory: dir, root: root)
    }

    /// `folders` の索引を用意する。有効な索引があればそれを使い、なければ 1 回だけ探索して作る。
    func prepare(folders: [String], now: Date = Date(),
                 list: @escaping (String, String) -> [Entry] = { FolderTreeIndex.liveChildren(ofDirectory: $0, root: $1) }) -> [String: Listing] {
        var roots: [String] = []
        for folder in folders {
            guard let root = SafeScanFS.canonicalPath(folder), !roots.contains(root) else { continue }
            roots.append(root)
        }
        buildLock.lock()
        defer { buildLock.unlock() }
        var result: [String: Listing] = [:]
        for root in roots {
            lock.lock()
            let known = listings[root]
            let fresh = builtAt[root].map { now.timeIntervalSince($0) < Self.timeToLive } ?? false
            let startedGeneration = generation
            lock.unlock()
            if let known, fresh { result[root] = known; continue }
            let built = Self.buildListing(root: root, list: list)
            result[root] = built
            lock.lock()
            // 作っている間に変更の通知があったときは、この走査では使うが、覚えない。
            if generation == startedGeneration {
                listings[root] = built
                builtAt[root] = now
            }
            lock.unlock()
        }
        return result
    }

    // MARK: 走査の範囲(スレッドごと)

    private final class Scope {
        let listings: [String: Listing]
        init(_ listings: [String: Listing]) { self.listings = listings }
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
        let prepared = prepare(folders: folders)
        let dict = Thread.current.threadDictionary
        let previous = dict[Self.scopeKey]
        dict[Self.scopeKey] = Scope(prepared)
        defer { if let previous { dict[Self.scopeKey] = previous } else { dict.removeObject(forKey: Self.scopeKey) } }
        return body()
    }

    /// 検査が子を引くときの入口。`SafeScanFS.children(ofDirectory:root:)` と同じ結果を返す。
    static func children(ofDirectory dir: String, root: String) -> [Entry] {
        if let listed = currentScope?.listings[root]?[dir] { return listed }
        return liveChildren(ofDirectory: dir, root: root)
    }
}

/// ファイルごとの検査結果の覚え。印(`FolderTreeIndex.Stamp`)が前回と同じなら、内容を読み直さず前回の結果を返す。
/// 使うのは、周期・起動時の走査の中だけ(`FolderTreeIndex.isSharedScopeActive`)。プロセスのメモリだけで、保存しない。
final class FileResultCache<Value>: @unchecked Sendable {
    private struct Slot { var stamp: FolderTreeIndex.Stamp; var value: Value }
    private let lock = NSLock()
    private var slots: [String: Slot] = [:]
    private let capacity: Int
    nonisolated(unsafe) private(set) var hits = 0
    nonisolated(unsafe) private(set) var misses = 0

    init(capacity: Int = 50_000) { self.capacity = capacity }

    /// 走査の範囲の外では `compute` をそのまま呼ぶ。範囲の中では、印が同じなら前回の結果を返す。
    func value(forPath path: String, now: Date = Date(), compute: () -> Value?) -> Value? {
        guard FolderTreeIndex.isSharedScopeActive, let stamp = FolderTreeIndex.stamp(ofPath: path) else { return compute() }
        lock.lock()
        if let slot = slots[path], FolderTreeIndex.isUnchanged(slot.stamp, stamp) {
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
            slots[path] = Slot(stamp: stamp, value: value)
            lock.unlock()
        }
        return value
    }

    func removeAll() { lock.lock(); slots.removeAll(); lock.unlock() }
}
