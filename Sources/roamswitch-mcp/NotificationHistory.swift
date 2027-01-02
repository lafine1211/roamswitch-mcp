// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.22 (build 262).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// Persisted, time-bounded log of every notification RoamSwitch has sent —
/// so a user (or an AI agent, via MCP) can review "what fired in the last
/// week" instead of having to catch and read each alert live. Entries older
/// than `retention` are pruned on every write, so storage stays small and
/// bounded without a separate cleanup job. Mirrors
/// `roamswitch_core::notification_history` in the Linux edition.
///
/// 置き場所は `~/Library/Application Support/RoamSwitch/notification-history.json`。前の版は設定(`NotificationHistoryV1`)に置いていた。
///
/// In `Shared` so the watchdog, a process of its own, records its restart notices here too.
public struct NotificationHistoryEntry: Codable, Identifiable, Equatable {
    public var id: String { timestamp + title }
    /// ISO 8601, so entries sort lexicographically in the same order as
    /// chronologically.
    public let timestamp: String
    /// The title and body as rendered when the notification was sent, in the language of that moment. Kept for every
    /// reader that knows only these keys (the CSV export, the forwarder, older versions); entries written before
    /// `text` existed have only these.
    public var title: String
    public var body: String
    /// The same title and body without a language (`NotificationText`), so a reader shows the entry in the language
    /// set now. `nil` for older entries and for text no catalog entry matched; those are shown as stored.
    public var text: NotificationTexts? = nil
    /// 見張りの知らせで、画面にまだ見せていないもの。見せるか読み取ったら nil に戻す。
    var unshown: Bool? = nil
    /// `unshown` のうち、出してはみたが、画面に出たかを確かめられなかったもの。
    var unconfirmed: Bool? = nil
}

public enum NotificationHistory {
    /// 前の版が使っていた、設定の中の場所。
    private static let key = "RoamSwitch.NotificationHistoryV1"
    static func filePath(defaults: UserDefaults? = nil) -> String { MovedRecord.path("notification-history.json", defaults: defaults) }
    static let retention: TimeInterval = 7 * 24 * 3600
    private static let formatter = ISO8601DateFormatter()

    /// The app's own preferences domain, read and written alike by the app and by the MCP server (a separate
    /// process whose `.standard` is another, empty domain). Tests pass a scratch suite instead.
    private static func store(_ defaults: UserDefaults?) -> UserDefaults { defaults ?? defaultDomain(underTests: underTests) }

    static func defaultDomain(underTests: Bool) -> UserDefaults { underTests ? testScratch : appDomain }

    /// The app's preferences domain (`AppLanguage.sharedDefaults`), named here so the watchdog can use it too.
    /// Same name as `AppLanguage.preferencesDomain` (this file is also built into the watchdog, which has no `AppLanguage`):
    /// the unit-test host has its own bundle ID in the `Test` configuration, and the real domain is never named there.
    private static let appDomain: UserDefaults = {
        var name = "com.tetsuharu.RoamSwitch"
        if NSClassFromString("XCTestCase") != nil, let host = Bundle.main.bundleIdentifier { name = host }
        // The process's own bundle ID as a suite name is refused with a warning (the app and its command line): `.standard` is that domain.
        if name == Bundle.main.bundleIdentifier { return .standard }
        return UserDefaults(suiteName: name) ?? .standard
    }()

    /// A unit-test run is hosted by the app itself, so its `.sharedDefaults` is the installed app's own domain: every
    /// notification a test raised (clipboard, DYLD, USB ...) landed in the owner's real history. Under XCTest the
    /// history goes to a scratch suite instead, emptied when the run starts.
    private static let underTests = NSClassFromString("XCTestCase") != nil
    private static let testScratch: UserDefaults = {
        let suite = "com.tetsuharu.RoamSwitch.xctest-history"
        let d = UserDefaults(suiteName: suite) ?? .standard
        d.removePersistentDomain(forName: suite)
        return d
    }()

    private typealias Read = (entries: [NotificationHistoryEntry], unreadable: Bool)

    private static func decode(_ data: Data) -> [NotificationHistoryEntry]? {
        guard let checked = try? OutsideJSON.checked(data, maxDepth: OutsideJSON.maxRecursiveDepth) else { return nil }
        return try? JSONDecoder().decode([NotificationHistoryEntry].self, from: checked)
    }

    /// 最後に読んだか書いたファイルと、その中身。通知のたびに全体を読み直さないため。
    private struct Cached { var path: String, stamp: [Int], entries: [NotificationHistoryEntry] }
    private static var cached: Cached?
    private static let cacheLock = NSLock()

    private static func stamp(_ path: String) -> [Int]? {
        var st = stat()
        guard lstat(path, &st) == 0 else { return nil }
        return [Int(st.st_ino), Int(st.st_size), st.st_mtimespec.tv_sec, st.st_mtimespec.tv_nsec, st.st_ctimespec.tv_sec, st.st_ctimespec.tv_nsec]
    }

    private static func readFile(_ path: String) -> Read {
        // 読む前に控える。読んでいるあいだに変わったら、次は読み直す。
        guard let stamp = stamp(path) else { return ([], errno != ENOENT) }
        cacheLock.lock()
        let hit = cached.flatMap { $0.path == path && $0.stamp == stamp ? $0.entries : nil }
        cacheLock.unlock()
        if let hit { return (hit, false) }
        switch MovedRecord.read(path) {
        case .missing: return ([], false)
        case .unreadable: return ([], true)
        case .loaded(let data):
            guard let entries = decode(data) else { return ([], true) }
            cacheLock.lock()
            cached = Cached(path: path, stamp: stamp, entries: entries)
            cacheLock.unlock()
            return (entries, false)
        }
    }

    /// 設定に残っている、前の版の履歴。ないときは nil。
    private static func readOld(_ defaults: UserDefaults?) -> Read? {
        let d = store(defaults)
        guard d.object(forKey: key) != nil else { return nil }
        guard let data = d.data(forKey: key), let entries = decode(data) else { return ([], true) }
        return (entries, false)
    }

    /// `unreadable`: a value is stored but it is not a history (damaged, another type). The list is then empty because
    /// nothing could be read, not because nothing was sent. No value at all is an empty, readable history.
    /// まだ移していない前の版の履歴があれば、合わせて返す。
    private static func readRaw(_ defaults: UserDefaults?) -> Read {
        let file = readFile(filePath(defaults: defaults))
        guard let old = readOld(defaults) else { return file }
        return (merged(old.entries, file.entries), old.unreadable || file.unreadable)
    }

    /// 同じ知らせは 1 件にする。両方にあれば、`newer` のものを残す。
    private static func merged(_ old: [NotificationHistoryEntry], _ newer: [NotificationHistoryEntry]) -> [NotificationHistoryEntry] {
        guard !old.isEmpty else { return newer }
        guard !newer.isEmpty else { return old }
        func same(_ e: NotificationHistoryEntry) -> [String] { [e.timestamp, e.title, e.body] }
        let have = Set(newer.map(same))
        let all = old.filter { !have.contains(same($0)) } + newer
        return all.enumerated().sorted { ($0.element.timestamp, $0.offset) < ($1.element.timestamp, $1.offset) }.map(\.element)
    }

    /// 前の版が設定に残した履歴を、ファイルへ移す。書いたものを読み直し、同じと確かめてから、設定から消す。
    private static func moveOld(_ defaults: UserDefaults?) {
        let d = store(defaults), path = filePath(defaults: defaults)
        for k in backupKeys(d) { MovedRecord.moveAside(key: k, defaults: d, path: path) }
        guard let old = readOld(defaults) else { return }
        if old.unreadable { MovedRecord.moveAside(key: key, defaults: d, path: path); return }
        let file = readFile(path)
        guard !file.unreadable else { return }
        let now = Date()
        guard let data = capped(merged(old.entries, file.entries).filter { isWithinRetention($0, now: now) }),
              MovedRecord.write(data, to: path, sync: true), case .loaded(let back) = MovedRecord.read(path), back == data else { return }
        d.removeObject(forKey: key)
    }

    /// アプリの起動時に、前の版の履歴を移す。次の通知を待たない。
    static func moveOldHistory(defaults: UserDefaults? = nil) {
        guard store(defaults).object(forKey: key) != nil || !backupKeys(store(defaults)).isEmpty else { return }
        locked { moveOld(defaults) }
    }

    /// 前の版が、読めなかった履歴を残した場所。
    private static func backupKeys(_ d: UserDefaults) -> [String] {
        let plain = key + ".unreadable"
        return d.dictionaryRepresentation().keys.filter { $0 == plain || $0.hasPrefix(plain + ".") }.sorted()
    }

    private static func save(_ entries: [NotificationHistoryEntry], _ defaults: UserDefaults?) {
        let path = filePath(defaults: defaults)
        guard let (kept, data) = cappedEntries(entries), MovedRecord.write(data, to: path), let stamp = stamp(path) else { return }
        cacheLock.lock()
        cached = Cached(path: path, stamp: stamp, entries: kept)
        cacheLock.unlock()
    }

    /// 残す大きさと件数の上限。通知のたびに全体を書き直すので、超えたら古いものから捨てる。
    static let maxStoredBytes = 2_000_000
    static let maxStoredEntries = 5_000
    static let maxEntryBytes = 40_000

    private static func cut(_ s: String) -> String { s.utf8.count > 10_000 ? s.prefix(3_000) + "…" : s }

    /// `entries` encoded, without the oldest ones when the whole is over `maxBytes`.
    static func capped(_ entries: [NotificationHistoryEntry], maxBytes: Int = maxStoredBytes) -> Data? { cappedEntries(entries, maxBytes: maxBytes)?.data }

    private static func cappedEntries(_ entries: [NotificationHistoryEntry], maxBytes: Int = maxStoredBytes) -> (kept: [NotificationHistoryEntry], data: Data)? {
        var kept = Array(entries.suffix(maxStoredEntries))
        while true {
            guard let data = try? JSONEncoder().encode(kept) else { return nil }
            if data.count <= maxBytes || kept.count <= 1 { return (kept, data) }
            // Keep about the share that fits, with a margin, the newest (at the end).
            let share = Double(maxBytes) * 0.9 / Double(data.count)
            kept = Array(kept.suffix(max(1, min(kept.count - 1, Int(Double(kept.count) * share)))))
        }
    }

    /// 件数が多いと日時の解釈に時間がかかるので、いつもの形なら文字のまま比べる。
    private static func withinRetention(_ entries: [NotificationHistoryEntry], now: Date) -> [NotificationHistoryEntry] {
        let oldest = formatter.string(from: now.addingTimeInterval(-retention))
        return entries.filter { e in
            let u = Array(e.timestamp.utf8)
            let usual = u.count == 20 && u[4] == 45 && u[7] == 45 && u[10] == 84 && u[19] == 90
                && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18].allSatisfy { (48...57).contains(u[$0]) }
            return usual ? e.timestamp >= oldest : isWithinRetention(e, now: now)
        }
    }

    static func isWithinRetention(_ entry: NotificationHistoryEntry, now: Date) -> Bool {
        guard let t = formatter.date(from: entry.timestamp) else {
            // An unparseable timestamp shouldn't silently vanish from the
            // log — keep it and let a human notice the malformed entry.
            return true
        }
        return now.timeIntervalSince(t) <= retention
    }

    /// Called with every recorded notification: the title and body as shown, and the same without a language (`nil`
    /// when none was found). The app sets it to hand the notification to the opt-in forwarder (`EventForwarder`),
    /// which sends it in English; it stays `nil` in the targets that only read the history.
    public static var recordObserver: ((String, String, NotificationTexts?) -> Void)?

    /// Turns a title and body rendered in the current language into `NotificationTexts` (the app sets it to its
    /// catalog parser, `NotificationTextParser`). `nil` in a process without the catalog: the text is kept as rendered.
    public static var textResolver: ((String, String) -> NotificationTexts?)?

    /// Records one notification and prunes anything older than `retention`. `text` is the same title and body without
    /// a language; when it is not given, `textResolver` finds it from the rendered text.
    /// `forward: false` keeps the entry in the history only: `recordObserver` (the opt-in forwarder) is not told. The default forwards, as before.
    public static func record(title: String, body: String, text: NotificationTexts? = nil, defaults: UserDefaults? = nil, forward: Bool = true,
                              unshown: Bool = false, unconfirmed: Bool = false) {
        let resolved = text ?? textResolver?(title, body)
        let now = Date()
        // 1 件だけで上限を使い切らないように切る。切ったものは、言語を替えて出し直せない。
        let tooLong = title.utf8.count + body.utf8.count > maxEntryBytes
        let entry = (title: tooLong ? cut(title) : title, body: tooLong ? cut(body) : body, text: tooLong ? nil : resolved)
        // One thread at a time reads, adds and saves: alerts raised together (several detectors reacting to one event)
        // would otherwise all start from the same stored list and keep only the last one's addition.
        // アプリ、MCP サーバー、見張り役は別のプロセスで、同じ履歴を書く。読んでから書くまでを、プロセスの間でも通しで行う。
        // 排他が取れなくても、これまでどおり書く(1 件が重なって消えるおそれより、記録がまったく残らないことを避ける)。
        let added = locked { () -> Bool in
            moveOld(defaults)
            let read = readRaw(defaults)
            if read.unreadable {
                // 読めないファイルは、写しを残せたときだけ、この 1 件から始め直す。
                let path = filePath(defaults: defaults)
                guard StoredRecordFile.setAside(path, maxBytes: MovedRecord.maxFileBytes, now: now) else {
                    PublicLogText.log("RoamSwitch: the notification history could not be read nor copied aside; not saving over it")
                    return false
                }
            }
            var entries = withinRetention(read.entries, now: now)
            let stamp = formatter.string(from: now)
            // The same notice raised twice in the same second is one entry. A different body is a different event: kept.
            if entries.contains(where: { $0.timestamp == stamp && $0.title == entry.title && $0.body == entry.body }) {
                return false
            }
            entries.append(NotificationHistoryEntry(timestamp: stamp, title: entry.title, body: entry.body, text: entry.text, unshown: unshown || unconfirmed ? true : nil, unconfirmed: unconfirmed ? true : nil))
            save(entries, defaults)
            return true
        }
        guard added else { return }
        if forward { recordObserver?(title, body, resolved) }
    }

    /// 残した知らせが、出すところで断られた。一番新しい同じ知らせに「まだ見せていない」印を付ける。
    static func markUnshown(title: String, body: String, defaults: UserDefaults? = nil) {
        change(defaults) { entries in
            guard let i = entries.lastIndex(where: { ($0.title == title && $0.body == body) || ($0.title == cut(title) && $0.body == cut(body)) }) else { return false }
            entries[i].unshown = true
            return true
        }
    }

    /// まだ見せていない知らせを古い順に返し、印を消す。
    static func takeUnshown(defaults: UserDefaults? = nil) -> [NotificationHistoryEntry] {
        var taken: [NotificationHistoryEntry] = []
        change(defaults) { entries in
            let now = Date()
            for i in entries.indices where entries[i].unshown == true {
                if isWithinRetention(entries[i], now: now) { taken.append(entries[i]) }
                entries[i].unshown = nil
                entries[i].unconfirmed = nil
            }
            return !taken.isEmpty
        }
        return taken
    }

    /// 残っている履歴を、読んでから書くまで通しで直す。読めない履歴には触れない。
    private static func change(_ defaults: UserDefaults?, _ edit: (inout [NotificationHistoryEntry]) -> Bool) {
        locked {
            moveOld(defaults)
            let read = readRaw(defaults)
            var entries = read.entries
            guard !read.unreadable, edit(&entries) else { return }
            save(entries, defaults)
        }
    }

    private static let recordLock = NSLock()

    private static func locked<T>(_ body: () -> T) -> T {
        recordLock.lock()
        defer { recordLock.unlock() }
        return AtomicFile.withLock(AtomicFile.preferencesLockPath("notification-history"), waitingUpTo: 1) { _ in body() }
    }

    /// Returns entries within `retention`, most recent first.
    public static func load(defaults: UserDefaults? = nil) -> [NotificationHistoryEntry] {
        loadWithState(defaults: defaults).entries
    }

    /// `load` and whether the stored history could not be read (then `entries` is empty and does NOT mean that no
    /// notification was sent).
    public static func loadWithState(defaults: UserDefaults? = nil) -> (entries: [NotificationHistoryEntry], unreadable: Bool) {
        let now = Date()
        let read = readRaw(defaults)
        return (withinRetention(read.entries, now: now).reversed(), read.unreadable)
    }
}
