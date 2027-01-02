// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.23 (build 263).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// The apps the macOS application firewall has been told to let in (System Settings > Network > Firewall > Options, or
/// `socketfilterfw --add`), as `socketfilterfw --listapps` prints them.
///
/// RoamSwitch's "標準保護" and "ロックダウン" turn on "block all incoming connections". An app on this list is still
/// let in under that setting: measured on 2026-11-02, Docker Desktop (`/Applications/Docker.app`, "Allow incoming
/// connections") published ports 3000 and 8000 on `0.0.0.0` and a Sensor on the same LAN reached both while the menu
/// said "ファイアウォールにより外部遮断中". The menu and the port audit use this to tell such a listener from one the
/// firewall really holds back.
enum FirewallAllowList {
    struct Entry: Equatable {
        let path: String
        let allowsIncoming: Bool
    }

    /// Parses the output of `socketfilterfw --listapps`:
    /// ```
    /// Total number of apps = 34
    /// 1 : /Applications/Docker.app
    ///              (Allow incoming connections)
    /// 2 : /Applications/Some Tool.app
    ///              (Block incoming connections)
    /// ```
    /// A path can contain spaces. An entry without a recognisable state line is not counted as allowing.
    static func parse(_ text: String) -> [Entry] {
        var entries: [Entry] = []
        var pendingPath: String?
        for rawLine in text.components(separatedBy: "\n") {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if let colon = line.range(of: " : "), Int(line[line.startIndex..<colon.lowerBound]) != nil {
                if let path = pendingPath { entries.append(Entry(path: path, allowsIncoming: false)) }
                pendingPath = String(line[colon.upperBound...]).trimmingCharacters(in: .whitespaces)
            } else if line.hasPrefix("("), let path = pendingPath {
                entries.append(Entry(path: path, allowsIncoming: line.lowercased().contains("allow incoming")))
                pendingPath = nil
            }
        }
        if let path = pendingPath { entries.append(Entry(path: path, allowsIncoming: false)) }
        return entries
    }

    /// Whether `executablePath` is inside an entry that allows incoming connections. An entry is an app bundle or a
    /// program; the match is on whole path components, so `/Applications/Docker.app` covers
    /// `/Applications/Docker.app/Contents/MacOS/com.docker.backend` and not `/Applications/Docker.app2/x`.
    static func allowsIncoming(executablePath: String?, entries: [Entry]) -> Bool {
        guard let executablePath, !executablePath.isEmpty else { return false }
        let target = (executablePath as NSString).standardizingPath
        return entries.contains { entry in
            guard entry.allowsIncoming else { return false }
            let base = (entry.path as NSString).standardizingPath
            return target == base || target.hasPrefix(base.hasSuffix("/") ? base : base + "/")
        }
    }

    static let socketfilterfw = "/usr/libexec/ApplicationFirewall/socketfilterfw"

    private static var cache: (at: Date, entries: [Entry])?
    /// 続けて読めなかったときに、すぐ読み直さないための時刻。
    private static var failedAt: Date?
    static let retryAfterFailure: TimeInterval = 30
    private static var refreshing = false
    private static let lock = NSLock()

    /// いまの一覧。`socketfilterfw --listapps`(root は不要)で読み、30 秒使う。読めなければ前回の一覧、前回もなければ nil(分からない)。
    ///
    /// 画面の処理では、読み終わるのを待たずに前回の一覧を返し、古ければ裏で読み直す。ポートを測るたびに `refresh` で
    /// 読んでおくので、前回の一覧は、画面に出ているポートの一覧と同じころのもの。一度も読めていないときは、空ではなく nil を返す
    /// (空を返すと、届くポートを「遮断中」と見せる)。読めなかったすぐあとは、読み直さない。
    static func current(maxAge: TimeInterval = 30, onMain: Bool = Thread.isMainThread, runner: @escaping CommandRunner = SystemCommand.run) -> [Entry]? {
        lock.lock()
        let last = cache, failed = failedAt
        lock.unlock()
        if let last, Date().timeIntervalSince(last.at) < maxAge { return last.entries }
        if let failed, abs(Date().timeIntervalSince(failed)) < retryAfterFailure { return last?.entries }
        if onMain {
            refreshInBackground(runner: runner)
            return last?.entries
        }
        return refresh(runner: runner)
    }

    /// 読み直す。画面の処理の外で呼ぶ。
    @discardableResult
    static func refresh(runner: CommandRunner = SystemCommand.run) -> [Entry]? {
        let started = Date()
        guard let out = runner(socketfilterfw, ["--listapps"]), out.status == 0 else {
            lock.lock(); defer { lock.unlock() }
            failedAt = Date()
            return cache?.entries
        }
        let entries = parse(out.stdout)
        lock.lock(); defer { lock.unlock() }
        failedAt = nil
        // 先に始めて遅れて終わった読み取りで、新しい一覧を上書きしない。
        if let cache, cache.at > started { return cache.entries }
        cache = (started, entries)
        return entries
    }

    private static func refreshInBackground(runner: @escaping CommandRunner) {
        lock.lock()
        let busy = refreshing
        refreshing = true
        lock.unlock()
        guard !busy else { return }
        DispatchQueue.global(qos: .userInitiated).async {
            refresh(runner: runner)
            lock.lock()
            refreshing = false
            lock.unlock()
        }
    }

    /// nil: 一覧を一度も読めておらず、分からない。
    static func allowsIncoming(executablePath: String?) -> Bool? {
        current().map { allowsIncoming(executablePath: executablePath, entries: $0) }
    }

    /// 試験のために、読んだものを忘れる。
    static func forget() {
        lock.lock(); defer { lock.unlock() }
        (cache, failedAt) = (nil, nil)
    }
}
