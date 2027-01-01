// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.20 (build 256).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import CryptoKit
import Foundation

/// A log template flagged as anomalous by `LogTemplateAnalyzer.analyze`
/// (either never seen before, relative to the persisted baseline, or a
/// statistical frequency outlier within the current audit run). Mirrors
/// `TemplateAnomalySummary` in roamswitch-linux's `models.rs`.
public struct LogTemplateAnomaly: Codable, Identifiable, Equatable {
    public var id: String { template }
    public let template: String
    public let example: String
    public let count: Int
    public let zScore: Double
    public let isNew: Bool
    /// How many runs (including this one) `template` has now been observed
    /// in, and whether that's enough to trust its own historical baseline
    /// rather than a same-run cross-template comparison. Lets a reader
    /// distinguish "still learning this pattern's normal frequency" from
    /// "this deviates from an already-established baseline".
    public let ownHistoryObservations: Int
    public let ownHistoryMature: Bool
}

/// Running per-template frequency baseline — "how many times has this
/// template historically appeared per audit run" — updated incrementally
/// with Welford's online algorithm (no need to retain a full time series).
/// Mirrors `TemplateFrequencyStats` in roamswitch-linux's `log_template.rs`;
/// see that file's doc comment for the full rationale (a recurring-but-
/// legitimate pattern, e.g. a daily cron job, should stop being flagged once
/// its typical volume is learned, instead of re-alerting forever just
/// because it looks bursty relative to whatever else happened to log that
/// hour).
public struct TemplateFrequencyStats: Codable, Equatable {
    public var observations: Int = 0
    public var mean: Double = 0
    /// Sum of squared differences from the running mean (Welford's `M2`).
    public var m2: Double = 0

    mutating func update(_ newCount: Double) {
        observations += 1
        let delta = newCount - mean
        mean += delta / Double(observations)
        let delta2 = newCount - mean
        m2 += delta * delta2
    }

    func stddev(floor: Double) -> Double {
        max((m2 / Double(observations)).squareRoot(), floor)
    }

    /// Z-score of `count` against this template's own history, once there's
    /// enough of it to trust (`LogTemplateAnalyzer.minObservationsForOwnBaseline`).
    func zScore(count: Int, minObservations: Int, stddevFloor: Double) -> Double? {
        guard observations >= minObservations else { return nil }
        return (Double(count) - mean) / stddev(floor: stddevFloor)
    }
}

/// Groups `SecurityLogEvent.message` values into templates by masking their
/// variable parts (IPv4 addresses, long hex/hash-like tokens, bare numbers),
/// then flags templates that are either never-before-seen (relative to a
/// persisted baseline) or a statistical frequency outlier within this run.
///
/// A full Drain-style prefix tree is unnecessary at the volumes a single
/// audit run sees (at most a few hundred events); a plain dictionary keyed
/// by the masked template string is sufficient.
public enum LogTemplateAnalyzer {
    private static let ipv4Regex = try! NSRegularExpression(pattern: #"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"#)
    // `0x`-prefixed pointer/object addresses (XPC connection IDs, ObjC/Swift
    // runtime debug identifiers) must be masked *before* `hexRegex` below:
    // "0x" is itself all word characters running straight into the hex
    // digits that follow with no transition, so `\b` never fires between
    // the "x" and the first hex digit — `hexRegex` can only ever match
    // starting at the "0" (immediately broken by the non-hex "x"), so the
    // address never gets masked at all. Same root cause as the digit-fusion
    // bug fixed for `numRegex` below, a different concrete shape of it.
    // Found live 2026-09-11: `[0xbb38aae40] invalidated because the current
    // process cancelled the connection by calling xpc_connection_cancel()`
    // never stabilized into a known template since the address changes
    // every XPC connection.
    private static let hexPointerRegex = try! NSRegularExpression(pattern: #"0x[0-9a-fA-F]{4,}"#)
    private static let hexRegex = try! NSRegularExpression(pattern: #"\b[0-9a-fA-F]{8,}\b"#)
    // No `\b` around the digits: `\b` only fires at a word/non-word
    // transition, so a digit run fused directly onto a letter with no
    // separator (a duration like "3h17m58s", or an ISO8601 timestamp's
    // "...T04:..." day/hour boundary) is all word characters end-to-end and
    // never matched — those digits passed straight through unmasked,
    // permanently defeating template collapsing for any line containing
    // one. Found 2026-09-11 while porting the identical fix verified live
    // against roamswitch-linux's own production server (`log_template.rs`):
    // 691 already-"known" templates there collapsed to 285 (59%) purely
    // from fixing this.
    private static let numRegex = try! NSRegularExpression(pattern: #"\d+"#)

    /// Minimum occurrences within a single run before a frequency spike is
    /// considered meaningful.
    private static let minSpikeCount = 3
    /// Same Z-score threshold used by the local-LLM log pipeline that
    /// inspired this feature (note.com/aoi_localai).
    private static let zScoreThreshold = 3.0
    private static let maxAnomalies = 10
    /// How many prior runs a template needs before its own history
    /// (`TemplateFrequencyStats`) is trusted for spike-scoring. Below this,
    /// a template falls back to the cross-template comparison below, same
    /// as before per-template history existed, so a genuinely new attack
    /// pattern is never under-covered during its first few sightings.
    public static let minObservationsForOwnBaseline = 3
    /// Floor on a template's own historical stddev, so a template that has
    /// happened at *exactly* the same count on every prior run (stddev == 0)
    /// doesn't turn a trivial +/-1 fluctuation into a division-by-near-zero,
    /// infinite-looking z-score.
    private static let minOwnStddev = 1.0

    /// `message` is expected to already be timestamp-free (as
    /// `SecurityLogEvent.message` is, unlike Linux's raw journalctl lines).
    public static func extractTemplate(_ message: String) -> String {
        func replace(_ regex: NSRegularExpression, in text: String, with template: String) -> String {
            let range = NSRange(text.startIndex..<text.endIndex, in: text)
            return regex.stringByReplacingMatches(in: text, options: [], range: range, withTemplate: template)
        }
        var result = replace(ipv4Regex, in: message, with: "<IP>")
        result = replace(hexPointerRegex, in: result, with: "<HEX>")
        result = replace(hexRegex, in: result, with: "<HEX>")
        result = replace(numRegex, in: result, with: "<NUM>")
        return shortened(result)
    }

    /// 基準に残すひな型の長さの上限。
    static let maxTemplateLength = 300

    /// 長いひな型は切る。切った先が違うものを同じにしないよう、全体から作った値を後ろに付ける。
    static func shortened(_ template: String) -> String {
        guard template.utf8.count > maxTemplateLength, template.count > maxTemplateLength else { return template }
        return template.prefix(maxTemplateLength) + "…#" + String(format: "%016llx", LogTemplateBaseline.hash(template))
    }

    /// A template's own history is used for the frequency check once it has
    /// enough observations (`minObservationsForOwnBaseline`) — this is what
    /// lets a recurring-but-legitimate pattern stop being flagged once its
    /// typical volume is learned. A template still building up history
    /// instead falls back to a cross-template comparison (this run's other
    /// template counts), the same method used before per-template history
    /// existed.
    public static func analyze(
        messages: [String],
        knownTemplates: Set<String>,
        baselineCaptured: Bool,
        frequencyHistory: [String: TemplateFrequencyStats]
    ) -> (anomalies: [LogTemplateAnomaly], updatedKnown: Set<String>, updatedHistory: [String: TemplateFrequencyStats]) {
        var counts: [String: (count: Int, example: String)] = [:]
        for message in messages where !message.trimmingCharacters(in: .whitespaces).isEmpty {
            let template = extractTemplate(message)
            if var entry = counts[template] {
                entry.count += 1
                counts[template] = entry
            } else {
                counts[template] = (1, message)
            }
        }

        var updatedKnown = knownTemplates
        var updatedHistory = frequencyHistory
        for (template, entry) in counts {
            updatedKnown.insert(template)
            var stats = updatedHistory[template] ?? TemplateFrequencyStats()
            stats.update(Double(entry.count))
            updatedHistory[template] = stats
        }

        // Cross-template comparison (this run's own distribution of
        // counts), used as a fallback only for templates whose own history
        // isn't mature yet.
        let total = counts.values.reduce(0) { $0 + $1.count }
        let crossMean = Double(total) / Double(max(counts.count, 1))
        let crossVariance = counts.values.reduce(0.0) { acc, entry in
            let d = Double(entry.count) - crossMean
            return acc + d * d
        } / Double(max(counts.count, 1))
        let crossStddev = crossVariance.squareRoot()

        var anomalies: [LogTemplateAnomaly] = counts.compactMap { template, entry in
            let ownZScore = frequencyHistory[template]?.zScore(
                count: entry.count,
                minObservations: minObservationsForOwnBaseline,
                stddevFloor: minOwnStddev
            )
            let zScore = ownZScore ?? (crossStddev > 0 ? (Double(entry.count) - crossMean) / crossStddev : 0)
            let isNew = baselineCaptured && !knownTemplates.contains(template)
            let isSpike = entry.count >= minSpikeCount && zScore > zScoreThreshold
            guard isNew || isSpike else { return nil }
            let observations = updatedHistory[template]?.observations ?? 0
            let isMature = observations >= minObservationsForOwnBaseline
            return LogTemplateAnomaly(
                template: template, example: entry.example, count: entry.count, zScore: zScore, isNew: isNew,
                ownHistoryObservations: observations, ownHistoryMature: isMature
            )
        }

        anomalies.sort { $0.zScore > $1.zScore }
        if anomalies.count > maxAnomalies {
            anomalies = Array(anomalies.prefix(maxAnomalies))
        }
        return (anomalies, updatedKnown, updatedHistory)
    }

    // MARK: - 基準の保存
    //
    // 置き場所は `~/Library/Application Support/RoamSwitch/log-audit-baseline.json`。アプリの定期監査と MCP サーバーの
    // `audit_security_logs` が同じものを使う。前の版は、アプリの設定に置いていた。

    static func filePath(defaults: UserDefaults? = nil) -> String { MovedRecord.path("log-audit-baseline.json", defaults: defaults) }

    /// 前の版が使っていた、設定の中の場所。
    enum OldKey {
        static let known = "RoamSwitch.LogTemplateBaseline.KnownTemplatesV1"
        static let captured = "RoamSwitch.LogTemplateBaseline.BaselineCapturedV1"
        static let history = "RoamSwitch.LogTemplateBaseline.FrequencyHistoryV1"
        static let last = "RoamSwitch.LogTemplateBaseline.LastProcessedMessageV1"
        static let all = [known, history, last, captured]
    }

    private static func readFile(_ path: String) -> StoredRecordRead<LogTemplateBaseline> {
        switch MovedRecord.read(path) {
        case .missing: return .missing
        case .unreadable(let why): return .unreadable(why)
        case .loaded(let data): return (try? JSONDecoder().decode(LogTemplateBaseline.self, from: data)).map { .loaded($0) } ?? .unreadable(.corrupt)
        }
    }

    /// 前の版の基準。ないときは nil。`unreadable`: 読めなかった値の場所。
    private static func readOld(_ d: UserDefaults) -> (baseline: LogTemplateBaseline, unreadable: [String])? {
        guard OldKey.all.contains(where: { d.object(forKey: $0) != nil }) else { return nil }
        let known = StoredRecordDefaults.peek([String].self, key: OldKey.known, defaults: d)
        let history = StoredRecordDefaults.peek([String: TemplateFrequencyStats].self, key: OldKey.history, defaults: d)
        var b = LogTemplateBaseline()
        let stats = history.value(or: [:])
        b.absorb(old: known.value(or: []), history: stats)
        // 覚えたものが残っていなければ、学び直す。全部を「初めて見る」と扱わない。
        b.captured = d.bool(forKey: OldKey.captured) && !b.isEmpty
        b.lastProcessed = d.string(forKey: OldKey.last).map(LogTemplateBaseline.cursor)
        return (b, (known.isUnreadable ? [OldKey.known] : []) + (history.isUnreadable ? [OldKey.history] : []))
    }

    /// まだ移していない前の版の基準があれば、合わせて返す。
    static func loadBaseline(defaults: UserDefaults? = nil) -> LogTemplateBaseline {
        let file = readFile(filePath(defaults: defaults)), old = readOld(defaults ?? AppLanguage.sharedDefaults)
        if file.isUnreadable || old?.unreadable.isEmpty == false { StoredRecordHealth.set(.logTemplateBaseline, unreadable: true) }
        guard let old else { return file.value(or: LogTemplateBaseline()) }
        guard case .loaded(var now) = file else { return old.baseline }
        now.absorb(old.baseline)
        return now
    }

    /// 書いたものを読み直し、同じと確かめてから、前の版の値を設定から消す。
    @discardableResult
    static func saveBaseline(_ baseline: LogTemplateBaseline, defaults: UserDefaults? = nil) -> Bool {
        let d = defaults ?? AppLanguage.sharedDefaults, path = filePath(defaults: defaults)
        if readFile(path).isUnreadable, !StoredRecordFile.setAside(path, maxBytes: MovedRecord.maxFileBytes) { return false }
        let old = readOld(d)
        guard let data = try? JSONEncoder().encode(baseline), MovedRecord.write(data, to: path, sync: old != nil) else { return false }
        guard let old, case .loaded(let back) = MovedRecord.read(path), back == data else { return true }
        for key in old.unreadable where !MovedRecord.moveAside(key: key, defaults: d, path: path) { return true }
        for key in OldKey.all { d.removeObject(forKey: key) }
        return true
    }

    /// アプリの起動時に、前の版の基準を移す。次の監査を待たない。
    static func moveOldBaseline(defaults: UserDefaults? = nil) {
        let d = defaults ?? AppLanguage.sharedDefaults
        guard OldKey.all.contains(where: { d.object(forKey: $0) != nil }) else { return }
        AtomicFile.withLock(AtomicFile.preferencesLockPath("log-audit-baseline"), waitingUpTo: 10) { locked in
            if locked { saveBaseline(loadBaseline(defaults: defaults), defaults: defaults) }
        }
    }

    /// Returns the slice of `chronological` strictly after `cursor` (the
    /// previous run's last-processed item — a message string in
    /// `SecurityLogAuditor`'s real use, but generic here so the slicing
    /// logic itself is unit-testable without needing a real
    /// `SecurityLogEvent`), assuming the input is already oldest-first. If
    /// `cursor` is `nil` (first run) or isn't found (it aged out of the
    /// window entirely — a scan was missed for longer than the window
    /// covers), the whole array is returned rather than silently seeing
    /// nothing.
    public static func itemsSinceCursor<T: Equatable>(_ chronological: [T], cursor: T?) -> [T] {
        guard let cursor, let idx = chronological.lastIndex(of: cursor) else {
            return chronological
        }
        return Array(chronological[(idx + 1)...])
    }
}

/// ログのひな型の基準。くわしく覚えるのは最近見たものだけにし、上限を超えた分は「見たことがある」という印だけを残す。
struct LogTemplateBaseline: Equatable, Codable {
    struct Entry: Equatable, Codable {
        var stats: TemplateFrequencyStats
        /// 最後に見た時刻(1970 年からの秒)。前の版から移したものは 0。
        var seen: Int64
    }

    static let maxEntries = 5_000
    static let maxOlder = 50_000

    var captured = false
    /// 前回どこまで調べたか(`cursor`)。
    var lastProcessed: String?
    private(set) var entries: [String: Entry] = [:]
    /// くわしい記録を捨てたひな型の印。古い順。ここからも消えたものは、次に出たとき「初めて見る」になる(見逃すほうには倒れない)。
    private(set) var older: [UInt64] = []

    var isEmpty: Bool { entries.isEmpty && older.isEmpty }
    var history: [String: TemplateFrequencyStats] { entries.mapValues(\.stats) }

    static func hash(_ s: String) -> UInt64 { SHA256.hash(data: Data(s.utf8)).prefix(8).reduce(0) { $0 << 8 | UInt64($1) } }

    /// 比べるためだけに残すので、長い行は切る。
    static func cursor(_ message: String) -> String {
        message.utf8.count <= 1_000 ? message : String(message.prefix(200)) + "…#" + String(format: "%016llx", hash(message))
    }

    /// `templates` のうち、見たことがあるもの。
    func known(among templates: some Sequence<String>) -> Set<String> {
        let old = Set(older)
        return Set(templates.filter { entries[$0] != nil || old.contains(Self.hash($0)) })
    }

    /// 1 回の監査で見たひな型を覚える。
    mutating func learn(_ seen: some Sequence<String>, stats: [String: TemplateFrequencyStats], now: Int64) {
        var back: Set<UInt64> = []
        for t in seen {
            if entries[t] == nil { back.insert(Self.hash(t)) }
            entries[t] = Entry(stats: stats[t] ?? TemplateFrequencyStats(), seen: now)
        }
        if !back.isEmpty { older.removeAll(where: back.contains) }
        trim()
    }

    /// 前の版の一覧を加える。
    mutating func absorb(old known: [String], history: [String: TemplateFrequencyStats]) {
        for t in Set(known).union(history.keys) {
            let key = LogTemplateAnalyzer.shortened(t)
            if entries[key] == nil { entries[key] = Entry(stats: history[t] ?? TemplateFrequencyStats(), seen: 0) }
        }
        trim()
    }

    /// 前の版から移しきれていない基準を加える。両方にあれば、自分のものを残す。
    mutating func absorb(_ old: LogTemplateBaseline) {
        for (t, e) in old.entries where entries[t] == nil { entries[t] = e }
        let have = Set(older).union(entries.keys.map(Self.hash))
        older = old.older.filter { !have.contains($0) } + older
        captured = captured || old.captured
        lastProcessed = lastProcessed ?? old.lastProcessed
        trim()
    }

    /// 長く見ていないもの、同じなら見た回数の少ないものから、くわしい記録を捨てる。
    private mutating func trim() {
        if entries.count > Self.maxEntries {
            let order = entries.sorted { ($0.value.seen, $0.value.stats.observations, $0.key) < ($1.value.seen, $1.value.stats.observations, $1.key) }
            for (t, _) in order.prefix(entries.count - Self.maxEntries) {
                entries[t] = nil
                older.append(Self.hash(t))
            }
        }
        if older.count > Self.maxOlder { older.removeFirst(older.count - Self.maxOlder) }
    }

    private enum CodingKeys: String, CodingKey { case captured, lastProcessed, entries, older }

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        captured = try c.decode(Bool.self, forKey: .captured)
        lastProcessed = try c.decodeIfPresent(String.self, forKey: .lastProcessed)
        entries = try c.decode([String: Entry].self, forKey: .entries)
        let raw = try c.decode(Data.self, forKey: .older)
        guard raw.count % 8 == 0 else { throw DecodingError.dataCorruptedError(forKey: .older, in: c, debugDescription: "length") }
        older = raw.withUnsafeBytes { p in (0..<raw.count / 8).map { UInt64(littleEndian: p.loadUnaligned(fromByteOffset: $0 * 8, as: UInt64.self)) } }
        trim()
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(captured, forKey: .captured)
        try c.encodeIfPresent(lastProcessed, forKey: .lastProcessed)
        try c.encode(entries, forKey: .entries)
        try c.encode(older.map(\.littleEndian).withUnsafeBytes { Data($0) }, forKey: .older)
    }
}
