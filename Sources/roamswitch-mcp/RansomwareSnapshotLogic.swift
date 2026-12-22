// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.17 (build 253).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

// Pure logic of the ransomware recovery snapshots (no I/O), shared by the app,
// the privileged helper and the tests.
//
// Design (same decisions as the Linux edition's `roamswitch-ransomware-rollback`):
// - A snapshot taken when a detection fires already contains files encrypted
//   *before* the detection, so it is not a way back. Pre-damage snapshots are
//   therefore taken on a schedule, independent of any detection.
// - Recovery is always manual, and file-level: files are copied out to another
//   place, never restored over the current state.
// - While a detection snapshot is newer than the last pre-damage one, new
//   pre-damage snapshots and pruning stop (retention mode), so the encrypted
//   state cannot push out the last pre-encryption generation.
//
// macOS specifics (checked on a real Mac, macOS 27): `tmutil localsnapshot`
// creates `com.apple.TimeMachine.<yyyy-MM-dd-HHmmss>.local` on the data
// volume without root and without Time Machine configured, and macOS may purge
// local snapshots on its own (about 24 hours, sooner when space is low), so a
// record can outlive its snapshot: `exists` says whether it is still there.

enum RansomwareSnapshotKind: String, Codable, CaseIterable {
    /// Taken on a schedule, independent of any detection.
    case preDamage = "pre_damage"
    /// Taken when the canary guard fired. Contains anything encrypted before
    /// the detection, so it is NOT a source to recover from.
    case detection = "detection"
    /// Taken by hand.
    case manual = "manual"
}

struct RansomwareSnapshot: Codable, Equatable, Identifiable {
    /// The `tmutil` date, e.g. "2026-09-21-083213".
    let id: String
    var kind: RansomwareSnapshotKind
    let createdAt: Date
    /// False once macOS (or anyone) removed the snapshot.
    var exists: Bool

    /// Name as `mount_apfs -s` and `diskutil apfs listSnapshots` show it.
    var snapshotName: String { RansomwareSnapshotPolicy.snapshotName(forID: id) }
}

enum RansomwareSnapshotPolicy {
    /// Interval choices in hours; 0 turns scheduled snapshots off.
    static let intervalHourChoices: [Int] = [0, 1, 3, 6, 12, 24]
    static let defaultIntervalHours = 6
    /// Shortest interval that is accepted, in seconds.
    static let minimumIntervalSeconds: TimeInterval = 300
    /// How many pre-damage snapshots are kept (the OS may keep fewer).
    static let defaultKeepPreDamage = 4
    /// Retention mode lasts this long after a detection snapshot.
    static let retentionDays = 7
    /// Minimum gap between detection snapshots (not shared with pre-damage).
    static let detectionCooldownSeconds: TimeInterval = 300

    // MARK: - Names and dates

    static func snapshotName(forID id: String) -> String { "com.apple.TimeMachine.\(id).local" }

    /// `com.apple.TimeMachine.2026-09-21-083213.local` -> `2026-09-21-083213`.
    static func id(fromSnapshotName name: String) -> String? {
        let prefix = "com.apple.TimeMachine."
        let suffix = ".local"
        guard name.hasPrefix(prefix), name.hasSuffix(suffix), name.count > prefix.count + suffix.count else { return nil }
        let id = String(name.dropFirst(prefix.count).dropLast(suffix.count))
        return date(fromID: id) == nil ? nil : id
    }

    /// `tmutil` writes the local time of the snapshot.
    static func date(fromID id: String, timeZone: TimeZone = .current) -> Date? {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = timeZone
        f.dateFormat = "yyyy-MM-dd-HHmmss"
        return f.date(from: id)
    }

    // MARK: - `tmutil` output

    /// `Created local snapshot with date: 2026-09-21-083213` -> the id.
    static func id(fromCreateOutput output: String) -> String? {
        for line in output.split(whereSeparator: \.isNewline) {
            guard let range = line.range(of: "Created local snapshot with date:") else { continue }
            let id = line[range.upperBound...].trimmingCharacters(in: .whitespaces)
            if date(fromID: id) != nil { return id }
        }
        return nil
    }

    /// Ids listed by `tmutil listlocalsnapshotdates /` (a header line, then one
    /// date per line). Anything that is not a valid date is ignored.
    static func ids(fromListOutput output: String) -> Set<String> {
        Set(output.split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { date(fromID: $0) != nil })
    }

    // MARK: - Keeping the records in step with what is on disk

    /// How long a record is kept after its snapshot is gone (macOS purges local
    /// snapshots on its own), so that retention mode and the history still know
    /// about it.
    static let recordKeepDays = 30

    /// Marks each record as existing or not according to `presentIDs`, and drops
    /// records older than `recordKeepDays`. Snapshots that are on disk but were
    /// not made by RoamSwitch (Time Machine's own, for example) are not adopted.
    static func merge(_ records: [RansomwareSnapshot], presentIDs: Set<String>, now: Date) -> [RansomwareSnapshot] {
        let cutoff = now.addingTimeInterval(-TimeInterval(recordKeepDays) * 86_400)
        return records
            .filter { $0.createdAt >= cutoff }
            .map { var r = $0; r.exists = presentIDs.contains($0.id); return r }
            .sorted { $0.createdAt > $1.createdAt }
    }

    /// Adds a new record at the front. `tmutil localsnapshot` names a snapshot by the second, so one taken in the
    /// same second as another has the same id: the existing record is kept (it stands for the same snapshot, and
    /// a detection or pre-damage record keeps its kind) and no second row is added.
    static func inserting(_ record: RansomwareSnapshot, into records: [RansomwareSnapshot]) -> [RansomwareSnapshot] {
        if records.contains(where: { $0.id == record.id }) {
            return records.map { existing in
                guard existing.id == record.id else { return existing }
                var kept = existing
                kept.exists = true
                return kept
            }
        }
        return [record] + records
    }

    // MARK: - Interval setting

    /// Seconds for a chosen number of hours, or nil when scheduled snapshots are
    /// off (0) or the value is not accepted (not a choice, or under 300 s).
    static func intervalSeconds(hours: Int) -> TimeInterval? {
        guard hours > 0, intervalHourChoices.contains(hours) else { return nil }
        let seconds = TimeInterval(hours) * 3600
        return seconds >= minimumIntervalSeconds ? seconds : nil
    }

    // MARK: - Choosing the snapshot to recover from

    /// The newest pre-damage snapshot that still exists. Detection snapshots are
    /// never recommended: they may already hold encrypted files.
    static func recommended(from snapshots: [RansomwareSnapshot]) -> RansomwareSnapshot? {
        snapshots
            .filter { $0.kind == .preDamage && $0.exists }
            .max(by: { $0.createdAt < $1.createdAt })
    }

    // MARK: - Retention mode

    /// True while a detection snapshot is newer than the newest pre-damage one
    /// (whether or not that one still exists) and not older than `retentionDays`.
    static func isRetentionMode(_ snapshots: [RansomwareSnapshot], now: Date, retentionDays: Int = retentionDays) -> Bool {
        guard let detection = snapshots.filter({ $0.kind == .detection }).max(by: { $0.createdAt < $1.createdAt }) else { return false }
        if let lastPre = snapshots.filter({ $0.kind == .preDamage }).map(\.createdAt).max(), lastPre >= detection.createdAt {
            return false
        }
        return now.timeIntervalSince(detection.createdAt) < TimeInterval(retentionDays) * 86_400
    }

    // MARK: - Scheduling

    /// Whether a pre-damage snapshot is due now. After a restart or wake this
    /// is simply "the newest one is older than the interval (or none exists)",
    /// so a missed slot is taken up at once.
    static func shouldTakePreDamage(_ snapshots: [RansomwareSnapshot], now: Date, intervalHours: Int) -> Bool {
        guard let interval = intervalSeconds(hours: intervalHours) else { return false }
        if isRetentionMode(snapshots, now: now) { return false }
        guard let newest = snapshots.filter({ $0.kind == .preDamage && $0.exists }).map(\.createdAt).max() else { return true }
        return now.timeIntervalSince(newest) >= interval
    }

    /// Detection snapshots have their own cooldown so that a pre-damage
    /// snapshot never suppresses one taken because of a detection.
    static func shouldTakeDetection(lastDetectionAt: Date?, now: Date) -> Bool {
        guard let last = lastDetectionAt else { return true }
        return now.timeIntervalSince(last) >= detectionCooldownSeconds
    }

    // MARK: - Pruning

    /// Pre-damage snapshots to delete so that `keep` remain, oldest first. Only
    /// pre-damage ones are ever chosen (manual and detection snapshots are
    /// kept), and nothing is chosen in retention mode.
    static func pruneCandidates(_ snapshots: [RansomwareSnapshot], now: Date, keep: Int = defaultKeepPreDamage) -> [RansomwareSnapshot] {
        if isRetentionMode(snapshots, now: now) { return [] }
        let pre = snapshots.filter { $0.kind == .preDamage && $0.exists }.sorted { $0.createdAt > $1.createdAt }
        guard pre.count > keep else { return [] }
        return Array(pre.dropFirst(max(keep, 0)).reversed())
    }
}

// MARK: - Extraction result (helper -> app)

struct RansomwareSnapshotExtractItem: Codable, Equatable {
    let source: String
    /// Where the copy went (nil when it failed or was skipped).
    let destination: String?
    /// Why nothing was copied (nil on success).
    let error: String?
}

// MARK: - Extraction paths

enum RansomwareSnapshotPath {
    /// Turns an absolute path of a file on the data volume into the path inside
    /// the mounted snapshot (`/Users/a/x.txt` -> `Users/a/x.txt`). Rejects
    /// anything that could leave the snapshot: relative paths, `..`, NUL, empty.
    static func relativeInsideSnapshot(_ absolutePath: String) -> String? {
        guard absolutePath.hasPrefix("/"), !absolutePath.contains("\0") else { return nil }
        let parts = absolutePath.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        guard !parts.isEmpty, !parts.contains(".."), !parts.contains(".") else { return nil }
        return parts.joined(separator: "/")
    }

    /// True when `resolved` (the real path after following symlinks) is `root`
    /// itself or inside it. A symlink that points out of the snapshot resolves
    /// to a path that is not.
    static func isInside(resolved: String, root: String) -> Bool {
        let r = root.hasSuffix("/") ? String(root.dropLast()) : root
        return resolved == r || resolved.hasPrefix(r + "/")
    }

    /// True only for exactly `<directory>/<prefix><UUID>`: no extra path components, no `..`, no
    /// trailing slash. A prefix test plus `lastPathComponent` alone accepts
    /// `<directory>/<prefix>x/../../elsewhere/<prefix><UUID>`, which names a place outside it.
    static func isExactMountPointName(_ path: String, directory: String, prefix: String) -> Bool {
        let head = directory.hasSuffix("/") ? directory : directory + "/"
        guard path.hasPrefix(head + prefix) else { return false }
        let tail = String(path.dropFirst(head.count + prefix.count))
        return UUID(uuidString: tail) != nil
    }

    /// Whether root may copy a file it opened in the snapshot out to `userUID`. Only the user's own
    /// files: a hard link inside the user's home can point at a file that only root may read.
    static func mayCopyToUser(fileOwnerUID: UInt32, userUID: UInt32) -> Bool {
        fileOwnerUID == userUID
    }

    /// First free name for `baseName` inside `directory`: `name`, `name (1)`,
    /// `name (2)` ... (before the extension). Never returns an existing path, so
    /// nothing is ever overwritten.
    static func uniqueName(baseName: String, exists: (String) -> Bool) -> String {
        if !exists(baseName) { return baseName }
        let ns = baseName as NSString
        let ext = ns.pathExtension
        let stem = ext.isEmpty ? baseName : ns.deletingPathExtension
        var i = 1
        while true {
            let candidate = ext.isEmpty ? "\(stem) (\(i))" : "\(stem) (\(i)).\(ext)"
            if !exists(candidate) { return candidate }
            i += 1
        }
    }
}

/// Mounting a snapshot (`mount_apfs -s`) that is already mounted somewhere else fails with exit 75
/// (`EX_TEMPFAIL`, "Resource busy"). The recovery window mounts the snapshot once for the file picker and the
/// helper mounts it again to copy; if the first mount is still there the second one fails. Found on a real Mac
/// (signed 2.2.6-test in a VM, 2026-11-25): the picker opened, and every extraction ended with
/// `mount_apfs failed (75)` and 0 files. The helper now frees its own browse mounts before it mounts, and a busy
/// result is tried again a few times; this holds the decision so that it can be tested without a real mount.
enum RansomwareSnapshotMount {
    /// `EX_TEMPFAIL` from `<sysexits.h>`.
    static let busyExitCode: Int32 = 75
    /// The first try and three more.
    static let maxAttempts = 4
    static let retryDelaySeconds: TimeInterval = 1.5

    /// Whether `mount_apfs` said the snapshot is in use (exit 75, or the words in its output).
    static func isBusy(code: Int32, output: String) -> Bool {
        code == busyExitCode || output.localizedCaseInsensitiveContains("Resource busy")
    }

    /// Whether a failure text that the helper sent (`mount_apfs failed (75): ...`) is the busy case.
    static func isBusyMessage(_ message: String) -> Bool {
        guard message.hasPrefix("mount_apfs failed") else { return false }
        return message.hasPrefix("mount_apfs failed (\(busyExitCode))") || message.localizedCaseInsensitiveContains("Resource busy")
    }

    /// Runs `attempt` until it succeeds, fails for another reason, or the tries are used up. Before each new try
    /// after a busy result `release` frees the mounts the helper made itself, then `pause` waits.
    /// Returns the last result.
    static func mount(
        attempt: () -> (Int32, String),
        release: () -> Void,
        pause: (TimeInterval) -> Void,
        maxAttempts: Int = RansomwareSnapshotMount.maxAttempts,
        delay: TimeInterval = RansomwareSnapshotMount.retryDelaySeconds
    ) -> (Int32, String) {
        var result = attempt()
        var tries = 1
        while result.0 != 0, isBusy(code: result.0, output: result.1), tries < max(1, maxAttempts) {
            release()
            pause(delay)
            result = attempt()
            tries += 1
        }
        return result
    }
}

/// Why one file or folder could not be copied out of a snapshot, as a short fixed English phrase. The helper has
/// no localisation, so it sends one of these; the app translates them (`RansomwareExtractMessages`). A system
/// error's own text is never sent: it is English, long and not for the person to read.
enum RansomwareCopyFailure {
    static let notFound = "file not found"
    static let cannotRead = "cannot read the file"
    static let cannotWrite = "cannot write to the destination"
    static let noSpace = "no space left at the destination"
    static let writeFailed = "writing the file failed"
    static let unsupportedType = "not a regular file or folder"
    /// Followed by a short code, `copy failed: <domain> <code>`.
    static let genericPrefix = "copy failed"

    static func message(for error: Error) -> String {
        let ns = error as NSError
        if ns.domain == NSCocoaErrorDomain {
            switch CocoaError.Code(rawValue: ns.code) {
            case .fileNoSuchFile, .fileReadNoSuchFile: return notFound
            case .fileReadNoPermission: return cannotRead
            case .fileWriteNoPermission: return cannotWrite
            case .fileWriteOutOfSpace: return noSpace
            case .fileWriteUnknown: return writeFailed
            case .fileReadUnsupportedScheme: return unsupportedType
            default: break
            }
        }
        return "\(genericPrefix): \(ns.domain) \(ns.code)"
    }
}

// MARK: - Checking that a snapshot can be used (stage A) and read (stage B)

// What is checked, in two stages:
// - stage A (every tick, no mount): the helper has Full Disk Access, the recommended snapshot still exists in
//   `tmutil`'s list, and the data volume has real free space. This shows that the pieces are in place. It does
//   NOT show that anything can be read out of a snapshot, and nothing here may say so.
// - stage B (about once a day): the helper mounts the snapshot read-only, reads the one small marker file RoamSwitch
//   wrote before the snapshot was taken, and counts the entries of the Documents folder. Only that is `verified`,
//   and it means exactly that: "mounted, and the marker and the listing could be read". It does not mean that
//   every file can be restored.
// Reading the snapshot is never an input to a detection, a freeze or an isolation.

enum SnapshotVerificationStatus: String, Codable, Equatable {
    /// Stage B: the snapshot was mounted and the marker file and the Documents listing were read.
    case verified
    /// Stage A passed (permission, existence, free space). Nothing was read out of a snapshot.
    case checked
    /// Stage B found the snapshot unreadable or different from what was recorded. The only status that counts as a failure.
    case failed
    /// The check could not run (no permission, snapshot gone, helper old or silent, snapshot in use). Not a failure.
    case unavailable
    /// Not checked yet, or nothing to compare with yet (the snapshot is older than the first marker). Not a failure.
    case unverified
}

/// Reason codes (stored and sent through MCP as they are; the app turns them into sentences).
enum SnapshotVerificationReason {
    static let noFullDiskAccess = "no_full_disk_access"
    static let snapshotGone = "snapshot_gone"
    static let noSnapshot = "no_snapshot"
    static let lowSpace = "low_space"
    static let helperOutdated = "helper_outdated"
    static let helperUnresponsive = "helper_unresponsive"
    static let noConsoleUser = "no_console_user"
    static let mountBusy = "mount_busy"
    static let mountFailed = "mount_failed"
    static let sentinelNotFound = "sentinel_not_found"
    static let sentinelSelfCheckFailed = "sentinel_self_check_failed"
    static let sentinelMismatch = "sentinel_mismatch"
    static let noSentinelYet = "no_sentinel_yet"
}

struct VolumeSpace: Equatable, Codable {
    /// Without purgeable space (`volumeAvailableCapacityKey`): what a copy can really use right now.
    let availableBytes: Int64
    /// With purgeable space (`volumeAvailableCapacityForImportantUsageKey`).
    let availableForImportantUsageBytes: Int64
    let totalBytes: Int64
}

/// The result of the last stage B try.
struct SnapshotReadBack: Codable, Equatable {
    var snapshotID: String
    var at: Date
    var status: SnapshotVerificationStatus
    var reason: String?
    var durationMs: Int?
    /// Entries directly inside the Documents folder in the snapshot (a count only; nil when there is no such folder).
    var documentsCount: Int?
}

struct SnapshotVerificationRecord: Codable, Equatable {
    /// The recommended snapshot at the last tick.
    var snapshotID: String?
    var lastAttemptAt: Date
    /// Last tick on which stage A found nothing wrong.
    var checkedAt: Date?
    var stageAStatus: SnapshotVerificationStatus
    var stageAReason: String?
    var readBack: SnapshotReadBack?
    /// Last time stage B read the snapshot (marker and listing).
    var verifiedAt: Date?
    /// Stage B failures in a row (unavailable and unverified results neither add nor reset).
    var consecutiveFailures: Int
    var availableBytes: Int64?
    var availableForImportantUsageBytes: Int64?
    var totalBytes: Int64?
    /// The permission has been seen granted: only taking it away is told (never "it was never given").
    var fullDiskAccessWasGranted: Bool
    var fullDiskAccessNoticeSent: Bool
    var failureNoticeSent: Bool

    static func initial(now: Date) -> SnapshotVerificationRecord {
        SnapshotVerificationRecord(snapshotID: nil, lastAttemptAt: now, checkedAt: nil, stageAStatus: .unverified, stageAReason: nil, readBack: nil,
                                   verifiedAt: nil, consecutiveFailures: 0, availableBytes: nil, availableForImportantUsageBytes: nil, totalBytes: nil,
                                   fullDiskAccessWasGranted: false, fullDiskAccessNoticeSent: false, failureNoticeSent: false)
    }

    /// The one status to show: a stage A problem first, then the stage B result of the same snapshot, else `checked`.
    var status: SnapshotVerificationStatus {
        if stageAStatus != .checked { return stageAStatus }
        if let readBack, readBack.snapshotID == snapshotID { return readBack.status }
        return .checked
    }

    var failureReason: String? {
        if stageAStatus != .checked { return stageAReason }
        if let readBack, readBack.snapshotID == snapshotID { return readBack.reason ?? stageAReason }
        return stageAReason
    }

    var durationMs: Int? { readBack?.durationMs }
    var documentsCount: Int? { readBack.flatMap { $0.snapshotID == snapshotID ? $0.documentsCount : nil } }
}

/// One marker file RoamSwitch wrote: when, and its nonce. The app keeps the list; a snapshot is compared with the newest
/// generation that existed when it was taken.
struct SnapshotSentinelGeneration: Codable, Equatable {
    let createdAt: Date
    let nonce: String
}

enum SnapshotVerificationPolicy {
    static let lowSpaceAbsoluteBytes: Int64 = 10 * 1_000_000_000
    static let lowSpaceFraction = 0.05
    /// Setting values (to be tuned on a real Mac): how often the read-back runs, when it is tried again, and the quiet
    /// time after the app starts or the Mac wakes (the disk and Time Machine are busy then).
    static let mountIntervalSeconds: TimeInterval = 24 * 3600
    static let failureRetrySeconds: TimeInterval = 3600
    static let busyRetrySeconds: TimeInterval = 15 * 60
    static let otherRetrySeconds: TimeInterval = 3600
    static let newSnapshotDelaySeconds: TimeInterval = 3600
    static let quietSecondsAfterWake: TimeInterval = 90
    /// A snapshot is named by the second: one taken right after the marker was written can look older than the marker.
    static let sentinelToleranceSeconds: TimeInterval = 5
    static let failuresBeforeNotice = 2
    static let maxSentinelGenerations = 64
    static let sentinelRelativePath = "Library/Application Support/RoamSwitch/snapshot-verify-sentinel.json"

    /// Low when under 10 GB or under 5 % of the volume (the real free space, not counting purgeable space).
    static func isLowSpace(availableBytes: Int64, totalBytes: Int64) -> Bool {
        if availableBytes < lowSpaceAbsoluteBytes { return true }
        guard totalBytes > 0 else { return false }
        return Double(availableBytes) < Double(totalBytes) * lowSpaceFraction
    }

    struct StageAResult: Equatable {
        let status: SnapshotVerificationStatus
        let reason: String?
    }

    /// Stage A. First problem wins: the helper, permission, the snapshot, then free space (a warning on a `checked` result:
    /// the snapshot is there, but macOS may purge it). None of these is a failure.
    /// - `fullDiskAccess`: the helper's probe; nil when the helper did not answer.
    static func stageA(fullDiskAccess: Bool?, recommendedExists: Bool, hasPreDamageRecord: Bool, space: VolumeSpace?) -> StageAResult {
        guard let fullDiskAccess else { return StageAResult(status: .unavailable, reason: SnapshotVerificationReason.helperUnresponsive) }
        if !fullDiskAccess { return StageAResult(status: .unavailable, reason: SnapshotVerificationReason.noFullDiskAccess) }
        if !recommendedExists {
            return StageAResult(status: .unavailable, reason: hasPreDamageRecord ? SnapshotVerificationReason.snapshotGone : SnapshotVerificationReason.noSnapshot)
        }
        if let space, isLowSpace(availableBytes: space.availableBytes, totalBytes: space.totalBytes) {
            return StageAResult(status: .checked, reason: SnapshotVerificationReason.lowSpace)
        }
        return StageAResult(status: .checked, reason: nil)
    }

    static func applyStageA(previous: SnapshotVerificationRecord?, result: StageAResult, snapshotID: String?, space: VolumeSpace?, now: Date) -> SnapshotVerificationRecord {
        var r = previous ?? .initial(now: now)
        r.lastAttemptAt = now
        r.snapshotID = snapshotID
        r.stageAStatus = result.status
        r.stageAReason = result.reason
        r.availableBytes = space?.availableBytes
        r.availableForImportantUsageBytes = space?.availableForImportantUsageBytes
        r.totalBytes = space?.totalBytes
        if result.status == .checked { r.checkedAt = now }
        // Seen granted: a probe that answered "yes" (stage A got past the permission). The notice is armed again then.
        if result.reason != SnapshotVerificationReason.noFullDiskAccess, result.reason != SnapshotVerificationReason.helperUnresponsive {
            r.fullDiskAccessWasGranted = true
            r.fullDiskAccessNoticeSent = false
        }
        return r
    }

    enum Notice: Equatable { case fullDiskAccessRevoked, sentinelMismatch, mountFailures }

    /// The one notice due after this update, if any. Permission: only when it had been granted and was taken away, once,
    /// until it is granted again (no notice when it was never given: the window already says so). A failed read-back: after
    /// `failuresBeforeNotice` in a row, once per run of failures; a snapshot whose marker differs is told apart from one
    /// that cannot be read.
    static func noticeDue(previous: SnapshotVerificationRecord?, updated: SnapshotVerificationRecord) -> Notice? {
        if updated.status == .unavailable, updated.failureReason == SnapshotVerificationReason.noFullDiskAccess,
           updated.fullDiskAccessWasGranted, !updated.fullDiskAccessNoticeSent {
            return .fullDiskAccessRevoked
        }
        if updated.status == .failed, !updated.failureNoticeSent, updated.consecutiveFailures >= failuresBeforeNotice,
           updated.readBack?.at != previous?.readBack?.at {
            let reason = updated.failureReason
            return reason == SnapshotVerificationReason.sentinelMismatch || reason == SnapshotVerificationReason.sentinelSelfCheckFailed
                ? .sentinelMismatch : .mountFailures
        }
        return nil
    }

    static func markNoticeSent(_ record: SnapshotVerificationRecord, _ notice: Notice) -> SnapshotVerificationRecord {
        var r = record
        switch notice {
        case .fullDiskAccessRevoked: r.fullDiskAccessNoticeSent = true
        case .sentinelMismatch, .mountFailures: r.failureNoticeSent = true
        }
        return r
    }

    // MARK: stage B

    /// Whether the read-back is due. Never during the quiet time, never while the person has a snapshot open (the same
    /// snapshot cannot be mounted twice). It does not depend on retention mode: reading creates and deletes nothing.
    static func shouldRunMount(record: SnapshotVerificationRecord?, recommendedID: String?, now: Date, quietUntil: Date?, snapshotInUse: Bool) -> Bool {
        guard let recommendedID, !snapshotInUse else { return false }
        if let quietUntil, now < quietUntil { return false }
        guard let last = record?.readBack else { return true }
        let since = now.timeIntervalSince(last.at)
        if since < 0 { return true }   // the clock moved back
        if last.snapshotID != recommendedID { return since >= newSnapshotDelaySeconds }
        switch last.status {
        case .verified: return since >= mountIntervalSeconds
        case .failed: return since >= failureRetrySeconds
        default: return since >= (last.reason == SnapshotVerificationReason.mountBusy ? busyRetrySeconds : otherRetrySeconds)
        }
    }

    /// The nonce the marker in `snapshotCreatedAt`'s snapshot must carry: the newest generation written by then. nil when
    /// there is none (the snapshot is older than the first marker).
    static func expectedNonce(history: [SnapshotSentinelGeneration], snapshotCreatedAt: Date) -> String? {
        history
            .filter { $0.createdAt <= snapshotCreatedAt.addingTimeInterval(sentinelToleranceSeconds) }
            .max(by: { $0.createdAt < $1.createdAt })?.nonce
    }

    enum MountOutcome: Equatable {
        case matched(durationMs: Int, documentsCount: Int?)
        case mismatch
        case selfCheckFailed
        case notFound
        case noFullDiskAccess
        case busy
        case noConsoleUser
        case mountFailed
        case snapshotGone
    }

    /// The exit code in a helper text such as `mount_apfs failed (77): ...`.
    static func mountExitCode(inMessage message: String) -> Int32? {
        guard message.hasPrefix("mount_apfs failed ("), let close = message.firstIndex(of: ")") else { return nil }
        return Int32(message[message.index(message.startIndex, offsetBy: "mount_apfs failed (".count)..<close])
    }

    /// Reads what the helper answered. Classified by the mount's exit code: 77 is "no Full Disk Access" (the mount, not the
    /// probe, is the authority), 75 is "in use". A text the app does not know counts as a mount failure.
    static func outcome(helperError: String?, reply: SnapshotVerifyResult?, expectedNonce: String) -> MountOutcome {
        if let error = helperError {
            switch error {
            case "sentinel not found": return .notFound
            case "sentinel self-check failed": return .selfCheckFailed
            case "no console user": return .noConsoleUser
            default: break
            }
            switch mountExitCode(inMessage: error) {
            case 77: return .noFullDiskAccess
            case 75: return .busy
            default: return RansomwareSnapshotMount.isBusyMessage(error) ? .busy : .mountFailed
            }
        }
        guard let reply else { return .mountFailed }
        return reply.nonce == expectedNonce ? .matched(durationMs: reply.durationMs, documentsCount: reply.documentsCount) : .mismatch
    }

    /// The record after a stage B try. A snapshot that went away, no permission, a busy snapshot, a missing console user and an
    /// old or silent helper are not failures; they neither add to nor reset the run of failures.
    static func applyReadBack(previous: SnapshotVerificationRecord?, snapshotID: String, status: SnapshotVerificationStatus, reason: String?, durationMs: Int?, documentsCount: Int?, now: Date) -> SnapshotVerificationRecord {
        var r = previous ?? .initial(now: now)
        r.lastAttemptAt = now
        r.readBack = SnapshotReadBack(snapshotID: snapshotID, at: now, status: status, reason: reason, durationMs: durationMs, documentsCount: documentsCount)
        switch status {
        case .verified:
            r.verifiedAt = now
            r.consecutiveFailures = 0
            r.failureNoticeSent = false
        case .failed:
            r.consecutiveFailures += 1
        default:
            break
        }
        return r
    }

    static func applyMount(previous: SnapshotVerificationRecord?, outcome: MountOutcome, snapshotID: String, now: Date) -> SnapshotVerificationRecord {
        func make(_ status: SnapshotVerificationStatus, _ reason: String?, ms: Int? = nil, docs: Int? = nil) -> SnapshotVerificationRecord {
            applyReadBack(previous: previous, snapshotID: snapshotID, status: status, reason: reason, durationMs: ms, documentsCount: docs, now: now)
        }
        switch outcome {
        case .matched(let ms, let docs): return make(.verified, nil, ms: ms, docs: docs)
        case .mismatch: return make(.failed, SnapshotVerificationReason.sentinelMismatch)
        case .selfCheckFailed: return make(.failed, SnapshotVerificationReason.sentinelSelfCheckFailed)
        case .notFound: return make(.failed, SnapshotVerificationReason.sentinelNotFound)
        case .mountFailed: return make(.failed, SnapshotVerificationReason.mountFailed)
        case .noFullDiskAccess: return make(.unavailable, SnapshotVerificationReason.noFullDiskAccess)
        case .busy: return make(.unavailable, SnapshotVerificationReason.mountBusy)
        case .noConsoleUser: return make(.unavailable, SnapshotVerificationReason.noConsoleUser)
        case .snapshotGone: return make(.unavailable, SnapshotVerificationReason.snapshotGone)
        }
    }
}

/// The reply of the helper's `verifyRansomwareSnapshot` (JSON): the nonce of the marker file (its own checksum was checked
/// inside the helper), the number of entries directly inside the Documents folder, and the time it took. Nothing else.
struct SnapshotVerifyResult: Codable, Equatable {
    let nonce: String
    let documentsCount: Int?
    let durationMs: Int
}

// MARK: - Restore rehearsal (stage C)

enum SnapshotRehearsal {
    static let folderPrefix = "_verify_test_"

    /// `_verify_test_20261215-093045` (one folder per run, so nothing is ever reused or overwritten).
    static func folderName(at date: Date, timeZone: TimeZone = .current) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = timeZone
        f.dateFormat = "yyyyMMdd-HHmmss"
        return folderPrefix + f.string(from: date)
    }

    /// A folder this feature made: exactly the prefix and a timestamp, nothing else (so a delete can never
    /// be pointed at another folder).
    static func isRehearsalFolderName(_ name: String) -> Bool {
        guard name.hasPrefix(folderPrefix) else { return false }
        let tail = name.dropFirst(folderPrefix.count)
        let parts = tail.split(separator: "-", omittingEmptySubsequences: false)
        guard parts.count == 2, parts[0].count == 8, parts[1].count == 6 else { return false }
        return tail.allSatisfy { $0.isNumber || $0 == "-" }
    }

    enum Result: Equatable {
        case succeeded(durationMs: Int)
        case contentDiffers
        case extractFailed(String)
    }

    /// `extractedNonce`: the nonce read from the copy (nil when the copy is not a valid marker file).
    static func evaluate(itemError: String?, extractedNonce: String?, expectedNonce: String, durationMs: Int) -> Result {
        if let itemError { return .extractFailed(itemError) }
        guard let extractedNonce else { return .contentDiffers }
        return extractedNonce == expectedNonce ? .succeeded(durationMs: durationMs) : .contentDiffers
    }
}
