// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.23 (build 263).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation
import Darwin

/// The detection settings that a program of the user's own account must not be able to change (2026-12-04, Mac).
///
/// The app is not sandboxed, so every process of the user can rewrite its preferences with `defaults write`. Some
/// preferences turn parts of the detection off without showing it: `RansomwareEntropyStrictAllowlist=false` suppresses
/// every burst of a trusted writer on the lsof route, an excluded folder or an allowed path silences the guard for it,
/// and a learned identity in the open-port baseline is never reported again. These keys are kept here instead:
///
/// - one file per account, `/Library/Application Support/RoamSwitch/protected_settings/<uid>.plist`, written only by the
///   privileged helper (root, mode 0600, with one ACL entry that lets that account read it and nothing more). The folder
///   is root's, 0755. A process of the user can read its own settings but cannot write, replace or remove the file;
/// - the app reads the file directly (`read`). It changes a value by asking the helper (`HelperProtocol.changeProtectedSettings`),
///   which accepts only the signed app (`ClientValidator`) and only the keys of `schema`, each of its own type;
/// - the values the preferences held are copied once (`HelperProtocol.migrateProtectedSettings`), when the file does not exist
///   yet. From then on the preferences are not read for these keys (`effectiveValue`).
///
/// A file that is there but not root's, writable by group or others, not a regular file, or in a folder that is not
/// root's or writable by others, is not used: the settings fall back to the built-in values (every exclusion empty,
/// every switch at its safe default), never to the preferences.
///
/// ヘルパーは、正常な値を `<uid>.plist.last-valid` にも残し、使えないファイルを見つけたら、写しを残してからそこから書き直す
/// (`repair`)。正常に読めるファイルが、いつも控えに勝つ。控えもなければ、`lostKey` を付けた空のファイルから始める。
public enum ProtectedSettingsFile {
    public static let directory = "/Library/Application Support/RoamSwitch/protected_settings"
    public static let fileMode: mode_t = 0o600
    public static let directoryMode: mode_t = 0o755
    public static let formatVersion = 1
    /// Bounds a damaged or hostile file and a request: the whole file, one list, one text.
    public static let maxFileBytes = 2_000_000
    public static let maxEntries = 4096
    public static let maxStringBytes = 4096

    public static func path(forUID uid: uid_t, directory: String = directory) -> String {
        directory + "/" + String(uid) + ".plist"
    }

    // MARK: - The keys

    public enum Kind: Equatable {
        case bool
        case string
        case stringArray
        /// `[String: Double]` (a host and the epoch second its allowance ends).
        case numberMap
        /// `[String: String]`.
        case stringMap
        /// A number (an integer or a number of seconds); not a Boolean.
        case number
        /// Bytes (a list the app keeps as JSON), at most `maxDataBytes`.
        case data
    }

    public static let maxDataBytes = 512 * 1024

    /// The detection switches' copy (`DetectionSwitchSentinel`): a property list dictionary of the switches as the app last set them.
    public static let switchesKey = "RoamSwitch.DetectionSwitchesV1"

    /// 使えなくなったファイルを控えからも戻せず、空から始めたことの印(その時刻)。初めて使う Mac の空のファイルと見分ける。
    public static let lostKey = "RoamSwitch.ProtectedSettingsLostAt"

    /// 設定を失ったあと、本人がキーボードの許可を決めたことの印。中身は、そのときの `lostKey` の値。
    public static let keyboardsDecidedKey = "RoamSwitch.USBKeyboardsDecidedAfterLoss"

    /// 設定を失ったあと、本人が最初の 1 台を決めたことの印。中身は、そのときの `lostKey` の値。まだ決めていないものは `keyboardsKeptKey` に残る。
    public static let keyboardsChoiceBeganKey = "RoamSwitch.USBKeyboardsChoiceBeganAfterLoss"

    /// 許可の一覧を失ったか読めないため、使えるまま残していて、本人がまだ決めていないキーボード。
    public static let keyboardsKeptKey = "RoamSwitch.USBKeyboardsKeptUndecided"

    /// 本人の設定ではない、この仕組みの記録。
    public static let internalKeys: Set<String> = [switchesKey, lostKey, keyboardsDecidedKey, keyboardsChoiceBeganKey, keyboardsKeptKey]

    /// Every key kept here and its type. Anything else is refused by the helper and dropped when read.
    public static let schema: [String: Kind] = [
        // The ransomware guard: the allowlist switch (lsof and ES routes), the folders the person excluded, the variant of the
        // chain freeze (measurement only).
        "RoamSwitch.RansomwareEntropyStrictAllowlist": .bool,
        "RoamSwitch.RansomwareExcludedFolders": .stringArray,
        "RoamSwitch.RansomChainFreezeVariant": .string,
        // The paths allowed past the pre-exec block ("許可する"), and the files restored from the vault as false positives
        // (`WebRuleExclusions`), which the pre-exec block skips too. ClamAV's exclusions, from the same vault window.
        "RoamSwitch.PreExecBlock.ExcludedPaths": .stringArray,
        "RoamSwitch.WebRules.ExcludedPaths": .stringArray,
        "RoamSwitch.ClamAVExcludedPaths": .stringArray,
        // The reverse-shell watch's allow-list (`name@address`).
        "RoamSwitch.ReverseShellWatch.AllowedV1": .stringArray,
        // The link guard's allowed hosts and the end of each temporary allowance.
        "RoamSwitch.LinkGuardAllowlist": .stringArray,
        "RoamSwitch.LinkGuardAllowExpiry": .numberMap,
        // The open-port guard's learned identities, whether the baseline was taken (unset, the next scan trusts every
        // listener silently), and the signatures of the trusted programs.
        "RoamSwitch.PortAnomalyGuard.KnownExecutablesV2": .stringArray,
        "RoamSwitch.PortAnomalyGuard.BaselineCapturedV2": .bool,
        "RoamSwitch.PortAnomalyGuard.OtherUsersBaselineCapturedV1": .bool,
        "RoamSwitch.PortAnomalyGuard.TrustFingerprintsV1": .stringMap,
        // The outbound-scan watch's excluded accounts and programs.
        "RoamSwitch.OutboundScanWatch.ExcludeUsers": .stringArray,
        "RoamSwitch.OutboundScanWatch.ExcludePrograms": .stringArray,
        // The credential-file watch's allowed readers.
        "RoamSwitch.CredentialFileWatch.Allow": .stringArray,
        // What the credential-file notice's button allowed (one program, one file) and the notices it may still be pressed on.
        "RoamSwitch.CredentialFileWatch.AllowPairsV1": .data,
        "RoamSwitch.CredentialFileWatch.AllowNoticeLedgerV1": .data,
        // The beacon watch's muted programs ("stop these notices" and the typed exclusions).
        "RoamSwitch.BeaconPeriodicityWatch.Exclusions": .data,
        // The browser-credential watch's excepted programs ("stop these notices" and the typed exceptions).
        "RoamSwitch.BrowserCredentialWatch.Allow": .data,
        // The exec recorder's allowed keychain readers and the extra service accounts.
        "RoamSwitch.ExecTrustedKeychainReadersV1": .data,
        "RoamSwitch.ExecRule.ServiceUsers": .string,
        "RoamSwitch.ExecRule.AgentRepeatCount": .number,
        "RoamSwitch.ExecRule.AgentRepeatWindowSecs": .number,
        // The SSH guard's exempt addresses, its limits and its block switch (pushed to the helper from here).
        "RoamSwitch.SSHGuard.ExemptList": .stringArray,
        "RoamSwitch.SSHGuard.BlockEnabled": .bool,
        "RoamSwitch.SSHGuard.MaxFailures": .number,
        "RoamSwitch.SSHGuard.WindowSecs": .number,
        "RoamSwitch.SSHGuard.FirstBanSecs": .number,
        "RoamSwitch.SSHGuard.RepeatMultiplier": .number,
        "RoamSwitch.SSHGuard.MaxBanSecs": .number,
        "RoamSwitch.SSHGuard.PubkeyExemptDays": .number,
        // The SSH source allow-list as last typed.
        "RoamSwitch.SSHSourceAllow.Entries": .stringArray,
        // The USB guards' allowed volumes and keyboards.
        "RoamSwitch.USBGuardAllowedVolumes": .data,
        "RoamSwitch.USBGuardAllowedKeyboards": .data,
        // 自動ではスキャンしない、外付けの HDD と SSD。
        "RoamSwitch.USBDiskScan.NotAutomatic": .stringArray,
        // The ransomware guard's rules and their limits (set-evidence, slow encryption, the window rules).
        "RoamSwitch.RansomwareSetEvidenceMode": .string,
        "RoamSwitch.RansomwareSetEvidenceK": .number,
        "RoamSwitch.RansomwareSetEvidenceWindowSecs": .number,
        "RoamSwitch.RansomwareSetEvidenceLedgerMaxFiles": .number,
        "RoamSwitch.RansomwareSlowEnabled": .bool,
        "RoamSwitch.RansomwareSlowWindowSecs": .number,
        "RoamSwitch.RansomwareSlowMinFiles": .number,
        "RoamSwitch.RansomwareEntropyWindowRule": .bool,
        // The guards' switches as the app last set them (`DetectionSwitchSentinel`).
        "RoamSwitch.DetectionSwitchesV1": .data,
        // 設定を控えもなく失って、空から始めた時刻(`lostKey`)。
        lostKey: .number,
        keyboardsDecidedKey: .number,
        keyboardsChoiceBeganKey: .number,
        keyboardsKeptKey: .stringArray,
    ]

    public static var keys: [String] { schema.keys.sorted() }

    public static func isProtected(_ key: String) -> Bool { schema[key] != nil }

    /// The value in the form the app stores (`[String]`, `[String: Double]`, ...) when it is of the key's type and within the
    /// bounds; nil otherwise.
    public static func normalized(_ value: Any, for key: String) -> Any? {
        guard let kind = schema[key] else { return nil }
        func okString(_ s: String) -> Bool { s.utf8.count <= maxStringBytes && !s.contains("\0") }
        switch kind {
        case .bool:
            // A property list keeps a Boolean as a CFBoolean, which also reads as a number: only 0 and 1 are a Boolean.
            if let n = value as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() { return n.boolValue }
            if let b = value as? Bool { return b }
            return nil
        case .string:
            guard let s = value as? String, okString(s) else { return nil }
            return s
        case .stringArray:
            guard let a = value as? [Any], a.count <= maxEntries else { return nil }
            var out: [String] = []
            for item in a {
                guard let s = item as? String, okString(s) else { return nil }
                out.append(s)
            }
            return out
        case .numberMap:
            guard let d = value as? [String: Any], d.count <= maxEntries else { return nil }
            var out: [String: Double] = [:]
            for (k, v) in d {
                guard okString(k), let n = v as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(), n.doubleValue.isFinite else { return nil }
                out[k] = n.doubleValue
            }
            return out
        case .stringMap:
            guard let d = value as? [String: Any], d.count <= maxEntries else { return nil }
            var out: [String: String] = [:]
            for (k, v) in d {
                guard okString(k), let s = v as? String, okString(s) else { return nil }
                out[k] = s
            }
            return out
        case .number:
            guard let n = value as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(), n.doubleValue.isFinite else { return nil }
            return n
        case .data:
            guard let d = value as? Data, d.count <= maxDataBytes else { return nil }
            return d
        }
    }

    /// The keys of `schema` whose value is valid; everything else is left out.
    public static func sanitized(_ values: [String: Any]) -> [String: Any] {
        var out: [String: Any] = [:]
        for (k, v) in values { if let n = normalized(v, for: k) { out[k] = n } }
        return out
    }

    // MARK: - The file's form

    public static func render(_ values: [String: Any]) -> Data? {
        let root: [String: Any] = ["version": formatVersion, "values": sanitized(values)]
        guard let data = try? PropertyListSerialization.data(fromPropertyList: root, format: .xml, options: 0),
              data.count <= maxFileBytes else { return nil }
        return data
    }

    public static func parse(_ data: Data) -> [String: Any]? {
        guard data.count <= maxFileBytes,
              let root = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any],
              (root["version"] as? Int) == formatVersion, let values = root["values"] as? [String: Any] else { return nil }
        return sanitized(values)
    }

    /// A request over XPC: `set` (key -> value) and `remove` (keys). Same property list form as the file.
    public static func renderChange(set: [String: Any], remove: [String]) -> Data? {
        try? PropertyListSerialization.data(fromPropertyList: ["set": set, "remove": remove], format: .binary, options: 0)
    }

    public static func parseChange(_ data: Data) -> (set: [String: Any], remove: [String])? {
        guard data.count <= maxFileBytes,
              let root = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] else { return nil }
        return ((root["set"] as? [String: Any]) ?? [:], (root["remove"] as? [String]) ?? [])
    }

    /// The values sent with a reply (`render`'s form).
    public static func parseReply(_ data: Data) -> [String: Any]? { parse(data) }

    // MARK: - Reading

    /// ファイルを読めない(信用できない)ときに、値と一緒に MCP の答えへ添える文。
    public static let unreadableNote = "The root-owned settings file exists but could not be read or trusted. Values that live in it (allowlists, allowed USB volumes, whether the port baseline was taken) are shown as the built-in ones, NOT as what the person saved: an empty list or false here is not proof that nothing was set. Ask the person to open RoamSwitch and check the helper."

    public enum ReadResult {
        /// No file: the settings were never copied from the preferences.
        case absent
        /// A file is there but cannot be trusted or read; the reason.
        case untrusted(String)
        case values([String: Any])

        public var values: [String: Any]? { if case .values(let v) = self { return v }; return nil }
    }

    /// Why the file (and its folder) cannot be trusted; nil when it can, or when there is no file (`ENOENT`).
    /// `expectedOwner` is root; a test passes its own uid.
    public static func trustProblem(path: String, expectedOwner: uid_t = 0) -> String? {
        let dir = (path as NSString).deletingLastPathComponent
        var dst = stat()
        guard lstat(dir, &dst) == 0 else { return errno == ENOENT ? nil : "folder: \(String(cString: strerror(errno)))" }
        guard (dst.st_mode & S_IFMT) == S_IFDIR else { return "folder is not a directory" }
        guard dst.st_uid == expectedOwner else { return "folder owner \(dst.st_uid)" }
        guard (dst.st_mode & 0o022) == 0 else { return String(format: "folder mode %o", dst.st_mode & 0o7777) }
        var st = stat()
        guard lstat(path, &st) == 0 else { return errno == ENOENT ? nil : "file: \(String(cString: strerror(errno)))" }
        guard (st.st_mode & S_IFMT) == S_IFREG else { return "file is not a regular file" }
        guard st.st_uid == expectedOwner else { return "file owner \(st.st_uid)" }
        guard (st.st_mode & 0o022) == 0 else { return String(format: "file mode %o", st.st_mode & 0o7777) }
        return nil
    }

    public static func read(path: String, expectedOwner: uid_t = 0) -> ReadResult {
        if let problem = trustProblem(path: path, expectedOwner: expectedOwner) { return .untrusted(problem) }
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else {
            return errno == ENOENT ? .absent : .untrusted("open: \(String(cString: strerror(errno)))")
        }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        // The checks again on what was opened (the name could have been replaced between them and the open).
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_uid == expectedOwner, (st.st_mode & 0o022) == 0,
              st.st_size <= maxFileBytes else { return .untrusted("file changed while opened") }
        guard let data = try? handle.read(upToCount: maxFileBytes + 1), let values = parse(data) else {
            return .untrusted("unreadable content")
        }
        return .values(values)
    }

    /// What a reader uses for `key`: the file's value once the file exists; the preferences' value (`legacy`) while it does
    /// not (before the copy); nil (the built-in value) when the file cannot be trusted. For the MCP server and the app.
    public static func effectiveValue(_ key: String, read: ReadResult, legacy: UserDefaults) -> Any? {
        switch read {
        case .values(let v): return v[key]
        case .absent: return legacy.object(forKey: key).flatMap { normalized($0, for: key) }
        case .untrusted: return nil
        }
    }

    // MARK: - Writing (the helper)

    public enum WriteError: Error, Equatable {
        case unsafeFolder(String)
        case unknownKey(String)
        case invalidValue(String)
        case tooLarge
        case failed(String)
    }

    /// Creates the folder (root's, 0755) and refuses one that another account could write into.
    static func prepareDirectory(_ directory: String, expectedOwner: uid_t) throws {
        let fm = FileManager.default
        var st = stat()
        if lstat(directory, &st) != 0 {
            do {
                try fm.createDirectory(atPath: directory, withIntermediateDirectories: true,
                                       attributes: [.posixPermissions: NSNumber(value: directoryMode)])
            } catch { throw WriteError.failed("mkdir: \(error.localizedDescription)") }
        }
        guard lstat(directory, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR, st.st_uid == expectedOwner else {
            throw WriteError.unsafeFolder(directory)
        }
        if (st.st_mode & 0o022) != 0 {
            guard chmod(directory, directoryMode) == 0 else { throw WriteError.unsafeFolder(directory) }
        }
    }

    /// Writes `values` for `uid` (atomically, 0600) and lets that account read it. `expectedOwner`: root (a test: itself).
    /// 前の値の控えは、先に消す。外した許可などが、途中で落ちたあとの修復で戻らないように。`restoring`: 控えから書き直すときは消さない。
    static func write(_ values: [String: Any], uid: uid_t, directory: String, expectedOwner: uid_t, restoring: Bool = false) throws {
        try prepareDirectory(directory, expectedOwner: expectedOwner)
        guard let data = render(values) else { throw WriteError.tooLarge }
        let path = path(forUID: uid, directory: directory)
        if !restoring { unlink(lastValidPath(forUID: uid, directory: directory)) }
        do { try AtomicFile.write(data, toPath: path, mode: fileMode, keepOwner: false) } catch { throw WriteError.failed(String(describing: error)) }
        // The account reads its own settings through one ACL entry: the file stays 0600 to every other account. Root needs none.
        if uid != expectedOwner {
            guard grantRead(path: path, uid: uid) else { throw WriteError.failed("acl") }
        }
        keepLastValid(values, uid: uid, directory: directory, expectedOwner: expectedOwner)
    }

    static func lastValidPath(forUID uid: uid_t, directory: String) -> String {
        path(forUID: uid, directory: directory) + ".last-valid"
    }

    /// 控えを `values` にそろえる。失敗しても、設定そのものは保存できているので、記録だけ残す。
    private static func keepLastValid(_ values: [String: Any], uid: uid_t, directory: String, expectedOwner: uid_t) {
        let path = lastValidPath(forUID: uid, directory: directory)
        guard let data = render(values) else { return }
        if case .values(let kept) = read(path: path, expectedOwner: expectedOwner), NSDictionary(dictionary: kept).isEqual(to: sanitized(values)) { return }
        do { try AtomicFile.write(data, toPath: path, mode: fileMode, keepOwner: false) } catch {
            PublicLogText.log(String(format: "RoamSwitchHelper: the last valid settings for uid %u were not kept: %@", uid, String(describing: error)))
        }
    }

    /// ヘルパーから見た、いまの値。使えないファイルは、写しを残し、控えから書き直す。控えもなければ、印だけを入れて始める。
    /// フォルダーが使えないなど、書き直せないときは throw し、ファイルには触れない。ない(`absent`)ときは何もしない。
    static func repair(uid: uid_t, directory: String, expectedOwner: uid_t, now: Date = Date()) throws -> ReadResult {
        let path = path(forUID: uid, directory: directory)
        let result = read(path: path, expectedOwner: expectedOwner)
        switch result {
        case .absent:
            return result
        case .values(let values):
            keepLastValid(values, uid: uid, directory: directory, expectedOwner: expectedOwner)
            return result
        case .untrusted(let why):
            try prepareDirectory(directory, expectedOwner: expectedOwner)
            guard StoredRecordFile.setAside(path, maxBytes: maxFileBytes, now: now) else { throw WriteError.failed("the unusable file could not be kept") }
            let kept = read(path: lastValidPath(forUID: uid, directory: directory), expectedOwner: expectedOwner).values
            let values = kept ?? [lostKey: NSNumber(value: Int(now.timeIntervalSince1970))]
            try write(values, uid: uid, directory: directory, expectedOwner: expectedOwner, restoring: true)
            PublicLogText.log(String(format: "RoamSwitchHelper: protected settings for uid %u not usable (%@); %@", uid, why,
                                     kept != nil ? "restored from the last valid copy" : "no last valid copy, starting empty"))
            return .values(values)
        }
    }

    /// ヘルパーが動き始めたとき: どのアカウントの分も、使えなければ書き直し、本人が読めるようにする。
    public static func repairAll(directory: String = directory, expectedOwner: uid_t = 0) {
        lock.lock(); defer { lock.unlock() }
        for name in (try? FileManager.default.contentsOfDirectory(atPath: directory)) ?? [] where name.hasSuffix(".plist") {
            guard let uid = uid_t(name.dropLast(".plist".count)) else { continue }
            do {
                if case .values = try repair(uid: uid, directory: directory, expectedOwner: expectedOwner), uid != expectedOwner {
                    _ = grantRead(path: path(forUID: uid, directory: directory), uid: uid)
                }
            } catch {
                PublicLogText.log(String(format: "RoamSwitchHelper: protected settings for uid %u could not be repaired: %@", uid, String(describing: error)))
            }
        }
    }

    /// The one copy from the preferences: written only when there is no file yet. Returns what the file holds afterwards
    /// (the existing values when the copy had been made before: a second copy never overwrites them).
    public static func migrate(legacy: [String: Any], uid: uid_t, directory: String = directory, expectedOwner: uid_t = 0) throws -> [String: Any] {
        lock.lock(); defer { lock.unlock() }
        // A file that is there but cannot be used is never replaced by the preferences' values (`repair`).
        switch try repair(uid: uid, directory: directory, expectedOwner: expectedOwner) {
        case .values(let v):
            return v
        case .untrusted(let why):
            throw WriteError.failed(why)
        case .absent:
            let values = sanitized(legacy)
            try write(values, uid: uid, directory: directory, expectedOwner: expectedOwner)
            return values
        }
    }

    /// Sets and removes keys. Unknown keys and values of the wrong type refuse the whole change.
    public static func change(set: [String: Any], remove: [String], uid: uid_t, directory: String = directory,
                              expectedOwner: uid_t = 0) throws -> [String: Any] {
        var clean: [String: Any] = [:]
        for (k, v) in set {
            guard isProtected(k) else { throw WriteError.unknownKey(k) }
            guard let n = normalized(v, for: k) else { throw WriteError.invalidValue(k) }
            clean[k] = n
        }
        for k in remove where !isProtected(k) { throw WriteError.unknownKey(k) }
        lock.lock(); defer { lock.unlock() }
        var values = try repair(uid: uid, directory: directory, expectedOwner: expectedOwner).values ?? [:]
        for k in remove { values[k] = nil }
        for (k, v) in clean { values[k] = v }
        try write(values, uid: uid, directory: directory, expectedOwner: expectedOwner)
        return values
    }

    /// The values for `uid`, read by the helper. A trusted file gets its read entry for `uid` again: root may have edited
    /// it (a measurement switch), which replaces the file without the entry.
    public static func snapshot(uid: uid_t, directory: String = directory, expectedOwner: uid_t = 0) -> ReadResult {
        lock.lock(); defer { lock.unlock() }
        let path = path(forUID: uid, directory: directory)
        let result: ReadResult
        do { result = try repair(uid: uid, directory: directory, expectedOwner: expectedOwner) } catch {
            result = .untrusted(trustProblem(path: path, expectedOwner: expectedOwner) ?? String(describing: error))
        }
        if case .values = result, uid != expectedOwner { _ = grantRead(path: path, uid: uid) }
        return result
    }

    private static let lock = NSLock()

    // MARK: - The read ACL

    @_silgen_name("mbr_uid_to_uuid")
    private static func mbrUIDToUUID(_ uid: uid_t, _ uu: UnsafeMutablePointer<UInt8>) -> Int32

    /// One `allow read` entry for `uid` on `path` (replacing any other entry). The mode bits stay 0600.
    static func grantRead(path: String, uid: uid_t) -> Bool {
        var uu = uuid_t(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        let found = withUnsafeMutableBytes(of: &uu) { raw -> Int32 in
            guard let base = raw.baseAddress else { return -1 }
            return mbrUIDToUUID(uid, base.assumingMemoryBound(to: UInt8.self))
        }
        guard found == 0 else { return false }
        var acl: acl_t? = acl_init(1)
        guard acl != nil else { return false }
        defer { if let a = acl { acl_free(UnsafeMutableRawPointer(a)) } }
        var entry: acl_entry_t?
        guard acl_create_entry(&acl, &entry) == 0, let entry else { return false }
        guard acl_set_tag_type(entry, ACL_EXTENDED_ALLOW) == 0 else { return false }
        let qualified = withUnsafeMutablePointer(to: &uu) { acl_set_qualifier(entry, $0) }
        guard qualified == 0 else { return false }
        var perms: acl_permset_t?
        guard acl_get_permset(entry, &perms) == 0, let perms else { return false }
        acl_clear_perms(perms)
        for p in [ACL_READ_DATA, ACL_READ_ATTRIBUTES, ACL_READ_EXTATTRIBUTES, ACL_READ_SECURITY] { acl_add_perm(perms, p) }
        guard acl_set_permset(entry, perms) == 0 else { return false }
        return acl_set_file(path, ACL_TYPE_EXTENDED, acl) == 0
    }
}
