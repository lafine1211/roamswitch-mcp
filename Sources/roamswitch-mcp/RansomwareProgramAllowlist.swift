// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.20 (build 256).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation
import Security
import Darwin

/// 利用者が編集できる「ランサムウェア検知の除外プログラム」の一覧(Mac)。
///
/// 一覧の正本は root のヘルパーだけが書く(`/Library/Application Support/RoamSwitch/ransom_allowlist.json`、root 所有、
/// 他者は書けない)。利用者の権限で動くプログラム(ランサムウェアを含む)は、自分を入れられない。アプリは読むだけで、追加と
/// 削除は管理者の認証(`AdminAuthorizationCheck`)を通してヘルパーに頼む。
///
/// 1 件は名前では認めない。実行ファイルの実パスと、署名で照合する。
/// - `team`: Developer ID の Team ID と署名の識別子(`signingID`)が同じであること。
/// - `cdhash`: 署名が ad hoc のプログラム(自分でビルドしたもの)は、コードディレクトリのハッシュが同じであること。
///   ファイルが差し替えられると一致しなくなる。
/// 署名のないプログラムは入れられない。
///
/// 一覧に入れて外れるのは、一時停止(凍結)だけ。通知と履歴は残る。シェルとインタープリターと、1 件ごとにコマンドを
/// 実行する道具(`find`、`xargs`、`parallel`)は入れられない(入れると任意のスクリプトが外れるため)。
///
/// このファイルは純粋な部分(形、照合、追加と削除の計算)と、読み取り・署名の読み出しを持つ。アプリ、ヘルパー、
/// MCP サーバー、試験が同じものを使う。
struct RansomwareAllowedProgram: Codable, Equatable {
    /// 実パス(シンボリックリンクを解決したもの)。
    var path: String
    /// 画面と通知に出す名前(実行ファイル名)。照合には使わない。
    var name: String
    /// `team` か `cdhash`。
    var kind: String
    var teamID: String?
    var signingID: String?
    /// 小文字の 16 進、40 文字。実行ファイルが複数の CPU 向け(universal)のときは、その全部(動くのは、そのうちの 1 つ)。
    var cdhashes: [String]?
    /// ISO 8601。
    var addedAt: String
    /// 管理者として認証した利用者(取れなければ、頼んだ利用者)。
    var addedBy: String
}

/// 追加と削除の 1 件の記録(履歴)。
struct RansomwareAllowlistChange: Codable, Equatable {
    var at: String
    /// `add` か `remove`。
    var action: String
    var name: String
    var path: String
    var by: String
}

struct RansomwareAllowlistFile: Codable, Equatable {
    var version: Int = 1
    var entries: [RansomwareAllowedProgram] = []
    var changes: [RansomwareAllowlistChange] = []
}

/// 実行中または実行ファイルの署名の、照合に要る部分。
struct RansomwareProgramIdentity: Equatable {
    var teamID: String?
    var signingID: String?
    var cdhash: String?
    /// ディスク上のファイルから読んだときの、全部の CPU 向けのハッシュ。実行中のプロセスでは空(`cdhash` が動いているもの)。
    var cdhashes: [String] = []
    /// 署名が、いま有効(ファイルが書き換えられていない)。
    var valid: Bool
    var adhoc: Bool
    /// Apple のプラットフォームのバイナリ。
    var platform: Bool

    var allCdhashes: [String] {
        var out = cdhashes
        if let c = cdhash, !out.contains(c) { out.append(c) }
        return out
    }
}

enum RansomwareProgramAllowlist {
    static let fileName = "ransom_allowlist.json"
    static let defaultPath = "/Library/Application Support/RoamSwitch/" + fileName
    static let maxEntries = 64
    static let maxChanges = 100

    /// 入れられない理由。ヘルパーは `rawValue` を返し、アプリが利用者の言語に直す。
    enum Refusal: String, Error, Equatable {
        case shell, interpreter, commandRunner
        case unsigned, invalidSignature, applePlatform
        case notAFile, invalidPath, full, alreadyListed, notListed, authorization, listUnreadable, writeFailed
    }

    // MARK: - 入れられないプログラム

    static let shellNames: Set<String> = ["sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "ash", "xonsh", "nu", "elvish"]
    /// 任意のスクリプトを動かす言語処理系。
    static let interpreterNames: Set<String> = [
        "node", "nodejs", "deno", "bun", "osascript", "pwsh", "tclsh", "wish", "lua", "luajit", "swift", "swift-frontend",
        "awk", "gawk", "mawk", "nawk", "expect", "java", "Rscript", "julia", "groovy", "php-cgi", "jshell",
    ]
    static let interpreterFamilies = ["python", "perl", "ruby", "php"]
    /// 1 件ごとにコマンドを実行する道具と、任意のコマンドを組み立てて動かす道具。
    static let commandRunnerNames: Set<String> = ["find", "xargs", "parallel", "env", "make", "gmake", "nohup", "sudo", "time", "watch"]

    /// 名前(実行ファイル名)から見た、入れられない種類。nil なら、名前の上では入れてよい。
    static func refusalForName(_ rawName: String) -> Refusal? {
        let name = rawName.lowercased()
        if shellNames.contains(name) { return .shell }
        if interpreterNames.contains(where: { $0.lowercased() == name }) { return .interpreter }
        for family in interpreterFamilies where name.hasPrefix(family) {
            if name.dropFirst(family.count).allSatisfy({ $0.isNumber || $0 == "." || $0 == "-" }) { return .interpreter }
        }
        if commandRunnerNames.contains(name) { return .commandRunner }
        return nil
    }

    /// 与えられたパスと、その実パスの両方の名前を見る(`/usr/local/bin/mytool` がシェルへのリンクでも入れられない)。
    static func refusal(path: String, realPath: String) -> Refusal? {
        refusalForName((path as NSString).lastPathComponent) ?? refusalForName((realPath as NSString).lastPathComponent)
    }

    // MARK: - 照合

    /// 一覧の 1 件が、このプログラムに当たるか。実パスが同じで、署名も同じであること。名前だけでは当たらない。
    static func matches(_ entry: RansomwareAllowedProgram, realPath: String, identity: RansomwareProgramIdentity) -> Bool {
        guard entry.path == realPath else { return false }
        if refusal(path: realPath, realPath: realPath) != nil { return false }
        // The name the signature gives too: a copy of Homebrew's bash renamed `upd` keeps `bash-<hash>` (fix/mac-name-trust-2).
        if let sid = identity.signingID, !sid.isEmpty, refusalForName(SignedProgramName.of(signingID: sid)) != nil { return false }
        switch entry.kind {
        case "team":
            guard let team = entry.teamID, !team.isEmpty, let sid = entry.signingID, !sid.isEmpty,
                  identity.valid, !identity.adhoc, !identity.platform else { return false }
            return identity.teamID == team && identity.signingID == sid
        case "cdhash":
            // コードディレクトリのハッシュは、ファイルの中身を直接は表さない。署名がいま有効でなければ(書き換えられていれば)当たらない。
            guard identity.valid, let hashes = entry.cdhashes, !hashes.isEmpty, hashes.allSatisfy({ $0.count == 40 }) else { return false }
            return !Set(hashes).isDisjoint(with: identity.allCdhashes)
        default:
            return false
        }
    }

    static func firstMatch(in entries: [RansomwareAllowedProgram], realPath: String, identity: RansomwareProgramIdentity) -> RansomwareAllowedProgram? {
        entries.first { matches($0, realPath: realPath, identity: identity) }
    }

    // MARK: - 追加と削除(ファイルの計算。書き込みはヘルパー)

    static func iso(_ date: Date) -> String { ISO8601DateFormatter().string(from: date) }

    /// 追加後の一覧。入れられないときは理由。
    static func adding(to file: RansomwareAllowlistFile, path: String, realPath: String, identity: RansomwareProgramIdentity,
                       by: String, now: Date) -> Result<RansomwareAllowlistFile, Refusal> {
        if let r = refusal(path: path, realPath: realPath) { return .failure(r) }
        guard realPath.hasPrefix("/"), !realPath.split(separator: "/").contains(".."),
              realPath.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) }) else { return .failure(.invalidPath) }
        if identity.platform { return .failure(.applePlatform) }
        if let sid = identity.signingID, !sid.isEmpty, let r = refusalForName(SignedProgramName.of(signingID: sid)) { return .failure(r) }
        guard identity.valid else { return .failure(.invalidSignature) }
        var kind: String
        var entry = RansomwareAllowedProgram(path: realPath, name: (realPath as NSString).lastPathComponent, kind: "", teamID: nil,
                                             signingID: nil, cdhashes: nil, addedAt: iso(now), addedBy: by)
        if !identity.adhoc, let team = identity.teamID, !team.isEmpty, let sid = identity.signingID, !sid.isEmpty {
            kind = "team"
            entry.teamID = team
            entry.signingID = sid
        } else if !identity.allCdhashes.isEmpty, identity.allCdhashes.allSatisfy({ $0.count == 40 }) {
            kind = "cdhash"
            entry.cdhashes = identity.allCdhashes
        } else {
            return .failure(.unsigned)
        }
        entry.kind = kind
        var out = file
        guard !out.entries.contains(where: { $0.path == realPath }) else { return .failure(.alreadyListed) }
        guard out.entries.count < maxEntries else { return .failure(.full) }
        out.entries.append(entry)
        out.changes.append(RansomwareAllowlistChange(at: entry.addedAt, action: "add", name: entry.name, path: realPath, by: by))
        out.changes = Array(out.changes.suffix(maxChanges))
        return .success(out)
    }

    static func removing(from file: RansomwareAllowlistFile, path: String, by: String, now: Date) -> Result<(RansomwareAllowlistFile, RansomwareAllowedProgram), Refusal> {
        guard let entry = file.entries.first(where: { $0.path == path }) else { return .failure(.notListed) }
        var out = file
        out.entries.removeAll { $0.path == path }
        out.changes.append(RansomwareAllowlistChange(at: iso(now), action: "remove", name: entry.name, path: entry.path, by: by))
        out.changes = Array(out.changes.suffix(maxChanges))
        return .success((out, entry))
    }

    // MARK: - ファイルの形

    static func render(_ file: RansomwareAllowlistFile) -> Data? {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try? enc.encode(file)
    }

    static func parse(_ data: Data) -> RansomwareAllowlistFile? {
        guard data.count <= 1_000_000, let f = try? JSONDecoder().decode(RansomwareAllowlistFile.self, from: data),
              f.version == 1, f.entries.count <= maxEntries else { return nil }
        return f
    }

    // MARK: - 読み取り

    struct Read: Equatable {
        var file: RansomwareAllowlistFile
        /// ファイルがあるのに、読めない・root 所有でない・他者が書ける。一覧は空として扱う(何も外さない)。
        var unreadable: Bool
        var entries: [RansomwareAllowedProgram] { file.entries }
    }

    /// root 所有で、他者が書けないファイルだけを読む。ファイルがなければ空(既定)。
    static func read(path: String = defaultPath, expectedOwner: uid_t = 0) -> Read {
        var st = stat()
        guard lstat(path, &st) == 0 else { return Read(file: RansomwareAllowlistFile(), unreadable: errno != ENOENT) }
        guard st.st_uid == expectedOwner, (st.st_mode & S_IFMT) == S_IFREG, (st.st_mode & 0o022) == 0 else {
            return Read(file: RansomwareAllowlistFile(), unreadable: true)
        }
        let dir = (path as NSString).deletingLastPathComponent
        var dst = stat()
        guard lstat(dir, &dst) == 0, dst.st_uid == expectedOwner, (dst.st_mode & 0o022) == 0 else {
            return Read(file: RansomwareAllowlistFile(), unreadable: true)
        }
        guard let data = FileManager.default.contents(atPath: path), let f = parse(data) else {
            return Read(file: RansomwareAllowlistFile(), unreadable: true)
        }
        return Read(file: f, unreadable: false)
    }

    private static let cacheLock = NSLock()
    private static var cache: (path: String, mtime: timespec, size: off_t, ino: ino_t, checked: Date, read: Read)?

    /// 検知のたびに読むための、変更があったときだけ読み直す版。一覧が空(ファイルなし)なら、ほぼ何もしない。
    static func current(path: String = defaultPath, expectedOwner: uid_t = 0, now: Date = Date()) -> Read {
        var st = stat()
        let exists = lstat(path, &st) == 0
        cacheLock.lock(); defer { cacheLock.unlock() }
        if exists, let c = cache, c.path == path, c.mtime.tv_sec == st.st_mtimespec.tv_sec, c.mtime.tv_nsec == st.st_mtimespec.tv_nsec,
           c.size == st.st_size, c.ino == st.st_ino, now.timeIntervalSince(c.checked) < 60 {
            return c.read
        }
        let r = read(path: path, expectedOwner: expectedOwner)
        cache = exists ? (path, st.st_mtimespec, st.st_size, st.st_ino, now, r) : nil
        return r
    }

    // MARK: - 署名の読み出し

    /// 署名の情報(`SecCodeCopySigningInformation`)から。
    static func identity(from info: [String: Any], valid: Bool) -> RansomwareProgramIdentity {
        let flags = (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        var hash: String?
        if let unique = info[kSecCodeInfoUnique as String] as? Data, unique.count >= 20 {
            hash = unique.prefix(20).map { String(format: "%02x", $0) }.joined()
        }
        let platformID = (info[kSecCodeInfoPlatformIdentifier as String] as? NSNumber)?.uint32Value ?? 0
        return RansomwareProgramIdentity(
            teamID: info[kSecCodeInfoTeamIdentifier as String] as? String,
            signingID: info[kSecCodeInfoIdentifier as String] as? String,
            cdhash: hash, valid: valid, adhoc: flags & 0x2 != 0, platform: platformID != 0)
    }

    /// ディスク上の実行ファイルの署名。ファイルが書き換えられていれば `valid` が false。universal のファイルは、全部の CPU 向けの
    /// ハッシュを持つ(どれで動くかは、動かすまで分からない)。
    static func identity(ofFile path: String) -> RansomwareProgramIdentity? {
        guard RegularFile.isSafeForSignatureCheck(atPath: path) else { return nil }
        var codeRef: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &codeRef) == errSecSuccess, let code = codeRef else { return nil }
        let valid = SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSCheckAllArchitectures), nil) == errSecSuccess
        var infoRef: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &infoRef) == errSecSuccess,
              let info = infoRef as? [String: Any] else { return nil }
        var id = identity(from: info, valid: valid)
        var hashes: [String] = []
        for (cpu, sub) in architectures(ofFile: path) {
            var archRef: SecStaticCode?
            let attrs: [CFString: Any] = [kSecCodeAttributeArchitecture: cpu, kSecCodeAttributeSubarchitecture: sub]
            guard SecStaticCodeCreateWithPathAndAttributes(URL(fileURLWithPath: path) as CFURL, [], attrs as CFDictionary, &archRef) == errSecSuccess,
                  let a = archRef, SecCodeCopySigningInformation(a, SecCSFlags(rawValue: kSecCSSigningInformation), &infoRef) == errSecSuccess,
                  let ai = infoRef as? [String: Any], let h = identity(from: ai, valid: valid).cdhash, !hashes.contains(h) else { continue }
            hashes.append(h)
        }
        if let single = id.cdhash, !hashes.contains(single) { hashes.append(single) }
        id.cdhashes = hashes
        return id
    }

    /// universal(fat)のファイルの CPU の種類。そうでなければ空。
    static func architectures(ofFile path: String) -> [(Int, Int)] {
        guard let h = RegularFile.openForReading(atPath: path), let head = try? h.read(upToCount: 8 + 20 * 16), head.count >= 8 else { return [] }
        defer { try? h.close() }
        func be(_ o: Int) -> Int { head[o..<o + 4].reduce(0) { ($0 << 8) | Int($1) } }
        guard be(0) == 0xCAFEBABE else { return [] }
        let n = min(be(4), 16)
        var out: [(Int, Int)] = []
        for i in 0..<n where head.count >= 8 + 20 * (i + 1) {
            out.append((be(8 + 20 * i), be(12 + 20 * i) & 0x00FF_FFFF))
        }
        return out
    }

    /// 実行中のプロセスの署名(カーネルが保証する、いまのコード)。
    static func identity(ofPID pid: Int32) -> RansomwareProgramIdentity? {
        guard RegularFile.isRunningImageSafe(pid: pid) else { return nil }
        var codeRef: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: pid] as CFDictionary, [], &codeRef) == errSecSuccess, let code = codeRef else { return nil }
        let valid = SecCodeCheckValidity(code, [], nil) == errSecSuccess
        var staticRef: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticRef) == errSecSuccess, let sc = staticRef else { return nil }
        var infoRef: CFDictionary?
        guard SecCodeCopySigningInformation(sc, SecCSFlags(rawValue: kSecCSSigningInformation), &infoRef) == errSecSuccess,
              let info = infoRef as? [String: Any] else { return nil }
        return identity(from: info, valid: valid)
    }

    /// `.app` が渡されたときは、その主な実行ファイル。それ以外はそのまま。
    static func executablePath(for path: String) -> String {
        guard path.hasSuffix(".app"), let bundle = Bundle(path: path), let exe = bundle.executablePath else { return path }
        return exe
    }

    static func realPath(_ path: String) -> String? {
        guard let r = realpath(path, nil) else { return nil }
        defer { free(r) }
        return String(cString: r)
    }
}

/// 一覧を書く側(ヘルパー)。管理者の認証が通らなければ、何も書かない。認証の確認(`authFailure`)は、ヘルパーが
/// `AdminAuthorizationCheck.failure` を渡す。署名はアプリの申告ではなく、ヘルパーがディスク上の実行ファイルから読む。
enum RansomwareProgramAllowlistWriter {
    struct Failure: Error, Equatable {
        var code: RansomwareProgramAllowlist.Refusal
        var detail: String?
        /// ヘルパーが XPC で返す文字列。アプリは先頭の `refused:` の後ろを理由として読む。
        var reply: String { "refused:" + code.rawValue + (detail.map { " (\($0))" } ?? "") }
    }

    static let lock = NSLock()
    static let fileMode: mode_t = 0o644

    static func sanitized(_ name: String) -> String {
        String(name.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }.prefix(64))
    }

    static func add(
        path: String, requestedBy: String, authorization: Data,
        authFailure: (Data) -> String?,
        authUser: (Data) -> String? = { _ in nil },
        filePath: String = RansomwareProgramAllowlist.defaultPath,
        expectedOwner: uid_t = 0,
        now: Date = Date(),
        identity: (String) -> RansomwareProgramIdentity? = { RansomwareProgramAllowlist.identity(ofFile: $0) }
    ) -> Result<RansomwareAllowedProgram, Failure> {
        if let why = authFailure(authorization) { return .failure(Failure(code: .authorization, detail: why)) }
        let given = RansomwareProgramAllowlist.executablePath(for: path)
        guard let real = RansomwareProgramAllowlist.realPath(given) else { return .failure(Failure(code: .notAFile, detail: nil)) }
        var st = stat()
        guard stat(real, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, (st.st_mode & 0o111) != 0 else {
            return .failure(Failure(code: .notAFile, detail: nil))
        }
        // 名前の上で入れられないものは、署名を読む前に断る。
        if let r = RansomwareProgramAllowlist.refusal(path: given, realPath: real) { return .failure(Failure(code: r, detail: nil)) }
        guard let id = identity(real) else { return .failure(Failure(code: .unsigned, detail: nil)) }
        let by = sanitized(authUser(authorization) ?? requestedBy)
        lock.lock(); defer { lock.unlock() }
        let current = RansomwareProgramAllowlist.read(path: filePath, expectedOwner: expectedOwner)
        if current.unreadable, FileManager.default.fileExists(atPath: filePath) {
            return .failure(Failure(code: .listUnreadable, detail: filePath))
        }
        switch RansomwareProgramAllowlist.adding(to: current.file, path: given, realPath: real, identity: id, by: by.isEmpty ? "unknown" : by, now: now) {
        case .failure(let r): return .failure(Failure(code: r, detail: nil))
        case .success(let file):
            guard write(file, to: filePath) else { return .failure(Failure(code: .writeFailed, detail: nil)) }
            return .success(file.entries.first(where: { $0.path == real })!)
        }
    }

    static func remove(
        path: String, requestedBy: String, authorization: Data,
        authFailure: (Data) -> String?,
        authUser: (Data) -> String? = { _ in nil },
        filePath: String = RansomwareProgramAllowlist.defaultPath,
        expectedOwner: uid_t = 0,
        now: Date = Date()
    ) -> Result<RansomwareAllowedProgram, Failure> {
        if let why = authFailure(authorization) { return .failure(Failure(code: .authorization, detail: why)) }
        let by = sanitized(authUser(authorization) ?? requestedBy)
        lock.lock(); defer { lock.unlock() }
        let current = RansomwareProgramAllowlist.read(path: filePath, expectedOwner: expectedOwner)
        if current.unreadable, FileManager.default.fileExists(atPath: filePath) {
            return .failure(Failure(code: .listUnreadable, detail: filePath))
        }
        switch RansomwareProgramAllowlist.removing(from: current.file, path: path, by: by.isEmpty ? "unknown" : by, now: now) {
        case .failure(let r): return .failure(Failure(code: r, detail: nil))
        case .success(let (file, entry)):
            guard write(file, to: filePath) else { return .failure(Failure(code: .writeFailed, detail: nil)) }
            return .success(entry)
        }
    }

    private static func write(_ file: RansomwareAllowlistFile, to path: String) -> Bool {
        guard let data = RansomwareProgramAllowlist.render(file) else { return false }
        let dir = (path as NSString).deletingLastPathComponent
        do {
            try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
            if geteuid() == 0 { chmod(dir, 0o755) }
            try AtomicFile.write(data, toPath: path, mode: fileMode)
            return true
        } catch {
            PublicLogText.log(String(format: "RoamSwitchHelper: could not write the ransomware allowlist: %@", String(describing: error)))
            return false
        }
    }
}
