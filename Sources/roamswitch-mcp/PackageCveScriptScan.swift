// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.21 (build 260).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// Static, read-only enumeration of `package.json` lifecycle scripts
/// (`preinstall`/`install`/`postinstall`/`prepare`) declared by installed
/// npm dependencies — inspired by a dev.to article on npm-install
/// supply-chain risk: these scripts run unconditionally at install time and
/// can execute arbitrary code, yet nothing in RoamSwitch previously
/// surfaced what's actually declared. This is a plain inventory, not a
/// threat verdict: a dangerous-looking command can be entirely legitimate
/// (native module rebuilds, postinstall setup wizards), and this scan makes
/// no network connection and never executes anything.
///
/// Reuses `PackageCveWatchedFolders`'s folder list — the same one
/// `PackageCveScanLanguages`'s lockfile scan uses — rather than
/// introducing a third watched-folder list.
enum PackageCveScriptScan {
    struct Finding: Identifiable {
        let packageName: String
        let packageVersion: String
        let scriptName: String
        let scriptCommand: String
        let relativePath: String
        /// A lightweight heuristic match against common risky shell
        /// patterns (`curl|sh`, `eval(`, `base64 -d`, ...) — reference
        /// information only, not a verdict. Many legitimate postinstall
        /// scripts (native module builds, telemetry opt-outs) also match.
        let isDangerPattern: Bool
        /// Which pattern in `matchedDangerPatternLabel` matched (e.g. "curl | sh"),
        /// or nil when `isDangerPattern` is false. Exported/displayed
        /// alongside `isDangerPattern` so a reviewer sees *what* looked
        /// risky, not just a bare true/false.
        let dangerPatternLabel: String?

        var id: String { "\(relativePath)|\(scriptName)" }

        /// The project folder that owns the `node_modules` the package sits
        /// in, with the home folder shortened to `~`.
        var projectDisplay: String {
            let dir = relativePath.range(of: "/node_modules/").map { String(relativePath[..<$0.lowerBound]) }
                ?? (relativePath as NSString).deletingLastPathComponent
            return (dir as NSString).abbreviatingWithTildeInPath
        }
    }

    static let lifecycleScriptNames: [String] = ["preinstall", "install", "postinstall", "prepare"]

    // 参考用の形は目安で、判定の結論ではない(この型の説明を参照)。

    private static func isWord(_ s: Unicode.Scalar) -> Bool { LinearPattern.isWord(s) }
    private static func isIgnored(_ s: Unicode.Scalar) -> Bool { LinearPattern.isIgnored(s) }
    private static func isSpace(_ s: Unicode.Scalar) -> Bool { LinearPattern.isSpace(s) }
    /// 大文字小文字を区別しない比較。ASCII のほか、`ſ`(U+017F)は `s` と同じ。
    private static func fold(_ s: Unicode.Scalar) -> UInt32 {
        let v = s.value
        if v >= 65 && v <= 90 { return v + 32 }
        if v == 0x17F { return 0x73 }
        return v
    }

    static func matchesDangerPattern(_ command: String) -> Bool {
        matchedDangerPatternLabel(command) != nil
    }

    /// 参考用の形のうち、最初に当てはまるものの名前(順は curl、wget、eval、base64、node)。大文字と小文字は区別しない。
    /// どの形も前から 1 回だけ読むので、長い命令でも時間は長さに比例する。
    static func matchedDangerPatternLabel(_ command: String) -> String? {
        let c = Array(command.unicodeScalars)
        let n = c.count

        /// `i` から `lit`(小文字の ASCII)があれば、その次の位置。
        func word(_ lit: String, at i: Int) -> Int? {
            var k = i
            for u in lit.unicodeScalars {
                guard k < n, fold(c[k]) == u.value else { return nil }
                k += 1
            }
            return k
        }
        func skipSpaces(_ i: Int) -> Int {
            var k = i
            while k < n, isSpace(c[k]) { k += 1 }
            return k
        }
        /// 語の文字で終わった直後の `\b`。
        func endBoundary(_ i: Int) -> Bool {
            i >= n || (!isIgnored(c[i]) && !isWord(c[i]))
        }
        /// 語の文字で始まる直前の `\b`。
        func startBoundary(_ i: Int) -> Bool {
            var k = i - 1
            while k >= 0, isIgnored(c[k]) { k -= 1 }
            return k < 0 || !isWord(c[k])
        }
        func shellEnds(_ i: Int) -> Bool {
            if let e = word("sh", at: i), endBoundary(e) { return true }
            if let e = word("bash", at: i), endBoundary(e) { return true }
            return false
        }
        /// `tool[^|]*\|\s*(sudo\s+)?(sh|bash)\b`
        func pipeToShell(_ tool: String) -> Bool {
            var seen = false   // 直前の `|` より後ろに tool があった
            var i = 0
            while i < n {
                if c[i] == "|" {
                    if seen {
                        let k = skipSpaces(i + 1)
                        if shellEnds(k) { return true }
                        if let s = word("sudo", at: k) {
                            let m = skipSpaces(s)
                            if m > s, shellEnds(m) { return true }
                        }
                    }
                    seen = false
                } else if !seen, word(tool, at: i) != nil {
                    seen = true
                }
                i += 1
            }
            return false
        }
        func any(_ test: (Int) -> Bool) -> Bool {
            var i = 0
            while i < n { if test(i) { return true }; i += 1 }
            return false
        }

        if pipeToShell("curl") { return "curl | sh" }
        if pipeToShell("wget") { return "wget | sh" }
        if any({ i in
            guard let e = word("eval", at: i), startBoundary(i) else { return false }
            let k = skipSpaces(e)
            return k < n && c[k] == "("
        }) { return "eval()" }
        if any({ i in
            guard let e = word("base64", at: i) else { return false }
            let k = skipSpaces(e)
            guard k > e else { return false }
            if let d = word("-d", at: k), endBoundary(d) { return true }
            if let d = word("--decode", at: k), endBoundary(d) { return true }
            return false
        }) { return "base64 decode" }
        if any({ i in
            guard let e = word("node", at: i), startBoundary(i) else { return false }
            let k = skipSpaces(e)
            guard k > e, let f = word("-e", at: k) else { return false }
            return endBoundary(f)
        }) { return "node -e (inline eval)" }
        return nil
    }

    private static let skipDirNames: Set<String> =
        [".git", "vendor", "target", ".venv", "venv", "dist", "build", ".tox"]

    /// Walks `folder` up to `maxDepth` levels like
    /// `PackageCveScanLanguages.scanWatchedFolder`, but branches into
    /// `enumerateLifecycleScripts(inNodeModules:)` on reaching a
    /// `node_modules` directory instead of skipping it outright — and never
    /// descends further within it (no nested `node_modules`).
    /// Symlinks are only followed while they stay inside the scan root
    /// (`SafeScanFS`); `root` is set by the recursion, callers omit it.
    static func scanWatchedFolder(_ folder: URL, maxDepth: Int, root: String? = nil) -> [Finding] {
        var out: [Finding] = []
        forEachPackage(in: folder, maxDepth: maxDepth, root: root) { dir, name, scope in
            out.append(contentsOf: extractLifecycleScripts(packageDir: dir, packageName: name, root: scope))
        }
        return out
    }

    /// `folder` の下のすべての `node_modules` について、入っているパッケージのフォルダー、名前、読んでよい範囲を `body` に渡す。
    private static func forEachPackage(in folder: URL, maxDepth: Int, root: String? = nil, _ body: (String, String, String) -> Void) {
        guard let base = SafeScanFS.canonicalPath(folder.path) else { return }
        let scopeRoot = root ?? base
        for entry in FolderTreeIndex.children(ofDirectory: base, root: scopeRoot) {
            guard entry.kind == .directory else { continue }
            let entryURL = URL(fileURLWithPath: entry.path)
            if entry.name == "node_modules" {
                packages(inNodeModules: entryURL, root: scopeRoot, body)
                continue
            }
            if maxDepth > 0, !skipDirNames.contains(entry.name) {
                forEachPackage(in: entryURL, maxDepth: maxDepth - 1, root: scopeRoot, body)
            }
        }
    }

    /// Enumerates lifecycle scripts one level under `node_modules`
    /// (`node_modules/<pkg>/package.json`), with one extra level for
    /// scoped packages (`node_modules/@scope/<pkg>/package.json`). Never
    /// descends into a package's own `node_modules` (nested dependency
    /// trees) — this is a top-level inventory, not a full recursive audit.
    /// A package directory that is a symlink (pnpm) is followed only when it
    /// resolves inside the scan root.
    static func enumerateLifecycleScripts(inNodeModules nodeModulesURL: URL, root: String? = nil) -> [Finding] {
        var out: [Finding] = []
        packages(inNodeModules: nodeModulesURL, root: root) { dir, name, scope in
            out.append(contentsOf: extractLifecycleScripts(packageDir: dir, packageName: name, root: scope))
        }
        return out
    }

    private static func packages(inNodeModules nodeModulesURL: URL, root: String?, _ body: (String, String, String) -> Void) {
        guard let base = SafeScanFS.canonicalPath(nodeModulesURL.path) else { return }
        let scopeRoot = root ?? base
        for entry in SafeScanFS.children(ofDirectory: base, root: scopeRoot) where entry.kind == .directory {
            if entry.name.hasPrefix("@") {
                for scoped in SafeScanFS.children(ofDirectory: entry.path, root: scopeRoot) where scoped.kind == .directory {
                    body(scoped.path, "\(entry.name)/\(scoped.name)", scopeRoot)
                }
            } else {
                body(entry.path, entry.name, scopeRoot)
            }
        }
    }

    private static func extractLifecycleScripts(packageDir: String, packageName: String, root: String) -> [Finding] {
        // No link-following read: regular file inside the scan root, size-capped.
        guard let manifest = SafeScanFS.readFile(packageDir + "/package.json", root: root, countOversize: true),
              let obj = SafeScanFS.dependencyJSON(manifest.data, path: manifest.path) else { return [] }
        let manifestPath = manifest.path
        let version = (obj["version"] as? String) ?? ""
        guard let scripts = obj["scripts"] as? [String: Any] else { return [] }

        var out: [Finding] = []
        for scriptName in lifecycleScriptNames {
            guard let command = scripts[scriptName] as? String, !command.isEmpty else { continue }
            let dangerLabel = matchedDangerPatternLabel(command)
            out.append(Finding(
                packageName: packageName,
                packageVersion: version,
                scriptName: scriptName,
                // Attacker-authored (any dependency's package.json): cap + strip control chars.
                scriptCommand: MCPUntrustedText.sanitize(command),
                relativePath: manifestPath,
                isDangerPattern: dangerLabel != nil,
                dangerPatternLabel: dangerLabel
            ))
        }
        return out
    }

    /// Entry point: scans every watched folder (the same list
    /// `PackageCveScanLanguages` uses) for lifecycle scripts declared by
    /// currently-installed npm dependencies.
    /// Upper bound on folders scanned per call.
    static let maxWatchedFolders = 50

    static func runScan(watchedFolders: [String]) -> [Finding] {
        var out: [Finding] = []
        forEachScannedFolder(watchedFolders) { out.append(contentsOf: scanWatchedFolder($0, maxDepth: 6)) }
        return out
    }

    private static func forEachScannedFolder(_ watchedFolders: [String], _ body: (URL) -> Void) {
        var seen = Set<String>()
        for folder in watchedFolders.prefix(maxWatchedFolders) {
            // Defence in depth (callers exposed to untrusted input validate against the
            // registered-folder list first): absolute, existing directory, no duplicates.
            guard folder.hasPrefix("/"), !folder.contains("\0") else { continue }
            let url = URL(fileURLWithPath: folder).resolvingSymlinksInPath()
            var isDir: ObjCBool = false
            guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir), isDir.boolValue,
                  seen.insert(url.path).inserted else { continue }
            body(url)
        }
    }
}

// MARK: - 一覧の並べ方

/// 表示だけの部品で、検知の条件と、確認済みの記録には関わらない。Linux の `install_script_list` と同じ。
///
/// npm は、`preinstall` / `install` / `postinstall` を、入れたすべてのパッケージで動かす。`prepare` を動かすのは、自分のプロジェクトへの
/// リンクと、git から入れたものだけで、レジストリから入れたものでは動かさない。`binding.gyp` があって `install` も `preinstall` もない
/// パッケージでは、`node-gyp rebuild` を動かす。そこで、動くものを先に、通常は動かないものを後に並べる。どこから入れたか分からない
/// `prepare` は、動くものとして扱う。
extension PackageCveScriptScan {
    struct ScriptList {
        /// インストール時に動くもの。⚠ の付いたものが先。
        var runs: [Finding] = []
        /// 通常は動かないもの(レジストリから入れたパッケージの `prepare`)。
        var usuallyNotRun: [Finding] = []
        /// `runs` のうち、`binding.gyp` によるビルド(`runScan` の結果には入っていない)。
        var implicitBuilds: [Finding] = []

        var all: [Finding] { runs + usuallyNotRun }
        var isEmpty: Bool { runs.isEmpty && usuallyNotRun.isEmpty }

        /// 一覧の先頭に出す文。`toAccept`: まだ確認済みにしていないものがあるか。
        func head(toAccept: Bool, localeCode code: String = AppLanguage.activeLocaleCode) -> String {
            guard !runs.isEmpty else { return loc("インストール時に動くスクリプトはありません。", localeCode: code) }
            let warned = runs.filter(\.isDangerPattern).count
            var s = String(format: loc("確かめるのは、インストール時に動く %1$d 件です。⚠ は %2$d 件です。", localeCode: code), runs.count, warned)
            if toAccept {
                s += "\n" + String(format: loc("確認したら「%@」を押してください。", localeCode: code), loc("今の状態を確認済みにする", localeCode: code))
            }
            return s
        }

        func runsHeading(localeCode code: String = AppLanguage.activeLocaleCode) -> String {
            String(format: loc("インストール時に動くもの(%d 件)", localeCode: code), runs.count)
        }

        func usuallyNotRunHeading(localeCode code: String = AppLanguage.activeLocaleCode) -> String {
            String(format: loc("通常は動かないもの(%d 件)。レジストリから入れたパッケージの prepare です", localeCode: code), usuallyNotRun.count)
        }
    }

    static func list(_ findings: [Finding], watchedFolders: [String]) -> ScriptList {
        var out = ScriptList()
        var projects: [String: [String: Bool]] = [:]
        for f in findings {
            if f.scriptName == "prepare", isFromRegistry(manifest: f.relativePath, projects: &projects) { out.usuallyNotRun.append(f) } else { out.runs.append(f) }
        }
        out.implicitBuilds = implicitBuilds(watchedFolders: watchedFolders)
        let runs = out.runs + out.implicitBuilds
        out.runs = runs.filter(\.isDangerPattern) + runs.filter { !$0.isDangerPattern }
        out.usuallyNotRun = out.usuallyNotRun.filter(\.isDangerPattern) + out.usuallyNotRun.filter { !$0.isDangerPattern }
        return out
    }

    /// `binding.gyp` があり、`install` も `preinstall` もないパッケージ。npm が `node-gyp rebuild` を動かす。
    private static func implicitBuilds(watchedFolders: [String]) -> [Finding] {
        var out: [Finding] = []
        forEachScannedFolder(watchedFolders) { url in
            forEachPackage(in: url, maxDepth: 6) { dir, name, root in
                guard SafeScanFS.readFile(dir + "/binding.gyp", root: root) != nil,
                      let manifest = SafeScanFS.readFile(dir + "/package.json", root: root, countOversize: true),
                      let obj = SafeScanFS.dependencyJSON(manifest.data, path: manifest.path) else { return }
                let scripts = obj["scripts"] as? [String: Any] ?? [:]
                guard !["install", "preinstall"].contains(where: { !((scripts[$0] as? String) ?? "").isEmpty }), obj["gypfile"] as? Bool != false else { return }
                out.append(Finding(packageName: name, packageVersion: (obj["version"] as? String) ?? "", scriptName: "install",
                                   scriptCommand: "node-gyp rebuild (binding.gyp)", relativePath: manifest.path, isDangerPattern: false, dangerPatternLabel: nil))
            }
        }
        return out
    }

    /// レジストリから入れたと確かめられたか。分からなければ偽。`manifest` はリンクをたどった後のパスなので、自分のプロジェクトへの
    /// リンクは node_modules の外を指す。
    static func isFromRegistry(manifest: String, projects: inout [String: [String: Bool]]) -> Bool {
        let parts = (manifest as NSString).deletingLastPathComponent.components(separatedBy: "/")
        guard let at = parts.lastIndex(of: "node_modules"), at + 1 < parts.count else { return false }
        let name = parts[(at + 1)...].joined(separator: "/")
        // pnpm は、レジストリから入れたものを `.pnpm/<名前>@<版>/node_modules/<名前>` に置く。版の所が URL やパスなら、レジストリではない。
        if at >= 2, parts[at - 2] == ".pnpm" {
            let prefix = name.replacingOccurrences(of: "/", with: "+") + "@"
            guard parts[at - 1].hasPrefix(prefix) else { return false }
            let version = parts[at - 1].dropFirst(prefix.count)
            return version.first.map { $0.isASCII && $0.isNumber } == true && !version.contains("+++") && !version.contains(":")
        }
        let project = parts[..<at].joined(separator: "/")
        if projects[project] == nil { projects[project] = readLockfiles(project: project) }
        return projects[project]?[name] ?? false
    }

    /// 名前 → レジストリから入れたか。npm(新しい形式と古い形式)と yarn(古い形式)の lockfile を読む。
    private static func readLockfiles(project: String) -> [String: Bool] {
        for f in ["node_modules/.package-lock.json", "package-lock.json", "npm-shrinkwrap.json"] {
            guard let file = SafeScanFS.readFile(project + "/" + f, root: project, maxBytes: SafeScanFS.maxLockfileBytes, countOversize: true),
                  let v = SafeScanFS.dependencyJSON(file.data, path: file.path) else { continue }
            func origin(_ e: Any) -> Bool {
                guard let e = e as? [String: Any], e["link"] as? Bool != true, let url = e["resolved"] as? String else { return false }
                return isRegistryURL(url)
            }
            var out: [String: Bool] = [:]
            for (k, e) in v["packages"] as? [String: Any] ?? [:] where k.hasPrefix("node_modules/") {
                let name = String(k.dropFirst("node_modules/".count))
                if !name.contains("node_modules/") { out[name] = origin(e) }
            }
            if out.isEmpty { for (k, e) in v["dependencies"] as? [String: Any] ?? [:] { out[k] = origin(e) } }
            if !out.isEmpty { return out }
        }
        guard let data = SafeScanFS.readFile(project + "/yarn.lock", root: project, maxBytes: SafeScanFS.maxLockfileBytes, countOversize: true)?.data else { return [:] }
        return readYarn(String(decoding: data, as: UTF8.self))
    }

    /// 同じ名前の版がいくつもあるときは、すべてがレジストリからのときだけ真にする。
    static func readYarn(_ text: String) -> [String: Bool] {
        var out: [String: Bool] = [:], names: [String] = []
        for line in text.components(separatedBy: "\n") {
            if let c = line.first, c != " ", c != "#", line.hasSuffix(":") {
                names = line.dropLast().components(separatedBy: ", ").compactMap { spec in
                    let s = spec.trimmingCharacters(in: CharacterSet(charactersIn: "\""))
                    guard let i = s.dropFirst().firstIndex(of: "@") else { return nil }
                    return String(s[..<i])
                }
                for n in names where out[n] == nil { out[n] = true }
            } else if line.hasPrefix("  resolved ") {
                let ok = isRegistryURL(line.dropFirst("  resolved ".count).trimmingCharacters(in: CharacterSet(charactersIn: "\"")))
                for n in names { out[n] = (out[n] ?? true) && ok }
            } else if line.hasPrefix("  resolution: ") {
                // 新しい yarn の lockfile は、入れた元の書き方が違う。分からないものとして扱う。
                return [:]
            }
        }
        return out
    }

    /// npm のレジストリの配布物の URL(`…/<名前>/-/<名前>-<版>.tgz`)。
    private static func isRegistryURL(_ url: String) -> Bool {
        let path = url.prefix { $0 != "#" && $0 != "?" }
        return (path.hasPrefix("https://") || path.hasPrefix("http://")) && path.contains("/-/") && path.hasSuffix(".tgz")
    }
}

// MARK: - Install-time code that appeared since a person last looked

/// A package that gains an install script, or compiled code, in a new release is the plainest way a
/// compromised dependency reaches a developer's machine: the scan above lists what is declared today but
/// cannot say what is new. This compares today's state with the state a person accepted. It reads local
/// files only, runs nothing, and records digests of the commands, never the commands themselves.
///
/// Only the direction that adds install-time code is reported (a script added, a script changed, compiled
/// code added, a new package that brings either). A script or a package that is gone is not. The accepted
/// state moves only when a person asks for it (a button in the app), never by a scan and never through the
/// MCP tool, so an agent cannot accept its own supply-chain change.
extension PackageCveScriptScan {

    /// One installed package as seen on disk.
    struct Observed: Equatable {
        var version: String
        /// Lifecycle script name -> command (the command is not stored in the baseline).
        var scripts: [String: String]
        /// A `binding.gyp`, a `.node`/`.so`/`.dylib`/`.dll` file or a file that starts like an executable.
        var native: Bool
    }

    /// `node_modules` folder (canonical path) -> package name -> observation.
    typealias Observation = [String: [String: Observed]]

    struct PackageState: Codable, Equatable {
        var version: String
        /// Lifecycle script name -> hex SHA-256 of the command.
        var scripts: [String: String]
        var native: Bool
    }

    struct InstallBaseline: Codable, Equatable {
        var version = 1
        /// ISO 8601, UTC.
        var acceptedAt: String
        /// `node_modules` folder -> package name -> state.
        var folders: [String: [String: PackageState]]
    }

    enum DriftKind: String, Equatable {
        case scriptAdded = "script_added"
        case scriptChanged = "script_changed"
        case nativeAdded = "native_added"
        case newPackageWithInstallCode = "new_package_with_install_code"
    }

    struct Drift: Equatable, Identifiable {
        let nodeModules: String
        let packageName: String
        let oldVersion: String?
        let newVersion: String
        let kind: DriftKind
        /// The lifecycle script concerned (script kinds only).
        let scriptName: String?
        /// `high` or `medium`.
        let severity: String
        /// Label of the risky pattern the command matches, if it does (see `matchedDangerPatternLabel`).
        let dangerPatternLabel: String?

        var id: String { "\(nodeModules)|\(packageName)|\(kind.rawValue)|\(scriptName ?? "")" }
    }

    static let nativeFileExtensions: Set<String> = ["node", "so", "dylib", "dll"]
    private static let nativeScanMaxEntries = 300
    private static let nativeScanMaxDepth = 3
    private static let nativeMagicReadsPerPackage = 40

    // MARK: Observing

    /// Every top-level package of every `node_modules` under the watched folders, with its install scripts and
    /// whether it carries compiled code. Walks like `runScan`.
    static func observe(watchedFolders: [String]) -> Observation {
        var out: Observation = [:]
        var seen = Set<String>()
        for folder in watchedFolders.prefix(maxWatchedFolders) {
            guard folder.hasPrefix("/"), !folder.contains("\0") else { continue }
            let url = URL(fileURLWithPath: folder).resolvingSymlinksInPath()
            var isDir: ObjCBool = false
            guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir), isDir.boolValue,
                  seen.insert(url.path).inserted else { continue }
            observeWatchedFolder(url, maxDepth: 6, root: nil, into: &out)
        }
        return out
    }

    private static func observeWatchedFolder(_ folder: URL, maxDepth: Int, root: String?, into out: inout Observation) {
        guard let base = SafeScanFS.canonicalPath(folder.path) else { return }
        let scopeRoot = root ?? base
        for entry in FolderTreeIndex.children(ofDirectory: base, root: scopeRoot) where entry.kind == .directory {
            if entry.name == "node_modules" {
                out[entry.path] = observeNodeModules(entry.path, root: scopeRoot)
            } else if maxDepth > 0, !skipDirNames.contains(entry.name) {
                observeWatchedFolder(URL(fileURLWithPath: entry.path), maxDepth: maxDepth - 1, root: scopeRoot, into: &out)
            }
        }
    }

    private static func observeNodeModules(_ path: String, root: String) -> [String: Observed] {
        var out: [String: Observed] = [:]
        for entry in FolderTreeIndex.children(ofDirectory: path, root: root) where entry.kind == .directory {
            if entry.name.hasPrefix("@") {
                for scoped in FolderTreeIndex.children(ofDirectory: entry.path, root: root) where scoped.kind == .directory {
                    if let seen = observePackage(dir: scoped.path, root: root) { out["\(entry.name)/\(scoped.name)"] = seen }
                }
            } else if !entry.name.hasPrefix("."), let seen = observePackage(dir: entry.path, root: root) {
                out[entry.name] = seen
            }
        }
        return out
    }

    private static func observePackage(dir: String, root: String) -> Observed? {
        guard let manifest = SafeScanFS.classify(dir + "/package.json", root: root), manifest.kind == .regularFile else { return nil }
        // 周期・起動時の走査では、印が前回と同じ package.json は、読み直さず前回の版と scripts を使う。
        guard let declared = observedManifestCache.value(forPath: manifest.path, compute: { () -> PersistedManifest? in
            guard let data = SafeScanFS.readRegularFile(atPath: manifest.path, countOversize: true),
                  let object = SafeScanFS.dependencyJSON(data, path: manifest.path) else { return nil }
            var scripts: [String: String] = [:]
            if let declared = object["scripts"] as? [String: Any] {
                for name in lifecycleScriptNames {
                    if let command = declared[name] as? String, !command.isEmpty { scripts[name] = command }
                }
            }
            return PersistedManifest(version: (object["version"] as? String) ?? "", scripts: scripts)
        }) else { return nil }
        return Observed(version: declared.version, scripts: declared.scripts, native: cachedHasCompiledCode(packageDir: dir, root: root))
    }

    /// What is written to disk of an observed manifest: the version only, and only for a package with no lifecycle script.
    /// A package with a script keeps its command text in memory only (a command may hold a token); it is read again after a restart.
    struct PersistedManifest: Codable {
        let version: String
        let scripts: [String: String]
    }
    static let observedManifestCache = FileResultCache<PersistedManifest>(persistable: { $0.scripts.isEmpty })

    struct PathStamp: Codable { var path: String; var stamp: FolderTreeIndex.Stamp }
    /// What `hasCompiledCode` looked at: the folders it listed and the files without an extension whose first bytes it may read.
    /// The answer is a function of exactly these, so it is reused while none of them has changed.
    struct NativeProbe: Codable {
        var native: Bool
        var dirs: [PathStamp]
        var files: [PathStamp]
        var savedAt: Double
    }
    private static let nativeProbeLock = NSLock()
    nonisolated(unsafe) private static var nativeProbes: [String: NativeProbe] = [:]
    nonisolated(unsafe) private static var nativeProbesChanged = false

    static var nativeProbesDirty: Bool { nativeProbeLock.lock(); defer { nativeProbeLock.unlock() }; return nativeProbesChanged }

    static func exportNativeProbes(now: Date) -> [String: NativeProbe] {
        nativeProbeLock.lock(); defer { nativeProbeLock.unlock() }
        nativeProbesChanged = false
        return nativeProbes.filter { _, probe in
            ScanResultStore.isFresh(Date(timeIntervalSince1970: probe.savedAt), now: now)
                && (probe.dirs + probe.files).allSatisfy { FolderTreeIndex.isCacheable($0.stamp, now: now) }
        }
    }

    static func restoreNativeProbes(_ saved: [String: NativeProbe], now: Date) {
        nativeProbeLock.lock(); defer { nativeProbeLock.unlock() }
        for (path, probe) in saved where nativeProbes[path] == nil && nativeProbes.count < 20_000 {
            guard ScanResultStore.isFresh(Date(timeIntervalSince1970: probe.savedAt), now: now) else { continue }
            nativeProbes[path] = probe
        }
    }

    /// 試験用。
    static func clearNativeProbes() { nativeProbeLock.lock(); nativeProbes.removeAll(); nativeProbesChanged = false; nativeProbeLock.unlock() }

    private static func cachedHasCompiledCode(packageDir: String, root: String) -> Bool {
        guard FolderTreeIndex.isSharedScopeActive else { return hasCompiledCode(packageDir: packageDir, root: root) }
        nativeProbeLock.lock()
        let known = nativeProbes[packageDir]
        nativeProbeLock.unlock()
        if let known, ScanResultStore.isFresh(Date(timeIntervalSince1970: known.savedAt), now: Date()),
           known.dirs.allSatisfy({ d in FolderTreeIndex.stamp(ofPath: d.path).map { FolderTreeIndex.isUnchanged(d.stamp, $0) } ?? false }),
           known.files.allSatisfy({ f in FolderTreeIndex.stamp(ofPath: f.path).map { FolderTreeIndex.isUnchanged(f.stamp, $0) } ?? false }) {
            return known.native
        }
        var seenDirs: [String] = [], seenFiles: [String] = []
        let now = Date()  // 探索を始める前の時刻。これより後に変わったものがある印は、覚えない。
        let native = compiledCode(packageDir: packageDir, root: root, dirs: &seenDirs, files: &seenFiles)
        var dirStamps: [PathStamp] = [], fileStamps: [PathStamp] = []
        var cacheable = true
        for path in seenDirs {
            guard let s = FolderTreeIndex.stamp(ofPath: path), FolderTreeIndex.isCacheable(s, now: now) else { cacheable = false; break }
            dirStamps.append(PathStamp(path: path, stamp: s))
        }
        if cacheable {
            for path in seenFiles {
                guard let s = FolderTreeIndex.stamp(ofPath: path), FolderTreeIndex.isCacheable(s, now: now) else { cacheable = false; break }
                fileStamps.append(PathStamp(path: path, stamp: s))
            }
        }
        if cacheable {
            nativeProbeLock.lock()
            if nativeProbes.count >= 20_000 { nativeProbes.removeAll() }
            nativeProbes[packageDir] = NativeProbe(native: native, dirs: dirStamps, files: fileStamps, savedAt: now.timeIntervalSince1970)
            nativeProbesChanged = true
            nativeProbeLock.unlock()
        }
        return native
    }

    /// Looks a few levels into a package for `binding.gyp`, a native module or an executable. Bounded in depth,
    /// entries and magic-number reads, and never enters a nested `node_modules`.
    static func hasCompiledCode(packageDir: String, root: String) -> Bool {
        var dirs: [String] = [], files: [String] = []
        return compiledCode(packageDir: packageDir, root: root, dirs: &dirs, files: &files)
    }

    private static func compiledCode(packageDir: String, root: String, dirs: inout [String], files: inout [String]) -> Bool {
        var visited = 0
        var magicReads = 0
        var seenDirs: [String] = [], seenFiles: [String] = []
        defer { dirs = seenDirs; files = seenFiles }
        func walk(_ dir: String, depth: Int) -> Bool {
            seenDirs.append(dir)
            for entry in FolderTreeIndex.children(ofDirectory: dir, root: root, needsAllEntries: true) {
                visited += 1
                if visited > nativeScanMaxEntries { return false }
                switch entry.kind {
                case .directory:
                    if depth < nativeScanMaxDepth, entry.name != "node_modules", walk(entry.path, depth: depth + 1) { return true }
                case .regularFile:
                    let ext = (entry.name as NSString).pathExtension.lowercased()
                    if entry.name == "binding.gyp" || nativeFileExtensions.contains(ext) { return true }
                    if ext.isEmpty { seenFiles.append(entry.path) }
                    if ext.isEmpty, entry.size >= 4096, magicReads < nativeMagicReadsPerPackage {
                        magicReads += 1
                        if startsLikeExecutable(entry.path) { return true }
                    }
                }
            }
            return false
        }
        return walk(packageDir, depth: 1)
    }

    /// ELF, Mach-O (thin and fat) or PE.
    static func startsLikeExecutable(_ path: String) -> Bool {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var head = [UInt8](repeating: 0, count: 4)
        guard read(fd, &head, 4) == 4 else { return false }
        return isExecutableMagic(head)
    }

    static func isExecutableMagic(_ head: [UInt8]) -> Bool {
        guard head.count >= 4 else { return false }
        if head[0] == 0x7F, head[1] == 0x45, head[2] == 0x4C, head[3] == 0x46 { return true }          // ELF
        let word = head.prefix(4).map { String(format: "%02x", $0) }.joined()
        if ["feedface", "feedfacf", "cefaedfe", "cffaedfe", "cafebabe"].contains(word) { return true }   // Mach-O
        return head[0] == 0x4D && head[1] == 0x5A                                                        // PE ("MZ")
    }

    // MARK: Comparing

    /// What the baseline keeps for an observation: digests of the commands, not the commands.
    static func installBaselineFolders(_ observation: Observation) -> [String: [String: PackageState]] {
        observation.mapValues { packages in
            packages.mapValues { seen in
                PackageState(version: seen.version,
                             scripts: seen.scripts.mapValues { AgentSetupBaseline.sha256Hex(Data($0.utf8)) },
                             native: seen.native)
            }
        }
    }

    /// A folder that was not in the accepted state is not compared (a new project would otherwise flag every
    /// package in it); a package that was not in a covered folder counts only when it brings install-time code.
    static func drift(from baseline: InstallBaseline, to observation: Observation) -> [Drift] {
        var out: [Drift] = []
        for (nodeModules, packages) in observation.sorted(by: { $0.key < $1.key }) {
            guard let known = baseline.folders[nodeModules] else { continue }
            for (name, seen) in packages.sorted(by: { $0.key < $1.key }) {
                func danger(_ script: String) -> String? { seen.scripts[script].flatMap(matchedDangerPatternLabel) }
                func make(_ kind: DriftKind, _ script: String?, _ severity: String, old: String?) -> Drift {
                    Drift(nodeModules: nodeModules, packageName: name, oldVersion: old, newVersion: seen.version, kind: kind,
                          scriptName: script, severity: severity, dangerPatternLabel: script.flatMap(danger))
                }
                guard let before = known[name] else {
                    if !seen.scripts.isEmpty || seen.native {
                        let risky = seen.scripts.keys.contains { danger($0) != nil }
                        let script = lifecycleScriptNames.first { seen.scripts[$0] != nil }
                        out.append(make(.newPackageWithInstallCode, script, risky ? "high" : "medium", old: nil))
                    }
                    continue
                }
                for script in lifecycleScriptNames {
                    guard let command = seen.scripts[script] else { continue }
                    if before.scripts[script] == nil {
                        out.append(make(.scriptAdded, script, "high", old: before.version))
                    } else if before.scripts[script] != AgentSetupBaseline.sha256Hex(Data(command.utf8)) {
                        out.append(make(.scriptChanged, script, danger(script) != nil ? "high" : "medium", old: before.version))
                    }
                }
                if seen.native, !before.native {
                    out.append(make(.nativeAdded, nil, before.version == seen.version ? "high" : "medium", old: before.version))
                }
            }
        }
        return out.sorted { ($0.severity == "high" ? 0 : 1, $0.id) < ($1.severity == "high" ? 0 : 1, $1.id) }
    }

    /// The `node_modules` folders seen now that the accepted state does not cover. `drift` skips them, so an empty
    /// `drift` says nothing about them: the caller must say they were not compared.
    static func uncoveredFolders(baseline: InstallBaseline, observation: Observation) -> [String] {
        observation.keys.filter { baseline.folders[$0] == nil }.sorted()
    }

    // MARK: Storage

    static var installBaselineURL: URL {
        return StorePaths.roamSwitch.appendingPathComponent("package_install_baseline.json")
    }

    static func loadInstallBaseline(from url: URL = installBaselineURL) -> InstallBaseline? {
        guard let data = try? Data(contentsOf: url),
              let store = try? StrictJSON.decode(InstallBaseline.self, from: data), store.version == 1 else { return nil }
        return store
    }

    /// Records `observation` as the accepted state. The caller is a person (a button); a scan and the MCP tool never
    /// call this. Atomic, owner-only.
    @discardableResult
    static func acceptInstallState(_ observation: Observation, to url: URL = installBaselineURL, now: Date = Date()) throws -> InstallBaseline {
        let store = InstallBaseline(acceptedAt: AgentSetupBaseline.isoString(now), folders: installBaselineFolders(observation))
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(store)
        let directory = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let temporary = directory.appendingPathComponent(".package_install_baseline.\(UUID().uuidString).tmp")
        guard FileManager.default.createFile(atPath: temporary.path, contents: data, attributes: [.posixPermissions: 0o600]) else {
            throw CocoaError(.fileWriteUnknown)
        }
        if FileManager.default.fileExists(atPath: url.path) {
            _ = try FileManager.default.replaceItemAt(url, withItemAt: temporary)
        } else {
            try FileManager.default.moveItem(at: temporary, to: url)
        }
        return store
    }
}
