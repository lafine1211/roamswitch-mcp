// Mirrored from RoamSwitchTests/ — RoamSwitch 2.4.18 (build 254). Do not edit here; see SYNC.md.

import XCTest
@testable import roamswitch_mcp

/// 試験が書き込む場所。設定の区画の名前は、この実行の一時フォルダー(`StorePaths.home`)の中の絶対パスにする。
/// 名前が絶対パスなら設定ファイルはその場所にでき、あとから空のファイルが書かれても `~/Library/Preferences` には増えない。
/// 試験では `UserDefaults(suiteName:)` を直接呼ばず、ここを通す。
enum TestScratch {
    static let preferencesFolder: URL = {
        let folder = StorePaths.home.appendingPathComponent("Library/Preferences", isDirectory: true)
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        return folder
    }()

    private static let lock = NSLock()
    private static var names: Set<String> = []

    /// 同じ `label` には同じ名前を返す。すでにこの形の名前なら、そのまま返す。
    static func suiteName(_ label: String) -> String {
        let folder = preferencesFolder.path + "/"
        let name = label.hasPrefix(folder) ? label : folder + label.replacingOccurrences(of: "/", with: "_")
        lock.lock(); defer { lock.unlock() }
        names.insert(name)
        return name
    }

    /// `name` は `suiteName(_:)` が返した名前。
    static func defaults(_ name: String, file: StaticString = #filePath, line: UInt = #line) -> UserDefaults? {
        if !name.hasPrefix(preferencesFolder.path + "/") {
            XCTFail("the suite name was not made by TestScratch.suiteName: \(name)", file: file, line: line)
        }
        return UserDefaults(suiteName: suiteName(name))
    }

    /// 名前をほかで使わないときの作り方。
    static func defaults(labelled label: String) -> UserDefaults? { UserDefaults(suiteName: suiteName(label)) }

    /// 試験の最後に、設定の書き込みを終わらせてから、この実行の一時フォルダーを消す。
    static func finish() {
        lock.lock(); let used = names; names = []; lock.unlock()
        for name in used {
            UserDefaults.standard.removePersistentDomain(forName: name)
            CFPreferencesAppSynchronize(name as CFString)
        }
        removeHome(StorePaths.home)
    }

    /// このプロセスが作った一時フォルダーだけを消す。ほかの実行の分には、終わった実行の分でも触らない。
    static func removeHome(_ home: URL) {
        guard home.lastPathComponent.hasPrefix("rs-xctest-home-\(getpid())-") else { return }
        let manager = FileManager.default
        if (try? manager.removeItem(at: home)) != nil { return }
        // 試験が書き込めなくしたフォルダーが残っていると消せないので、権限を戻してもう一度消す。
        let keys: [URLResourceKey] = [.isDirectoryKey, .isSymbolicLinkKey]
        try? manager.setAttributes([.posixPermissions: 0o700], ofItemAtPath: home.path)
        if let items = manager.enumerator(at: home, includingPropertiesForKeys: keys) {
            for case let item as URL in items {
                let values = try? item.resourceValues(forKeys: Set(keys))
                if values?.isDirectory == true, values?.isSymbolicLink != true {
                    try? manager.setAttributes([.posixPermissions: 0o700], ofItemAtPath: item.path)
                }
            }
        }
        try? manager.removeItem(at: home)
    }
}
