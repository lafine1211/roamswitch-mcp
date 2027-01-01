// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.18 (build 254).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// このアプリが記録を置く場所と、本物のサービスの名前。単体試験の実行では、実行ごとの一時フォルダーと別の名前を返し、
/// 本物の記録と本物のサービスに触らない。記録の置き場は、ここを通して組み立てる。
enum StorePaths {
    /// リリース版は常に false。環境変数だけで、製品の置き場が切り替わらないようにする。
    static let isRunningUnitTests: Bool = {
        #if DEBUG
        return NSClassFromString("XCTestCase") != nil
            || ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil
            || ProcessInfo.processInfo.environment["XCTestBundlePath"] != nil
        #else
        return false
        #endif
    }()

    /// 利用者のホーム。
    static let home: URL = {
        guard isRunningUnitTests else { return URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true) }
        let dir = NSTemporaryDirectory() + "rs-xctest-home-\(getpid())-\(UUID().uuidString)"
        try? FileManager.default.createDirectory(atPath: dir + "/Library/Application Support/RoamSwitch", withIntermediateDirectories: true)
        // /var はリンクなので、リンクをたどらずに開く読み方でも使える形にする。
        let real = realpath(dir, nil)
        defer { free(real) }
        return URL(fileURLWithPath: real.map { String(cString: $0) } ?? dir, isDirectory: true)
    }()

    /// `~/Library/Application Support`
    static var applicationSupport: URL {
        if isRunningUnitTests { return home.appendingPathComponent("Library/Application Support", isDirectory: true) }
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? home.appendingPathComponent("Library/Application Support", isDirectory: true)
    }

    /// `~/Library/Application Support/RoamSwitch`
    static var roamSwitch: URL { applicationSupport.appendingPathComponent("RoamSwitch", isDirectory: true) }

    /// キーチェーンと XPC の名前。
    static func serviceName(_ name: String) -> String { isRunningUnitTests ? name + ".unit-test" : name }

    /// アプリの設定の区画。試験では、試験のホストのアプリの区画。
    static let preferencesDomain: String = {
        let own = "com.tetsuharu.RoamSwitch"
        guard isRunningUnitTests, let host = Bundle.main.bundleIdentifier else { return own }
        return host
    }()
}
