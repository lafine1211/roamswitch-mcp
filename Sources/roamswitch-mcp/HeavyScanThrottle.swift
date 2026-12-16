// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.15 (build 251).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// 重い走査の山を低くするための、小さな休み。検査の中身は変えない。変えるのは、走査が終わるまでの時間だけ。
///
/// - 走査の区切り(ディレクトリを 1 つ読み終えたとき、ファイルを 1 つ処理したとき)で `yieldIfNeeded()` を呼ぶ。
/// - 呼ばれたとき、その走査のスレッドが使った CPU 時間を測り、目標の割合を超えている分だけ休む。1 回の休みには上限がある。
/// - 休むのは、`HeavyFolderScanGate` の中で動く周期・起動時の走査だけ(`scope(enabled:)`)。
///   利用者が押した検査と設定変更直後の検査(urgent)、ゲートの外の呼び出しでは、何もしない。
enum HeavyScanThrottle {
    struct Config: Equatable {
        /// 1 つの走査が使ってよい CPU の割合(1 コア = 1.0)。
        var targetFraction: Double = 0.15
        /// 借りを数え直す間隔(秒)。休みなく待たされた時間が貯まって、あとで一気に使われないようにする。
        var windowSeconds: Double = 1.0
        /// 1 回の休みの上限(秒)。
        var maxSleepSeconds: Double = 0.2
    }

    /// 試験で変える。
    nonisolated(unsafe) static var config = Config()
    /// 試験で差し替える。
    nonisolated(unsafe) static var sleeper: (Double) -> Void = { seconds in
        if seconds > 0 { usleep(UInt32(seconds * 1_000_000)) }
    }

    /// 純粋な部分。窓の中で使った CPU 時間と、窓の開始からの壁時計の時間から、今休む長さ(秒)を出す。
    /// 目標の割合で使うなら、`cpuSeconds / target` の壁時計の時間がかかるはずで、その差が休み。
    static func sleepSeconds(cpuSeconds: Double, wallSeconds: Double, config: Config) -> Double {
        guard config.targetFraction > 0, cpuSeconds > 0 else { return 0 }
        let owed = cpuSeconds / config.targetFraction - wallSeconds
        guard owed > 0 else { return 0 }
        return min(owed, max(0, config.maxSleepSeconds))
    }

    private final class State {
        var windowCPU0: Double
        var windowWall0: Double
        var slept: Double = 0
        init(cpu: Double, wall: Double) { windowCPU0 = cpu; windowWall0 = wall }
    }

    private static let key = "com.tetsuharu.RoamSwitch.HeavyScanThrottle"

    private static func cpuNow() -> Double {
        Double(clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID)) / 1e9
    }

    private static func wallNow() -> Double {
        Double(clock_gettime_nsec_np(CLOCK_UPTIME_RAW)) / 1e9
    }

    /// `body` の間だけ、このスレッドの `yieldIfNeeded()` を有効にする。`enabled` が false なら何もしない(urgent)。
    static func scope<T>(enabled: Bool, _ body: () -> T) -> T {
        guard enabled else { return body() }
        let dict = Thread.current.threadDictionary
        let previous = dict[key]
        dict[key] = State(cpu: cpuNow(), wall: wallNow())
        defer {
            if let previous { dict[key] = previous } else { dict.removeObject(forKey: key) }
        }
        return body()
    }

    /// 走査の区切りで呼ぶ。`scope` の外、または無効のときは、すぐ戻る。返り値は休んだ秒数(試験用)。
    @discardableResult
    static func yieldIfNeeded() -> Double {
        guard let state = Thread.current.threadDictionary[key] as? State else { return 0 }
        let cfg = config
        let cpu = cpuNow(), wall = wallNow()
        let wait = sleepSeconds(cpuSeconds: cpu - state.windowCPU0, wallSeconds: wall - state.windowWall0, config: cfg)
        if wait > 0 {
            sleeper(wait)
            state.slept += wait
            return wait
        }
        // 借りがなく、窓の長さを過ぎたら、数え直す。
        if wall - state.windowWall0 >= cfg.windowSeconds {
            state.windowCPU0 = cpu
            state.windowWall0 = wall
        }
        return 0
    }

    /// 今のスコープで、これまでに休んだ秒数(試験・計測用)。
    static var sleptInScope: Double { (Thread.current.threadDictionary[key] as? State)?.slept ?? 0 }
    static var isActive: Bool { Thread.current.threadDictionary[key] is State }
}
