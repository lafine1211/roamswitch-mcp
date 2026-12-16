// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.14 (build 250).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// Audit check `container_image_map`: is the Alpine package CVE map that the MCP tool `run_container_image_scan` compares an Alpine
/// image with installed? The Linux client has the same check with the same judgement (`container_image_map.rs`).
///
/// The map ships empty and is installed by `PackageCveMapUpdater` (the signed manifest's `packageCveMapLanguages.alpine`, in the weekly
/// refresh). Until it is, an Alpine image is answered "no map" (nothing could be compared), which is easy to read as "nothing found";
/// this check says so before the first scan. It applies only when a `docker` CLI is found (the only way an image is read), looks at one
/// local file and sends nothing. The image scan itself still runs only when it is asked for.
enum ContainerImageMapCheck {
    enum State: Equatable {
        /// No `docker` CLI: no image can be read, so there is nothing to judge.
        case notApplicable
        /// The map is installed (its version, a date).
        case installed(String)
        /// docker is there and the map is not installed yet.
        case missing
    }

    static func state(dockerInstalled: Bool, mapVersion: String, entries: Int) -> State {
        if !dockerInstalled { return .notApplicable }
        if entries == 0 { return .missing }
        return .installed(String(mapVersion.prefix(40)))
    }

    /// The judgement on this Mac. The docker CLI is looked for the way the container checks do (Docker Desktop, Homebrew, OrbStack, `which`).
    static func currentState() -> State {
        guard ContainerVersionCheck.dockerPath() != nil else { return .notApplicable }
        let map = PackageCveScanLanguages.loadCVEMap(fileKey: PackageCveScanLanguages.alpineFileKey)
        return state(dockerInstalled: true, mapVersion: map.mapVersion, entries: map.entries.count)
    }

    static func item(_ state: State) -> SecurityAuditItem {
        var isPassed = true
        var isApplicable = true
        let statusText: String
        var recommendation = loc("対応は不要です。")
        switch state {
        case .notApplicable:
            isApplicable = false
            statusText = loc("対象外 (docker が入っていません)")
            recommendation = loc("対象がないため、点数に入れません。")
        case .installed(let version):
            statusText = locFormat("Alpine の地図あり(版: %@)", version)
        case .missing:
            isPassed = false
            statusText = loc("⚠️ Alpine の地図が未導入(Alpine のイメージは「調べていない」と答えます)")
            recommendation = loc("アプリが週に 1 回、署名つきの Alpine の地図を入れます。入るまでは、Alpine のイメージの検査結果を「問題なし」と読まないでください。")
        }
        return SecurityAuditItem(
            category: loc("システム堅牢性"),
            title: loc("コンテナイメージ検査の Alpine の地図"),
            isPassed: isPassed,
            statusText: statusText,
            detail: loc("MCP のツール run_container_image_scan は、Alpine のイメージを、署名つきの Alpine の地図(アプリが週に 1 回入れます)と照合します。地図が入っていない間は、Alpine のイメージに「調べていない」(no_map)と答えます。「見つからなかった」という意味ではありません。"),
            recommendation: recommendation,
            settingsURL: nil,
            isApplicable: isApplicable,
            checkId: "container_image_map",
            cisControlID: "7.7",
            nistCsfCategories: ["ID.RA-01"],
            inconclusiveReason: nil
        )
    }
}
