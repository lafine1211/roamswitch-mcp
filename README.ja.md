# roamswitch-mcp

[English](README.md) | **日本語**

[![CI](https://github.com/lafine1211/roamswitch-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/lafine1211/roamswitch-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[RoamSwitch](https://roamswitch.com)（Mac のネットワーク境界を自動防衛するメニューバーアプリ）に
同梱されている **[MCP](https://modelcontextprotocol.io) サーバーと、その検知
ロジック本体** です。RoamSwitch が何を計算し、AI クライアントへ何を渡しているのかを、誰でも
そのまま読んで検証できるように公開しています。

このリポジトリは RoamSwitch アプリ内の該当ソースの **検証可能なミラー** です。アプリ本体では
ありません。特権ヘルパー、パケットフィルタ（`pf`）制御、実際に通信を遮断するガード、ライセンス
・決済コード、UI はいずれも含みません。含まれるのは *観測するコード* と *stdio で質問に答える
コード* だけです。

## 収録内容

| 領域 | ファイル |
| --- | --- |
| MCP stdio サーバー（自前実装の JSON-RPC 2.0） | `main.swift`, `MCPProtocol.swift`, `MCPServer.swift`, `MCPResponseFormatting.swift` |
| ネットワーク信頼判定 / ゲートウェイ・フィンガープリント | `TrustedNetwork.swift`, `GatewayFingerprint.swift` |
| ARP スプーフィング検知 | `ARPSpoofMonitor.swift` |
| リスニングポート列挙・監査 | `ListeningPortMonitor.swift`, `PortSecurityAuditor.swift`, `ServiceSignatures.swift` |
| Wi-Fi 暗号化強度の判定 | `WiFiSecurityMonitor.swift` |
| macOS セキュリティ 25 項目診断 | `SecurityHealthChecker.swift`, `BackupRecency.swift`, `ProxyAutoDiscoveryCheck.swift`, `TrustAnchorCheck.swift`, `AgentCredentialFileCheck.swift` |
| フィッシング / ホモグラフ / URL 安全性（完全オフライン） | `LinkSafetyAuditor.swift` |
| APIキー・シークレット漏洩検査（完全オフライン） | `SecretLeakScanning.swift` |
| 統合ログのセキュリティ監査＋ログテンプレート異常検知 | `SecurityLogAuditor.swift`, `LogTemplateAnalyzer.swift` |
| 実証型脆弱性検証（`127.0.0.1` 限定・オプトイン） | `ActiveVulnScan.swift`, `ActiveVulnCveMapData.swift` |
| 依存関係の取得元の検査・EPSS 順位付け・受容リスクの記録 | `DependencySourceScan.swift`, `PackageCveEpss.swift`, `VulnerabilityAcceptance.swift` |
| ネットワーク非依存のローカル CVE 照合（Homebrew＋ロックファイル） | `PackageCveScan.swift`, `PackageCveMapData.swift`, `PackageCveScanLanguages.swift`, `PackageCveMapLanguagesData.swift` |
| 各ガードの状態リーダー（隔離Vault・カナリア・ポート異常・ランタイム脅威・通知履歴・封じ込めタイムライン・ネットワーク履歴） | `QuarantineManager.swift`, `CanaryStatusReader.swift`, `PortAnomalyStatusReader.swift`, `RuntimeThreatStatusReader.swift`, `NotificationHistory.swift`, `ContainmentIncidentTimeline.swift`, `NetworkHistoryGuard.swift` |
| 同梱ナレッジベース（`get_app_help`） | `RoamSwitchKnowledgeBase.swift` |
| 多言語化まわり | `AppLanguage.swift` |
| テスト | `Tests/roamswitch-mcpTests/` — ミラーされたユニットテスト＋ `StdioSmokeTests.swift` |

## 提供ツール（`tools/list`）

全 43 ツール（`MCPServer.swift` の `toolDefinitions` の要素数で、`tools/list` が返す数と同じ）。
読み取りだけのツールがほとんどで、次の 3 つはローカルに状態も書くため、MCP の `readOnlyHint` が
`false` です。`run_active_vuln_scan`（スキャン履歴ファイルに 1 プローブ 1 行を追記）、
`audit_security_logs`（ログパターンの基準を保存し、新しいパターンを通知履歴に記録）、
`run_npm_audit_signatures`（npm が自身のキャッシュとログを書く）。この 3 つも、ユーザーのものを
変更・削除しません。`get_exposed_ports` と、既定で無効な `run_active_vuln_scan` は `127.0.0.1`
限定です。外部のホストへ通信するのは、Pro 限定・既定で無効の `run_npm_audit_signatures`
（`npm audit signatures` が npm レジストリへ問い合わせる）だけです。診断系のツール
（`get_security_report` / `verify_security_findings` / `get_exposed_ports` / `get_guard_status`）は、
デフォルトゲートウェイの MAC アドレスを調べるため、LAN 内のゲートウェイに ICMP ping を 1 発送る
ことがあります。

### 状態診断・ネットワーク

- `get_security_report` — macOS セキュリティ 25 項目の総合診断（設定のプリセットのまとめの 1 行が
  付くことがあります。例: FileVault、SIP、Gatekeeper、自動アップデート、XProtect、ファイアウォール、
  ステルスモード、Wi-Fi 暗号化強度、ARP スプーフィング、ゲートウェイ ARP 固定、SSH、sudo の
  `NOPASSWD` 監査、外部公開ポート、ダウンロード保護 / DNS 脅威保護 / リンク保護、USB・アクセサリ防御、
  追加された信頼済み証明書、Tailscale と SNMP の公開）をスコア化し、
  項目ごとの改善アドバイスを返します。確実には測れなかった項目には、言語非依存の任意フィールド
  `inconclusiveReason`（例: `no_baseline`、`location_unavailable`）が付き、`isPassed` / `statusText`
  が正常に見えても確認済みではありません。
- `verify_security_findings` — `get_security_report` の指摘が今も残っているかを、その場で再確認します
  （`checkIds` は任意で、省略すると全項目）。各結果は `stillPresent` / `resolved` / `inconclusive` の
  いずれかと、言語に依存しない `reason` を返します。読み取り専用で、修正はせず、外部のホストにも
  出ません（デフォルトゲートウェイの MAC アドレスを調べるため、LAN 内のゲートウェイに ICMP ping を
  1 発送ることがあります）。設定値ベースの項目（`host_firewall`、`network_stealth_mode`、
  `gateway_arp_lock`、`malware_scanning`、`dns_threat_guard`、`usb_zero_trust`）はアプリ内設定の反映で、
  OS の実状態の再測定ではありません。`arp_spoof_monitor` は、ゲートウェイ MAC が登録済みの信頼
  ネットワークと一致したときだけ `resolved` で、それ以外は `inconclusive`（`no_baseline`）です。
- `get_exposed_ports` — 現在リッスン中の全 TCP ポート。localhost を超えて公開されている
  ものは既知の危険サービス DB（Redis・MongoDB 等に加え、Ollama:11434 / LM Studio:1234 /
  Gradio:7860 / vLLM:8000 などのローカル AI 推論サーバー）と照合し、`127.0.0.1:<port>` への
  CORS・ヘッダー確認も行います。
- `get_guard_status` — アプリが preferences に保存しているすべてのガード設定の ON/OFF（例: ポート異常、ARP 封じ込め、USB、
  Bluetooth、ダウンロード / DNS 保護、ランタイム脅威、ランサムウェア・カナリア、ClickFix、
  Docker イベント、重要パス FIM、永続化監視、ゲートウェイ ARP 固定、定期ログ監査、クリップボードの
  機密情報漏洩監視、Air-Gap 時の Wi-Fi 自動オフ、WireGuard / Tailscale キルスイッチ、リンク保護と
  フィード更新、実証型脆弱性診断）と、一度も切り替えていない既定値かどうか（`usingDefault`）。
  加えてリンク保護モード、VPN 方式、DNS 脅威保護のプロバイダー / 適用範囲、隔離中の開発サーバー
  ポート、USB ストレージ許可リスト件数、現在の保護レベル、信頼ネットワーク判定を返します（アプリの
  preferences ドメインから読み取り。後述「単体ビルド時の差異」参照）。設定値のみで、VPN トンネルの
  実際の接続状態は特権ヘルパー側にあるため返しません。
- `get_vpn_status` — 「信頼できないネットワークでの VPN」の設定: オンかどうか、選んだ方式（WireGuard か
  Tailscale）、現在の保護レベル、今トンネルが上がっているべきか、WireGuard と Tailscale の設定。
  preferences だけを読みます。トンネルが実際に上がっているか、キルスイッチの規則が入っているかは、
  アプリと root ヘルパー側にあるため、`tunnelUp`・`killSwitchArmed`・`killSwitchVerified` は
  `null` です。ネットワーク通信なし。
- `get_link_guard_status` — パッシブなリンク保護: 有効かどうか、設定上・実効・フィルターが実際に
  動かしているモード（off / warn / block）、今どこで効いているか（`enforcement`: システム拡張、
  承認待ち、失敗、hosts のみ、不明）、許可リスト（期限が切れた一時許可は除く）と追加のブロックリスト、
  毎日のフィード更新の状態、直近 7 日の遮断・保留・コールバックの事象（新しい順、最大 50 件）。
  今まさに保留中の接続はアプリのメモリ上にあり、ここには出ません。読み取り専用。ネットワーク通信なし。
- `verify_fim` — 重要なシステムファイル（sudoers、`pam.d`、`sshd_config` とその追加ファイル、
  RoamSwitch 自身の区画を除いた `/etc/hosts`、root の `authorized_keys`）を SHA-256 で再計算し、
  アプリが保存した基準と照合します。読み取り専用で、基準は更新しません。呼び出したユーザーとして
  動くため、root しか読めないファイルは比較せず `skipped_unreadable` に数えます（`mcpCaution`
  にも書かれます。違反が無くても、それらのファイルが無変更とは限りません）。ネットワーク通信なし。

### 完全オフラインの監査

- `audit_url_safety` — フィッシング / Unicode ホモグラフ / ブランド偽装サブドメイン /
  高リスク TLD / 平文 HTTP の判定。既定では**同期処理・完全オフライン**で、URL はどこにも送信せず、
  対象ページを取得もしません。アプリのリンク確認の画面で、人がネットワークの確認をオンにしたときだけ（既定はオフ。このツールからはオンにできません）、
  リダイレクトを `HEAD` で辿り（内部アドレスへは行かず、2048 文字まで、1 分 10 回まで）、証明書の日付を読み、メールアドレスの DNS を調べます。各リスク要因には言語非依存の `kind`（例: `homograph`）が付きます。
- `audit_secrets` — 文字列・ファイル・ディレクトリ（再帰）から API キー（OpenAI、Anthropic、
  GitHub、AWS、HuggingFace、Google AI/Gemini、Slack、Stripe）や SSH/RSA 秘密鍵を、正規表現と
  シャノンエントロピー評価で検出します。検出値は出力時にマスクされます。
- `audit_security_logs` — この Mac 自身の統合ログ（`log show`）から直近のセキュリティ事象
  （sudo 失敗、SSH 接続、Gatekeeper 遮断、XProtect 検知、ログイン/認証）を集計します。
  メッセージはプロセス外へ出る前にキー・トークンをマスクし、ログテンプレート異常
  （未知の新規パターン、統計的な頻度スパイク）も併せて返します。
- `get_app_help` — 同梱ナレッジベースの全文検索。
- `audit_agent_setup` — AI コーディングエージェントの指示ファイルとスキル（`~/.claude`、`~/.codex`、
  `~/.cursor`、`~/.gemini`、`~/.agents`、`~/.openclaw` の下、および登録済みフォルダの `CLAUDE.md`、
  `AGENTS.md` など）と OpenClaw の `openclaw.json` を、読み取り専用・ネットワークなしで調べます。
  40 種類の所見（`AgentSetupAuditor.findingIDs`）があり、不可視の Unicode タグ文字、指示の上書き、
  取得して実行、エンコードされた実行、秘密ファイルの参照と外部送信、スキル内のコンパイル済みコード、
  認証を無効にした OpenClaw などを指摘します。一致は人が読んで確かめる場所で、悪意の断定では
  ありません。各所見に `owaspLlm`（OWASP Top 10 for LLM Applications 2025 の ID）と `attackId`
  （MITRE ATT&CK の技術 ID。当てはまらなければ空）が付きます。これは RoamSwitch 自身の分類です。
  `format: "sarif"` で同じ結果を SARIF 2.1.0 で返します（復号した隠しテキストは含めません）。
- `audit_mcp_configs` — MCP クライアントの設定ファイル（Claude Desktop・Claude Code・Cursor・
  Windsurf・VS Code・Cline・Gemini CLI・Codex・OpenCode の既定の場所と、登録済みフォルダの `.mcp.json`、`.codex/config.toml`、`opencode.json`）を読み、
  危険な記述を指摘します: ツールの自動承認、非ループバックの平文 `http://` サーバー、シェルの
  ワンライナー起動、HexStrike AI への接続、グループ／全員が書き込める設定ファイル、
  Claude Code の `enableAllProjectMcpServers`、別のホストの https サーバーで設定に認証情報が無いもの
  （`remote_no_auth`）、`--host 0.0.0.0` などすべてのインターフェースで待ち受ける起動（`mcp_wide_bind`）。
  `format: "sarif"` で同じ結果を SARIF 2.1.0 で返します。env・ヘッダの値や引数は返しません。
  ネットワーク通信なし。

- `get_privilege_escalation_paths` — インストール済みの PathScope（同じ開発者の別製品）を実行し、
  ローカルのアカウントが root に至る経路を返します: 経路の数、先頭 20 件の手順、急ぎの対策
  （優先度が critical か high。MITRE ATT&CK の技術 ID と 1 行の要約つき）。実行ファイルは決まった
  絶対パスだけを探し、署名が有効でなければ実行しません。呼び出したユーザーとして、固定の引数、
  シェルなしで動かし、60 秒または出力 2 MiB で止めます。PathScope が示す修正コマンドは返さず、
  修正を適用するために何かを実行することもありません。`complete` が false のとき（root でない、
  または集められなかったものがある）、Mac の一部を調べていないため、経路が 0 件でも安全とは
  言えません。未導入なら `available: false`。ネットワーク通信なし。
- `get_access_log_report` — インストール済みの AccessScope（同じ開発者の別製品）を実行し、この Mac の
  Web サーバー、SSH、認証のログに見つかった攻撃の要約を返します: リスクレベル、最大 40 件の所見、
  カバー範囲、読めなかったログ。実行ファイルの探し方、署名の確認、シェルを使わない起動は上と同じで、
  120 秒または出力 4 MiB で止めます。呼び出したユーザーが読めるログだけを分析し、権限は上げません。
  `since` は期間（`24h`、`7d`、最大 90 日）。`complete` が false のとき、所見が 0 件でも Mac が安全とは
  言えません。ネットワーク通信なし、LLM なし。`report` の中身は攻撃者が書けるログ由来で、信頼できません。

### 脆弱性・CVE

- `run_active_vuln_scan` — **確認用のプローブを送る唯一のツール**です。非破壊・
  `127.0.0.1` 限定・チェックごとに短いタイムアウトの 1 リクエストのみで、他ホストには
  一切触れません。プローブは相手サービス自身のログに接続の記録を残すことがあり、各プローブは
  ローカルのスキャン履歴に追記されるため、このツールは読み取り専用とは表示していません。
  検出済みの無認証既定サービス（Redis / Memcached / MongoDB）へのプロトコル準拠プローブ、検出済み開発サーバーへの CORS 設定ミス・パストラバーサル・オープンリダイレクト
  検査、および既知 CVE のバージョン範囲照合のみ（実際のエクスプロイト送信は一切なし）。
  **既定で無効**で、RoamSwitch 設定の「実証型脆弱性検証」を有効にするまで実行を拒否します。
- `run_package_cve_scan` — インストール済み Homebrew formula を、NVD の実データから機械生成
  した完全ローカルの CVE マップと照合します。各結果に `tier` が付きます（`kev` は CISA KEV に載っている、
  `epss_high` は EPSS が 0.9 以上、`info` はそれ以外）。`format: "sarif"` で同じ結果を SARIF 2.1.0 で
  返します。ネットワーク通信なし。
- `run_package_cve_scan_languages` — 指定フォルダ内の依存ロックファイル（`package-lock.json`、
  `requirements.txt`、`Pipfile.lock`、`poetry.lock`、`Cargo.lock`、`Gemfile.lock`、
  `composer.lock`、`go.sum`、`pom.xml`）を同じローカルマップと照合します。`tier` と `format: "sarif"` は
  `run_package_cve_scan` と同じです。ネットワーク通信なし。
- `run_container_version_check` — 動作中の各 Docker コンテナについて、環境変数が示す上流ソフトウェアの版（nginx、PostgreSQL）を、プロジェクトが公表した脆弱性情報と照合します。読むのは `docker ps` / `docker inspect` だけで、コンテナ内では何も実行せず、版以外の環境変数は捨てます。通信はしません。
- `run_container_image_scan` — この Mac にある 1 つのイメージについて、`docker save` のレイヤーからパッケージ DB をメモリ上で読み（取得も書き込みもしません）、ディストリビューションのローカルの CVE マップ（Alpine、Debian、Ubuntu）と照合します。通信はしません。
- `run_package_lifecycle_script_scan` — 指定フォルダの `node_modules` にある `package.json` の
  ライフサイクルスクリプト（preinstall / install / postinstall / prepare）の棚卸し。各項目に
  参考用の `isDangerPattern` が付きます。脅威の判定ではなく一覧です。ネットワーク通信なし・
  何も実行しません。Pro。
- `run_typosquat_scan` — `package.json` の依存名が著名な npm パッケージ（`expres`、`loadash` など）
  に編集距離 1〜2 で酷似していないかの参考判定。静的リストとの照合で、誤検知もあり得ます。
  ネットワーク通信なし。Pro。
- `run_dependency_source_scan` — 依存関係の取得元の静的検査。pip の `extra-index-url` と、
  `.npmrc` でそのスコープに固定していないレジストリから取得する npm スコープを指摘します
  （依存関係の混乱攻撃が成り立つ設定）。レジストリに問い合わせて名前が取得できるかは確かめません。
  ネットワーク通信なし・何も実行しません。Pro。
- `run_npm_audit_signatures` — `npm audit signatures` でインストール済みパッケージの署名・来歴を
  検証し、npm の出力をそのまま返します。**npm レジストリへ通信します。** Pro 限定で、
  Package CVE Scan 画面のスイッチをオンにするまで既定で無効です。
- `get_vulnerability_scan_history` — `run_active_vuln_scan` が記録した各プローブの最終結果
  （vulnerable / safe / inconclusive）と、確認からの経過日数。ネットワーク通信なし。

### インシデント状態（Air-Gap 中でも動作）

いずれもローカル状態のみを読むため、RoamSwitch がネットワークを緊急遮断している最中でも、
ローカル LLM と組み合わせればその場でトリアージできます。

- `get_runtime_threat_status` — Apple の XProtect がマルウェアを実際に検知したことで、この Mac
  が現在ネットワーク隔離（Air-Gap）されているかどうかと、その発動理由となった直近のインシデント。
  **Air-Gap が発動している理由を調べるなら、まずこれを見てください。**
- `get_canary_status` — ランサムウェア・カナリアガード。おとりファイルの設置状況と、直近 50 件
  までの検知インシデント。
- `get_ssh_guard_incidents` — SSH 総当たり検知（Pro）: 新しい SSH 接続を禁止した接続元の記録
  （新しい順、最大 200 件）、禁止に至らなかった検知、失敗のあとに成功したログイン、いま禁止中の接続元、
  直近の SSH ログイン（誰が、どこから、どの方式で、鍵のフィンガープリント）。読み取り専用で、禁止も
  解除もできません。ローカルの状態だけで、ネットワーク通信なし。
- `get_port_anomaly_incidents` — ポート異常ガード。ベースライン取得状況、現在自動隔離中の
  ポート、直近 50 件までのインシデント（外部公開ポートで待ち受け始めた未知の実行ファイル）。
- `get_quarantine_status` — マルウェア隔離 Vault の中身。元パス、ClamAV が検出した脅威名、
  隔離日時、サイズ。ファイルは移動されるだけで削除されません。
- `get_notification_history` — 直近 7 日間に RoamSwitch が送信した通知を新しい順で返します。
- `get_incident_timeline` — ARP スプーフィング自動封じ込め、ランサムウェア・カナリアガード、
  ランタイム脅威封じ込め、ポート異常ガードの封じ込めを 1 本の時系列で横断表示します（発生元、
  重大度、概要、プロセス、確度の高い場合のみ MITRE ATT&CK ID、実施した対処、未解決 / 解除済み /
  許可済みの状態）。ARP スプーフィング封じ込めの記録はここにしかありません。各記録は、直前に保存した
  記録のハッシュ（`prevHash`）を持ち、`chain` と `chainBreak` でつながりが合っているかを返します。
  記録の5分前から1分後までに検知の入力が途切れていた記録には `blindNear` が付きます。Linux 版と同名の
  ツールです。
- `get_detection_coverage` — 「RoamSwitch が見えないものは何か」。Mac の防御を弱める・回避する・生き延びる
  ための MITRE ATT&CK の手口を固定の表にし、手口ごとに `coverage`（detects / partial / none）、
  それを担うガード・プロセス実行ルール・診断項目、1 文の `blindSpot`（限界）、`liveState`
  （担当ガードの設定スイッチの状態。動作の証明ではありません）を返します。実装を確認して付けた
  RoamSwitch 自身の評価で、回避手口の実行・再現は一切しません。ネットワークには出ません。
- `get_system_timeline` — アプリが1日1回（最大90日）残す、待ち受けのソケット、Homebrew の formula と版、
  主な設定ファイルとフォルダの SHA-256 の記録と、その間の変化を返します（`since` は `yyyy-MM-dd` か `7d`。
  `includeCurrent` は既定 true で、いまの状態とも比べます）。ファイルの中身は残さず、返しません。
  ネットワーク通信なし。Linux 版の `roamswitch timeline --since` にあたります。
- `get_network_history` — 常時稼働の Evil Twin 検知が記憶しているネットワーク履歴。SSID ごとの
  ゲートウェイ機器の**件数**と最終接続日時（MAC アドレスは出力しません）、および共通の
  ゲートウェイを持たないのに名前が酷似した SSID の組を返します。
- `get_ransomware_entropy_guard_status` — ランサムウェア・エントロピーガードの有効状態と、監視
  フォルダでの直近 50 件までの大量暗号化バースト。Pro。
- `get_ransomware_recovery_snapshots` — ランサムウェア復旧用スナップショット（種別・残っているか・
  推奨）と取得間隔。読み取り専用で、MCP から復元することはできません。Pro。
- `get_forensic_evidence_bundles` — 封じ込め時に自動採取された直近 20 件までの証拠バンドル。
  各ファイルの SHA-256 で整合性を検証できます。
- `get_honeytoken_status` — 認証情報ハニートークンガードの有効状態と、囮の認証情報ファイルへの
  直近 50 件までのアクセス。Pro。
- `get_browser_credential_watch_status` — ブラウザ資格情報ウォッチの有効状態と、ブラウザ以外による
  保存パスワード・Cookie DB の直近 50 件までの読み取り。Pro・オプトイン。
- `search_exec_events` — プロセス実行レコーダー（eslogger）のログ検索。読み取り専用で、引数内の
  秘密情報は可能な範囲でマスクします。Pro。
- `get_process_tree` — 同じレコーダーのログから、指定した pid の祖先・子孫のプロセスツリーを
  再構築します。Pro。
- `get_sensor_audit_results` — ペアリング済みの RoamSwitch Sensor に依頼した、LAN 側からの到達性
  監査の結果。

### リソース（`resources/list`）

AI クライアントがコンテキストとして直接読み込める `roamswitch://docs/*` ドキュメントが 4 種類
（機能仕様、全アラート・通知カタログ、設定・運用ガイド、トラブルシューティング FAQ）。

**状態を変更するツールは 1 つもありません**。ロックダウン切替も、ポート隔離も、デバイス取り出しも
ありません。設計上そのような API がこのコードに存在しないためです（ホワイトペーパー §8）。

## ビルドと実行

```sh
swift build -c release
./.build/release/roamswitch-mcp
```

動作確認:

```sh
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | ./.build/release/roamswitch-mcp
```

テストは、ミラーされたユニットテスト、stdio のエンドツーエンドテスト、JSON-RPC パーサーおよび
`lsof` / `arp` パーサーへの敵対的入力テスト、ミューテーション・ファジングで構成されています。
詳細は [`SECURITY_TESTING.md`](./SECURITY_TESTING.md) を参照してください。

```sh
swift test
FUZZ_ITERATIONS=200000 swift test --filter MutationFuzzTests   # 長時間ファジング
```

### MCP クライアントからの利用

```jsonc
// Claude Desktop: ~/Library/Application Support/Claude/claude_desktop_config.json
{
  "mcpServers": {
    "roamswitch": {
      "command": "/absolute/path/to/roamswitch-mcp/.build/release/roamswitch-mcp"
    }
  }
}
```

RoamSwitch をインストール済みの場合は、アプリに同梱されているバイナリ
（`/Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`）の利用を推奨します。
Claude Desktop / Claude Code / Codex CLI / OpenCode / Antigravity の設定手順は
<https://roamswitch.com/mcp-setup.html> にあります。

## 単体ビルド時の差異

RoamSwitch アプリのバンドル内で動く場合、このコードはアプリのライブ状態を読みます。
このリポジトリから単体ビルドした場合の違いは 4 点です。

- **`get_guard_status`** は `com.tetsuharu.RoamSwitch` の preferences ドメインを読みますが、
  アプリ以外のバイナリからは空のため、「ガードはすべて無効・ネットワークは未信頼」と報告します。
- **インシデント状態系ツール**（`get_canary_status`、`get_port_anomaly_incidents`、
  `get_runtime_threat_status`、`get_notification_history`、`get_quarantine_status`）も同じ
  ドメインとアプリの隔離 Vault を読むため、単体では失敗ではなく「未有効・履歴なし」を返します。
- **`get_incident_timeline` / `get_network_history`** は
  `~/Library/Application Support/RoamSwitch/` 配下の JSON を読むため、同じユーザーに RoamSwitch
  がインストールされていれば実際の履歴を、そうでなければ空の結果を返します。
- **多言語化**: アプリの `.lproj` リソースがないため `loc(_:)` はキー（＝日本語の原文）に
  フォールバックします。それ以外の出力は同一です。

これ以外（ARP 解析、ポートスキャン、HTTP プローブ、状態診断、URL 監査、シークレット検査、
ログ監査、CVE 照合）はまったく同じ動作です。いずれも `arp`、`route`、`lsof`、`fdesetup`、
`csrutil`、`spctl`、`pfctl -sr`、`log show`、`brew` などを呼び出し、システム状態を直接読んで
いるためです。

## セキュリティ上の性質

- **ユーザーのものを変更しない。** 設定やファイルを変更・削除する API は存在しません。ローカルに状態だけを書くツールが 3 つあります（スキャン履歴、ログの基準、npm 自身のキャッシュ）。そのため読み取り専用とは表示していません。
- **ソケットを開かない。** stdin から 1 行読み、stdout へ 1 行書き、クライアントがパイプを
  閉じたら終了します。
- **テレメトリなし・外部ホストへの通信なし。** 例外は Pro 限定・オプトインの
  `run_npm_audit_signatures`（npm レジストリ）だけです。ローカル内の通信として、
  `get_exposed_ports` の `127.0.0.1` プローブ、既定で無効なオプトイン機能 `run_active_vuln_scan`
  （これも `127.0.0.1` 限定）、そして診断系ツールがゲートウェイの MAC アドレスを調べるために
  LAN 内のデフォルトゲートウェイへ送ることのある ICMP ping 1 発があります。`audit_url_safety` は、アプリのリンク確認の画面で人がネットワークの確認をオンにしたときだけ（既定はオフ）、リダイレクトを辿る `HEAD` リクエストと、メールアドレスの DNS の問い合わせを行います。内部アドレスへは行きません。
- **2 つのツールが、RoamSwitch 系の別製品を起動します。** `get_privilege_escalation_paths` と
  `get_access_log_report` は、インストール済みの PathScope / AccessScope を、決まった絶対パスから、
  呼び出したユーザーとして、固定の引数、シェルなしで、署名が有効なときだけ実行します。ほかのツールが
  シェルで呼ぶのは「単体ビルド時の差異」に挙げたシステムのコマンド（と、`run_npm_audit_signatures` の
  `npm`）だけです。
- MIT ライセンス。

## これはミラーです — ここで編集しないでください

各 `.swift` ファイルの先頭には、どの RoamSwitch バージョンからミラーしたかを示すヘッダーが
あります。**正本は RoamSwitch アプリ側**であり、ここでの編集は出荷アプリにはコンパイルされず、
次回同期時に上書きされます。RoamSwitch の各リリースはここにミラー・タグ付けされるため、
出荷バイナリのシンボルと突き合わせて検証できます。詳細は [`SYNC.md`](./SYNC.md) を参照。

## 関連情報

- アーキテクチャ・セキュリティ設計書: <https://roamswitch.com/security.html>（§8 が本サーバー）
- インストール済み RoamSwitch を照会する Swift クライアントライブラリ:
  [RoamSwitchKit](https://github.com/lafine1211/RoamSwitchKit)
- Linux 版は独自の MCP サーバー（`roamswitch-mcp`、全 50 ツール）と非同期 Rust クライアント
  [roamswitch-linux-kit](https://github.com/lafine1211/roamswitch-linux-kit) を提供しています。
