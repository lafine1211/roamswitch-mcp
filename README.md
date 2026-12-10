# roamswitch-mcp

**English** | [日本語](README.ja.md)

[![CI](https://github.com/lafine1211/roamswitch-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/lafine1211/roamswitch-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

The **[MCP](https://modelcontextprotocol.io) server and the detection logic** behind
[RoamSwitch](https://roamswitch.com) — a macOS menu-bar app that automatically defends your Mac's
network boundary — published so you can read exactly what it computes and what it exposes to an
AI client.

This repository is a **verifiable mirror** of the corresponding source in the RoamSwitch app. It
is not the app: no privileged helper, no packet-filter (`pf`) control, no guards that actually
block traffic, no license or payment code, no UI. Just the code that *observes* and the code that
*answers questions over stdio*.

## What's here

| Area | Files |
| --- | --- |
| MCP stdio server (hand-rolled JSON-RPC 2.0) | `main.swift`, `MCPProtocol.swift`, `MCPServer.swift`, `MCPResponseFormatting.swift` |
| Network trust / gateway fingerprint | `TrustedNetwork.swift`, `GatewayFingerprint.swift` |
| ARP spoofing detection | `ARPSpoofMonitor.swift` |
| Listening-port enumeration & audit | `ListeningPortMonitor.swift`, `PortSecurityAuditor.swift`, `ServiceSignatures.swift` |
| Wi-Fi encryption check | `WiFiSecurityMonitor.swift` |
| 25-check macOS security posture | `SecurityHealthChecker.swift`, `BackupRecency.swift`, `ProxyAutoDiscoveryCheck.swift`, `TrustAnchorCheck.swift`, `AgentCredentialFileCheck.swift` |
| Phishing / homograph / URL safety (offline) | `LinkSafetyAuditor.swift` |
| Secret / API-key leak scanning (offline) | `SecretLeakScanning.swift` |
| Unified-log security audit + log-template anomalies | `SecurityLogAuditor.swift`, `LogTemplateAnalyzer.swift` |
| Active vulnerability verification (`127.0.0.1` only, opt-in) | `ActiveVulnScan.swift`, `ActiveVulnCveMapData.swift` |
| Dependency source check, EPSS ranking, accepted-risk records | `DependencySourceScan.swift`, `PackageCveEpss.swift`, `VulnerabilityAcceptance.swift` |
| Local, network-free CVE matching (Homebrew + lockfiles) | `PackageCveScan.swift`, `PackageCveMapData.swift`, `PackageCveScanLanguages.swift`, `PackageCveMapLanguagesData.swift` |
| Guard state readers (quarantine, canary, port anomaly, runtime threat, notifications, containment timeline, network history) | `QuarantineManager.swift`, `CanaryStatusReader.swift`, `PortAnomalyStatusReader.swift`, `RuntimeThreatStatusReader.swift`, `NotificationHistory.swift`, `ContainmentIncidentTimeline.swift`, `NetworkHistoryGuard.swift` |
| Bundled knowledge base (`get_app_help`) | `RoamSwitchKnowledgeBase.swift` |
| Localization plumbing | `AppLanguage.swift` |
| Tests | `Tests/roamswitch-mcpTests/` — mirrored unit tests + `StdioSmokeTests.swift` |

## Tools exposed (`tools/list`)

43 tools (the length of `toolDefinitions` in `MCPServer.swift`, which is what `tools/list` returns).
Every one only reads, except three that also write local state, so their MCP `readOnlyHint` is
`false`: `run_active_vuln_scan` (appends one row per probe to its scan-history file),
`audit_security_logs` (saves the log-template baseline and records new patterns in the notification
history) and `run_npm_audit_signatures` (npm writes its own cache and log files). None of the three
changes or deletes anything the user owns. `get_exposed_ports` and the opt-in `run_active_vuln_scan` are pinned to
`127.0.0.1`; the one tool that contacts an external host is the opt-in, Pro-only
`run_npm_audit_signatures`, which runs `npm audit signatures` against the npm registry. The
diagnostic tools (`get_security_report`, `verify_security_findings`, `get_exposed_ports`,
`get_guard_status`) may send one ICMP ping to the default gateway on the LAN to look up its MAC
address.

### Posture & network

- `get_security_report` — the full macOS posture audit (25 checks, plus one settings-preset summary
  row when the app supplies one; for example FileVault, SIP, Gatekeeper, auto-update, XProtect,
  firewall, stealth mode, Wi-Fi encryption, ARP spoofing, gateway ARP pinning, SSH, sudo
  `NOPASSWD`, exposed ports, download/DNS/link protection, USB & accessory guards, added trusted
  certificates, Tailscale and SNMP exposure), scored with per-item advice. An item that could not be measured reliably
  carries an optional language-independent `inconclusiveReason` (e.g. `no_baseline`,
  `location_unavailable`): its `isPassed` / `statusText` may look healthy but are not confirmed.
- `verify_security_findings` — re-checks, right now, whether specific findings from
  `get_security_report` are still present (optional `checkIds`, default all). Each result is
  `stillPresent`, `resolved` or `inconclusive` with a language-independent `reason`; read-only,
  never fixes anything, contacts no external host (it may send one ICMP ping to the default gateway
  on the LAN to look up its MAC address). Items decided by RoamSwitch's own settings
  (`host_firewall`, `network_stealth_mode`, `gateway_arp_lock`, `malware_scanning`,
  `dns_threat_guard`, `usb_zero_trust`) reflect those in-app settings, not a re-measurement of the
  OS state. `arp_spoof_monitor` is `resolved` only when the gateway MAC matches a registered
  trusted network; otherwise it is `inconclusive` (`no_baseline`).
- `get_exposed_ports` — every listening TCP port; those exposed beyond localhost are matched
  against a known-dangerous-service database (Redis, MongoDB, …, plus local AI inference
  servers such as Ollama:11434, LM Studio:1234, Gradio:7860, vLLM:8000) and probed at
  `127.0.0.1:<port>` for CORS/headers.
- `get_guard_status` — on/off of every guard setting the app stores in its preferences (for example port anomaly, ARP containment, USB, Bluetooth,
  download/DNS guards, runtime threat, ransomware canary, ClickFix, Docker events, critical-path FIM,
  persistence monitor, gateway ARP lock, scheduled log audit, clipboard secret-leak auditor, Air-Gap
  Wi-Fi kill, WireGuard / Tailscale kill-switch, Link Guard + feed updates, active vuln scan), each
  flagged `usingDefault` when never toggled. Each also has a `liveState` (on / off / partial / unknown): for the
  guards that read a stream or a file (SSH brute-force, port-scan, exec recorder, runtime threat, ClickFix,
  critical-path FIM, lockfile tamper, ransomware entropy and canary, persistence monitor, download guard, browser credential watch, web-rules folder scan) it says whether the guard can see its input — `off` when its reader cannot read the source,
  `partial` after input was lost in the last 24 hours — and `readers` gives the counted record (restarts, gaps,
  dropped lines where they can be counted, and `filesUnreadable` / `foldersUnreadable` / `filesTruncated` — files the last scan could not read, folders it could not list, and files of which only the start was read). Plus Link Guard mode, VPN backend, DNS threat guard
  provider/scope, isolated dev-server ports, USB storage allowlist size, current protection level
  and trusted-network state (read from the app's preferences domain — see *Standalone* below).
  Settings only: live VPN tunnel state lives in the privileged helper and is not reported.
- `get_vpn_status` — the "VPN on untrusted networks" settings: on/off, the selected backend
  (WireGuard or Tailscale), the active protection level, whether the tunnel should be up now, and the
  WireGuard and Tailscale settings. Preferences only: whether the tunnel is really up and whether the
  kill-switch rules are loaded live in the app and its root helper, so `tunnelUp`, `killSwitchArmed` and
  `killSwitchVerified` are `null`. No network.
- `get_link_guard_status` — the passive Link Guard: enabled flag, configured / effective / published mode
  (off / warn / block), where it is enforced now (`enforcement`: system extension, waiting for approval,
  failed, hosts-file only, or unknown), the allowlist (ended temporary allowances left out) and extra
  blocklist, the daily feed update state, and the block / held / callback events of the last 7 days
  (newest first, at most 50). A connection held right now lives in the app's memory and is not visible
  here. Read-only. No network.
- `verify_fim` — re-hashes (SHA-256) the critical system files (sudoers, `pam.d`, `sshd_config` and its
  drop-ins, `/etc/hosts` without RoamSwitch's own section, root's `authorized_keys`) and compares them to
  the baseline the app saved. Read-only: it never updates the baseline. It runs as the calling user, so
  files only root can read are counted in `skipped_unreadable`, not compared (`mcpCaution` says so: no
  violation then does not mean those files are unchanged). No network.

### Offline auditing

- `audit_url_safety` — phishing / Unicode homograph / brand-subdomain spoofing / high-risk TLD /
  plaintext HTTP. By default **synchronous and fully offline**: the URL is sent nowhere and is never fetched.
  If the user turns on the network checks in the app's link check window (off by default; a person
  turns it on, this tool cannot), it also follows the link's redirects with `HEAD` requests (never to
  internal addresses, at most 2048 characters, 10 calls a minute), reads the certificate dates and looks
  up the DNS records of an email address.
  Each risk factor carries a language-independent `kind` (e.g. `homograph`).
- `audit_secrets` — API keys (OpenAI, Anthropic, GitHub, AWS, HuggingFace, Google AI/Gemini,
  Slack, Stripe) and SSH/RSA private keys in a string, a file, or a directory tree, via regex
  plus Shannon-entropy scoring. Matches are masked in the output.
- `audit_security_logs` — recent security events from this Mac's own Unified Log
  (`log show`): sudo failures, SSH connections, Gatekeeper blocks, XProtect detections,
  login/auth. Every message is masked for keys/tokens before it leaves the process, and
  log-template anomalies (never-before-seen patterns, statistical frequency spikes) are
  reported alongside the counts.
- `get_app_help` — full-text search of the bundled knowledge base.
- `audit_mcp_configs` — reads the MCP client configuration files in their well-known per-user
  locations (Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, Cline, Gemini CLI, Codex, OpenCode) plus the
  project-level `.mcp.json`, `.codex/config.toml` and `opencode.json` files in registered folders, and flags risky entries: auto-approved
  tools, plaintext `http://` servers on a non-loopback host, shell one-liner launch commands,
  entries pointing at HexStrike AI, group/world-writable config files, Claude Code's
  `enableAllProjectMcpServers`, and a config file that holds both a server that reads text other people
  wrote and a server that can run commands or write files (the pairing indirect prompt injection needs;
  recognised by well-known package names). It also flags https servers on another host whose config
  carries no credential (`remote_no_auth`) and servers started to listen on every interface, such as
  `--host 0.0.0.0` (`mcp_wide_bind`). `format: "sarif"` returns the same findings as a SARIF 2.1.0 log.
  Never returns env or header values or arguments. No network.
- `audit_agent_setup` — reads the instruction files and skills of AI coding agents (under
  `~/.claude`, `~/.codex`, `~/.cursor`, `~/.gemini`, `~/.agents`, `~/.openclaw`, plus `CLAUDE.md`,
  `AGENTS.md` and similar in registered project folders) and OpenClaw's `openclaw.json`, read-only and
  without any network access. It flags 40 kinds of finding (`AgentSetupAuditor.findingIDs`), among them invisible Unicode tag
  characters, instruction overrides, fetch-and-run, encoded execution, references to secret files with
  outbound sending, compiled code inside a skill, and OpenClaw with authentication disabled. A match
  is a place for a person to read and check, not a claim of malice. Each finding carries `owaspLlm`
  (OWASP Top 10 for LLM Applications 2025 ids) and `attackId` (MITRE ATT&CK technique ids, empty where
  none fits plainly), RoamSwitch's own classification. `format: "sarif"` returns the same findings as a
  SARIF 2.1.0 log for CI and code-scanning tools (decoded hidden text is never included).

- `get_privilege_escalation_paths` — runs the installed PathScope (a separate product by the same
  developer) and returns how a local account could reach root: the number of paths, the first 20 as steps
  and the urgent fixes (priority critical or high, with the MITRE ATT&CK technique and a one-line
  summary). The binary is looked up at one fixed absolute path and is not run unless its signature is
  valid; it runs as the calling user with fixed arguments, no shell, and is stopped after 60 seconds or
  2 MiB of output. Suggested fix commands are never returned and nothing is run to apply a fix. When
  `complete` is false (no root, or something it could not collect) part of the machine was not looked at,
  so zero paths does not mean the account is safe. Not installed: `available: false`. No network.
- `get_access_log_report` — runs the installed AccessScope (a separate product by the same developer)
  and returns its summary of attacks in this Mac's web server, SSH and auth logs: risk level, up to 40
  findings and the coverage, with the log sources it could not read. Same fixed-path, signature-checked,
  no-shell launch as above, stopped after 120 seconds or 4 MiB; only the logs the calling user can read are
  analysed (privilege is never raised). `since` is the window (`24h`, `7d`, up to 90 days). When
  `complete` is false, zero findings does not mean the Mac is safe. No network, no LLM. Everything in
  `report` comes from logs attackers can write and is untrusted.

### Vulnerability & CVE

- `run_active_vuln_scan` — **the only tool that sends verification probes.** Non-destructive,
  `127.0.0.1`-only, one short-timeout request per check, never another host. A probe can leave a
  trace in the probed service's own log, and every probe is appended to the local scan history, so
  this tool is not marked read-only. It checks:
  unauthenticated-by-default services already detected here (Redis/Memcached/MongoDB) verified
  with a protocol-appropriate probe; CORS misconfiguration / path traversal / open redirect
  against detected dev-server ports; and version-range-only known-CVE matching (never an
  exploit payload). **Off by default** — refuses to run until the user enables *Active
  Vulnerability Verification* in RoamSwitch's settings.
- `run_package_cve_scan` — installed Homebrew formulae vs. a purely local, mechanically
  generated CVE map built from real NVD data. Every finding carries `tier`: `kev` (CISA KEV lists it),
  `epss_high` (EPSS 0.9 or more) or `info`. `format: "sarif"` returns the same findings as a SARIF 2.1.0
  log. No network.
- `run_package_cve_scan_languages` — dependency lockfiles (`package-lock.json`,
  `requirements.txt`, `Pipfile.lock`, `poetry.lock`, `Cargo.lock`, `Gemfile.lock`,
  `composer.lock`, `go.sum`, `pom.xml`) in the given folders vs. the same local map. Same `tier` and
  `format: "sarif"` as `run_package_cve_scan`. No network.
- `run_container_version_check` — for each running Docker container, the upstream software version its environment states (nginx, PostgreSQL) against the project's published security advisories. Reads `docker ps` / `docker inspect` only; executes nothing in a container, discards every other environment variable, no network.
- `run_container_image_scan` — one image already on this Mac: reads the package database from its layers in memory (`docker save`, nothing pulled or written) and compares it with the local distribution CVE map (Alpine, Debian, Ubuntu). No network.
- `run_package_lifecycle_script_scan` — inventory of `package.json` lifecycle scripts
  (preinstall / install / postinstall / prepare) in the given folders' `node_modules`, each with
  a reference-only `isDangerPattern` flag. A list, not a threat verdict. No network, executes
  nothing. Pro.
- `run_typosquat_scan` — dependency names in `package.json` within edit distance 1-2 of a
  well-known npm package (`expres`, `loadash`, …). Reference-only heuristic against a static
  list; some hits are false positives. No network. Pro.
- `run_dependency_source_scan` — static check of where dependencies come from: pip
  `extra-index-url` lines and npm scopes fetched from a registry that no `.npmrc` pins to that scope
  (the settings that make dependency confusion possible). It does not ask a registry whether a name
  is free to claim. No network, executes nothing. Pro.
- `run_npm_audit_signatures` — runs `npm audit signatures` to verify installed packages'
  registry signatures and provenance and returns npm's output verbatim. **Contacts the npm
  registry.** Pro, and off by default until the toggle in the Package CVE Scan window is on.
- `get_vulnerability_scan_history` — last outcome (vulnerable / safe / inconclusive) of every
  probe `run_active_vuln_scan` has recorded, with the days since it was checked. No network.

### Incident state (works during an Air-Gap)

These read local state only, so an AI client backed by a local model can still triage while
RoamSwitch has severed the network.

- `get_runtime_threat_status` — whether this Mac is currently Air-Gapped because Apple's
  XProtect convicted a file, and the incident that triggered it. **Check this first to explain
  an active Air-Gap.**
- `get_canary_status` — Ransomware Canary Guard: decoy bait-file counts and up to the 50 most
  recent incidents.
- `get_ssh_guard_incidents` — SSH Brute-Force Guard (Pro): the records of sources that were banned from
  new SSH connections (newest first, at most 200), detections where nothing was banned, and logins that
  succeeded after failures; the sources banned right now and the recent SSH logins (who, from where, which
  method and key fingerprint). Read-only: it cannot ban or unban anything. Local state only, no network.
- `get_port_anomaly_incidents` — Port Anomaly Guard: baseline state, currently auto-isolated
  ports, and up to the 50 most recent incidents (previously-unseen executables that began
  listening on an externally-exposed port).
- `get_quarantine_status` — the malware quarantine vault: original path, ClamAV threat name,
  timestamp and size per quarantined file. Files are moved here, never deleted.
- `get_notification_history` — every notification RoamSwitch sent in the past 7 days, newest
  first.
- `get_incident_timeline` — one chronological view across ARP-spoof auto-containment, the
  Ransomware Canary Guard, Runtime Threat Containment and the Port Anomaly Guard: source,
  severity, summary, process, MITRE ATT&CK ID (only where confidently mappable), action taken,
  and open/released/allowlisted status. ARP-spoof containment is recorded only here. Each record
  links to the hash of the one saved before it (`prevHash`), and `chain` / `chainBreak` report whether
  the links still match. `blindNear` marks a record whose detection input had a gap from 5 minutes before
  to 1 minute after it. Same name as the Linux edition's tool.
- `get_detection_coverage` — "what can RoamSwitch NOT see?": a fixed table of MITRE ATT&CK techniques
  used to weaken, evade or outlast a Mac's defenses, returned as `techniques` (`id`, `name`, `coverage`
  detects / partial / none, `coveredBy` ids of the guards, process-exec rules and audit checks behind it,
  a one-sentence `blindSpot`, and `liveState` on / off / partial / unknown / not_applicable from the
  Settings toggles of the covering guards, not proof they run), a `summary` (with `coveredButOff`) and
  `guards`. Same shape as the Linux edition. RoamSwitch's own assessment, checked
  against the code; it runs, simulates and reproduces no evasion. No network.
- `get_system_timeline` — the app's daily snapshots (up to 90 days) of listening sockets, Homebrew
  formulae with versions and the SHA-256 of main configuration files and folders, with the changes
  between them (`since`: `yyyy-MM-dd` or `7d`; `includeCurrent`, default true, also compares a snapshot
  taken now). File content is never stored or returned. No network. The Mac counterpart of the Linux
  edition's `roamswitch timeline --since`.
- `get_network_history` — the always-on Evil-Twin detector's memory: remembered SSIDs with a
  gateway-device *count* and last-seen time (MAC addresses are never returned), plus look-alike
  SSID pairs that never shared a gateway.
- `get_ransomware_entropy_guard_status` — Ransomware Entropy Guard state and up to the 50 most
  recent mass-encryption bursts in the watched folders. Pro.
- `get_ransomware_recovery_snapshots` — ransomware-recovery snapshots (kind, still on disk,
  recommended) and the schedule. Read-only: nothing can be restored through MCP. Pro.
- `get_forensic_evidence_bundles` — up to the 20 most recent evidence bundles captured
  automatically during a containment, each verifiable by per-artifact SHA-256.
- `get_honeytoken_status` — Credential Honeytoken Guard state and up to the 50 most recent
  accesses of a planted decoy credential file. Pro.
- `get_browser_credential_watch_status` — Browser Credential Watch state and up to the 50 most
  recent non-browser reads of a saved-password or cookie database. Pro, opt-in.
- `search_exec_events` — search of the process-exec recorder log (eslogger). Read-only;
  secrets in arguments are masked best-effort. Pro.
- `get_process_tree` — ancestor / descendant process tree around one pid, rebuilt from the same
  recorder log. Pro.
- `get_sensor_audit_results` — results of outside-in reachability audits requested from a paired
  RoamSwitch Sensor.

### Resources (`resources/list`)

Four `roamswitch://docs/*` documents an AI client can pull in as context: the feature
specification, the alert & notification catalog, the settings & operations guide, and the
troubleshooting FAQ.

There is **no** tool that changes anything: no lockdown toggle, no port isolation, no device
eject. That surface does not exist in this code, by design (§8 of the whitepaper).

## Build & run

```sh
swift build -c release
./.build/release/roamswitch-mcp
```

Quick check:

```sh
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | ./.build/release/roamswitch-mcp
```

Tests — mirrored unit tests, an end-to-end stdio test, adversarial-input tests
for the JSON-RPC parser and the `lsof`/`arp` parsers, and mutation fuzzing.
See [`SECURITY_TESTING.md`](./SECURITY_TESTING.md).

```sh
swift test
FUZZ_ITERATIONS=200000 swift test --filter MutationFuzzTests   # longer fuzz run
```

### Use from an MCP client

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

If you have RoamSwitch installed, prefer the binary it ships
(`/Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`) — setup for Claude Desktop,
Claude Code, Codex CLI, OpenCode and Antigravity at <https://roamswitch.com/mcp-setup.html>.

## Standalone vs. bundled

Run inside the RoamSwitch app bundle, this code reads the app's live state. Built standalone from
this repo, four things differ:

- **`get_guard_status`** reads the `com.tetsuharu.RoamSwitch` preferences domain, which is empty
  for a binary that isn't the app — so it reports guards off / network untrusted.
- **The incident-state tools** (`get_canary_status`, `get_port_anomaly_incidents`,
  `get_runtime_threat_status`, `get_notification_history`, `get_quarantine_status`) read the same
  preferences domain and the app's quarantine vault, so standalone they report "not enabled" with
  empty history rather than failing.
- **`get_incident_timeline` / `get_network_history`** read JSON files under
  `~/Library/Application Support/RoamSwitch/`, so they show the real history when RoamSwitch is
  installed for the same user, and empty results otherwise.
- **Localization**: without the app's `.lproj` resources, `loc(_:)` falls back to the key, which
  is the Japanese source string. Output is otherwise identical.

Everything else — the ARP inspection, port scan, HTTP probe, posture checks, URL audit, secret
scan, log audit, CVE matching — runs exactly the same, because it shells out to `arp`, `route`,
`lsof`, `fdesetup`, `csrutil`, `spctl`, `pfctl -sr`, `log show`, `brew`, and friends, and reads
system state directly.

## Security properties

- **Changes nothing you own.** No API changes or deletes settings or files. Three tools write local
  state only (scan history, log baseline, npm's own cache), which is why they are not marked read-only.
- **Two tools run another RoamSwitch-family product.** `get_privilege_escalation_paths` and
  `get_access_log_report` run the installed PathScope / AccessScope at a fixed absolute path, as the
  calling user, with fixed arguments and no shell, and only when its signature is valid. The other tools
  shell out only to the system commands named in *Standalone vs. bundled* (and `npm` for
  `run_npm_audit_signatures`).
- **No socket.** Reads one line from stdin, writes one line to stdout, exits when the client
  closes the pipe.
- **No telemetry, no outbound traffic to external hosts** — except the opt-in, Pro-only
  `run_npm_audit_signatures` (npm registry). Local-only traffic: the `127.0.0.1` probe in
  `get_exposed_ports`, the opt-in, off-by-default `run_active_vuln_scan` (also `127.0.0.1`-only),
  and the single ICMP ping to the LAN's default gateway that the diagnostic tools may send to look
  up its MAC address. `audit_url_safety` touches the network only after a person turns on its network checks in the app's link check window (off by default): `HEAD` requests along the link's redirects, never to internal addresses, and DNS lookups for an email address.
- MIT licensed.

## This is a mirror — do not edit here

Every `.swift` file carries a header saying which RoamSwitch version it was mirrored from. The
**RoamSwitch app is the source of truth**; edits made here are not compiled into the shipping app
and are overwritten on the next sync. Each release of RoamSwitch is mirrored and tagged here so
the code can be checked against the shipping binary's symbols. See [`SYNC.md`](./SYNC.md).

## More

- Architecture & security whitepaper: <https://roamswitch.com/security.html> (§8 covers this server)
- The Swift client library for querying an installed RoamSwitch:
  [RoamSwitchKit](https://github.com/lafine1211/RoamSwitchKit)
- The Linux edition ships its own MCP server (`roamswitch-mcp`, 50 tools) and an async Rust
  client, [roamswitch-linux-kit](https://github.com/lafine1211/roamswitch-linux-kit).
