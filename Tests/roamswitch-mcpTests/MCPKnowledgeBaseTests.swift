// Mirrored from RoamSwitchTests/ — RoamSwitch 2.4.10 (build 246). Do not edit here; see SYNC.md.

import XCTest
@testable import roamswitch_mcp

final class MCPKnowledgeBaseTests: XCTestCase {
    private let kb = RoamSwitchKnowledgeBase.shared

    func testKnowledgeBase_hasItems() {
        XCTAssertGreaterThan(kb.allItems.count, 20)
    }

    func testSearch_topicFiltering() {
        let features = kb.search(topic: "feature")
        XCTAssertGreaterThanOrEqual(features.totalResults, 12)
        XCTAssertTrue(features.items.allSatisfy { $0.topic == "feature" })

        let alerts = kb.search(topic: "alert_message")
        XCTAssertGreaterThanOrEqual(alerts.totalResults, 8)
        XCTAssertTrue(alerts.items.allSatisfy { $0.topic == "alert_message" })

        let settings = kb.search(topic: "setting")
        XCTAssertGreaterThanOrEqual(settings.totalResults, 5)
        XCTAssertTrue(settings.items.allSatisfy { $0.topic == "setting" })

        let troubleshooting = kb.search(topic: "troubleshooting")
        XCTAssertGreaterThanOrEqual(troubleshooting.totalResults, 5)
        XCTAssertTrue(troubleshooting.items.allSatisfy { $0.topic == "troubleshooting" })
    }

    func testSearch_queryKeywords() {
        let arpResult = kb.search(query: "ARP")
        XCTAssertGreaterThanOrEqual(arpResult.totalResults, 2)
        XCTAssertTrue(arpResult.items.contains { $0.id == "feat_arp_spoof_guard" || $0.id == "alert_arp_spoofing" })

        let usbResult = kb.search(query: "USB")
        XCTAssertGreaterThanOrEqual(usbResult.totalResults, 3)

        let helperResult = kb.search(query: "ヘルパー")
        XCTAssertGreaterThanOrEqual(helperResult.totalResults, 2)

        let clamavResult = kb.search(query: "ClamAV")
        XCTAssertGreaterThanOrEqual(clamavResult.totalResults, 4)

        let ransomwareResult = kb.search(query: "ランサムウェア")
        XCTAssertGreaterThanOrEqual(ransomwareResult.totalResults, 2)
    }

    func testResources_allValidURIs() {
        let uris = [
            "roamswitch://docs/features",
            "roamswitch://docs/alerts-and-messages",
            "roamswitch://docs/settings-guide",
            "roamswitch://docs/troubleshooting",
        ]

        for uri in uris {
            guard let content = kb.resource(for: uri) else {
                XCTFail("Resource \(uri) returned nil")
                continue
            }
            XCTAssertFalse(content.isEmpty, "Resource \(uri) should not be empty")
            XCTAssertTrue(content.contains("# "), "Resource \(uri) should contain markdown header")
        }

        XCTAssertNil(kb.resource(for: "roamswitch://docs/nonexistent"))
    }

    /// Regression guard: `feat_exec_recorder`'s KB text lists every
    /// `exec.*` correlation rule by id, but nothing enforced that — rules 8
    /// (`interpreter_inline_obfuscated`) and 9 (`dyld_insert_libraries`)
    /// shipped without ever being added to this text, in every language,
    /// and rule 10 (`ransomware_recovery_tampering`) almost repeated it.
    /// This ties the two together mechanically: add a rule to
    /// `ExecRuleID.all` (`Shared/ExecCorrelationRules.swift`) without
    /// mentioning its id here (in all 10 languages), and this test fails
    /// instead of the KB doc silently going stale again.
    ///
    /// The ids are duplicated as string literals rather than referencing
    /// `ExecRuleID.all` directly: this test file is mirrored verbatim into
    /// the `roamswitch-mcp` package (see that repo's `SYNC.md`), whose
    /// smaller module never links `ExecCorrelationRules.swift` (the live
    /// eslogger-driven engine has no place in a read-only log reader) —
    /// syncing that file over just for this one test would pull real-time
    /// detection logic into a context that intentionally never runs it.
    /// Keep this list in sync with `ExecRuleID.all` by hand.
    func testEveryExecRuleIDIsMentionedInTheKnowledgeBaseInEveryLanguage() {
        let allExecRuleIDs = [
            "exec.shell_from_app", "exec.untrusted_location", "exec.pipe_to_shell", "exec.osascript_obfuscated",
            "exec.quarantine_stripped_then_exec", "exec.launchd_untrusted_binary", "exec.keychain_access",
            "exec.interpreter_inline_obfuscated", "exec.dyld_insert_libraries", "exec.ransomware_recovery_tampering",
            "exec.honeytoken_path", "exec.offensive_tool_inventory", "exec.offensive_tool_burst", "exec.reverse_shell_argv",
            "exec.shell_from_service", "exec.agent_sensitive_send", "exec.agent_sensitive_then_send", "exec.ssh_remote_forward", "exec.agent_repeat", "exec.name_masquerade",
        ]
        for code in RoamSwitchKnowledgeBase.supportedLanguageCodes {
            let entries = RoamSwitchKnowledgeBase.localizedEntries(for: code)
            guard let entry = entries.first(where: { $0.id == "feat_exec_recorder" }) else {
                XCTFail("feat_exec_recorder entry missing for language \(code)")
                continue
            }
            for ruleID in allExecRuleIDs {
                XCTAssertTrue(entry.details.contains(ruleID), "\(code): feat_exec_recorder details is missing \(ruleID)")
            }
        }
    }

    /// An entry that exists only in Japanese silently shows Japanese (or English) to everyone else, which is
    /// how `feat_web_rules` went unnoticed in nine languages. These three are translated in all ten.
    func testWebRulesForwardingAndDockerEntriesAreTranslatedInEveryLanguage() throws {
        let ja = kb.items(language: "ja")
        for id in ["feat_web_rules", "feat_event_forwarding", "feat_docker_event_guard"] {
            let jaItem = try XCTUnwrap(ja.first { $0.id == id }, id)
            for code in ["en", "zh-Hans", "zh-Hant", "ko", "de", "fr", "es", "it", "pt-PT"] {
                let item = try XCTUnwrap(kb.items(language: code).first { $0.id == id }, "\(id) \(code)")
                XCTAssertNotEqual(item.title, jaItem.title, "\(id) is not translated into \(code)")
                XCTAssertNotEqual(item.details, jaItem.details, "\(id) details are not translated into \(code)")
                XCTAssertFalse(item.details.isEmpty)
            }
        }
        for code in ["ja", "en", "zh-Hans", "zh-Hant", "ko", "de", "fr", "es", "it", "pt-PT"] {
            let items = kb.items(language: code)
            let docker = try XCTUnwrap(items.first { $0.id == "feat_docker_event_guard" })
            XCTAssertTrue(docker.details.contains("org.exegol"), "\(code): the Exegol line is missing")
            let rules = try XCTUnwrap(items.first { $0.id == "feat_web_rules" })
            XCTAssertTrue(rules.details.contains("web_rules.schema.json"), "\(code): the schema line is missing")
            let fwd = try XCTUnwrap(items.first { $0.id == "feat_event_forwarding" })
            XCTAssertTrue(fwd.details.contains("HMAC-SHA256"), code)
        }
    }

    /// 2026-10-20 additions: each is stated in every language, by the name a reader would search for.
    func testRecentAdditionsAreDocumentedInEveryLanguage() throws {
        let checks: [(id: String, needles: [String])] = [
            ("feat_exec_recorder", ["chisel", "mimikatz", "exec.offensive_tool_burst"]),
            ("feat_mcp_server", ["traffic_interception_env"]),
            ("feat_secret_leak_audit_tool", ["include_build_output", "buildOutput"]),
            ("feat_active_vuln_scan", ["webvuln-unauth-admin", "/actuator/env"]),
            ("feat_forensic_evidence_bundles", ["chain.log", "chainOk", "not_anchored", "F_FULLFSYNC", "anchor_removed", "chainHead", "witness", "durationMs", "process/network", "packet_preroll"]),
            ("feat_security_health_checker", ["trust_anchors", "T1553.004"]),
        ]
        for code in RoamSwitchKnowledgeBase.supportedLanguageCodes {
            let entries = RoamSwitchKnowledgeBase.localizedEntries(for: code)
            for check in checks {
                let entry = try XCTUnwrap(entries.first { $0.id == check.id }, "\(check.id) missing for \(code)")
                for needle in check.needles {
                    XCTAssertTrue(entry.details.contains(needle), "\(code): \(check.id) does not mention \(needle)")
                }
            }
        }
    }

    /// 2.4.0: the periodic-connection notice and its stopped list, the browser-credential exceptions, the Full Disk Access
    /// record and the protection-state notices for Free are stated in every language, with the names an MCP client reads.
    func testMac240AdditionsAreDocumentedInEveryLanguage() throws {
        let checks: [(id: String, needles: [String])] = [
            ("feat_beacon_periodicity_watch", ["get_guard_status", "userExclusions", "beaconPeriodicityWatch", "system_extension_not_approved", "64", "20", "30"]),
            ("feat_browser_credential_watch", ["get_guard_status", "userExclusions", "browserCredentialWatchGuard", "T1539", "recentEvents", "get_incident_timeline", "64", "20"]),
            ("feat_ransomware_canary_guard", ["record_only_content_unread"]),
            ("feat_security_health_checker", ["10"]),
        ]
        for code in RoamSwitchKnowledgeBase.supportedLanguageCodes {
            let entries = RoamSwitchKnowledgeBase.localizedEntries(for: code)
            for check in checks {
                let entry = try XCTUnwrap(entries.first { $0.id == check.id }, "\(check.id) missing for \(code)")
                for needle in check.needles {
                    XCTAssertTrue(entry.details.contains(needle), "\(code): \(check.id) does not mention \(needle)")
                }
            }
        }
    }

    /// 2026-11-12 additions (adoption plan): each is stated in every language by the name a reader would search for,
    /// and the event forwarding entry no longer says the Mac lacks the internal address refusal.
    func testAdoptionPlanAdditionsAreDocumentedInEveryLanguage() throws {
        let checks: [(id: String, needles: [String])] = [
            ("feat_event_forwarding", ["CGNAT", "CIDR", "Fleet"]),
            ("feat_containment_incident_timeline", ["prevHash", "chainBreak", "blindNear", "sshSession"]),
            ("feat_notification_history", ["feat_automation_safety"]),
            ("alert_honeytoken_access", ["cursor-agent", "PID"]),
            ("feat_web_worker_crash_guard", ["copytruncate", "256"]),
            ("feat_privileged_helper", ["JSON"]),
            ("faq_zero_telemetry", ["manifest", "60"]),
            ("feat_mcp_server", ["remote_no_auth", "mcp_wide_bind", "sarif", "get_system_timeline", "roamswitch timeline --since"]),
            ("feat_package_cve_scan", ["epss_high", "sarif"]),
        ]
        let ja = RoamSwitchKnowledgeBase.localizedEntries(for: "ja")
        for code in RoamSwitchKnowledgeBase.supportedLanguageCodes {
            let entries = RoamSwitchKnowledgeBase.localizedEntries(for: code)
            for check in checks {
                let entry = try XCTUnwrap(entries.first { $0.id == check.id }, "\(check.id) missing for \(code)")
                for needle in check.needles {
                    XCTAssertTrue(entry.details.contains(needle), "\(code): \(check.id) does not mention \(needle)")
                }
                if code != "ja", let jaEntry = ja.first(where: { $0.id == check.id }) {
                    XCTAssertNotEqual(entry.details, jaEntry.details, "\(code): \(check.id) is not translated")
                }
            }
            let fwd = try XCTUnwrap(entries.first { $0.id == "feat_event_forwarding" })
            XCTAssertFalse(fwd.details.contains("Webhook の内部アドレスの拒否は"), code)
        }
    }

    /// 2026-11-13 additions (agent-check, the browser extension audit, SNMP exposure item 25, `exec.agent_repeat`) are stated
    /// in every language, each in the entry a reader would look in.
    func testAgentCheckAndTheBrowserExtensionAuditAreDocumentedInEveryLanguage() throws {
        let checks: [(id: String, needles: [String])] = [
            ("feat_mcp_server", ["agent-check", "PreToolUse", "--print-hook-config", "agent_check_log.jsonl", "ase64"]),
            ("feat_security_health_checker", ["manifest.json", "debugger", "webRequest", "Chromium", "snmp_exposure"]),
            ("feat_exec_recorder", ["exec.agent_repeat", "AgentRepeatCount"]),
        ]
        let ja = RoamSwitchKnowledgeBase.localizedEntries(for: "ja")
        for code in RoamSwitchKnowledgeBase.supportedLanguageCodes {
            let entries = RoamSwitchKnowledgeBase.localizedEntries(for: code)
            for check in checks {
                let entry = try XCTUnwrap(entries.first { $0.id == check.id }, "\(check.id) missing for \(code)")
                for needle in check.needles {
                    XCTAssertTrue(entry.details.contains(needle), "\(code): \(check.id) does not mention \(needle)")
                }
                if code != "ja", let jaEntry = ja.first(where: { $0.id == check.id }) {
                    XCTAssertNotEqual(entry.details, jaEntry.details, "\(code): \(check.id) is not translated")
                }
            }
        }
    }

    /// There is no separate PHP check any more: the PHP rules are stated in the entry of the health checks
    /// (`feat_security_health_checker`, item `package_cve_exposure`) in all ten languages, and a search by the
    /// advisory number finds that entry. The old entry id and the pointers to it are gone.
    func testPhpIsStatedInTheHealthCheckEntryInEveryLanguageAndTheOldEntryIsGone() throws {
        let needles = ["package_cve_exposure", "CVE-2026-109618", "CVE-2026-109619", "CVE-2026-115560", "8.2.35", "8.5.12",
                       "php_binary", "php_serialize", "ini_set()", "upload_progress", "mod_php", "KEV", "EPSS"]
        let ja = try XCTUnwrap(kb.items(language: "ja").first { $0.id == "feat_security_health_checker" })
        for code in RoamSwitchKnowledgeBase.supportedLanguageCodes {
            let items = kb.items(language: code)
            XCTAssertNil(items.first { $0.id == "feat_php_check" }, "\(code): the PHP check entry is still there")
            let item = try XCTUnwrap(items.first { $0.id == "feat_security_health_checker" }, "missing for \(code)")
            if code != "ja" { XCTAssertNotEqual(item.details, ja.details, "\(code): the details are not translated") }
            for needle in needles {
                XCTAssertTrue(item.details.contains(needle), "\(code): feat_security_health_checker does not mention \(needle)")
            }
            XCTAssertTrue(kb.search(query: "CVE-2026-115560", language: code).items.contains { $0.id == "feat_security_health_checker" }, code)
            let rules = try XCTUnwrap(items.first { $0.id == "feat_web_rules" })
            XCTAssertFalse(rules.details.contains("feat_php_check"), "\(code): feat_web_rules still points to the removed entry")
        }
    }

    /// 診断の状態(合格、要対策、確認不能、該当なし)と点数の意味の項目が、10 言語にあり、訳されている。
    func testDiagnosticStatusesAreExplainedInEveryLanguage() throws {
        let ja = try XCTUnwrap(kb.items(language: "ja").first { $0.id == "feat_diagnostic_statuses" })
        let needles = ["helper_unavailable", "location_unavailable", "gateway_unknown", "no_baseline",
                       "tool_failed", "not_verifiable", "not_measured", "inconclusiveReason", "verify_security_findings"]
        for code in RoamSwitchKnowledgeBase.supportedLanguageCodes {
            let item = try XCTUnwrap(kb.items(language: code).first { $0.id == "feat_diagnostic_statuses" }, "missing for \(code)")
            XCTAssertEqual(item.topic, "feature")
            if code != "ja" {
                XCTAssertNotEqual(item.details, ja.details, "\(code): the details are not translated")
                for text in [item.title, item.summary, item.details, item.recommendation ?? ""] {
                    XCTAssertNil(text.range(of: "[\\u{3040}-\\u{30FF}]", options: .regularExpression), "\(code): kana in a non-Japanese entry")
                }
            }
            for needle in needles {
                XCTAssertTrue(item.details.contains(needle), "\(code): the entry does not mention \(needle)")
            }
            XCTAssertTrue((item.recommendation ?? "").contains("checkIds"), "\(code): the recommendation does not name checkIds")
            // Found by a code that is the same in every language, whatever language the answer is in.
            XCTAssertTrue(kb.search(query: "helper_unavailable", language: code).items.contains { $0.id == "feat_diagnostic_statuses" }, code)
        }
        XCTAssertTrue(kb.search(query: "確認不能").items.contains { $0.id == "feat_diagnostic_statuses" })
        XCTAssertTrue(kb.search(query: "該当なし", language: "ja").items.contains { $0.id == "feat_diagnostic_statuses" })
        XCTAssertTrue(kb.search(query: "inconclusive", language: "en").items.contains { $0.id == "feat_diagnostic_statuses" })
    }

    /// 通知やログの 1 行をそのまま貼ると、日本語では 1 つの長い語になり、全体を含む項目が無い。近い項目を返し、近似の印を付ける。
    func testAPastedNoticeFindsTheClosestEntryAndIsFlagged() throws {
        let pasted = kb.search(query: "診断の各項目の状態(合格、要対策、確認不能、該当なし)と、点数の意味を教えてください", language: "ja")
        XCTAssertEqual(pasted.approximate, true)
        XCTAssertTrue(pasted.items.contains { $0.id == "feat_diagnostic_statuses" }, "\(pasted.items.map(\.id))")
        XCTAssertLessThanOrEqual(pasted.items.count, 3)
        let english = kb.search(query: "Diagnostic item states (pass, fail, inconclusive, not applicable) and what the score means exactly", language: "en")
        XCTAssertEqual(english.approximate, true)
        XCTAssertTrue(english.items.contains { $0.id == "feat_diagnostic_statuses" }, "\(english.items.map(\.id))")
    }

    /// 近似は、全語を含む項目が無いときだけ。一致があれば印は付かず、どこにも無い語や弱い一致は何も返さない。
    func testTheApproximateSearchIsAFallbackOnly() throws {
        let exact = kb.search(query: "ClamAV", language: "en")
        XCTAssertFalse(exact.items.isEmpty)
        XCTAssertNil(exact.approximate)
        let encoded = try JSONEncoder().encode(exact)
        XCTAssertFalse(String(decoding: encoded, as: UTF8.self).contains("approximate"))
        let nothing = kb.search(query: "zzzqqqxxx", language: "en")
        XCTAssertTrue(nothing.items.isEmpty)
        XCTAssertNil(nothing.approximate)
        // One word that the knowledge base has, with words it does not have: not enough.
        let weak = kb.search(query: "ヘルパー qqqq wwww eeee rrrr tttt yyyy", language: "ja")
        XCTAssertTrue(weak.items.isEmpty)
        XCTAssertNil(weak.approximate)
    }

    /// The check before a link opens (`OpenURLGuard`) is explained in every language, and found by the words people use.
    func testTheCheckBeforeALinkOpensIsExplainedInEveryLanguage() throws {
        let ja = try XCTUnwrap(kb.items(language: "ja").first { $0.id == "feat_open_url_check" })
        for code in RoamSwitchKnowledgeBase.supportedLanguageCodes {
            let item = try XCTUnwrap(kb.items(language: code).first { $0.id == "feat_open_url_check" }, "missing for \(code)")
            XCTAssertEqual(item.topic, "feature")
            if code != "ja" {
                XCTAssertNotEqual(item.details, ja.details, "\(code): the details are not translated")
                for text in [item.title, item.summary, item.details, item.recommendation ?? ""] {
                    XCTAssertNil(text.range(of: "[\\u{3040}-\\u{30FF}]", options: .regularExpression), "\(code): kana in a non-Japanese entry")
                }
            }
            XCTAssertTrue(kb.search(query: "open-url", language: code).items.contains { $0.id == "feat_open_url_check" }, code)
        }
        XCTAssertTrue(kb.search(query: "リンクを開く前の確認", language: "ja").items.contains { $0.id == "feat_open_url_check" })
    }

    /// The MCP entry names every tool the server lists in all ten languages for the tools that were once missing, and says what the server
    /// actually offers as resources and about the two tools that can reach out.
    func testTheMCPEntryFollowsTheServer_inEveryLanguage() throws {
        let listed = try XCTUnwrap(MCPServer.handleMessage(["jsonrpc": "2.0", "id": 1, "method": "resources/list"]).first?["result"] as? [String: Any])
        let uris = (listed["resources"] as? [[String: Any]] ?? []).compactMap { $0["uri"] as? String }
        let docs = uris.filter { $0.hasPrefix("roamswitch://docs/") }.count
        let skills = uris.filter { $0.hasPrefix("roamswitch://skills/") }.count
        let briefs = uris.filter { $0.hasPrefix("roamswitch://threat-briefs/") }.count
        XCTAssertEqual([docs, skills, briefs], [4, 5, 31])
        for code in RoamSwitchKnowledgeBase.supportedLanguageCodes {
            let item = try XCTUnwrap(kb.items(language: code).first { $0.id == "feat_mcp_server" }, code)
            for tool in ["get_browser_credential_watch_status", "get_ransomware_entropy_guard_status", "get_sensor_audit_results", "get_vulnerability_scan_history"] {
                XCTAssertTrue(item.details.contains("`\(tool)`"), "\(code): \(tool)")
            }
            for text in ["roamswitch://skills/<", "roamswitch://threat-briefs/<", "mcp_tool_call_log.jsonl", "pausedProcesses", "networkChecks",
                         "redirectBlockedReason", "userExcludedFolders", "\(docs + skills + briefs)"] {
                XCTAssertTrue(item.details.contains(text), "\(code): \(text)")
            }
        }
    }
}
