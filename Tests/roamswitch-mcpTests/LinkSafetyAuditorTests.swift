// Mirrored from RoamSwitchTests/ — RoamSwitch 2.4.23 (build 263). Do not edit here; see SYNC.md.

import XCTest
@testable import roamswitch_mcp

final class LinkSafetyAuditorTests: XCTestCase {

    /// 打ち間違いや、ホスト名として成り立たないものを、別の宛先として調べない。
    /// 種類まで書いてあるリンクは、名前の形がおかしくても、脅威フィードと照らす。
    func testAnOddHostNameIsStillCheckedAgainstTheFeed() {
        let feed = LinkSafetyAuditor(threatFeedLookup: { LinkSafetyAuditor.threatFeedCandidates($0).contains("evil.example") })
        for url in ["https://paypal.com;x.evil.example/", "https://a!b.evil.example/login"] {
            let r = feed.analyzeURL(url)
            XCTAssertEqual(r.verdict, .block, url)
            XCTAssertTrue(r.domain.hasSuffix("evil.example"), url)
        }
        for url in ["HTTPS://evil.example/", "Http://evil.example/", "hTTps://a.evil.example"] {
            let r = feed.analyzeURL(url)
            XCTAssertEqual(r.verdict, .block, url)
            XCTAssertTrue(r.schemeGiven, url)
        }
        let odd = LinkSafetyAuditor(threatFeedLookup: { _ in false }).analyzeURL("https://foo;bar.example/login")
        XCTAssertTrue(odd.isUnreadable)
        XCTAssertEqual(odd.riskLevel, .dangerous)
        XCTAssertFalse(odd.riskFactors.contains { $0.detail.contains("https://") }, "もう書いてあることを、すすめない")
    }

    func testSafeLegitimateURL() {
        let auditor = LinkSafetyAuditor.shared
        let report = auditor.analyzeURL("https://www.apple.com")

        XCTAssertEqual(report.domain, "www.apple.com")
        XCTAssertTrue(report.isHTTPS)
        XCTAssertEqual(report.riskLevel, .safe)
        XCTAssertGreaterThanOrEqual(report.score, 80)
        XCTAssertTrue(report.riskFactors.isEmpty)
    }

    func testPlainHTTP_penalty() {
        let auditor = LinkSafetyAuditor.shared
        let report = auditor.analyzeURL("http://example.org")

        XCTAssertFalse(report.isHTTPS)
        XCTAssertTrue(report.riskFactors.contains { $0.title.contains("暗号化なし") })
        XCTAssertLessThan(report.score, 100)
    }

    func testIPAddressURL_flaggedAsDangerous() {
        let auditor = LinkSafetyAuditor.shared
        let report = auditor.analyzeURL("http://192.168.1.100/admin")

        XCTAssertEqual(report.riskLevel, .dangerous)
        XCTAssertTrue(report.riskFactors.contains { $0.title.contains("IPアドレス直打ち") })
    }

    // MARK: - Defanged indicators

    func testRefangRestoresCommonDefangedSpellings() {
        let cases: [(String, String)] = [
            ("hxxps://evil[.]example/login", "https://evil.example/login"),
            ("hxxp://evil(.)example", "http://evil.example"),
            ("HXXPS[:]//evil[dot]example", "https://evil.example"),
            ("hxxps[://]evil{.}example/a", "https://evil.example/a"),
            ("  evil[.]example  ", "evil.example"),
            ("user[at]evil[.]example", "user@evil.example"),
            ("https://www.apple.com/a(b)", "https://www.apple.com/a(b)"),
            ("http://192.168.1.100/admin", "http://192.168.1.100/admin"),
        ]
        for (input, expected) in cases {
            XCTAssertEqual(LinkSafetyAuditor.refang(input), expected, input)
        }
    }

    func testDefangedURLIsAnalysedAsTheAddressItStandsFor() {
        let auditor = LinkSafetyAuditor.shared
        let report = auditor.analyzeURL("hxxp://192[.]168[.]1[.]100/admin")
        XCTAssertEqual(report.finalURLString, "http://192.168.1.100/admin")
        XCTAssertEqual(report.riskLevel, .dangerous)
        XCTAssertTrue(report.riskFactors.contains { $0.kind == .ipAddressHost })
        XCTAssertFalse(report.riskFactors.contains { $0.kind == .invalidURL })
    }

    // MARK: - Numeric hosts and credentials in the authority

    func testObfuscatedNumericHostsAreIPAddressHosts() {
        let auditor = LinkSafetyAuditor.shared
        for url in ["http://2130706433/", "http://0x7f.1/", "http://0x7f000001/login", "http://0177.0.0.1/", "http://127.1/", "https://3232235777/x"] {
            let report = auditor.analyzeURL(url)
            XCTAssertTrue(report.riskFactors.contains { $0.kind == .ipAddressHost }, url)
            XCTAssertEqual(report.riskLevel, .dangerous, url)
            XCTAssertTrue(report.riskFactors.first { $0.kind == .ipAddressHost }?.title.contains("数値表記") == true, "\(url) should say the number was disguised")
        }
        let plain = auditor.analyzeURL("http://192.168.1.100/admin")
        XCTAssertFalse(plain.riskFactors.first { $0.kind == .ipAddressHost }?.title.contains("数値表記") == true)
    }

    func testNumericHostHelpersDoNotTouchRealDomains() {
        for host in ["example.com", "1password.com", "123.example.com", "a.1", "0xg.com", "x.0x7f", "1.2.3.4.5", ""] {
            XCTAssertFalse(LinkSafetyAuditor.isNumericIPv4Host(host), host)
        }
        XCTAssertTrue(LinkSafetyAuditor.isNumericIPv4Host("1.2.3.4"))
        XCTAssertFalse(LinkSafetyAuditor.isObfuscatedIPv4Host("1.2.3.4"))
        XCTAssertFalse(LinkSafetyAuditor.isObfuscatedIPv4Host("192.168.0.1"))
        XCTAssertTrue(LinkSafetyAuditor.isObfuscatedIPv4Host("192.168.0.01"))
        XCTAssertTrue(LinkSafetyAuditor.isObfuscatedIPv4Host("1.2.3.999"))
    }

    func testDomainLookalikeBeforeAtSignIsSevere() {
        let report = LinkSafetyAuditor.shared.analyzeURL("https://apple.com@evil.example/signin")
        XCTAssertEqual(report.domain, "evil.example")
        let factor = report.riskFactors.first { $0.kind == .urlUserInfo }
        XCTAssertNotNil(factor)
        XCTAssertEqual(factor?.isSevere, true)
        XCTAssertEqual(report.riskLevel, .dangerous)
    }

    func testPlainUserInfoIsFlaggedButNotSevereAlone() {
        let report = LinkSafetyAuditor.shared.analyzeURL("https://bob:pw@example.org/")
        let factor = report.riskFactors.first { $0.kind == .urlUserInfo }
        XCTAssertEqual(factor?.isSevere, false)
        XCTAssertEqual(report.riskLevel, .caution)
    }

    func testNoUserInfoFactorForOrdinaryURLs() {
        XCTAssertFalse(LinkSafetyAuditor.shared.analyzeURL("https://www.apple.com/jp/").riskFactors.contains { $0.kind == .urlUserInfo })
        XCTAssertFalse(LinkSafetyAuditor.shared.analyzeURL("https://example.org/a@b").riskFactors.contains { $0.kind == .urlUserInfo }, "an @ in the path is not credentials")
    }

    func testSubdomainSpoofing_detected() {
        let auditor = LinkSafetyAuditor.shared
        let report = auditor.analyzeURL("https://apple.com.account-verify.xyz/login")

        XCTAssertEqual(report.riskLevel, .dangerous)
        XCTAssertTrue(report.riskFactors.contains { $0.title.contains("ブランド名偽装") })
        XCTAssertTrue(report.riskFactors.contains { $0.title.contains("高リスクTLD") })
    }

    func testSubdomainSpoofing_notTriggeredByWordsThatOnlyContainABrand() {
        // `line` is inside online / pipeline / airline ...; the brand check looks for the brand as a whole word.
        for host in ["online.shop.example.com", "pipeline.build.example.org", "www.airline.example.net",
                     "deadline.tasks.example.io", "app.lineage.example.com", "pineapple.farm.example.com"] {
            let report = LinkSafetyAuditor.shared.analyzeURL("https://\(host)/")
            XCTAssertFalse(report.riskFactors.contains { $0.kind == .brandSubdomainSpoofing }, host)
        }
    }

    func testSubdomainSpoofing_ambiguousBrandNeedsAPhishingWord() {
        for host in ["line.art.example.com", "front.line.example.org"] {
            let report = LinkSafetyAuditor.shared.analyzeURL("https://\(host)/")
            XCTAssertFalse(report.riskFactors.contains { $0.kind == .brandSubdomainSpoofing }, host)
        }
        for host in ["login-line.example.net", "line.verify.example.net", "line-support.example.com"] {
            let report = LinkSafetyAuditor.shared.analyzeURL("https://\(host)/")
            XCTAssertTrue(report.riskFactors.contains { $0.kind == .brandSubdomainSpoofing }, host)
        }
    }

    func testSubdomainSpoofing_applePushAndPasskeyRelayNamesAreNotFlagged() {
        // Apple のプッシュ通知、Web の通知、パスキーの中継の名前(Akamai の DNS 上の Apple の名前)。
        for host in ["webcourier-vs.push-apple.com.akadns.net", "push-apple.com.akadns.net"] {
            let report = LinkSafetyAuditor.shared.analyzeURL("https://\(host)/")
            XCTAssertFalse(report.riskFactors.contains { $0.kind == .brandSubdomainSpoofing }, host)
        }
        // 同じ語でも、誰でも登録できる名前の下にあるものは、これまでどおり見つける。
        for host in ["push-apple.com.akadns.net.example.top", "push-apple.com.example.net", "apple.com.akadns.example.com"] {
            let report = LinkSafetyAuditor.shared.analyzeURL("https://\(host)/")
            XCTAssertTrue(report.riskFactors.contains { $0.kind == .brandSubdomainSpoofing }, host)
        }
    }

    func testSubdomainSpoofing_microsoftEdgeNetworkNamesInATeamsCallAreNotFlagged() {
        for host in ["teams-cloud-microsoft.s-0005.dual-s-msedge.net", "teams-office-com.s-0005.dual-s-msedge.net"] {
            let report = LinkSafetyAuditor.shared.analyzeURL("https://\(host)/")
            XCTAssertFalse(report.riskFactors.contains { $0.kind == .brandSubdomainSpoofing }, host)
        }
        // 同じ語でも、誰でも登録できる名前の下にあるものは、これまでどおり見つける。
        for host in ["teams-cloud-microsoft.s-0005.dual-s-msedge.net.example.top", "teams-cloud-microsoft.example-msedge.net"] {
            let report = LinkSafetyAuditor.shared.analyzeURL("https://\(host)/")
            XCTAssertTrue(report.riskFactors.contains { $0.kind == .brandSubdomainSpoofing }, host)
        }
    }

    func testSubdomainSpoofing_aBrandsOwnNameUnderACountrySuffixIsNotASubdomainWord() {
        // `rakuten.co.jp` の下の名前や `amazon.co.za` の下の名前は、その会社の登録した名前。
        for host in ["screen.rakuten.co.jp", "jobs.amazon.co.za", "frontier.amazon.com.au", "api.yahoo.co.jp", "www.google.com.br"] {
            let report = LinkSafetyAuditor.shared.analyzeURL("https://\(host)/")
            XCTAssertFalse(report.riskFactors.contains { $0.kind == .brandSubdomainSpoofing }, host)
        }
        // 他人が登録した名前の下に、ブランドの語を置いたものは、国コードの下でも見つける。
        for host in ["amazon.verify-account.example.co.jp", "apple.com.verify.example.co.uk", "login.paypal.example.com.au"] {
            let report = LinkSafetyAuditor.shared.analyzeURL("https://\(host)/")
            XCTAssertTrue(report.riskFactors.contains { $0.kind == .brandSubdomainSpoofing }, host)
        }
    }

    func testSubdomainSpoofing_realScamShapesStillDetected() {
        for host in ["apple.com.verify-account-id.example.net", "login-microsoft.example.net", "secure.paypal.example.org",
                     "www.google-support.example.org", "Apple.Com.Verify.Example.Net"] {
            let report = LinkSafetyAuditor.shared.analyzeURL("https://\(host)/")
            XCTAssertTrue(report.riskFactors.contains { $0.kind == .brandSubdomainSpoofing }, host)
        }
    }

    func testHomographPunycode_detected() {
        let auditor = LinkSafetyAuditor.shared
        let report = auditor.analyzeURL("https://xn--pple-43d.com")

        XCTAssertEqual(report.riskLevel, .dangerous)
        XCTAssertTrue(report.riskFactors.contains { $0.title.contains("ホモグラフ攻撃") })
    }

    func testHighRiskTLD_detected() {
        let auditor = LinkSafetyAuditor.shared
        let report = auditor.analyzeURL("https://free-prizes.click")

        XCTAssertTrue(report.riskFactors.contains { $0.title.contains("高リスクTLD") })
    }

    func testInvalidURL_returnsDangerous() {
        let auditor = LinkSafetyAuditor.shared
        let report = auditor.analyzeURL("   ")

        XCTAssertEqual(report.riskLevel, .dangerous)
        XCTAssertEqual(report.score, 0)
    }

    // MARK: - LinkGuardVerdict (mirrors roamswitch-core::link_guard::Verdict)

    func testVerdict_brandHomograph_isBlock() {
        let report = LinkSafetyAuditor.shared.analyzeURL("https://xn--pple-43d.com")
        XCTAssertEqual(report.verdict, .block)
    }

    func testVerdict_brandImpersonation_isWarnNotBlock() {
        let report = LinkSafetyAuditor.shared.analyzeURL("https://apple.com.account-verify.xyz/login")
        XCTAssertEqual(report.verdict, .warn)
    }

    func testVerdict_cleanURL_isAllow() {
        let report = LinkSafetyAuditor.shared.analyzeURL("https://www.google.com/search?q=test")
        XCTAssertEqual(report.verdict, .allow)
    }

    func testHomograph_factorCarriesLanguageIndependentKind() {
        let report = LinkSafetyAuditor.shared.analyzeURL("https://xn--pple-43d.com")
        XCTAssertTrue(report.riskFactors.contains { $0.kind == .homograph && $0.isSevere })
    }

    /// Regression: `verdict` used to match the *translated* title
    /// ("ホモグラフ"/"homograph"), so in de/es/it/ko/pt-PT/zh a homograph was
    /// downgraded from block to warn. It must key off `kind` only.
    func testVerdict_homographIsBlockRegardlessOfTitleLanguage() {
        for title in ["Verdacht auf Homographen-Angriff", "호모그래프 공격 의심", "疑似同形异义字攻击", "Suspeita de ataque homógrafo"] {
            let report = LinkAuditReport(
                originalURLString: "https://xn--pple-43d.com",
                finalURLString: "https://xn--pple-43d.com",
                redirectChain: [],
                domain: "xn--pple-43d.com",
                score: 50,
                riskLevel: .dangerous,
                riskFactors: [LinkRiskFactor(title: title, detail: "", isSevere: true, kind: .homograph)],
                isHTTPS: true
            )
            XCTAssertEqual(report.verdict, .block, title)
        }
    }

    func testVerdict_kindWinsOverMisleadingTitle() {
        let report = LinkAuditReport(
            originalURLString: "https://apple.com.x.xyz",
            finalURLString: "https://apple.com.x.xyz",
            redirectChain: [],
            domain: "apple.com.x.xyz",
            score: 20,
            riskLevel: .dangerous,
            riskFactors: [LinkRiskFactor(title: "homograph-looking brand text", detail: "", isSevere: true, kind: .brandSubdomainSpoofing)],
            isHTTPS: true
        )
        XCTAssertEqual(report.verdict, .warn)
    }

    func testLinkRiskFactor_decodesLegacyJSONWithoutKind() throws {
        let data = Data(#"{"title":"ホモグラフ攻撃の疑い","detail":"d","isSevere":true}"#.utf8)
        let factor = try JSONDecoder().decode(LinkRiskFactor.self, from: data)
        XCTAssertNil(factor.kind)
    }

    func testLinkGuardMode_persistsAndReads() {
        // The enum used by LinkGuardManager / the menu picker.
        XCTAssertEqual(LinkGuardMode(rawValue: "block"), .block)
        XCTAssertEqual(LinkGuardMode.allCases.count, 3)
    }

    // MARK: - 短縮URLと、数字に置き換えたブランド名

    func testShortenedURLIsNotCalledSafe() {
        let auditor = LinkSafetyAuditor.shared
        for url in ["https://bit.ly/abc123", "https://t.co/xyz", "https://www.tinyurl.com/x"] {
            let report = auditor.analyzeURL(url)
            XCTAssertTrue(report.riskFactors.contains { $0.kind == .urlShortener }, url)
            XCTAssertNotEqual(report.riskLevel, .safe, url)
        }
        XCTAssertFalse(auditor.analyzeURL("https://github.com/").riskFactors.contains { $0.kind == .urlShortener })
    }

    func testDigitSubstitutedBrandWithPhishingWordIsSevere() {
        let auditor = LinkSafetyAuditor.shared
        for url in ["https://paypa1-secure-login.example/", "https://amaz0n-support.example/", "https://microsoft-security-alert.example/"] {
            let report = auditor.analyzeURL(url)
            XCTAssertTrue(report.riskFactors.contains { $0.kind == .brandComboSquat && $0.isSevere }, url)
            XCTAssertEqual(report.riskLevel, .dangerous, url)
        }
        for url in ["https://www.paypal.com/", "https://support.google.com/", "https://mail.google.com/", "https://purchase-help.example.com/", "https://www.apple.com/"] {
            XCTAssertFalse(auditor.analyzeURL(url).riskFactors.contains { $0.kind == .brandComboSquat }, url)
        }
    }

    // MARK: - The threat feed

    private func auditor(listing domains: Set<String>) -> LinkSafetyAuditor {
        LinkSafetyAuditor(threatFeedLookup: { host in
            LinkSafetyAuditor.threatFeedText(domains.joined(separator: "\n"), contains: host)
        })
    }

    func testAHostOnTheFeedIsDangerousAndTheGuardWouldBlockIt() {
        let a = auditor(listing: ["phish-example.test"])
        for url in ["https://phish-example.test/", "https://login.phish-example.test/a?b=1", "PHISH-EXAMPLE.TEST", "https://phish-example.test./x"] {
            let report = a.analyzeURL(url)
            XCTAssertEqual(report.riskLevel, .dangerous, url)
            XCTAssertEqual(report.verdict, .block, url)
            XCTAssertLessThanOrEqual(report.score, 40, url)
            XCTAssertTrue(report.riskFactors.contains { $0.kind == .threatFeed && $0.isSevere }, url)
        }
    }

    func testAHostNotOnTheFeedIsJudgedExactlyAsWithoutAFeed() {
        let withFeed = auditor(listing: ["phish-example.test"])
        let withoutFeed = auditor(listing: [])
        for url in ["https://example.org/", "https://notphish-example.test/", "https://phish-example.test.example.org/", "http://example.org/login", "https://paypa1-secure-login.example.com/verify"] {
            let a = withFeed.analyzeURL(url), b = withoutFeed.analyzeURL(url)
            XCTAssertEqual(a.score, b.score, url)
            XCTAssertEqual(a.riskLevel, b.riskLevel, url)
            XCTAssertEqual(a.verdict, b.verdict, url)
            XCTAssertEqual(a.riskFactors.count, b.riskFactors.count, url)
            XCTAssertFalse(a.riskFactors.contains { $0.kind == .threatFeed }, url)
        }
    }

    func testABareSuffixOrASiblingOnTheFeedNeverFlagsANeighbour() {
        let a = auditor(listing: ["evil.example.com", "com"])
        XCTAssertFalse(a.analyzeURL("https://example.com/").riskFactors.contains { $0.kind == .threatFeed })
        XCTAssertFalse(a.analyzeURL("https://www.example.com/").riskFactors.contains { $0.kind == .threatFeed })
        XCTAssertFalse(a.analyzeURL("https://www.example.org/").riskFactors.contains { $0.kind == .threatFeed })
        XCTAssertTrue(a.analyzeURL("https://a.evil.example.com/").riskFactors.contains { $0.kind == .threatFeed })
    }

    func testARawIPIsNotLookedUpInTheDomainFeed() {
        let a = LinkSafetyAuditor(threatFeedLookup: { _ in true })
        XCTAssertFalse(a.analyzeURL("https://10.0.0.1/").riskFactors.contains { $0.kind == .threatFeed })
        XCTAssertTrue(a.analyzeURL("https://example.org/").riskFactors.contains { $0.kind == .threatFeed })
    }

    func testFeedTextParsingMatchesTheFilterEngine() {
        let text = "# header\nevil.example\n0.0.0.0 hosts-style.example # c\n\nupper.example.\ncom\nco.uk\nlast.example"
        var set = Set<String>()
        for raw in text.split(separator: "\n") {
            let line = raw.split(separator: "#", maxSplits: 1).first.map(String.init)?.trimmingCharacters(in: .whitespaces) ?? ""
            if line.isEmpty { continue }
            var host = (line.split(separator: " ").last.map(String.init) ?? line).lowercased()
            while host.hasSuffix(".") { host.removeLast() }
            set.insert(host)
        }
        for host in ["evil.example", "a.evil.example", "EVIL.example.", "hosts-style.example", "x.hosts-style.example", "upper.example", "last.example", "x.last.example", "st.example",
                     "example", "com", "foo.com", "foo.co.uk", "co.uk", "other.example", "evil.example.org"] {
            XCTAssertEqual(LinkSafetyAuditor.threatFeedText(text, contains: host),
                           LinkFilterEngine.matches(LinkFilterEngine.normalizedHost(host), in: set), host)
        }
        XCTAssertFalse(LinkSafetyAuditor.threatFeedText(text, contains: ""))
    }

    func testTheFileLookupReadsAFeedFileAndTheDefaultAuditorUsesTheMacsOwnFeed() throws {
        // A feed file the app has installed or bundled is found; a name nobody lists is not.
        XCTAssertFalse(LinkSafetyAuditor.localThreatFeedContains("not-listed-anywhere-\(UUID().uuidString.lowercased()).example"))
        XCTAssertFalse(LinkSafetyAuditor.threatFeedPaths().isEmpty)
        XCTAssertTrue(LinkSafetyAuditor.threatFeedPaths().contains { $0.hasSuffix("RoamSwitch/threatfeed/feed.txt") })
    }

    func testTheFeedFindingIsTranslatedLikeEveryOtherFactor() {
        let report = auditor(listing: ["phish-example.test"]).analyzeURL("https://phish-example.test/")
        let factor = report.riskFactors.first { $0.kind == .threatFeed }
        XCTAssertNotNil(factor)
        XCTAssertFalse(factor?.title.isEmpty ?? true)
        XCTAssertGreaterThan(factor?.detail.count ?? 0, 20)
    }

    // MARK: - Email address evaluation

    func testSuspiciousEmailWithHighRiskSLDAndBotLocalPart() {
        let report = LinkSafetyAuditor.shared.analyzeURL("david.dalidec2137@lemail.my.id")
        XCTAssertTrue(report.isEmailAddress)
        XCTAssertEqual(report.domain, "lemail.my.id")
        XCTAssertEqual(report.finalURLString, "mailto:david.dalidec2137@lemail.my.id")
        XCTAssertEqual(report.riskLevel, .caution)
        XCTAssertLessThan(report.score, 80)
        XCTAssertTrue(report.riskFactors.contains { $0.kind == .highRiskTLD })
        XCTAssertTrue(report.riskFactors.contains { $0.kind == .suspiciousEmailLocalPart })
        XCTAssertFalse(report.riskFactors.contains { $0.kind == .plaintextHTTP })
    }

    func testDisposableEmailDomainIsFlagged() {
        let report = LinkSafetyAuditor.shared.analyzeURL("mailto:test@mailinator.com")
        XCTAssertTrue(report.isEmailAddress)
        XCTAssertEqual(report.domain, "mailinator.com")
        XCTAssertTrue(report.riskFactors.contains { $0.kind == .disposableEmailDomain })
        XCTAssertEqual(report.riskLevel, .caution)
    }

    func testLegitimateEmailAndBirthYearSuffixStaySafe() {
        for addr in ["support@apple.com", "taro1985@gmail.com"] {
            let report = LinkSafetyAuditor(threatFeedLookup: { _ in false }).analyzeURL(addr)
            XCTAssertTrue(report.isEmailAddress, addr)
            XCTAssertEqual(report.riskLevel, .safe, addr)
            XCTAssertEqual(report.score, 100, addr)
            XCTAssertTrue(report.riskFactors.isEmpty, addr)
        }
        // A URL containing '@' must still be treated as a URL, not an email.
        let urlReport = LinkSafetyAuditor.shared.analyzeURL("https://apple.com@evil.example/signin")
        XCTAssertFalse(urlReport.isEmailAddress)
        XCTAssertTrue(urlReport.riskFactors.contains { $0.kind == .urlUserInfo })
    }

    func testOnlineAndNewlyAddedHighRiskTLDsAreFlaggedAsCaution() {
        let report = LinkSafetyAuditor(threatFeedLookup: { _ in false }).analyzeURL("https://drshare.online/fr/sw/roamswitch")
        XCTAssertEqual(report.riskLevel, .caution)
        XCTAssertEqual(report.score, 70)
        XCTAssertTrue(report.riskFactors.contains { $0.kind == .highRiskTLD })
        XCTAssertNotEqual(LinkRiskLevel.safe.label, "安全 (Low Risk)")
    }

    // MARK: - 名前の長さ

    private func name(total: Int) -> String {
        var labels: [String] = []
        var rest = total
        while rest > 63 { labels.append(String(repeating: "a", count: 63)); rest -= 64 }
        labels.append(String(repeating: "b", count: rest))
        return labels.joined(separator: ".")
    }

    func testDNSNameLengthLimits() {
        XCTAssertFalse(LinkSafetyAuditor.exceedsDNSNameLimits(name(total: 253)))
        XCTAssertFalse(LinkSafetyAuditor.exceedsDNSNameLimits(name(total: 253) + "."))
        XCTAssertTrue(LinkSafetyAuditor.exceedsDNSNameLimits(name(total: 254)))
        XCTAssertFalse(LinkSafetyAuditor.exceedsDNSNameLimits(String(repeating: "a", count: 63) + ".com"))
        XCTAssertTrue(LinkSafetyAuditor.exceedsDNSNameLimits(String(repeating: "a", count: 64) + ".com"))
        // 日本語は xn-- にした長さ(標準の変換と同じ)。
        for count in [1, 20, 50, 55] {
            let label = String(repeating: "あ", count: count)
            let converted = URL(string: "https://\(label).jp/")?.host?.split(separator: ".").first
            XCTAssertEqual(LinkSafetyAuditor.encodedLabelLength(Array(label.unicodeScalars)), converted?.utf8.count, "\(count)")
        }
        XCTAssertFalse(LinkSafetyAuditor.exceedsDNSNameLimits("日本語ドメイン.jp"))
        XCTAssertTrue(LinkSafetyAuditor.exceedsDNSNameLimits(String(repeating: "あ", count: 60) + ".jp"))
    }

    func testATooLongNameIsUnreadableAndCheckedAgainstTheFeed() {
        var asked: [String] = []
        let auditor = LinkSafetyAuditor(threatFeedLookup: { asked.append($0); return false })
        for input in ["https://" + name(total: 254) + "/", name(total: 254), "https://" + String(repeating: "a", count: 64) + ".com/",
                      "someone@" + name(total: 254), "mailto:someone@" + name(total: 254)] {
            let report = auditor.analyzeURL(input)
            XCTAssertTrue(report.isUnreadable, input)
            XCTAssertEqual(report.riskLevel, .dangerous, input)
            XCTAssertEqual(report.score, 0, input)
        }
        XCTAssertEqual(asked.count, 5, "長すぎる名前も、脅威の一覧は調べる")
        asked = []
        XCTAssertFalse(auditor.analyzeURL("https://" + name(total: 253) + "/").isUnreadable)
        XCTAssertFalse(auditor.analyzeURL("https://日本語ドメイン.jp/").isUnreadable)
        XCTAssertEqual(asked.count, 2)
    }

    func testATooLongNameKeepsTheBlockingJudgements() {
        let listed = LinkSafetyAuditor(threatFeedLookup: { _ in true })
        let unlisted = LinkSafetyAuditor(threatFeedLookup: { _ in false })
        let long = name(total: 254)
        for input in ["https://" + long + "/", "someone@" + long] {
            XCTAssertEqual(listed.analyzeURL(input).verdict, .block, input)
            XCTAssertEqual(unlisted.analyzeURL(input).verdict, .warn, input)
            XCTAssertTrue(listed.analyzeURL(input).isNameTooLong)
        }
        for input in ["https://xn--80ak6aa92e." + long + "/", "someone@аpple." + long, "someone@xn--a." + long] {
            XCTAssertEqual(unlisted.analyzeURL(input).verdict, .block, input)
        }
    }

    func testIgnoredCharactersAreNotCounted() {
        let soft = String(repeating: "%C2%AD", count: 300)
        XCTAssertFalse(LinkSafetyAuditor.exceedsDNSNameLimits(String(repeating: "\u{AD}", count: 5_000) + "example.com"))
        let report = LinkSafetyAuditor(threatFeedLookup: { _ in false }).analyzeURL("https://exa\(soft)mple.com/")
        XCTAssertFalse(report.isUnreadable)
        XCTAssertEqual(report.verdict, .block, "ASCII でない名前として判定する")
    }

    func testTheThreatFeedIsSearchedByTheEndOfAVeryLongName() {
        let candidates = LinkSafetyAuditor.threatFeedCandidates(String(repeating: "a.", count: 200_000) + "evil.example")
        XCTAssertTrue(candidates.contains("evil.example"))
        XCTAssertLessThan(candidates.count, 130)
        XCTAssertLessThanOrEqual(candidates.map(\.utf8.count).max() ?? 0, LinkSafetyAuditor.maxDNSNameLength)
    }

    func testATooLongNameKeepsTheNameAndTheMailForm() {
        let auditor = LinkSafetyAuditor(threatFeedLookup: { _ in false })
        let long = name(total: 254)
        XCTAssertEqual(auditor.analyzeURL("https://" + long + "/").domain, long)
        for input in ["someone@" + long, "mailto:someone@" + long] {
            let report = auditor.analyzeURL(input)
            XCTAssertEqual(report.domain, long, input)
            XCTAssertEqual(report.finalURLString, "mailto:someone@" + long, input)
            XCTAssertTrue(report.isEmailAddress, input)
        }
    }

    func testATooLongNameWithOtherLettersIsReadTheSameWay() {
        let auditor = LinkSafetyAuditor(threatFeedLookup: { $0.hasSuffix("listed.example") })
        let label = String(repeating: "例", count: 80)
        for link in ["https://\(label).listed.example/a?b#c", "http://user@\(label).listed.example:8080", "\(label).listed.example"] {
            let report = auditor.analyzeURL(link)
            XCTAssertTrue(report.isNameTooLong, link)
            XCTAssertEqual(report.domain, label + ".listed.example", link)
            XCTAssertTrue(report.riskFactors.contains { $0.kind == .threatFeed }, link)
            XCTAssertTrue(report.riskFactors.contains { $0.kind == .homograph }, link)
        }
        // 文章は、サイトの名前とはみなさない。
        for text in [String(repeating: "これは文章です。", count: 60), "https://a b" + label] {
            XCTAssertFalse(auditor.analyzeURL(text).isNameTooLong, text)
        }
    }

    /// 前の読み方。文字の比べ方を変えても、結果が同じことを確かめる。
    private func oldParseEmailAddress(_ input: String) -> [String]? {
        var s = LinkSafetyAuditor.refang(input)
        if s.lowercased().hasPrefix("mailto:") {
            s = String(s.dropFirst(7))
            if let q = s.firstIndex(of: "?") { s = String(s[..<q]) }
        } else if s.contains("://") || s.contains("/") {
            return nil
        }
        let parts = s.split(separator: "@", omittingEmptySubsequences: false)
        guard parts.count == 2 else { return nil }
        let local = String(parts[0]), domain = String(parts[1]).lowercased()
        guard !local.isEmpty, !domain.isEmpty, !local.contains(where: \.isWhitespace), !domain.contains(where: \.isWhitespace),
              domain.contains("."), !domain.contains(":") else { return nil }
        return [local, domain]
    }

    func testEmailReadingMatchesThePreviousReading() {
        let atoms = ["a", "b", ".", "@", "@", "/", ":", "://", "?", "mailto:", "MailTo:", "mailto", "[.]", "(at)", "hxxp://", " ", "\r\n",
                     "\u{3000}", "\u{301}", "\u{316}", "\u{200D}", "\u{600}", "\u{FE0F}", "é", "İ", "。", "com", "＠", "%", "]", "["]
        var state: UInt64 = 251
        func next(_ limit: Int) -> Int {
            state = state &* 6364136223846793005 &+ 1442695040888963407
            return Int((state >> 33) % UInt64(limit))
        }
        for i in 0..<6_000 {
            var input = (0..<next(10)).map { _ in atoms[next(atoms.count)] }.joined()
            if i % 2 == 0 { input += "@" + atoms[next(atoms.count)] + ".com" }
            if i % 3 == 0 { input = "mailto:" + input }
            XCTAssertEqual(LinkSafetyAuditor.parseEmailAddress(input).map { [$0.local, $0.domain] }, oldParseEmailAddress(input), input.debugDescription)
        }
    }

    func testSchemeCheckMatchesThePreviousPattern() {
        let atoms = ["a", "Z", "1", "+", ".", "-", ":", "/", "://", "http", "_", " ", "\r\n", "\u{301}", "\u{200D}", "é", "ａ", "١"]
        var state: UInt64 = 252
        func next(_ limit: Int) -> Int {
            state = state &* 6364136223846793005 &+ 1442695040888963407
            return Int((state >> 33) % UInt64(limit))
        }
        for _ in 0..<6_000 {
            let input = (0..<next(9)).map { _ in atoms[next(atoms.count)] }.joined()
            XCTAssertEqual(LinkSafetyAuditor.startsWithScheme(input),
                           input.range(of: "^[A-Za-z][A-Za-z0-9+.-]*://", options: .regularExpression) != nil, input.debugDescription)
        }
    }

    func testLongNonASCIIAddressesAreReadInTime() {
        let auditor = LinkSafetyAuditor(threatFeedLookup: { _ in false })
        let size = 512 * 1024
        func rep(_ unit: String) -> String { String(repeating: unit, count: size / unit.utf8.count) }
        let marks = rep("\u{301}\u{316}")
        let inputs = ["a" + marks + "@b.com", "a@b." + marks, marks, "mailto:" + marks, "https://" + marks,
                      "https://a" + rep("%C2%AD") + ".com/", "https://" + rep("%C2%AD.") + "com/", "x@a" + rep("\u{AD}") + ".com"]
        for (i, input) in inputs.enumerated() {
            let start = Date()
            let report = auditor.analyzeURL(input)
            _ = report.isEmailAddress
            _ = report.verdict
            let seconds = Date().timeIntervalSince(start)
            print("時間 link marks #\(i): \(seconds) 秒")
            XCTAssertLessThan(seconds, 20, "#\(i)")
        }
    }

    func testLongAddressesAreReadInTime() {
        let auditor = LinkSafetyAuditor(threatFeedLookup: { _ in false })
        for size in [512 * 1024, 4 * 1024 * 1024] {
            func rep(_ unit: String) -> String { String(repeating: unit, count: size / unit.utf8.count) }
            let inputs = ["https://" + rep("a.") + "com/", "https://" + rep("あ.") + "com/", rep("a.") + "com",
                          "x@" + rep("a.") + "com", "x@" + rep("あ.") + "com",
                          "https://" + rep("%E3%81%82") + ".com/", rep(" ") + String(repeating: "a", count: 64) + ".com"]
            for (i, input) in inputs.enumerated() {
                let start = Date()
                let report = auditor.analyzeURL(input)
                let seconds = Date().timeIntervalSince(start)
                print("時間 link \(size) #\(i): \(seconds) 秒")
                XCTAssertTrue(report.isUnreadable, "#\(i)")
                XCTAssertLessThan(seconds, 30, "#\(i) \(size)")
            }
        }
    }
}
