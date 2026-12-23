import AppKit
import Foundation

@main
struct SmokeTest {
    static func main() {
        validateL10n()
        validateDesignCompliance()
        validateSFSymbols()
        validateSampleDecoding()
        validateLiveReportIfProvided()
    }

    private static func fail(_ message: String) -> Never {
        fputs("FAIL: \(message)\n", stderr)
        exit(1)
    }

    private static func containsCJK(_ string: String) -> Bool {
        for scalar in string.unicodeScalars {
            switch scalar.value {
            case 0x4E00...0x9FFF,
                 0x3400...0x4DBF,
                 0xF900...0xFAFF,
                 0x3000...0x303F,
                 0xFF00...0xFFEF:
                return true
            default:
                continue
            }
        }
        return false
    }

    private static func validateL10n() {
        for key in L10nKey.allCases {
            let zh = L10n.string(key, lang: .zhHans)
            let en = L10n.string(key, lang: .en)

            if zh.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                fail("zh-Hans string is empty for key \(key.rawValue)")
            }
            if en.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                fail("en string is empty for key \(key.rawValue)")
            }
            if zh.contains(" (") {
                fail("zh-Hans string contains mixed parenthetical translation for \(key.rawValue): \(zh)")
            }
            if zh.contains("基线") || zh.contains("基准") {
                fail("zh-Hans string still contains legacy '基线/基准' terminology (should be '快照') for \(key.rawValue): \(zh)")
            }
            if zh.contains("垫片") || zh.contains("闸口") || zh.contains("台账") {
                fail("zh-Hans string still contains awkward jargon ('垫片'/'闸口'/'台账') for \(key.rawValue): \(zh)")
            }
            if zh.contains("套箱") || zh.contains("套上沙箱") || zh.contains("影子缓存") || zh.contains("潜伏启动项") || zh.contains("Skill 技能") || zh.contains("Plugin 插件") {
                fail("zh-Hans string still contains deprecated Node 03 jargon/tautology for \(key.rawValue): \(zh)")
            }
            if zh.localizedCaseInsensitiveContains("Canary") || zh.contains("蜜罐") {
                fail("zh-Hans string still contains opaque 'Canary/蜜罐' jargon (use '防窃密诱饵') for \(key.rawValue): \(zh)")
            }
            if containsCJK(en) {
                fail("en string contains CJK characters for \(key.rawValue): \(en)")
            }
            if en.localizedCaseInsensitiveContains("baseline") {
                fail("en string still contains legacy 'baseline' terminology (should be 'snapshot') for \(key.rawValue): \(en)")
            }
        }
        if L10n.string(.appearanceSystem, lang: .zhHans) != "跟随系统" {
            fail("Expected .appearanceSystem zh-Hans == '跟随系统', got '\(L10n.string(.appearanceSystem, lang: .zhHans))'")
        }
        if L10n.string(.appearanceLight, lang: .zhHans) != "日间模式" {
            fail("Expected .appearanceLight zh-Hans == '日间模式', got '\(L10n.string(.appearanceLight, lang: .zhHans))'")
        }
        if L10n.string(.appearanceDark, lang: .zhHans) != "夜间模式" {
            fail("Expected .appearanceDark zh-Hans == '夜间模式', got '\(L10n.string(.appearanceDark, lang: .zhHans))'")
        }
        if L10n.string(.baselineExplainTitle, lang: .zhHans).isEmpty {
            fail("Expected .baselineExplainTitle zh-Hans to be non-empty")
        }
        if L10n.string(.baselineExplainBody, lang: .zhHans).isEmpty {
            fail("Expected .baselineExplainBody zh-Hans to be non-empty")
        }
        if L10n.string(.flowBypassBaselineExplain, lang: .zhHans).isEmpty {
            fail("Expected .flowBypassBaselineExplain zh-Hans to be non-empty")
        }
        if L10n.string(.menuBarHideWindow, lang: .zhHans).isEmpty {
            fail("Expected .menuBarHideWindow zh-Hans to be non-empty")
        }
        let hideDockZh = L10n.string(.menuBarHideDockIcon, lang: .zhHans)
        let showDockZh = L10n.string(.menuBarShowDockIcon, lang: .zhHans)
        if hideDockZh.isEmpty || showDockZh.isEmpty || hideDockZh == showDockZh {
            fail("Expected distinct non-empty Dock icon toggle strings in zh-Hans")
        }
        let hideDockEn = L10n.string(.menuBarHideDockIcon, lang: .en)
        let showDockEn = L10n.string(.menuBarShowDockIcon, lang: .en)
        if hideDockEn.isEmpty || showDockEn.isEmpty || hideDockEn == showDockEn {
            fail("Expected distinct non-empty Dock icon toggle strings in en")
        }
        let entryFilterKeys: [L10nKey] = [
            .entryFilterAll, .entryFilterUnsigned, .entryFilterTrusted, .entryFilterChanged, .entryFilterSigned,
            .entrySortRisk, .entrySortName, .entrySortAddress,
            .entryDetailTrustedFingerprintLabel, .entryDetailChangedWarning, .entryDetailUnsignedNotice
        ]
        for key in entryFilterKeys {
            if L10n.string(key, lang: .zhHans).isEmpty || L10n.string(key, lang: .en).isEmpty {
                fail("Expected non-empty Node 01 filter/sort/detail L10n string for \(key.rawValue)")
            }
        }
        let gatewayGuideKeys: [L10nKey] = [
            .focusGatewayProtectedToolsLabel,
            .focusGatewayGuideTitle, .focusGatewayGuideSummary,
            .focusGatewayGuideHowTitle, .focusGatewayGuideHowBody,
            .focusGatewayGuideRisksTitle, .focusGatewayGuideRisksBody,
            .focusGatewayGuideModesTitle, .focusGatewayGuideModesBody,
            .focusGatewayGuideSimTitle, .focusGatewayGuideSimBody
        ]
        for key in gatewayGuideKeys {
            if L10n.string(key, lang: .zhHans).isEmpty || L10n.string(key, lang: .en).isEmpty {
                fail("Expected non-empty Node 02 guide/control L10n string for \(key.rawValue)")
            }
        }
        let assetsGuideAndFilterKeys: [L10nKey] = [
            .focusAssetsGuideTitle, .focusAssetsGuideSummary,
            .focusAssetsGuideHowTitle, .focusAssetsGuideHowBody,
            .focusAssetsGuideImpactTitle, .focusAssetsGuideImpactBody,
            .focusAssetsGuideScopeTitle, .focusAssetsGuideScopeBody,
            .focusAssetsGuideRestoreTitle, .focusAssetsGuideRestoreBody,
            .focusAssetsFilterAll, .focusAssetsFilterUnisolated,
            .focusAssetsFilterIsolated, .focusAssetsFilterOther,
            .softwareFilterPendingCleanup, .persistenceFilterUntrusted,
            .persistenceFilterSeverityAll, .persistenceSeverityMenuLabel
        ]
        for key in assetsGuideAndFilterKeys {
            if L10n.string(key, lang: .zhHans).isEmpty || L10n.string(key, lang: .en).isEmpty {
                fail("Expected non-empty Node 03 guide/filter L10n string for \(key.rawValue)")
            }
        }
        let vaultSentinelSeatbeltGuideKeys: [L10nKey] = [
            .statusInfo,
            .menuBarShowDockToggle,
            .focusVaultGuideTitle, .focusVaultGuideSummary,
            .focusVaultGuideBrowserTitle, .focusVaultGuideBrowserBody,
            .focusVaultGuideCLITitle, .focusVaultGuideCLIBody,
            .focusVaultGuidePathsTitle, .focusVaultGuidePathsBody,
            .focusVaultGuideLevelsTitle, .focusVaultGuideLevelsBody,
            .focusSentinelGuideTitle, .focusSentinelGuideSummary,
            .focusSentinelGuideWatchTitle, .focusSentinelGuideWatchBody,
            .focusSentinelGuideDecoyTitle, .focusSentinelGuideDecoyBody,
            .focusSentinelGuideScopeTitle, .focusSentinelGuideScopeBody,
            .focusSentinelGuideAlertTitle, .focusSentinelGuideAlertBody,
            .focusSeatbeltGuideTitle, .focusSeatbeltGuideSummary,
            .focusSeatbeltGuideWhatTitle, .focusSeatbeltGuideWhatBody,
            .focusSeatbeltGuideUsageTitle, .focusSeatbeltGuideUsageBody,
            .focusSeatbeltGuideSBPLTitle, .focusSeatbeltGuideSBPLBody,
            .focusSeatbeltGuideRulesTitle, .focusSeatbeltGuideRulesBody,
            .focusSeatbeltSBPLInlineExplain,
            .focusSeatbeltExpandScript, .focusSeatbeltCollapseScript,
            .prefsLaunchAtLogin, .launchAtLoginEnabledToast, .launchAtLoginDisabledToast,
            .sentinelWatchedListTitle, .sentinelWatchedListEmpty
        ]
        for key in vaultSentinelSeatbeltGuideKeys {
            if L10n.string(key, lang: .zhHans).isEmpty || L10n.string(key, lang: .en).isEmpty {
                fail("Expected non-empty Node 04/06/MenuBar polish L10n string for \(key.rawValue)")
            }
        }
        if L10n.credentialStatus("info", lang: .zhHans) != "优化建议" {
            fail("Expected credentialStatus(\"info\") zh-Hans == '优化建议', got '\(L10n.credentialStatus("info", lang: .zhHans))'")
        }
        if L10n.credentialStatus("info", lang: .en) != "Suggestion" {
            fail("Expected credentialStatus(\"info\") en == 'Suggestion', got '\(L10n.credentialStatus("info", lang: .en))'")
        }

        print("PASS: All \(L10nKey.allCases.count) L10n keys validated for zh-Hans and en purity (including appearance, baseline explainer, Node 01 filter/detail, Node 02 de-jargon/guide, Node 03 isolation/guide/filter, Node 04/06 guides, and Dock/MenuBar assertions).")
    }

    private static func resolveSourcesDir() -> URL {
        let cwdCandidate = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
            .appendingPathComponent("macos/Sources", isDirectory: true)
        if FileManager.default.fileExists(atPath: cwdCandidate.path) {
            return cwdCandidate
        }
        let fileRelative = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Sources", isDirectory: true)
        if FileManager.default.fileExists(atPath: fileRelative.path) {
            return fileRelative
        }
        fail("Unable to locate macos/Sources directory for AppKit SF Symbol audit")
    }

    private static func validateDesignCompliance() {
        let sourcesDir = resolveSourcesDir()
        let fileURLs: [URL]
        do {
            fileURLs = try FileManager.default.contentsOfDirectory(
                at: sourcesDir,
                includingPropertiesForKeys: nil
            )
            .filter { $0.pathExtension == "swift" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
        } catch {
            fail("Failed to list macos/Sources/*.swift: \(error)")
        }

        if fileURLs.isEmpty {
            fail("No .swift files found in \(sourcesDir.path)")
        }

        let forbiddenTokens: [(needle: String, caseInsensitive: Bool, reason: String)] = [
            ("NavigationSplitView", false, "forbidden legacy sidebar NavigationSplitView (DESIGN.md §7)"),
            ("#000000", true, "forbidden pure black #000000 (DESIGN.md §7)"),
            ("0x000000", true, "forbidden pure black 0x000000 (DESIGN.md §7)"),
            ("hand.raised.shield", false, "forbidden non-existent macOS SF Symbol 'hand.raised.shield'"),
            ("bookmark.circle", false, "forbidden deprecated baseline icon 'bookmark.circle'"),
            ("MenuBarExtra(", false, "forbidden SwiftUI MenuBarExtra SceneGraph loop trigger (use native NSStatusItem + NSPopover)"),
            (".windowStyle(.hiddenTitleBar)", false, "forbidden SwiftUI .windowStyle(.hiddenTitleBar) SceneGraph loop trigger"),
            ("\\.openWindow", false, "forbidden @Environment(\\.openWindow) SceneGraph loop trigger"),
            (".preferredColorScheme(", false, "forbidden .preferredColorScheme() NSHostingView.updateEnvironment() loop trigger"),
            (".buttonStyle(.plain)", false, "forbidden raw .buttonStyle(.plain) without hover pointer cursor (use .buttonStyle(.warmPlain))")
        ]

        for fileURL in fileURLs {
            let fileName = fileURL.lastPathComponent
            let content: String
            do {
                content = try String(contentsOf: fileURL, encoding: .utf8)
            } catch {
                fail("Failed reading \(fileName): \(error)")
            }

            for rule in forbiddenTokens {
                let options: String.CompareOptions = rule.caseInsensitive ? [.caseInsensitive] : []
                if content.range(of: rule.needle, options: options) != nil {
                    fail("\(fileName): contains \(rule.reason)")
                }
            }

            if (fileName == "MainWindowView.swift" || fileName == "SpatialFlowCanvasView.swift"),
               content.contains(".blur(radius:") {
                fail("\(fileName): contains expensive GPU .blur(radius:) modifier that can freeze WindowServer")
            }
            if fileName == "DesignTokens.swift" {
                if content.contains(".ultraThinMaterial") {
                    fail("DesignTokens.swift: contains .ultraThinMaterial backdrop layer")
                }
                if !content.contains("private struct WarmCapsuleButtonBody: View")
                    || !content.contains("private struct WarmSecondaryButtonBody: View") {
                    fail("DesignTokens.swift: ButtonStyle hover @State must live inside nested View structs")
                }
            }
            if fileName == "AppViewModel.swift", content.contains("@Published var hoveredNode") {
                fail("AppViewModel.swift: @Published hoveredNode causes global app re-renders on hover")
            }
            if fileName == "SpatialFlowCanvasView.swift",
               content.contains("TimelineView("), !content.contains("paused:") {
                fail("SpatialFlowCanvasView.swift: TimelineView must explicitly set paused: when window is idle/covered")
            }
        }

        print("PASS: DESIGN.md §7 compliance verified across \(fileURLs.count) Swift source files (0 NavigationSplitView, 0 #000000/0x000000, 0 forbidden symbols).")
    }

    private static func validateSFSymbols() {
        let sidebarSectionIcons = [
            "gauge.medium",
            "bolt.shield",
            "shippingbox",
            "cpu",
            "key.horizontal",
            "network.badge.shield.half.filled",
            "lock.shield",
            "gearshape"
        ]

        for sym in sidebarSectionIcons {
            if NSImage(systemSymbolName: sym, accessibilityDescription: nil) == nil {
                fail("AppViewModel.swift (SidebarSection.icon): missing AppKit SF Symbol '\(sym)'")
            }
        }

        let sourcesDir = resolveSourcesDir()
        let fileURLs: [URL]
        do {
            fileURLs = try FileManager.default.contentsOfDirectory(
                at: sourcesDir,
                includingPropertiesForKeys: nil
            )
            .filter { $0.pathExtension == "swift" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
        } catch {
            fail("Failed to list macos/Sources/*.swift: \(error)")
        }

        if fileURLs.isEmpty {
            fail("No .swift files found in \(sourcesDir.path)")
        }

        let argRegex = try! NSRegularExpression(
            pattern: #"\b(?:systemName|systemImage|icon)\s*:(?!\s*String\b)([^,\)\n]+)"#
        )
        let helperBlockRegex = try! NSRegularExpression(
            pattern: #"(?:var\s+(?:icon|iconName)\s*:\s*String|func\s+dimensionIcon[^{]+|var\s+style\s*:\s*\(icon:\s*String[^)]*\)|func\s+decisionBadgeStyle[^{]+)\s*\{([\s\S]*?)\n    \}"#
        )
        let helperReturnRegex = try! NSRegularExpression(
            pattern: #"return\s+\(?\s*"([^"\\]+)""#
        )
        let iconBadgeRegex = try! NSRegularExpression(
            pattern: #"\biconBadge\s*\(\s*"([^"\\]+)""#
        )
        let quotedLiteralRegex = try! NSRegularExpression(
            pattern: #""([^"\\]+)""#
        )

        var totalCheckedOccurrences = 0
        var uniqueSymbols = Set<String>(sidebarSectionIcons)

        for fileURL in fileURLs {
            let fileName = fileURL.lastPathComponent
            let content: String
            do {
                content = try String(contentsOf: fileURL, encoding: .utf8)
            } catch {
                fail("Failed reading \(fileName): \(error)")
            }

            if content.contains("hand.raised.shield") {
                fail("\(fileName): contains forbidden non-existent macOS SF Symbol 'hand.raised.shield'")
            }
            if content.contains("bookmark.circle") {
                fail("\(fileName): contains deprecated baseline icon 'bookmark.circle'")
            }

            let lines = content.components(separatedBy: .newlines)
            for (idx, line) in lines.enumerated() {
                let lineNumber = idx + 1
                let nsLine = line as NSString
                let lineRange = NSRange(location: 0, length: nsLine.length)
                for match in argRegex.matches(in: line, range: lineRange) {
                    let expr = nsLine.substring(with: match.range(at: 1))
                    let nsExpr = expr as NSString
                    let exprRange = NSRange(location: 0, length: nsExpr.length)
                    for lit in quotedLiteralRegex.matches(in: expr, range: exprRange) {
                        let sym = nsExpr.substring(with: lit.range(at: 1))
                        totalCheckedOccurrences += 1
                        uniqueSymbols.insert(sym)
                        if NSImage(systemSymbolName: sym, accessibilityDescription: nil) == nil {
                            fail("\(fileName):\(lineNumber): missing AppKit SF Symbol '\(sym)'")
                        }
                    }
                }
            }

            let nsContent = content as NSString
            let fullRange = NSRange(location: 0, length: nsContent.length)
            for blockMatch in helperBlockRegex.matches(in: content, range: fullRange) {
                let blockBody = nsContent.substring(with: blockMatch.range(at: 1))
                let nsBlock = blockBody as NSString
                let blockRange = NSRange(location: 0, length: nsBlock.length)
                for retMatch in helperReturnRegex.matches(in: blockBody, range: blockRange) {
                    let sym = nsBlock.substring(with: retMatch.range(at: 1))
                    totalCheckedOccurrences += 1
                    uniqueSymbols.insert(sym)
                    if NSImage(systemSymbolName: sym, accessibilityDescription: nil) == nil {
                        fail("\(fileName): missing AppKit SF Symbol '\(sym)' in icon helper")
                    }
                }
            }

            for badgeMatch in iconBadgeRegex.matches(in: content, range: fullRange) {
                let sym = nsContent.substring(with: badgeMatch.range(at: 1))
                totalCheckedOccurrences += 1
                uniqueSymbols.insert(sym)
                if NSImage(systemSymbolName: sym, accessibilityDescription: nil) == nil {
                    fail("\(fileName): missing AppKit SF Symbol '\(sym)' in iconBadge")
                }
            }
        }

        if totalCheckedOccurrences == 0 {
            fail("SF Symbol audit extracted 0 occurrences from macos/Sources/*.swift")
        }

        print("PASS: AppKit SF Symbol audit verified \(uniqueSymbols.count) unique symbols across \(totalCheckedOccurrences) call sites in \(fileURLs.count) Swift source files.")
    }

    private static func validateSampleDecoding() {
        let sampleReportJSON = """
        {
          "report_id": "rep-smoke-001",
          "generated_at": "2026-12-10T14:55:12.123456Z",
          "duration_ms": 842,
          "hostname": "MacBook-Pro.local",
          "os_version": "macOS 15.2",
          "arch": "arm64",
          "language": "zh-Hans",
          "summary": {
            "security_score": 86,
            "critical_count": 0,
            "high_count": 1,
            "medium_count": 2,
            "low_count": 1,
            "persistence_count": 1,
            "software_count": 1,
            "ai_asset_count": 1,
            "cred_issue_count": 1,
            "by_dimension": {
              "latent_risk": 90,
              "software_sprawl": 85,
              "ai_supply_chain": 80,
              "ai_shadow_assets": 88,
              "credential_safety": 92
            }
          },
          "findings": [
            {
              "id": "f-1",
              "scanner": "inventory",
              "category": "ai_supply_chain",
              "risk_level": "high",
              "title": "Unpinned npx MCP server",
              "description": "Uses npx -y without pinned version.",
              "path": "~/.cursor/mcp.json",
              "evidence": "npx -y @modelcontextprotocol/server-filesystem",
              "remediation": "Pin explicit package version."
            }
          ],
          "persistence_items": [
            {
              "id": "p-1",
              "category": "user_launch_agent",
              "name": "com.example.helper",
              "path": "~/Library/LaunchAgents/com.example.helper.plist",
              "signed": false,
              "run_at_load": true,
              "risk_level": "medium",
              "reason": "Unsigned LaunchAgent"
            },
            {
              "id": "p-2",
              "category": "listening_port",
              "name": "cloudflared",
              "path": "/opt/homebrew/bin/cloudflared",
              "hash": "a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccddeeff",
              "signed": false,
              "run_at_load": false,
              "risk_level": "info",
              "trust_status": "trusted"
            },
            {
              "id": "p-3",
              "category": "listening_port",
              "name": "custom-agent",
              "path": "/usr/local/bin/custom-agent",
              "signed": false,
              "run_at_load": false,
              "risk_level": "high",
              "trust_status": "changed"
            }
          ],
          "software_assets": [
            {
              "id": "s-1",
              "ecosystem": "npm_global",
              "name": "example-cli",
              "version": "1.2.0",
              "path": "/opt/homebrew/lib/node_modules/example-cli",
              "last_modified": "2026-12-01T10:00:00Z",
              "has_install_hook": true,
              "stale": false,
              "risk_level": "medium"
            }
          ],
          "ai_assets": [
            {
              "id": "a-1",
              "client": "cursor",
              "asset_type": "mcp_server",
              "name": "filesystem",
              "config_path": "~/.cursor/mcp.json",
              "command": "npx",
              "args": ["-y", "@modelcontextprotocol/server-filesystem"],
              "transport": "stdio",
              "unpinned": true,
              "env_keys": ["WORKSPACE_ROOT"],
              "risk_level": "high"
            }
          ],
          "credential_checks": [
            {
              "id": "c-1",
              "category": "1password",
              "title": "1Password CLI Check",
              "status": "pass",
              "risk_level": "info",
              "detail": "1Password Desktop & CLI detected."
            }
          ],
          "warnings": null,
          "baseline_diff": {
            "baseline_id": "",
            "baseline_time": "0001-01-01T00:00:00Z",
            "has_baseline": false,
            "added_count": 0,
            "modified_count": 0,
            "removed_count": 0
          }
        }
        """

        let decoder = JSONDecoder.riskControlDecoder
        do {
            let report = try decoder.decode(ScanReport.self, from: Data(sampleReportJSON.utf8))
            if report.reportId != "rep-smoke-001" || report.language != "zh-Hans" {
                fail("Unexpected decoded ScanReport header fields")
            }
            if report.findings.count != 1 || report.warnings.count != 0 || report.baselineDiff.entries.count != 0 {
                fail("Unexpected decoded ScanReport array defaults")
            }
            if report.persistenceItems.count != 3
                || report.persistenceItems[0].trustStatus != nil
                || report.persistenceItems[1].trustStatus != "trusted"
                || report.persistenceItems[2].trustStatus != "changed" {
                fail("Unexpected decoded PersistenceItem.trustStatus values")
            }
        } catch {
            fail("Failed to decode sample ScanReport JSON: \(error)")
        }

        let samplePolicyJSON = """
        {
          "intercept_mode": "A",
          "record_all_ai": true,
          "prompt_high_risk": true,
          "protected_paths": ["~/.ssh", "~/.aws"],
          "language": "zh-Hans",
          "updated_at": "2026-12-10T14:55:00Z"
        }
        """

        do {
            let policy = try decoder.decode(PolicyConfig.self, from: Data(samplePolicyJSON.utf8))
            if policy.interceptMode != "A" || policy.language != "zh-Hans" || policy.protectedPaths.count != 2 || !policy.trustedBinaries.isEmpty {
                fail("Unexpected decoded PolicyConfig fields")
            }
        } catch {
            fail("Failed to decode sample PolicyConfig JSON: \(error)")
        }

        let sampleTrustedPolicyJSON = """
        {
          "intercept_mode": "A",
          "record_all_ai": true,
          "prompt_high_risk": true,
          "protected_paths": ["~/.ssh"],
          "trusted_binaries": [
            {
              "path": "/opt/homebrew/bin/cloudflared",
              "hash": "a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccddeeff",
              "name": "cloudflared",
              "trusted_at": "2026-12-14T08:50:00Z"
            }
          ],
          "language": "zh-Hans"
        }
        """

        do {
            let policy = try decoder.decode(PolicyConfig.self, from: Data(sampleTrustedPolicyJSON.utf8))
            if policy.trustedBinaries.count != 1
                || policy.trustedBinaries[0].path != "/opt/homebrew/bin/cloudflared"
                || policy.trustedBinaries[0].name != "cloudflared"
                || policy.trustedBinaries[0].hash.count != 64 {
                fail("Unexpected decoded PolicyConfig.trustedBinaries fields")
            }
        } catch {
            fail("Failed to decode PolicyConfig with trusted_binaries JSON: \(error)")
        }

        let sampleTrustRemoveJSON = """
        {
          "removed": true,
          "path": "/opt/homebrew/bin/cloudflared"
        }
        """

        do {
            let removeRes = try decoder.decode(TrustRemoveResult.self, from: Data(sampleTrustRemoveJSON.utf8))
            if !removeRes.removed || removeRes.path != "/opt/homebrew/bin/cloudflared" {
                fail("Unexpected decoded TrustRemoveResult fields")
            }
        } catch {
            fail("Failed to decode sample TrustRemoveResult JSON: \(error)")
        }

        // Phase 2 sample JSON decoding
        let sampleCleanupPlanJSON = """
        {
          "action": "remove_asset",
          "items": [
            {
              "domain": "ai_asset",
              "id": "ai:claude:mcp_server:unpinned_srv",
              "name": "unpinned_srv",
              "path": "~/.claude.json",
              "operation": "edit_config",
              "size_bytes": 512,
              "description": "Remove mcpServers.unpinned_srv from ~/.claude.json"
            }
          ],
          "reclaim_bytes": 512,
          "can_restore": true,
          "notes": ["Original file will be backed up before modification."]
        }
        """

        do {
            let plan = try decoder.decode(CleanupPlan.self, from: Data(sampleCleanupPlanJSON.utf8))
            if plan.action != "remove_asset" || plan.items.count != 1 || !plan.canRestore || plan.reclaimBytes != 512 {
                fail("Unexpected decoded CleanupPlan fields")
            }
        } catch {
            fail("Failed to decode sample CleanupPlan JSON: \(error)")
        }

        let sampleCleanupResultJSON = """
        {
          "success": true,
          "action": "remove_asset",
          "backup_id": "bak-20261210-150500",
          "backup_path": "~/.riskcontrol/quarantine/bak-20261210-150500",
          "reclaimed_bytes": 512,
          "cleaned_count": 1,
          "message": "Safely cleaned 1 item",
          "completed_at": "2026-12-10T15:05:00.123456Z"
        }
        """

        do {
            let result = try decoder.decode(CleanupResult.self, from: Data(sampleCleanupResultJSON.utf8))
            if !result.success || result.backupId != "bak-20261210-150500" || result.cleanedCount != 1 {
                fail("Unexpected decoded CleanupResult fields")
            }
        } catch {
            fail("Failed to decode sample CleanupResult JSON: \(error)")
        }

        let sampleBackupMetaJSON = """
        [
          {
            "id": "bak-20261210-150500",
            "created_at": "2026-12-10T15:05:00Z",
            "action": "remove_asset",
            "summary": "Removed unpinned_srv",
            "item_count": 1,
            "size_bytes": 512,
            "restored": false
          }
        ]
        """

        do {
            let backups = try decoder.decode([BackupMeta].self, from: Data(sampleBackupMetaJSON.utf8))
            if backups.count != 1 || backups[0].id != "bak-20261210-150500" || backups[0].restored {
                fail("Unexpected decoded BackupMeta fields")
            }
        } catch {
            fail("Failed to decode sample BackupMeta JSON: \(error)")
        }

        let sampleShimStatusJSON = """
        {
          "enabled": true,
          "shim_dir": "~/.riskcontrol/shims",
          "shell_rc_path": "~/.zshenv",
          "managed_tools": ["npm", "npx", "uv", "pipx", "brew"],
          "active_tools": ["npm", "npx", "uv", "pipx", "brew"],
          "binary_path": "/Applications/RiskControl.app/Contents/MacOS/riskctl",
          "intercept_mode": "A"
        }
        """

        do {
            let shim = try decoder.decode(ShimStatus.self, from: Data(sampleShimStatusJSON.utf8))
            if !shim.enabled || shim.managedTools.count != 5 || shim.interceptMode != "A" {
                fail("Unexpected decoded ShimStatus fields")
            }
        } catch {
            fail("Failed to decode sample ShimStatus JSON: \(error)")
        }

        let sampleInstallEventJSON = """
        [
          {
            "id": "evt-001",
            "timestamp": "2026-12-10T15:06:00.500Z",
            "tool": "npx",
            "args": ["-y", "reqeusts"],
            "command_line": "npx -y reqeusts",
            "working_dir": "/Users/bee/project",
            "packages": ["reqeusts"],
            "is_global": false,
            "caller_type": "ai",
            "ai_agent": "claude",
            "process_chain": "claude -> zsh -> npx",
            "risk_level": "critical",
            "reasons": ["Suspected typosquatting package name"],
            "decision": "blocked_policy",
            "exit_code": 77,
            "rolled_back": false
          }
        ]
        """

        do {
            let events = try decoder.decode([InstallEvent].self, from: Data(sampleInstallEventJSON.utf8))
            if events.count != 1 || events[0].decision != "blocked_policy" || events[0].exitCode != 77 || events[0].riskLevel != .critical {
                fail("Unexpected decoded InstallEvent fields")
            }
        } catch {
            fail("Failed to decode sample InstallEvent JSON: \(error)")
        }

        let sampleInterceptEvalJSON = """
        {
          "tool": "npx",
          "command_line": "npx -y reqeusts",
          "is_install_op": true,
          "packages": ["reqeusts"],
          "is_global": false,
          "caller_type": "ai",
          "ai_agent": "simulator",
          "risk_level": "critical",
          "reasons": ["Unpinned npx execution", "Suspected typosquatting"],
          "would_prompt": true,
          "would_record": true,
          "mode": "A",
          "summary": "High-risk AI package install would prompt for confirmation."
        }
        """

        do {
            let eval = try decoder.decode(InterceptEval.self, from: Data(sampleInterceptEvalJSON.utf8))
            if !eval.isInstallOp || !eval.wouldPrompt || !eval.wouldRecord || eval.riskLevel != .critical {
                fail("Unexpected decoded InterceptEval fields")
            }
        } catch {
            fail("Failed to decode sample InterceptEval JSON: \(error)")
        }

        // Phase 3 sample JSON decoding (all 7 Phase 3 models)
        let sampleSandboxProfileSpecJSON = """
        {
          "preset": "strict",
          "work_dir": "/Users/bee/project",
          "network_mode": "loopback",
          "extra_read_paths": ["/opt/homebrew"],
          "extra_write_paths": ["/tmp/build"],
          "extra_denied_paths": ["~/.gnupg"]
        }
        """

        do {
            let spec = try decoder.decode(SandboxProfileSpec.self, from: Data(sampleSandboxProfileSpecJSON.utf8))
            if spec.preset != "strict" || spec.networkMode != "loopback" || spec.extraDeniedPaths != ["~/.gnupg"] {
                fail("Unexpected decoded SandboxProfileSpec fields")
            }
        } catch {
            fail("Failed to decode sample SandboxProfileSpec JSON: \(error)")
        }

        let sampleSandboxProfileResultJSON = """
        {
          "preset": "standard",
          "network_mode": "outbound",
          "work_dir": "/Users/bee/project",
          "denied_paths": ["~/.ssh", "~/Library/Group Containers/2BUA8C4S2C.com.1password"],
          "writable_dirs": ["/Users/bee/project", "/tmp"],
          "sbpl": "(version 1)\\n(deny default)",
          "summary": "Seatbelt standard isolation profile"
        }
        """

        do {
            let profile = try decoder.decode(SandboxProfileResult.self, from: Data(sampleSandboxProfileResultJSON.utf8))
            if profile.preset != "standard" || profile.deniedPaths.count != 2 || !profile.sbpl.contains("(version 1)") {
                fail("Unexpected decoded SandboxProfileResult fields")
            }
        } catch {
            fail("Failed to decode sample SandboxProfileResult JSON: \(error)")
        }

        let sampleSandboxAccessEvalJSON = """
        {
          "operation": "file-read",
          "target": "/Users/bee/.ssh/id_ed25519",
          "allowed": false,
          "matched_rule": "(deny file-read* (subpath \\"/Users/bee/.ssh\\"))",
          "reason": "Blocked access to sensitive SSH directory",
          "preset": "standard"
        }
        """

        do {
            let access = try decoder.decode(SandboxAccessEval.self, from: Data(sampleSandboxAccessEvalJSON.utf8))
            if access.allowed || access.operation != "file-read" || access.preset != "standard" {
                fail("Unexpected decoded SandboxAccessEval fields")
            }
        } catch {
            fail("Failed to decode sample SandboxAccessEval JSON: \(error)")
        }

        let sampleMCPWrapStatusJSON = """
        [
          {
            "asset_id": "ai:claude:mcp_server:demo_stdio",
            "client": "claude",
            "name": "demo_stdio",
            "config_path": "~/.claude.json",
            "transport": "stdio",
            "current_command": "/Applications/RiskControl.app/Contents/MacOS/riskctl",
            "current_args": ["sandbox", "exec", "--preset", "standard", "--workdir", "/Users/demo/app", "--", "npx", "-y", "@demo/mcp"],
            "is_wrapped": true,
            "preset": "standard",
            "work_dir": "/Users/demo/app",
            "original_command": "npx",
            "original_args": ["-y", "@demo/mcp"],
            "eligible": true,
            "reason": ""
          }
        ]
        """

        do {
            let wraps = try decoder.decode([MCPWrapStatus].self, from: Data(sampleMCPWrapStatusJSON.utf8))
            if wraps.count != 1 || !wraps[0].isWrapped || wraps[0].originalCommand != "npx" || wraps[0].workDir != "/Users/demo/app" || !wraps[0].eligible {
                fail("Unexpected decoded MCPWrapStatus fields")
            }
        } catch {
            fail("Failed to decode sample MCPWrapStatus JSON: \(error)")
        }

        let sampleMCPWrapResultJSON = """
        {
          "success": true,
          "asset_id": "ai:claude:mcp_server:demo_stdio",
          "name": "demo_stdio",
          "config_path": "~/.claude.json",
          "is_wrapped": true,
          "preset": "standard",
          "backup_id": "bkp-20261210-160000",
          "message": "Wrapped MCP server in Seatbelt sandbox",
          "updated_at": "2026-12-10T16:00:00.123456Z"
        }
        """

        do {
            let wrapRes = try decoder.decode(MCPWrapResult.self, from: Data(sampleMCPWrapResultJSON.utf8))
            if !wrapRes.success || !wrapRes.isWrapped || wrapRes.backupId != "bkp-20261210-160000" {
                fail("Unexpected decoded MCPWrapResult fields")
            }
        } catch {
            fail("Failed to decode sample MCPWrapResult JSON: \(error)")
        }

        let sampleSentinelStatusJSON = """
        {
          "enabled": true,
          "running": true,
          "pid": 42190,
          "launch_agent_path": "~/Library/LaunchAgents/com.riskcontrol.sentinel.plist",
          "interval_seconds": 5,
          "canary_enabled": true,
          "canary_path": "~/.riskcontrol/canary/.credentials_canary.json",
          "watched_count": 14,
          "alert_count": 2,
          "last_check_at": "2026-12-10T16:05:00Z"
        }
        """

        do {
            let sentinel = try decoder.decode(SentinelStatus.self, from: Data(sampleSentinelStatusJSON.utf8))
            if !sentinel.enabled || !sentinel.running || sentinel.pid != 42190 || !sentinel.canaryEnabled || sentinel.watchedCount != 14 || sentinel.lastCheckAt == nil {
                fail("Unexpected decoded SentinelStatus fields")
            }
        } catch {
            fail("Failed to decode sample SentinelStatus JSON: \(error)")
        }

        let sampleSentinelStatusZeroTimeJSON = """
        {
          "enabled": false,
          "running": false,
          "launch_agent_path": "~/Library/LaunchAgents/com.riskcontrol.sentinel.plist",
          "interval_seconds": 5,
          "canary_enabled": false,
          "watched_count": 0,
          "alert_count": 0,
          "last_check_at": "0001-01-01T00:00:00Z"
        }
        """

        do {
            let sentinelZero = try decoder.decode(SentinelStatus.self, from: Data(sampleSentinelStatusZeroTimeJSON.utf8))
            if sentinelZero.lastCheckAt != nil {
                fail("Expected Go zero time 0001-01-01T00:00:00Z to decode as nil lastCheckAt")
            }
        } catch {
            fail("Failed to decode zero-time SentinelStatus JSON: \(error)")
        }

        let sampleSentinelAlertJSON = """
        [
          {
            "id": "alt-001",
            "timestamp": "2026-12-10T16:05:12.500Z",
            "change_type": "canary_triggered",
            "category": "canary",
            "risk_level": "critical",
            "title": "Canary tripwire modified",
            "detail": "Canary file content changed unexpectedly",
            "path": "~/.riskcontrol/canary/.credentials_canary.json",
            "old_hash": "aaaa1111bbbb2222",
            "new_hash": "cccc3333dddd4444",
            "remediation": "Inspect recent AI tool activity and rotate credentials"
          }
        ]
        """

        do {
            let alerts = try decoder.decode([SentinelAlert].self, from: Data(sampleSentinelAlertJSON.utf8))
            if alerts.count != 1 || alerts[0].changeType != "canary_triggered" || alerts[0].riskLevel != .critical || alerts[0].oldHash != "aaaa1111bbbb2222" {
                fail("Unexpected decoded SentinelAlert fields")
            }
        } catch {
            fail("Failed to decode sample SentinelAlert JSON: \(error)")
        }

        print("PASS: Sample ScanReport, PolicyConfig, Phase 2, and all 7 Phase 3 models decoded cleanly.")
    }

    private static func validateLiveReportIfProvided() {
        guard let livePath = CommandLine.arguments.dropFirst().first else { return }
        let decoder = JSONDecoder.riskControlDecoder
        do {
            let data = try Data(contentsOf: URL(fileURLWithPath: livePath))
            let liveReport = try decoder.decode(ScanReport.self, from: data)
            if liveReport.reportId.isEmpty {
                fail("Live ScanReport at \(livePath) has empty report_id")
            }
            print("PASS: Live ScanReport decoded from \(livePath) (id=\(liveReport.reportId), lang=\(liveReport.language ?? "nil"), score=\(liveReport.summary.securityScore), findings=\(liveReport.findings.count), persistence=\(liveReport.persistenceItems.count), software=\(liveReport.softwareAssets.count), ai=\(liveReport.aiAssets.count), creds=\(liveReport.credentialChecks.count))")
        } catch {
            fail("Failed to decode live ScanReport at \(livePath): \(error)")
        }
    }
}
