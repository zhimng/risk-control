import AppKit
import Combine
import Foundation
import SwiftUI
import UniformTypeIdentifiers

// MARK: - Spatial Flow Navigation Types

enum FlowNodeID: String, CaseIterable, Identifiable, Hashable {
    case entry
    case gateway
    case assets
    case vault
    case baseline
    case sentinel

    var id: String { rawValue }
}

enum FocusedNode: String, Identifiable, Hashable {
    case entry
    case gateway
    case assetsSandbox
    case vault
    case snapshot
    case sentinel

    var id: String { rawValue }
}

enum GatewayFocusTab: String, CaseIterable, Identifiable, Hashable {
    case gateway
    case ledger

    var id: String { rawValue }
}

enum AssetsFocusTab: String, CaseIterable, Identifiable, Hashable {
    case mcp
    case software
    case persistence

    var id: String { rawValue }
}

enum VaultFocusTab: String, CaseIterable, Identifiable, Hashable {
    case credentials
    case protectedPaths
    case ssh

    var id: String { rawValue }
}

enum BypassFocusTab: String, CaseIterable, Identifiable, Hashable {
    case sentinel
    case seatbelt

    var id: String { rawValue }
}

enum CanaryState: Hashable {
    case intact
    case triggered
    case disabled
}

enum GlobalSearchGroup: String, CaseIterable, Identifiable, Hashable {
    case mcp
    case vault
    case ledger
    case persistence

    var id: String { rawValue }
}

struct GlobalSearchHit: Identifiable, Hashable {
    let id: String
    let group: GlobalSearchGroup
    let title: String
    let subtitle: String
    let badgeText: String?
    let isWarning: Bool
    let targetNode: FocusedNode
    let gatewayTab: GatewayFocusTab?
    let assetsTab: AssetsFocusTab?
    let vaultTab: VaultFocusTab?
    let bypassTab: BypassFocusTab?
}

// MARK: - AppViewModel

@MainActor
final class AppViewModel: ObservableObject {
    @Published var report: ScanReport? {
        didSet {
            if hasInitialized {
                AppDelegate.shared?.syncStatusBar(
                    visible: showMenuBarIcon,
                    score: report?.summary.securityScore
                )
            }
        }
    }
    @Published var baselines: [BaselineMeta] = []
    @Published var policy: PolicyConfig = .default
    @Published var inspectorSelection: InspectorSelection?
    @Published var isInspectorPresented: Bool = false

    @Published var isLoading: Bool = false
    @Published var isScanning: Bool = false
    @Published var justFinishedScan: Bool = false
    @Published var isSavingPolicy: Bool = false
    @Published var isMainWindowFullScreen: Bool = false
    @Published var errorMessage: String?
    @Published var toastMessage: String?

    @Published var appLanguage: AppLanguage {
        didSet {
            UserDefaults.standard.set(appLanguage.rawValue, forKey: Self.languageDefaultsKey)
        }
    }

    @Published var appearance: AppAppearance {
        didSet {
            UserDefaults.standard.set(appearance.rawValue, forKey: Self.appearanceDefaultsKey)
            if hasInitialized {
                AppDelegate.applyAppearance(appearance)
            }
        }
    }

    @Published var showMenuBarIcon: Bool {
        didSet {
            UserDefaults.standard.set(showMenuBarIcon, forKey: Self.showMenuBarDefaultsKey)
            if !isSyncingResidency && !showMenuBarIcon && hideDockIcon {
                isSyncingResidency = true
                hideDockIcon = false
                isSyncingResidency = false
            }
            if hasInitialized {
                AppDelegate.shared?.syncStatusBar(
                    visible: showMenuBarIcon,
                    score: report?.summary.securityScore
                )
            }
        }
    }

    @Published var launchAtLogin: Bool = false

    @Published var hideDockIcon: Bool {
        didSet {
            UserDefaults.standard.set(hideDockIcon, forKey: Self.hideDockDefaultsKey)
            if !isSyncingResidency && hideDockIcon && !showMenuBarIcon {
                isSyncingResidency = true
                showMenuBarIcon = true
                isSyncingResidency = false
            }
            if hasInitialized {
                AppDelegate.applyDockVisibility(hidden: hideDockIcon)
            }
        }
    }

    // Spatial Flow Navigation & Overlays
    @Published var focusedNode: FocusedNode? = nil
    @Published var gatewayTab: GatewayFocusTab = .gateway
    @Published var assetsTab: AssetsFocusTab = .mcp
    @Published var vaultTab: VaultFocusTab = .credentials
    @Published var bypassTab: BypassFocusTab = .sentinel

    @Published var isSearchPresented: Bool = false
    @Published var globalSearchText: String = ""
    @Published var isPreferencesPresented: Bool = false
    @Published var overlaySearchText: String = ""
    @Published var scanWaveCount: Int = 0

    // Legacy Filter State (preserved for focused overlay filters)
    @Published var overviewSearchText: String = ""
    @Published var overviewSeverityFilter: RiskLevel? = nil

    @Published var persistenceSearchText: String = ""
    @Published var persistenceCategoryFilter: String = "all"
    @Published var persistenceSeverityFilter: RiskLevel? = nil

    @Published var softwareSearchText: String = ""
    @Published var softwareEcosystemFilter: String = "all"
    @Published var softwareInstallHookOnly: Bool = false
    @Published var softwareStaleOnly: Bool = false

    @Published var aiSearchText: String = ""
    @Published var aiClientFilter: String = "all"
    @Published var aiTypeFilter: String = "all"

    @Published var credentialSearchText: String = ""
    @Published var credentialCategoryFilter: String = "all"
    @Published var credentialStatusFilter: String = "all"

    // Phase 2: Gateway, Simulator, Ledger, Cleanup & Backups
    @Published var shimStatus: ShimStatus?
    @Published var isLoadingShim: Bool = false
    @Published var isTogglingShim: Bool = false
    @Published var ledgerEvents: [InstallEvent] = []
    @Published var isLoadingLedger: Bool = false
    @Published var ledgerDecisionFilter: String = "all"
    @Published var ledgerSearchText: String = ""
    @Published var simulatorCommand: String = "npx -y reqeusts"
    @Published var simulatorCallerAI: Bool = true
    @Published var simulatorEval: InterceptEval?
    @Published var isSimulating: Bool = false

    @Published var activeCleanupRequest: CleanupRequest?
    @Published var activeCleanupTitle: String = ""
    @Published var cleanupPlan: CleanupPlan?
    @Published var cleanupResult: CleanupResult?
    @Published var isPreviewingCleanup: Bool = false
    @Published var isApplyingCleanup: Bool = false
    @Published var isCleanupSheetPresented: Bool = false

    @Published var backups: [BackupMeta] = []
    @Published var isLoadingBackups: Bool = false
    @Published var isRestoringBackupId: String? = nil
    @Published var isBackupsSheetPresented: Bool = false

    // Phase 3: Seatbelt Sandbox, MCP Wrapping & Background Sentinel
    @Published var sentinelStatus: SentinelStatus?
    @Published var sentinelAlerts: [SentinelAlert] = []
    @Published var isLoadingSentinel: Bool = false
    @Published var isTogglingSentinel: Bool = false
    @Published var isTogglingCanary: Bool = false
    @Published var isCheckingSentinel: Bool = false

    @Published var sandboxPreset: String = "standard"
    @Published var sandboxNetworkMode: String = "outbound"
    @Published var sandboxWorkDir: String = ""
    @Published var sandboxProfile: SandboxProfileResult?
    @Published var isLoadingSandboxProfile: Bool = false
    @Published var sandboxCheckOp: String = "file-read"
    @Published var sandboxCheckTarget: String = "~/.ssh/id_ed25519"
    @Published var sandboxCheckResult: SandboxAccessEval?
    @Published var isCheckingSandbox: Bool = false

    @Published var mcpWrapStatuses: [MCPWrapStatus] = []
    @Published var isLoadingMCPWrap: Bool = false
    @Published var wrappingAssetId: String? = nil
    @Published var isWrappingAllMCPs: Bool = false

    // Hash-Pinned Binary Trust
    @Published var trustingBinaryPath: String? = nil

    private static let languageDefaultsKey = "RiskControl.AppLanguage"
    private static let appearanceDefaultsKey = "RiskControl.AppAppearance"
    private static let showMenuBarDefaultsKey = "RiskControl.ShowMenuBarIcon"
    private static let hideDockDefaultsKey = "RiskControl.HideDockIcon"
    private let client = EngineClient()
    private var hasLoadedOnce = false
    private var hasInitialized = false
    private var isSyncingResidency = false

    init() {
        let savedLangRaw = UserDefaults.standard.string(forKey: Self.languageDefaultsKey) ?? AppLanguage.system.rawValue
        self.appLanguage = AppLanguage(rawValue: savedLangRaw) ?? .system

        let savedAppearanceRaw = UserDefaults.standard.string(forKey: Self.appearanceDefaultsKey) ?? AppAppearance.system.rawValue
        self.appearance = AppAppearance(rawValue: savedAppearanceRaw) ?? .system

        let savedHideDock = UserDefaults.standard.bool(forKey: Self.hideDockDefaultsKey)
        let savedShowMenuBar: Bool
        if UserDefaults.standard.object(forKey: Self.showMenuBarDefaultsKey) != nil {
            savedShowMenuBar = UserDefaults.standard.bool(forKey: Self.showMenuBarDefaultsKey)
        } else {
            savedShowMenuBar = true
        }

        self.showMenuBarIcon = savedHideDock ? true : savedShowMenuBar
        self.hideDockIcon = savedHideDock
        self.launchAtLogin = AppDelegate.isLaunchAtLoginEnabled()
        self.hasInitialized = true
    }

    var effectiveLanguageCode: String {
        appLanguage.resolvedCode
    }

    var hasActiveOverlay: Bool {
        focusedNode != nil
            || isSearchPresented
            || isPreferencesPresented
            || isBackupsSheetPresented
            || isCleanupSheetPresented
    }

    func t(_ key: L10nKey) -> String {
        L10n.string(key, lang: appLanguage)
    }

    // MARK: - Spatial Navigation & Appearance Actions

    func openNode(_ node: FocusedNode) {
        withAnimation(.spring(response: 0.36, dampingFraction: 0.84)) {
            isSearchPresented = false
            isPreferencesPresented = false
            isBackupsSheetPresented = false
            isCleanupSheetPresented = false
            overlaySearchText = ""
            focusedNode = node
        }
    }

    func openFlowNode(_ flowNode: FlowNodeID) {
        switch flowNode {
        case .entry:
            openNode(.entry)
        case .gateway:
            gatewayTab = .gateway
            openNode(.gateway)
        case .assets:
            assetsTab = .mcp
            openNode(.assetsSandbox)
        case .vault:
            vaultTab = .credentials
            openNode(.vault)
        case .baseline:
            openNode(.snapshot)
        case .sentinel:
            bypassTab = .sentinel
            openNode(.sentinel)
        }
    }

    func openSentinelAlertsFromNotification(alertID: String? = nil) {
        bypassTab = .sentinel
        openNode(.sentinel)
        Task {
            await refreshSentinelStatus()
            await refreshSentinelAlerts()
            if let alertID, !alertID.isEmpty,
               let matched = sentinelAlerts.first(where: { $0.id == alertID }) {
                inspectorSelection = .sentinelAlert(matched)
            }
        }
    }

    func openSearchModal() {
        withAnimation(.spring(response: 0.32, dampingFraction: 0.86)) {
            focusedNode = nil
            isPreferencesPresented = false
            isBackupsSheetPresented = false
            isCleanupSheetPresented = false
            isSearchPresented = true
        }
    }

    func openPreferencesModal() {
        withAnimation(.spring(response: 0.32, dampingFraction: 0.86)) {
            focusedNode = nil
            isSearchPresented = false
            isBackupsSheetPresented = false
            isCleanupSheetPresented = false
            isPreferencesPresented = true
        }
    }

    func dismissOverlays() {
        withAnimation(.spring(response: 0.32, dampingFraction: 0.86)) {
            focusedNode = nil
            isSearchPresented = false
            isPreferencesPresented = false
            isBackupsSheetPresented = false
            isCleanupSheetPresented = false
        }
    }

    func toggleDayNightQuick(systemIsDark: Bool) {
        let currentlyDark: Bool
        switch appearance {
        case .dark:
            currentlyDark = true
        case .light:
            currentlyDark = false
        case .system:
            currentlyDark = systemIsDark
        }
        withAnimation(.easeInOut(duration: 0.3)) {
            appearance = currentlyDark ? .light : .dark
        }
    }

    func toggleDockIconVisibility() {
        hideDockIcon.toggle()
        showToast(hideDockIcon ? t(.dockHiddenToast) : t(.dockShownToast))
    }

    func setLaunchAtLogin(_ enabled: Bool) {
        do {
            try AppDelegate.setLaunchAtLogin(enabled: enabled)
            launchAtLogin = AppDelegate.isLaunchAtLoginEnabled()
            showToast(launchAtLogin ? t(.launchAtLoginEnabledToast) : t(.launchAtLoginDisabledToast))
        } catch {
            launchAtLogin = AppDelegate.isLaunchAtLoginEnabled()
            errorMessage = error.localizedDescription
        }
    }

    // MARK: - Computed Flow Card Metrics

    var detectedAIClientChips: [String] {
        let assets = report?.aiAssets ?? []
        let software = report?.softwareAssets ?? []
        let runningBundleIDs = Set(
            NSWorkspace.shared.runningApplications.compactMap { $0.bundleIdentifier?.lowercased() }
        )

        struct ClientDetector {
            let key: String
            let bundlePrefixes: [String]
            let exactNames: Set<String>
        }

        let detectors: [ClientDetector] = [
            ClientDetector(
                key: "antigravity",
                bundlePrefixes: ["com.google.antigravity"],
                exactNames: ["antigravity"]
            ),
            ClientDetector(
                key: "codex",
                bundlePrefixes: ["com.openai.codex"],
                exactNames: ["codex", "@openai/codex"]
            ),
            ClientDetector(
                key: "claude",
                bundlePrefixes: ["com.anthropic.claudefordesktop"],
                exactNames: ["claude", "claude-code", "@anthropic-ai/claude-code"]
            ),
            ClientDetector(
                key: "cursor",
                bundlePrefixes: ["com.todesktop.230313mzl4w4u92"],
                exactNames: ["cursor"]
            ),
            ClientDetector(
                key: "windsurf",
                bundlePrefixes: ["com.exafunction.windsurf", "com.codeium.windsurf"],
                exactNames: ["windsurf"]
            )
        ]

        var chips: [String] = []
        for detector in detectors {
            let isRunning = runningBundleIDs.contains { bid in
                detector.bundlePrefixes.contains { bid.hasPrefix($0) }
            }
            let isInstalledSoftware = software.contains { item in
                let lowerName = item.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if detector.exactNames.contains(lowerName) {
                    return true
                }
                let lowerNotes = (item.notes ?? "").lowercased()
                return detector.bundlePrefixes.contains { lowerNotes.contains($0) }
            }
            // Only count substantive client configs (MCP/plugin/hook/sidecar); ignore orphan
            // skill symlinks dropped into ~/.claude/skills by cross-agent installers.
            let hasActiveConfig = assets.contains { asset in
                asset.client.lowercased() == detector.key && asset.assetType.lowercased() != "skill"
            }

            if isRunning || isInstalledSoftware || hasActiveConfig {
                chips.append(L10n.aiClient(detector.key, lang: appLanguage))
            }
        }

        var result = Array(chips.prefix(3))
        let terminalLabel = t(.flowNode01TerminalChip)
        if !result.contains(terminalLabel) {
            result.append(terminalLabel)
        }
        return result
    }

    var listeningPortsCount: Int {
        guard let items = report?.persistenceItems else { return 0 }
        return items.filter { $0.category == "listening_port" || $0.category == "network_process" }.count
    }

    var dailyCommandStreamCount: Int {
        ledgerEvents.count + listeningPortsCount
    }

    var shimIsEnabled: Bool {
        shimStatus?.enabled ?? false
    }

    var shimModeDisplay: String {
        let mode = (shimStatus?.interceptMode ?? policy.interceptMode).uppercased()
        return mode == "B" ? "B" : "A"
    }

    var blockedHighRiskCount: Int {
        ledgerEvents.filter {
            $0.decision == "denied_by_user"
                || $0.decision == "blocked_policy"
                || $0.decision == "blocked_timeout"
        }.count
    }

    var totalLedgerCount: Int {
        ledgerEvents.count
    }

    func isSoftwarePendingCleanup(_ asset: SoftwareAsset) -> Bool {
        if asset.isCleanable && (asset.stale || asset.ecosystem == "npx_cache" || asset.riskLevel <= .high) {
            return true
        }
        return asset.ecosystem == "npx_cache" || asset.stale
    }

    var cleanableSoftwareAssets: [SoftwareAsset] {
        (report?.softwareAssets ?? []).filter { isSoftwarePendingCleanup($0) }
    }

    var pendingCleanupCount: Int {
        (report?.softwareAssets ?? []).filter { isSoftwarePendingCleanup($0) }.count
    }

    var sandboxedMCPCount: Int {
        mcpWrapStatuses.filter { $0.isWrapped }.count
    }

    var eligibleUnwrappedMCPCount: Int {
        mcpWrapStatuses.filter { $0.eligible && !$0.isWrapped }.count
    }

    var totalEligibleMCPCount: Int {
        mcpWrapStatuses.filter { $0.eligible }.count
    }

    var credentialIssueCount: Int {
        (report?.credentialChecks ?? []).filter {
            let st = $0.status.lowercased()
            return st == "fail" || st == "warn"
        }.count
    }

    var vaultIsHealthy: Bool {
        credentialIssueCount == 0
    }

    var lastScanClockText: String? {
        guard let date = report?.generatedAt else { return nil }
        return Self.hmsTimeFormatter.string(from: date)
    }

    var latestBaselineTimestampText: String {
        if let date = report?.baselineDiff.baselineTime ?? baselines.first?.createdAt {
            let formatter = Calendar.current.isDate(date, equalTo: Date(), toGranularity: .year)
                ? Self.monthDayTimeFormatter
                : Self.fullDateTimeFormatter
            return formatter.string(from: date)
        }
        return t(.flowBypassBaselineNoSnapshot)
    }

    var hasBaselineSnapshot: Bool {
        (report?.baselineDiff.hasBaseline ?? false) || !baselines.isEmpty
    }

    var baselineAddedCount: Int {
        report?.baselineDiff.addedCount ?? 0
    }

    var baselineModifiedCount: Int {
        report?.baselineDiff.modifiedCount ?? 0
    }

    var baselineRemovedCount: Int {
        report?.baselineDiff.removedCount ?? 0
    }

    var sentinelIsEnabled: Bool {
        sentinelStatus?.enabled ?? false
    }

    var sentinelAlertCount: Int {
        sentinelAlerts.count
    }

    var canaryState: CanaryState {
        if sentinelAlerts.contains(where: { $0.changeType == "canary_triggered" || $0.category == "canary" }) {
            return .triggered
        }
        if sentinelStatus?.canaryEnabled == true {
            return .intact
        }
        return .disabled
    }

    var nodeHealthColors: (entry: Color, gateway: Color, assets: Color, vault: Color, baseline: Color, sentinel: Color) {
        let entryColor: Color = listeningPortsCount > 0 ? RCColor.flowParticle : RCColor.healthy
        let gatewayColor: Color = !shimIsEnabled ? RCColor.textTertiary : (blockedHighRiskCount > 0 ? RCColor.accent : RCColor.healthy)
        let assetsColor: Color = (pendingCleanupCount > 0 || eligibleUnwrappedMCPCount > 0) ? RCColor.highText : RCColor.healthy
        let vaultColor: Color = vaultIsHealthy ? RCColor.healthy : RCColor.criticalText
        let baselineColor: Color = !hasBaselineSnapshot ? RCColor.textTertiary : ((baselineModifiedCount > 0 || baselineAddedCount > 0) ? RCColor.flowParticle : RCColor.healthy)
        let sentinelColor: Color = canaryState == .triggered || sentinelAlertCount > 0 ? RCColor.criticalText : (sentinelIsEnabled ? RCColor.healthy : RCColor.textTertiary)
        return (entryColor, gatewayColor, assetsColor, vaultColor, baselineColor, sentinelColor)
    }

    var globalSearchResults: [GlobalSearchHit] {
        let query = globalSearchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        var hits: [GlobalSearchHit] = []

        func matches(_ fields: String?...) -> Bool {
            if query.isEmpty { return true }
            return fields.compactMap { $0?.lowercased() }.contains { $0.contains(query) }
        }

        // 1. MCP & AI Assets (Node 03)
        for status in mcpWrapStatuses {
            if matches(status.name, status.client, status.configPath, status.currentCommand) {
                hits.append(GlobalSearchHit(
                    id: "mcp-\(status.assetId)",
                    group: .mcp,
                    title: "\(status.name) · \(L10n.aiClient(status.client, lang: appLanguage))",
                    subtitle: status.configPath,
                    badgeText: status.isWrapped ? t(.mcpSandboxedBadge) : t(.mcpUnwrappedBadge),
                    isWarning: status.eligible && !status.isWrapped,
                    targetNode: .assetsSandbox,
                    gatewayTab: nil,
                    assetsTab: .mcp,
                    vaultTab: nil,
                    bypassTab: nil
                ))
            }
        }
        if hits.filter({ $0.group == .mcp }).isEmpty {
            for ai in (report?.aiAssets ?? []) where matches(ai.name, ai.client, ai.configPath, ai.command) {
                hits.append(GlobalSearchHit(
                    id: "ai-\(ai.id)",
                    group: .mcp,
                    title: "\(ai.name) · \(L10n.aiClient(ai.client, lang: appLanguage))",
                    subtitle: ai.configPath,
                    badgeText: L10n.aiAssetType(ai.assetType, lang: appLanguage),
                    isWarning: ai.riskLevel <= .high,
                    targetNode: .assetsSandbox,
                    gatewayTab: nil,
                    assetsTab: .mcp,
                    vaultTab: nil,
                    bypassTab: nil
                ))
            }
        }

        // 2. Credentials & Vault (Node 04)
        for cred in (report?.credentialChecks ?? []) where matches(cred.title, cred.detail, cred.path, cred.category) {
            let st = cred.status.lowercased()
            hits.append(GlobalSearchHit(
                id: "cred-\(cred.id)",
                group: .vault,
                title: cred.title,
                subtitle: cred.path ?? cred.detail,
                badgeText: L10n.credentialStatus(cred.status, lang: appLanguage),
                isWarning: st == "fail" || st == "warn",
                targetNode: .vault,
                gatewayTab: nil,
                assetsTab: nil,
                vaultTab: cred.category == "ssh_key" ? .ssh : .credentials,
                bypassTab: nil
            ))
        }

        // 3. Install Ledger (Node 02)
        for ev in ledgerEvents where matches(ev.commandLine, ev.tool, ev.aiAgent, ev.packages.joined(separator: " "), ev.workingDir) {
            let isBlocked = ev.decision == "denied_by_user" || ev.decision == "blocked_policy" || ev.decision == "blocked_timeout"
            hits.append(GlobalSearchHit(
                id: "ledger-\(ev.id)",
                group: .ledger,
                title: ev.commandLine,
                subtitle: ev.processChain ?? ev.tool,
                badgeText: L10n.ledgerDecision(ev.decision, lang: appLanguage),
                isWarning: isBlocked || ev.riskLevel <= .high,
                targetNode: .gateway,
                gatewayTab: .ledger,
                assetsTab: nil,
                vaultTab: nil,
                bypassTab: nil
            ))
        }

        // 4. Persistence & Snapshot Diff (Node 03 / Snapshot)
        for diff in (report?.baselineDiff.entries ?? []) where matches(diff.name, diff.path, diff.detail, diff.domain) {
            hits.append(GlobalSearchHit(
                id: "diff-\(diff.id)-\(diff.changeType)",
                group: .persistence,
                title: diff.path ?? diff.name,
                subtitle: diff.detail ?? diff.domain,
                badgeText: L10n.diffChangeType(diff.changeType, lang: appLanguage),
                isWarning: diff.changeType == "added" || diff.changeType == "modified",
                targetNode: .snapshot,
                gatewayTab: nil,
                assetsTab: nil,
                vaultTab: nil,
                bypassTab: nil
            ))
        }
        for item in (report?.persistenceItems ?? []) where matches(item.name, item.path, item.command, item.category) {
            hits.append(GlobalSearchHit(
                id: "pers-\(item.id)",
                group: .persistence,
                title: item.path.isEmpty ? item.name : item.path,
                subtitle: item.command ?? L10n.persistenceCategory(item.category, lang: appLanguage),
                badgeText: L10n.severity(item.riskLevel, lang: appLanguage),
                isWarning: item.riskLevel <= .high,
                targetNode: .assetsSandbox,
                gatewayTab: nil,
                assetsTab: .persistence,
                vaultTab: nil,
                bypassTab: nil
            ))
        }

        // Keep top hits concise per group
        var grouped: [GlobalSearchHit] = []
        for group in GlobalSearchGroup.allCases {
            grouped.append(contentsOf: hits.filter { $0.group == group }.prefix(query.isEmpty ? 2 : 5))
        }
        return grouped
    }

    // MARK: - Initial Load, Scan & Baseline

    func loadInitialDataIfNeeded() async {
        guard !hasLoadedOnce else { return }
        hasLoadedOnce = true
        await loadInitialData()
    }

    func loadInitialData() async {
        isLoading = true
        errorMessage = nil
        defer { isLoading = false }

        do {
            let loadedPolicy = try await client.fetchPolicy()
            self.policy = loadedPolicy
        } catch {
            self.errorMessage = error.localizedDescription
        }

        // Stage 1: Core policy + report + baselines so primary spatial flow canvas renders immediately
        await refreshReportAndBaselines()

        // Stage 2: Gateway & Sentinel status in lightweight paired fetches
        async let gatewayTask: Void = refreshGatewayData()
        async let sentinelTask: Void = refreshSentinelStatus()
        _ = await (gatewayTask, sentinelTask)

        // Stage 3: Secondary detail payloads
        async let alertsTask: Void = refreshSentinelAlerts()
        async let profileTask: Void = refreshSandboxProfile()
        _ = await (alertsTask, profileTask)

        await refreshMCPWrapStatuses()
    }

    func refreshReportAndBaselines() async {
        let langCode = effectiveLanguageCode
        do {
            async let fetchedReport = client.fetchReport(lang: langCode)
            async let fetchedBaselines = client.listBaselines()
            let (rep, bases) = try await (fetchedReport, fetchedBaselines)
            self.report = rep
            self.baselines = bases
            self.errorMessage = nil
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func scanNow() async {
        guard !isScanning else { return }
        let startTime = Date()
        isScanning = true
        justFinishedScan = false
        scanWaveCount += 1
        let currentWave = scanWaveCount
        errorMessage = nil
        defer { isScanning = false }

        do {
            let newReport = try await client.runScan(lang: effectiveLanguageCode)
            self.report = newReport
            self.baselines = (try? await client.listBaselines()) ?? self.baselines
            await refreshMCPWrapStatuses()
            await refreshSentinelStatus()
            await refreshSentinelAlerts()

            let elapsed = max(0.1, Date().timeIntervalSince(startTime))
            let score = newReport.summary.securityScore
            let findingsCount = newReport.findings.count
            let toastText: String
            if findingsCount > 0 {
                toastText = String(format: t(.scanCompletedToastFormat), score, elapsed, findingsCount)
            } else {
                toastText = String(format: t(.scanCompletedClearToastFormat), score, elapsed)
            }
            showToast(toastText, durationSeconds: 3.8)

            justFinishedScan = true
            Task { @MainActor in
                try? await Task.sleep(nanoseconds: 2_200_000_000)
                if self.scanWaveCount == currentWave && !self.isScanning {
                    self.justFinishedScan = false
                }
            }
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func saveBaseline() async {
        errorMessage = nil
        do {
            _ = try await client.saveBaseline(lang: effectiveLanguageCode)
            self.baselines = try await client.listBaselines()
            self.report = try await client.fetchReport(lang: effectiveLanguageCode)
            showToast(t(.baselineSavedToast))
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func changeLanguage(_ newLanguage: AppLanguage) async {
        guard newLanguage != appLanguage else { return }
        appLanguage = newLanguage
        let resolvedCode = newLanguage.resolvedCode
        policy.language = resolvedCode

        do {
            _ = try? await client.setPolicyLanguage(resolvedCode)
            self.report = try await client.fetchReport(lang: resolvedCode)
            await refreshPhase3Data()
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func savePolicy(_ updated: PolicyConfig) async {
        isSavingPolicy = true
        errorMessage = nil
        defer { isSavingPolicy = false }

        var payload = updated
        if payload.language == nil || payload.language?.isEmpty == true {
            payload.language = effectiveLanguageCode
        }

        do {
            let saved = try await client.updatePolicy(payload)
            self.policy = saved
            if let currentShim = self.shimStatus {
                self.shimStatus = ShimStatus(
                    enabled: currentShim.enabled,
                    shimDir: currentShim.shimDir,
                    shellRcPath: currentShim.shellRcPath,
                    managedTools: currentShim.managedTools,
                    activeTools: currentShim.activeTools,
                    binaryPath: currentShim.binaryPath,
                    interceptMode: saved.interceptMode
                )
            }
            showToast(t(.settingsPolicySavedToast))
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    // MARK: - Hash-Pinned Binary Trust

    var trustedBinaries: [TrustedBinary] {
        policy.trustedBinaries
    }

    func refreshPolicySilently() async {
        launchAtLogin = AppDelegate.isLaunchAtLoginEnabled()
        if let refreshed = try? await client.fetchPolicy() {
            self.policy = refreshed
        }
    }

    func trustBinary(path: String, name: String) async {
        let trimmedPath = path.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedPath.isEmpty, trustingBinaryPath == nil else { return }
        trustingBinaryPath = trimmedPath
        errorMessage = nil
        defer { trustingBinaryPath = nil }

        do {
            let added = try await client.addTrustedBinary(
                path: trimmedPath,
                name: name,
                lang: effectiveLanguageCode
            )
            self.policy = try await client.fetchPolicy()
            let newReport = try await client.runScan(lang: effectiveLanguageCode)
            self.report = newReport
            self.baselines = (try? await client.listBaselines()) ?? self.baselines
            let candidateName = (added.name?.isEmpty == false ? added.name! : name)
            let displayName = candidateName.isEmpty ? URL(fileURLWithPath: trimmedPath).lastPathComponent : candidateName
            showToast(String(format: t(.trustAddedToastFormat), displayName))
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func untrustBinary(path: String, name: String? = nil) async {
        let trimmedPath = path.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedPath.isEmpty, trustingBinaryPath == nil else { return }
        trustingBinaryPath = trimmedPath
        errorMessage = nil
        defer { trustingBinaryPath = nil }

        do {
            _ = try await client.removeTrustedBinary(path: trimmedPath)
            self.policy = try await client.fetchPolicy()
            let newReport = try await client.runScan(lang: effectiveLanguageCode)
            self.report = newReport
            self.baselines = (try? await client.listBaselines()) ?? self.baselines
            let displayName = (name?.isEmpty == false ? name! : URL(fileURLWithPath: trimmedPath).lastPathComponent)
            showToast(String(format: t(.trustRemovedToastFormat), displayName))
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    // MARK: - Phase 2: Gateway, Simulator & Audit Ledger

    func refreshGatewayData() async {
        await refreshShimStatus()
        await refreshLedger()
    }

    func refreshShimStatus() async {
        isLoadingShim = true
        defer { isLoadingShim = false }
        do {
            self.shimStatus = try await client.fetchShimStatus()
        } catch {
            if self.shimStatus != nil {
                self.errorMessage = error.localizedDescription
            }
        }
    }

    func toggleShim() async {
        guard !isTogglingShim else { return }
        isTogglingShim = true
        errorMessage = nil
        defer { isTogglingShim = false }

        do {
            let currentlyEnabled = shimStatus?.enabled ?? false
            let updated = currentlyEnabled ? try await client.disableShim() : try await client.enableShim()
            self.shimStatus = updated
            showToast(updated.enabled ? t(.shimEnabledToast) : t(.shimDisabledToast))
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func runSimulation() async {
        let tokens = EngineClient.splitCommandTokens(simulatorCommand)
        guard let tool = tokens.first, !tool.isEmpty, !isSimulating else { return }
        let args = Array(tokens.dropFirst())
        await evaluateIntercept(tool: tool, args: args, callerAI: simulatorCallerAI)
    }

    func evaluateIntercept(tool: String, args: [String], callerAI: Bool) async {
        guard !isSimulating else { return }
        isSimulating = true
        errorMessage = nil
        defer { isSimulating = false }

        do {
            self.simulatorEval = try await client.evaluateIntercept(
                tool: tool,
                args: args,
                callerAI: callerAI,
                lang: effectiveLanguageCode
            )
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func refreshLedger() async {
        isLoadingLedger = true
        defer { isLoadingLedger = false }
        do {
            self.ledgerEvents = try await client.listLedger(limit: 200)
        } catch {
            if !self.ledgerEvents.isEmpty {
                self.errorMessage = error.localizedDescription
            }
        }
    }

    func clearLedger() async {
        errorMessage = nil
        do {
            try await client.clearLedger()
            self.ledgerEvents = []
            if case .ledgerEvent = inspectorSelection {
                inspectorSelection = nil
            }
            showToast(t(.ledgerClearedToast))
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func exportLedgerJSON() {
        guard !ledgerEvents.isEmpty else {
            showToast(t(.focusGatewayExportEmptyHint))
            return
        }

        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        panel.canCreateDirectories = true
        panel.nameFieldStringValue = "riskcontrol-install-ledger.json"

        let events = ledgerEvents
        let writeExport: (URL) -> Void = { [weak self] url in
            guard let self else { return }
            do {
                let data = try JSONEncoder.riskControlEncoder.encode(events)
                try data.write(to: url, options: .atomic)
                self.showToast(self.t(.focusGatewayLedgerExportedToast))
            } catch {
                self.errorMessage = error.localizedDescription
            }
        }

        if let window = NSApp.keyWindow ?? NSApp.mainWindow {
            panel.beginSheetModal(for: window) { response in
                guard response == .OK, let url = panel.url else { return }
                Task { @MainActor in
                    writeExport(url)
                }
            }
        } else {
            NSApp.activate(ignoringOtherApps: true)
            guard panel.runModal() == .OK, let url = panel.url else { return }
            writeExport(url)
        }
    }

    // MARK: - Phase 2: Safe Cleanup & Quarantine Backups

    func openCleanupPreview(request: CleanupRequest, title: String) async {
        activeCleanupRequest = request
        activeCleanupTitle = title
        cleanupPlan = nil
        cleanupResult = nil
        isPreviewingCleanup = true
        focusedNode = nil
        isSearchPresented = false
        isPreferencesPresented = false
        isBackupsSheetPresented = false
        isCleanupSheetPresented = true
        errorMessage = nil
        defer { isPreviewingCleanup = false }

        do {
            self.cleanupPlan = try await client.previewCleanup(request: request, lang: effectiveLanguageCode)
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func executeCleanup() async {
        await applyActiveCleanup()
    }

    func applyActiveCleanup() async {
        guard let request = activeCleanupRequest, !isApplyingCleanup else { return }
        isApplyingCleanup = true
        errorMessage = nil
        defer { isApplyingCleanup = false }

        do {
            let result = try await client.applyCleanup(request: request, lang: effectiveLanguageCode)
            self.cleanupResult = result
            if case .software(let sw) = inspectorSelection, request.domain == "software", request.id == sw.id {
                inspectorSelection = nil
            } else if case .aiAsset(let ai) = inspectorSelection, request.domain == "ai_asset", request.id == ai.id {
                inspectorSelection = nil
            }
            await refreshReportAndBaselines()
            await refreshBackups()
            await refreshMCPWrapStatuses()
            showToast(t(.cleanupCompletedToast))
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func openBackupsSheet() async {
        withAnimation(.spring(response: 0.32, dampingFraction: 0.86)) {
            focusedNode = nil
            isSearchPresented = false
            isPreferencesPresented = false
            isCleanupSheetPresented = false
            isBackupsSheetPresented = true
        }
        await refreshBackups()
    }

    func refreshBackups() async {
        isLoadingBackups = true
        defer { isLoadingBackups = false }
        do {
            self.backups = try await client.listBackups()
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func restoreBackup(_ backup: BackupMeta) async {
        guard isRestoringBackupId == nil else { return }
        isRestoringBackupId = backup.id
        errorMessage = nil
        defer { isRestoringBackupId = nil }

        do {
            _ = try await client.restoreBackup(id: backup.id, lang: effectiveLanguageCode)
            await refreshBackups()
            await refreshReportAndBaselines()
            await refreshMCPWrapStatuses()
            showToast(t(.backupRestoredToast))
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    // MARK: - Phase 3: Seatbelt Sandbox, MCP Wrapping & Background Sentinel

    func mcpWrapStatus(for asset: AIAsset) -> MCPWrapStatus? {
        guard asset.assetType == "mcp_server" else { return nil }
        return mcpWrapStatuses.first { $0.assetId == asset.id }
    }

    func refreshPhase3Data() async {
        await refreshSentinelStatus()
        await refreshSentinelAlerts()
        await refreshSandboxProfile()
        await refreshMCPWrapStatuses()
    }

    private static let sentinelExplicitlyDisabledKey = "RiskControl.SentinelExplicitlyDisabled"
    private var hasMigratedSentinelPlist = false

    private func reconcileBundledSentinelStatus(_ raw: SentinelStatus) -> SentinelStatus {
        guard AppDelegate.hasBundledSentinelAgent else { return raw }
        let smEnabled = AppDelegate.isBundledSentinelEnabled()
        return raw.withBundledAgentState(
            enabled: smEnabled || raw.running,
            launchAgentPath: AppDelegate.bundledSentinelPlistURL.path
        )
    }

    func refreshSentinelStatus() async {
        isLoadingSentinel = true
        defer { isLoadingSentinel = false }
        do {
            var status = try await client.fetchSentinelStatus(lang: effectiveLanguageCode)

            // Migrate legacy ~/Library/LaunchAgents/com.riskcontrol.sentinel.plist (which shows generic `exec` icon
            // under ad-hoc signing) to bundled `SMAppService.agent`, which groups under RiskControl's App Icon.
            let legacyPlistExists = !status.launchAgentPath.isEmpty
                && !status.launchAgentPath.contains(".app/Contents/Library/LaunchAgents/")
                && FileManager.default.fileExists(atPath: status.launchAgentPath)
            let needsCanaryAgentRestore = status.canaryEnabled
                && !AppDelegate.isBundledSentinelEnabled()
                && !UserDefaults.standard.bool(forKey: Self.sentinelExplicitlyDisabledKey)

            if AppDelegate.hasBundledSentinelAgent,
               !hasMigratedSentinelPlist,
               (legacyPlistExists || needsCanaryAgentRestore) {
                hasMigratedSentinelPlist = true
                if legacyPlistExists {
                    _ = try? await client.disableSentinel(lang: effectiveLanguageCode)
                }
                try? AppDelegate.setBundledSentinel(enabled: true)
                try? await Task.sleep(nanoseconds: 400_000_000)
                if let refreshed = try? await client.fetchSentinelStatus(lang: effectiveLanguageCode) {
                    status = refreshed
                }
            }

            self.sentinelStatus = reconcileBundledSentinelStatus(status)
        } catch {
            if self.sentinelStatus != nil {
                self.errorMessage = error.localizedDescription
            }
        }
    }

    func toggleSentinel() async {
        guard !isTogglingSentinel else { return }
        isTogglingSentinel = true
        errorMessage = nil
        defer { isTogglingSentinel = false }

        do {
            let currentlyEnabled = sentinelStatus?.enabled ?? false
            if AppDelegate.hasBundledSentinelAgent {
                if currentlyEnabled {
                    UserDefaults.standard.set(true, forKey: Self.sentinelExplicitlyDisabledKey)
                    try? AppDelegate.setBundledSentinel(enabled: false)
                    let updated = try await client.disableSentinel(lang: effectiveLanguageCode)
                    self.sentinelStatus = updated.withBundledAgentState(
                        enabled: false,
                        running: false,
                        launchAgentPath: AppDelegate.bundledSentinelPlistURL.path
                    )
                    showToast(t(.sentinelDisabledToast))
                } else {
                    UserDefaults.standard.set(false, forKey: Self.sentinelExplicitlyDisabledKey)
                    if let legacyPath = sentinelStatus?.launchAgentPath,
                       !legacyPath.isEmpty,
                       !legacyPath.contains(".app/Contents/Library/LaunchAgents/"),
                       FileManager.default.fileExists(atPath: legacyPath) {
                        _ = try? await client.disableSentinel(lang: effectiveLanguageCode)
                    }
                    try AppDelegate.setBundledSentinel(enabled: true)
                    try? await Task.sleep(nanoseconds: 400_000_000)
                    let refreshed = try await client.fetchSentinelStatus(lang: effectiveLanguageCode)
                    self.sentinelStatus = refreshed.withBundledAgentState(
                        enabled: true,
                        launchAgentPath: AppDelegate.bundledSentinelPlistURL.path
                    )
                    showToast(t(.sentinelEnabledToast))
                }
            } else {
                let updated = currentlyEnabled
                    ? try await client.disableSentinel(lang: effectiveLanguageCode)
                    : try await client.enableSentinel(lang: effectiveLanguageCode)
                self.sentinelStatus = updated
                showToast(updated.enabled ? t(.sentinelEnabledToast) : t(.sentinelDisabledToast))
            }
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func toggleCanary(_ enable: Bool) async {
        guard !isTogglingCanary else { return }
        isTogglingCanary = true
        errorMessage = nil
        defer { isTogglingCanary = false }

        do {
            let updated = try await client.setSentinelCanary(enabled: enable, lang: effectiveLanguageCode)
            self.sentinelStatus = reconcileBundledSentinelStatus(updated)
            showToast(updated.canaryEnabled ? t(.sentinelCanaryEnabledToast) : t(.sentinelCanaryDisabledToast))
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func checkSentinelNow() async {
        await runSentinelCheckNow()
    }

    func runSentinelCheckNow() async {
        guard !isCheckingSentinel else { return }
        isCheckingSentinel = true
        errorMessage = nil
        defer { isCheckingSentinel = false }

        do {
            let newAlerts = try await client.runSentinelCheck(lang: effectiveLanguageCode)
            await refreshSentinelStatus()
            await refreshSentinelAlerts()
            if newAlerts.isEmpty {
                showToast(t(.sentinelCheckCleanToast))
            } else {
                showToast(String(format: t(.sentinelCheckAlertsToastFormat), newAlerts.count))
            }
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func refreshSentinelAlerts() async {
        do {
            self.sentinelAlerts = try await client.listSentinelAlerts(limit: 200)
        } catch {
            if !self.sentinelAlerts.isEmpty {
                self.errorMessage = error.localizedDescription
            }
        }
    }

    func clearSentinelAlerts() async {
        errorMessage = nil
        do {
            try await client.clearSentinelAlerts()
            self.sentinelAlerts = []
            if case .sentinelAlert = inspectorSelection {
                inspectorSelection = nil
            }
            await refreshSentinelStatus()
            showToast(t(.sentinelAlertsClearedToast))
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func refreshSandboxProfile() async {
        isLoadingSandboxProfile = true
        defer { isLoadingSandboxProfile = false }
        do {
            self.sandboxProfile = try await client.fetchSandboxProfile(
                preset: sandboxPreset,
                workDir: sandboxWorkDir,
                networkMode: sandboxNetworkMode,
                lang: effectiveLanguageCode
            )
        } catch {
            if self.sandboxProfile != nil {
                self.errorMessage = error.localizedDescription
            }
        }
    }

    func checkSandboxAccess() async {
        await runSandboxCheck()
    }

    func runSandboxCheck() async {
        let trimmedTarget = sandboxCheckTarget.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedTarget.isEmpty, !isCheckingSandbox else { return }
        isCheckingSandbox = true
        errorMessage = nil
        defer { isCheckingSandbox = false }

        do {
            self.sandboxCheckResult = try await client.checkSandboxAccess(
                operation: sandboxCheckOp,
                target: trimmedTarget,
                preset: sandboxPreset,
                workDir: sandboxWorkDir,
                networkMode: sandboxNetworkMode,
                lang: effectiveLanguageCode
            )
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func refreshMCPWrapStatuses() async {
        isLoadingMCPWrap = true
        defer { isLoadingMCPWrap = false }
        do {
            self.mcpWrapStatuses = try await client.listMCPSandboxStatus(lang: effectiveLanguageCode)
        } catch {
            if !self.mcpWrapStatuses.isEmpty {
                self.errorMessage = error.localizedDescription
            }
        }
    }

    func wrapMCPSandbox(assetId: String, name: String, preset: String? = nil) async {
        await wrapMCP(assetId: assetId, name: name, preset: preset)
    }

    func wrapMCP(assetId: String, name: String, preset: String? = nil) async {
        guard wrappingAssetId == nil else { return }
        wrappingAssetId = assetId
        errorMessage = nil
        defer { wrappingAssetId = nil }

        do {
            let result = try await client.wrapMCPSandbox(
                id: assetId,
                preset: preset ?? sandboxPreset,
                lang: effectiveLanguageCode
            )
            await refreshMCPWrapStatuses()
            await refreshReportAndBaselines()
            showToast(String(format: t(.mcpWrappedToastFormat), result.name.isEmpty ? name : result.name))
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    /// Changes the project directory a sandboxed plugin may write to; nil takes it back.
    func setMCPWorkDir(_ status: MCPWrapStatus, path: String?) async {
        guard wrappingAssetId == nil else { return }
        wrappingAssetId = status.assetId
        errorMessage = nil
        defer { wrappingAssetId = nil }

        do {
            _ = try await client.wrapMCPSandbox(
                id: status.assetId,
                preset: status.preset ?? sandboxPreset,
                workDir: path ?? "none",
                lang: effectiveLanguageCode
            )
            await refreshMCPWrapStatuses()
            await refreshReportAndBaselines()
            let format = t(path == nil ? .mcpWorkDirClearedToastFormat : .mcpWorkDirSetToastFormat)
            showToast(String(format: format, status.name))
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func unwrapMCPSandbox(assetId: String, name: String) async {
        await unwrapMCP(assetId: assetId, name: name)
    }

    func unwrapMCP(assetId: String, name: String) async {
        guard wrappingAssetId == nil else { return }
        wrappingAssetId = assetId
        errorMessage = nil
        defer { wrappingAssetId = nil }

        do {
            let result = try await client.unwrapMCPSandbox(id: assetId, lang: effectiveLanguageCode)
            await refreshMCPWrapStatuses()
            await refreshReportAndBaselines()
            showToast(String(format: t(.mcpUnwrappedToastFormat), result.name.isEmpty ? name : result.name))
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func wrapAllUnwrappedMCPs() async {
        let targets = mcpWrapStatuses.filter { $0.eligible && !$0.isWrapped }
        guard !targets.isEmpty, !isWrappingAllMCPs else { return }
        isWrappingAllMCPs = true
        errorMessage = nil
        defer { isWrappingAllMCPs = false }

        do {
            for target in targets {
                _ = try await client.wrapMCPSandbox(
                    id: target.assetId,
                    preset: sandboxPreset,
                    lang: effectiveLanguageCode
                )
            }
            await refreshMCPWrapStatuses()
            await refreshReportAndBaselines()
            showToast(t(.focusAssetsAllWrappedToast))
        } catch {
            self.errorMessage = error.localizedDescription
            await refreshMCPWrapStatuses()
        }
    }

    // MARK: - System & Utility Helpers

    func selectItem(_ selection: InspectorSelection) {
        inspectorSelection = selection
        isInspectorPresented = true
    }

    func openInFinder(_ path: String) {
        let expanded = NSString(string: path).expandingTildeInPath
        let url = URL(fileURLWithPath: expanded)
        if FileManager.default.fileExists(atPath: expanded) {
            NSWorkspace.shared.activateFileViewerSelecting([url])
        } else {
            let parent = url.deletingLastPathComponent()
            if FileManager.default.fileExists(atPath: parent.path) {
                NSWorkspace.shared.activateFileViewerSelecting([parent])
            }
        }
    }

    func copyToPasteboard(_ value: String, toast: String? = nil) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(value, forType: .string)
        showToast(toast ?? t(.actionCopied))
    }

    func openFullDiskAccessSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") {
            NSWorkspace.shared.open(url)
        }
    }

    func openMainWindow() {
        AppDelegate.showMainWindow()
    }

    func hideMainWindow() {
        AppDelegate.hideMainWindow()
    }

    func showToast(_ message: String, durationSeconds: Double = 2.6) {
        toastMessage = message
        let nanos = UInt64(max(0.5, durationSeconds) * 1_000_000_000)
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: nanos)
            if self.toastMessage == message {
                self.toastMessage = nil
            }
        }
    }

    private static let monthDayTimeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "MM-dd HH:mm"
        return f
    }()

    private static let fullDateTimeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm"
        return f
    }()

    private static let hmsTimeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()
}
