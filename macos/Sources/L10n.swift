import Foundation

enum AppLanguage: String, CaseIterable, Identifiable, Hashable {
    case system
    case zhHans = "zh-Hans"
    case en

    var id: String { rawValue }

    var resolvedCode: String {
        switch self {
        case .zhHans:
            return "zh-Hans"
        case .en:
            return "en"
        case .system:
            for preferred in Locale.preferredLanguages {
                let lower = preferred.lowercased()
                if lower.hasPrefix("zh") {
                    return "zh-Hans"
                }
                if lower.hasPrefix("en") {
                    return "en"
                }
            }
            return "en"
        }
    }

    var isZh: Bool {
        resolvedCode == "zh-Hans"
    }
}

enum AppAppearance: String, CaseIterable, Identifiable, Hashable {
    case system
    case light
    case dark

    var id: String { rawValue }
}

enum L10nKey: String, CaseIterable {
    // App & Legacy Labels
    case appName
    case appSubtitle
    case navOverview
    case navPersistence
    case navSoftware
    case navAIAssets
    case navCredentials
    case navGateway
    case navSandbox
    case navSettings
    case sidebarScoreLabel
    case sidebarLastScanNever

    // Toolbar & Actions
    case actionScanNow
    case actionScanning
    case actionSaveBaseline
    case actionRefresh
    case actionShowInspector
    case actionHideInspector
    case actionCopyPath
    case actionCopied
    case actionRevealInFinder
    case actionCopyEvidence
    case actionOpenMainWindow
    case actionQuit
    case actionAddPath
    case actionBrowseFolder
    case actionSavePolicy
    case actionOpenFullDiskAccess

    // Pickers
    case languageLabel
    case languageSystem
    case languageZhHans
    case languageEn
    case appearanceLabel
    case appearanceSystem
    case appearanceLight
    case appearanceDark

    // Severity & Status
    case severityAll
    case severityCritical
    case severityHigh
    case severityMedium
    case severityLow
    case severityInfo

    case statusAll
    case statusPass
    case statusWarn
    case statusFail
    case statusInfo
    case statusManualVerify

    // Score & Overview
    case overviewTitle
    case securityScoreTitle
    case scoreGradeHealthy
    case scoreGradeCaution
    case scoreGradeRisk
    case hostMetadataLabel
    case scanDurationLabel
    case dimensionBreakdownTitle
    case dimLatentRisk
    case dimLatentRiskDesc
    case dimSoftwareSprawl
    case dimSoftwareSprawlDesc
    case dimAISupplyChain
    case dimAISupplyChainDesc
    case dimAIShadowAssets
    case dimAIShadowAssetsDesc
    case dimCredentialSafety
    case dimCredentialSafetyDesc
    case baselineSectionTitle
    case baselineNoBaseline
    case baselineLatestLabel
    case baselineAdded
    case baselineModified
    case baselineRemoved
    case baselineHistoryCount
    case baselineSavedToast
    case priorityFindingsTitle
    case warningsSectionTitle
    case searchPlaceholderFindings

    // Persistence
    case persistenceTitle
    case persistenceSubtitle
    case searchPlaceholderPersistence
    case catAll
    case catUserLaunchAgent
    case catSystemLaunchAgent
    case catLaunchDaemon
    case catCron
    case catShellRC
    case catListeningPort
    case catNetworkProcess
    case badgeSigned
    case badgeUnsigned
    case badgeRunAtLoad

    // Software
    case softwareTitle
    case softwareSubtitle
    case searchPlaceholderSoftware
    case ecoAll
    case ecoMacOSApp
    case ecoHomebrewFormula
    case ecoHomebrewCask
    case ecoNPMGlobal
    case ecoNPXCache
    case ecoUVTool
    case ecoPipx
    case ecoLocalBin
    case filterInstallHookOnly
    case filterStaleOnly
    case badgeInstallHook
    case badgeStale
    case badgeNoSignature

    // AI Assets
    case aiAssetsTitle
    case aiAssetsSubtitle
    case searchPlaceholderAI
    case clientAll
    case clientAntigravity
    case clientClaude
    case clientCursor
    case clientCodex
    case clientWindsurf
    case clientAgentsShared
    case aiTypeAll
    case aiTypeMCPServer
    case aiTypeSkill
    case aiTypePlugin
    case aiTypeHook
    case aiTypeSidecar
    case badgeUnpinned
    case labelEnvVarCount

    // Credentials
    case credentialsTitle
    case credentialsSubtitle
    case searchPlaceholderCredentials
    case credCatAll
    case credCat1Password
    case credCatMCPSecret
    case credCatShellSecret
    case credCatSSHKey
    case credCatEnvFile

    // Settings
    case settingsTitle
    case settingsSubtitle
    case settingsGeneralSection
    case settingsInterceptionSection
    case settingsModeALabel
    case settingsModeADesc
    case settingsModeBLabel
    case settingsModeBDesc
    case settingsRecordAllAI
    case settingsPromptHighRisk
    case settingsProtectedPathsSection
    case settingsProtectedPathsDesc
    case settingsNewPathPlaceholder
    case settingsPermissionsSection
    case settingsFullDiskAccessDesc
    case settingsPolicySavedToast

    // Inspector
    case inspectorTitle
    case inspectorEmptyTitle
    case inspectorEmptySubtitle
    case inspectorSummaryLabel
    case inspectorPathLabel
    case inspectorCommandLabel
    case inspectorArgsLabel
    case inspectorTransportLabel
    case inspectorEnvKeysLabel
    case inspectorHashLabel
    case inspectorSignatureLabel
    case inspectorProcessLabel
    case inspectorEvidenceLabel
    case inspectorRemediationLabel
    case inspectorMetadataLabel
    case inspectorScannerLabel
    case inspectorCategoryLabel
    case inspectorClientLabel
    case inspectorEcosystemLabel
    case inspectorVersionLabel
    case inspectorSizeLabel
    case inspectorModifiedLabel

    // Empty & Errors
    case emptyNoReportTitle
    case emptyNoReportSubtitle
    case emptyNoMatchesTitle
    case emptyNoMatchesSubtitle
    case emptyAllClearTitle
    case emptyAllClearSubtitle
    case errorBannerTitle
    case menuBarScoreFormat
    case menuBarCriticalCountFormat
    case menuBarHighCountFormat
    case menuBarLastScanFormat

    // Gateway & Shim Guard
    case gatewayTitle
    case gatewaySubtitle
    case shimCardTitle
    case shimCardSubtitle
    case shimEnabledBadge
    case shimDisabledBadge
    case shimEnableAction
    case shimDisableAction
    case shimModeLabel
    case shimModeA
    case shimModeB
    case shimShellRCPathLabel
    case shimDirLabel
    case shimManagedToolsLabel
    case shimEnabledToast
    case shimDisabledToast

    // Simulator
    case simCardTitle
    case simCardSubtitle
    case simPlaceholder
    case simCallerAIToggle
    case simRunAction
    case simRunningAction
    case simVerdictInstallOp
    case simVerdictNonInstall
    case simVerdictWouldPrompt
    case simVerdictAutoAllow
    case simVerdictWouldRecord
    case simVerdictNoRecord
    case simPackagesLabel
    case simReasonsLabel
    case simGlobalFlag

    // Audit Ledger
    case ledgerCardTitle
    case ledgerCardSubtitle
    case searchPlaceholderLedger
    case ledgerFilterAll
    case ledgerDecisionAllowed
    case ledgerDecisionApproved
    case ledgerDecisionDenied
    case ledgerDecisionBlockedPolicy
    case ledgerDecisionBlockedTimeout
    case ledgerClearAction
    case ledgerClearedToast
    case ledgerEmptyTitle
    case ledgerEmptySubtitle
    case ledgerCallerAI
    case ledgerCallerHuman
    case ledgerRolledBackBadge
    case inspectorDecisionLabel
    case inspectorToolLabel
    case inspectorCallerLabel
    case inspectorWorkingDirLabel
    case inspectorProcessChainLabel
    case inspectorPackagesLabel
    case inspectorReasonsLabel
    case inspectorExitCodeLabel
    case inspectorTimestampLabel

    // Safe Cleanup & Quarantine Backups
    case actionPreviewCleanup
    case actionPurgeNpxCache
    case actionQuarantineBackups
    case actionApplyCleanup
    case actionApplyingCleanup
    case actionRestoreBackup
    case actionClose
    case actionCancel
    case cleanupSheetTitle
    case cleanupActionRemoveAsset
    case cleanupActionPurgeNpx
    case cleanupOpQuarantineMove
    case cleanupOpEditConfig
    case cleanupOpUninstallCmd
    case cleanupReclaimableLabel
    case cleanupItemCountLabel
    case cleanupRestorableBadge
    case cleanupNonRestorableBadge
    case cleanupNotesLabel
    case cleanupNoItemsTitle
    case cleanupNoItemsSubtitle
    case cleanupCompletedToast
    case cleanupBackupIdLabel
    case backupsSheetTitle
    case backupsSheetSubtitle
    case backupsEmptyTitle
    case backupsEmptySubtitle
    case backupRestoredBadge
    case backupRestoredToast
    case backupItemCountFormat

    // Seatbelt Sandbox & Background Sentinel
    case sandboxTitle
    case sandboxSubtitle
    case sentinelCardTitle
    case sentinelCardSubtitle
    case sentinelEnabledBadge
    case sentinelDisabledBadge
    case sentinelRunningBadge
    case sentinelStoppedBadge
    case sentinelEnableAction
    case sentinelDisableAction
    case sentinelCheckNowAction
    case sentinelCheckingAction
    case sentinelCanaryToggle
    case sentinelCanaryPathLabel
    case sentinelWatchedCountLabel
    case sentinelWatchedListTitle
    case sentinelWatchedListEmpty
    case sentinelAlertCountLabel
    case sentinelLastCheckLabel
    case sentinelLastCheckNever
    case sentinelIntervalFormat
    case sentinelLaunchAgentLabel
    case sentinelEnabledToast
    case sentinelDisabledToast
    case sentinelCanaryEnabledToast
    case sentinelCanaryDisabledToast
    case sentinelCheckCleanToast
    case sentinelCheckAlertsToastFormat
    case sentinelNotificationTitle
    case sentinelNotificationMultiFormat

    case sentinelAlertsTitle
    case sentinelAlertsSubtitle
    case sentinelAlertsClearAction
    case sentinelAlertsClearedToast
    case sentinelAlertsEmptyTitle
    case sentinelAlertsEmptySubtitle
    case sentinelChangeAdded
    case sentinelChangeModified
    case sentinelChangeRemoved
    case sentinelChangeCanary
    case sentinelCatLaunchAgent
    case sentinelCatLaunchDaemon
    case sentinelCatShellRC
    case sentinelCatMCPConfig
    case sentinelCatSSHConfig
    case sentinelCatCanary
    case inspectorChangeTypeLabel
    case inspectorOldHashLabel
    case inspectorNewHashLabel

    case sandboxCardTitle
    case sandboxCardSubtitle
    case sandboxPresetLabel
    case sandboxPresetStandard
    case sandboxPresetStrict
    case sandboxNetLabel
    case sandboxNetOutbound
    case sandboxNetLoopback
    case sandboxNetNone
    case sandboxWorkDirLabel
    case sandboxWorkDirPlaceholder
    case sandboxRefreshProfileAction
    case sandboxVerifierTitle
    case sandboxOpFileRead
    case sandboxOpFileWrite
    case sandboxOpNetwork
    case sandboxTargetPlaceholder
    case sandboxCheckAction
    case sandboxCheckingAction
    case sandboxVerdictAllowed
    case sandboxVerdictDenied
    case sandboxMatchedRuleLabel
    case sandboxSBPLViewerTitle
    case sandboxCopySBPLAction
    case sandboxDeniedPathsLabel
    case sandboxWritableDirsLabel

    case mcpProtectionTitle
    case mcpProtectionSubtitle
    case mcpWrapAction
    case mcpUnwrapAction
    case mcpSandboxedBadge
    case mcpUnwrappedBadge
    case mcpIneligibleBadge
    case mcpEmptyTitle
    case mcpEmptySubtitle
    case mcpWrappedToastFormat
    case mcpUnwrappedToastFormat
    case mcpWorkDirMenu
    case mcpWorkDirChoose
    case mcpWorkDirClear
    case mcpWorkDirFormat
    case mcpWorkDirPanelMessage
    case mcpWorkDirPanelPrompt
    case mcpWorkDirSetToastFormat
    case mcpWorkDirClearedToastFormat
    case mcpOriginalCommandLabel
    case mcpSectionInspectorTitle

    case menuBarShimGuardLabel
    case menuBarSentinelLabel
    case menuBarStatusOn
    case menuBarStatusOff
    case menuBarAlertsCountFormat

    // Baseline & Table Column Keys
    case sidebarGroupMonitor
    case sidebarGroupEngine
    case sidebarGroupSystem
    case sidebarScoreIndexLabel
    case sidebarGatewayToggleLabel
    case sidebarSentinelToggleLabel
    case actionSwitchToNight
    case actionSwitchToDay
    case baselineExplainTitle
    case baselineExplainBody
    case colStatus
    case colName
    case colCategory
    case colVersion
    case colSignature
    case colSize
    case colPath
    case colClient
    case colType
    case colProtection
    case colTime
    case colDecision

    // Spatial Flow Top Bar & Floating Dock
    case topScorePrefix
    case topScoreGuarding
    case topScoreCaution
    case topScoreRisk
    case topScoreIdle
    case topScanningStatus
    case topLastScannedFormat
    case topSearchTooltip
    case topPrefsTooltip
    case dockFullScan
    case dockScanning
    case dockScanComplete
    case scanCompletedToastFormat
    case scanCompletedClearToastFormat
    case dockTakeBaseline
    case dockQuarantineVault

    // Spatial Flow Main Chain & Bypass Nodes
    case flowNode01Tag
    case flowNode01Title
    case flowNode01TerminalChip
    case flowNode01MetricLabel
    case flowNode01CountFormat
    case flowNode01PortsFormat

    case flowNode02Tag
    case flowNode02Title
    case flowNode02Subtitle
    case flowNode02OnModeA
    case flowNode02OnModeB
    case flowNode02Paused
    case flowNode02RecordedFormat
    case flowNode02BlockedFormat
    case flowNode02ClearPill

    case flowNode03Tag
    case flowNode03Title
    case flowNode03Subtitle
    case flowNode03PendingCleanupFormat
    case flowNode03HealthyPill
    case flowNode03SandboxProtected
    case flowNode03SandboxUnwrappedFormat

    case flowNode04Tag
    case flowNode04Title
    case flowNode04Subtitle
    case flowNode04IsolatedFooter
    case flowNode04AlertFooterFormat

    case flowBypassBaselineTitle
    case flowBypassBaselineNoSnapshot
    case flowBypassBaselineStampFormat
    case flowBypassBaselineExplain
    case flowBypassBaselineCompareLabel
    case flowBypassBaselineAddedFormat
    case flowBypassBaselineModifiedFormat

    case flowBypassSentinelTitle
    case flowBypassSentinelGuarding
    case flowBypassSentinelSilenced
    case flowBypassSentinelAlertPillFormat
    case flowBypassSentinelSubtitle
    case flowBypassSentinelCanaryLabel
    case flowBypassSentinelCanaryIntact
    case flowBypassSentinelCanaryTriggered
    case flowBypassSentinelCanaryOff

    // Focused Node Overlays (Node 01, 02, 03, 04, Snapshot, Sentinel)
    case overlayEscClose
    case focusEntryTitle
    case focusEntrySearchPlaceholder
    case focusEntryFooterNote
    case focusEntrySigGuideTitle
    case focusEntrySigGuideSummary
    case focusEntrySigGuideExpand
    case focusEntrySigGuideCollapse
    case focusEntrySigWhatTitle
    case focusEntrySigWhatBody
    case focusEntrySigWhyTitle
    case focusEntrySigWhyBody
    case focusEntrySigWorryTitle
    case focusEntrySigWorryBody
    case focusEntrySigActionTitle
    case focusEntrySigActionBody
    case focusGatewayTitle
    case focusGatewayTabGateway
    case focusGatewayTabLedger
    case focusGatewayTabNetwork
    case focusGatewaySearchPlaceholder
    case focusGatewayModeAInline
    case focusGatewayModeBInline
    case focusGatewaySimulateBtn
    case focusGatewayFooterNote
    case focusGatewayExportLedger
    case focusGatewayExportEmptyHint
    case focusGatewayRefreshStatus
    case focusGatewayLedgerExportedToast
    case focusGatewayProtectedToolsLabel
    case focusGatewayGuideTitle
    case focusGatewayGuideSummary
    case focusGatewayGuideHowTitle
    case focusGatewayGuideHowBody
    case focusGatewayGuideRisksTitle
    case focusGatewayGuideRisksBody
    case focusGatewayGuideModesTitle
    case focusGatewayGuideModesBody
    case focusGatewayGuideSimTitle
    case focusGatewayGuideSimBody
    case focusGatewaySimCardTitle
    case focusGatewaySimDryRunBadge
    case focusGatewaySimExpand
    case focusGatewaySimCollapse
    case focusGatewaySimCallerLabel
    case focusGatewaySimCallerAI
    case focusGatewaySimCallerTerminal

    case focusAssetsTitle
    case focusAssetsTabMCP
    case focusAssetsTabSoftware
    case focusAssetsTabPersistence
    case focusAssetsSearchPlaceholder
    case focusAssetsWrapOne
    case focusAssetsSandboxedTag
    case focusAssetsCheckPolicy
    case focusAssetsWrapAllBtn
    case focusAssetsWrappingAllBtn
    case focusAssetsAllWrappedToast
    case focusAssetsFooterSafeTip
    case focusAssetsGuideTitle
    case focusAssetsGuideSummary
    case focusAssetsGuideHowTitle
    case focusAssetsGuideHowBody
    case focusAssetsGuideImpactTitle
    case focusAssetsGuideImpactBody
    case focusAssetsGuideScopeTitle
    case focusAssetsGuideScopeBody
    case focusAssetsGuideRestoreTitle
    case focusAssetsGuideRestoreBody
    case focusAssetsFilterAll
    case focusAssetsFilterUnisolated
    case focusAssetsFilterIsolated
    case focusAssetsFilterOther

    case focusVaultTitle
    case focusVaultTabCredentials
    case focusVaultTabProtectedPaths
    case focusVaultTabSSH
    case focusVaultRecheckBtn
    case focusVaultManagePathsBtn
    case focusVaultFooterPrivacyNote
    case focusVaultGuideTitle
    case focusVaultGuideSummary
    case focusVaultGuideBrowserTitle
    case focusVaultGuideBrowserBody
    case focusVaultGuideCLITitle
    case focusVaultGuideCLIBody
    case focusVaultGuidePathsTitle
    case focusVaultGuidePathsBody
    case focusVaultGuideLevelsTitle
    case focusVaultGuideLevelsBody

    case focusBypassTitle
    case focusSnapshotTitle
    case focusSnapshotSearchPlaceholder
    case focusSentinelTitle
    case focusBypassTabBaseline
    case focusBypassTabSentinel
    case focusBypassTabSeatbelt
    case focusBypassLiveListening
    case focusBypassTakeNewBaseline
    case focusBypassQuickRuleTest
    case focusBypassRunRuleTest
    case focusSentinelGuideTitle
    case focusSentinelGuideSummary
    case focusSentinelGuideWatchTitle
    case focusSentinelGuideWatchBody
    case focusSentinelGuideDecoyTitle
    case focusSentinelGuideDecoyBody
    case focusSentinelGuideScopeTitle
    case focusSentinelGuideScopeBody
    case focusSentinelGuideAlertTitle
    case focusSentinelGuideAlertBody
    case focusSeatbeltGuideTitle
    case focusSeatbeltGuideSummary
    case focusSeatbeltGuideWhatTitle
    case focusSeatbeltGuideWhatBody
    case focusSeatbeltGuideUsageTitle
    case focusSeatbeltGuideUsageBody
    case focusSeatbeltGuideSBPLTitle
    case focusSeatbeltGuideSBPLBody
    case focusSeatbeltGuideRulesTitle
    case focusSeatbeltGuideRulesBody
    case focusSeatbeltSBPLInlineExplain
    case focusSeatbeltExpandScript
    case focusSeatbeltCollapseScript
    case searchJumpNode01
    case searchJumpSentinel

    // Auxiliary Modals (Preferences, Search, Cleanup/Vault, Menu Bar)
    case prefsTitle
    case prefsAppearanceTitle
    case prefsLanguageTitle
    case prefsInterceptModeTitle
    case prefsModeACardTitle
    case prefsModeACardDesc
    case prefsModeBCardTitle
    case prefsModeBCardDesc
    case prefsResidentSection
    case prefsLaunchAtLogin
    case prefsKeepMenuBarIcon
    case prefsHideDockIcon

    case searchModalPlaceholder
    case searchGroupMCP
    case searchGroupVault
    case searchGroupLedger
    case searchGroupPersistence
    case searchJumpNode02
    case searchJumpNode03
    case searchJumpNode04
    case searchJumpBypass
    case searchEmptyPrompt
    case searchNoResult

    case cleanupModalCombinedTitle
    case cleanupApplyWithBackupBtn
    case cleanupQuarantinedListTitle
    case cleanupRestoreOneClick
    case cleanupPendingCountFormat

    case menuBarAllClearSubtitle
    case menuBarCriticalSubtitleFormat
    case menuBarModeASubtitle
    case menuBarModeBSubtitle
    case menuBarLowPowerRunning
    case menuBarOpenCanvas
    case menuBarHideWindow
    case menuBarHideDockIcon
    case menuBarShowDockIcon
    case menuBarShowDockToggle
    case menuBarToggleDockIcon
    case menuBarQuitFull
    case dockHiddenToast
    case dockShownToast
    case launchAtLoginEnabledToast
    case launchAtLoginDisabledToast

    // Hash-Pinned Binary Trust
    case trustStatusTrusted
    case trustStatusChanged
    case trustActionTrust
    case trustActionUntrust
    case trustActionRetrust
    case trustAddedToastFormat
    case trustRemovedToastFormat
    case prefsTrustedBinariesTitle
    case prefsTrustedBinariesSubtitle
    case prefsTrustedBinariesEmpty
    case prefsTrustedBinariesRevoke

    // Node 01 Filter, Sort & Structured Row Detail
    case entryFilterAll
    case entryFilterUnsigned
    case entryFilterTrusted
    case entryFilterChanged
    case entryFilterSigned
    case entrySortLabel
    case entrySortRisk
    case entrySortName
    case entrySortAddress
    case entryDetailTrustedFingerprintLabel
    case entryDetailChangedWarning
    case entryDetailCurrentHashLabel
    case entryDetailSignerLabel
    case entryDetailSignedVerified
    case entryDetailUnsignedNotice

    // Node 03 Software & Persistence Filters
    case softwareFilterPendingCleanup
    case persistenceFilterUntrusted
    case persistenceFilterSeverityAll
    case persistenceSeverityMenuLabel
}

enum L10n {
    static func string(_ key: L10nKey, lang: AppLanguage) -> String {
        lang.isZh ? zhHansTable[key]! : enTable[key]!
    }

    static func string(_ key: L10nKey, code: String) -> String {
        let lang: AppLanguage = code.lowercased().hasPrefix("zh") ? .zhHans : .en
        return string(key, lang: lang)
    }

    static func severity(_ level: RiskLevel, lang: AppLanguage) -> String {
        switch level {
        case .critical: return string(.severityCritical, lang: lang)
        case .high: return string(.severityHigh, lang: lang)
        case .medium: return string(.severityMedium, lang: lang)
        case .low: return string(.severityLow, lang: lang)
        case .info: return string(.severityInfo, lang: lang)
        }
    }

    static func credentialStatus(_ status: String, lang: AppLanguage) -> String {
        switch status.lowercased() {
        case "pass": return string(.statusPass, lang: lang)
        case "warn": return string(.statusWarn, lang: lang)
        case "fail": return string(.statusFail, lang: lang)
        case "info": return string(.statusInfo, lang: lang)
        case "manual_verify": return string(.statusManualVerify, lang: lang)
        default: return status
        }
    }

    static func persistenceCategory(_ category: String, lang: AppLanguage) -> String {
        switch category {
        case "user_launch_agent": return string(.catUserLaunchAgent, lang: lang)
        case "system_launch_agent": return string(.catSystemLaunchAgent, lang: lang)
        case "launch_daemon": return string(.catLaunchDaemon, lang: lang)
        case "cron": return string(.catCron, lang: lang)
        case "shell_rc": return string(.catShellRC, lang: lang)
        case "listening_port": return string(.catListeningPort, lang: lang)
        case "network_process": return string(.catNetworkProcess, lang: lang)
        default: return category
        }
    }

    static func softwareEcosystem(_ eco: String, lang: AppLanguage) -> String {
        switch eco {
        case "macos_app": return string(.ecoMacOSApp, lang: lang)
        case "homebrew_formula": return string(.ecoHomebrewFormula, lang: lang)
        case "homebrew_cask": return string(.ecoHomebrewCask, lang: lang)
        case "npm_global": return string(.ecoNPMGlobal, lang: lang)
        case "npx_cache": return string(.ecoNPXCache, lang: lang)
        case "uv_tool": return string(.ecoUVTool, lang: lang)
        case "pipx": return string(.ecoPipx, lang: lang)
        case "local_bin": return string(.ecoLocalBin, lang: lang)
        default: return eco
        }
    }

    static func aiClient(_ client: String, lang: AppLanguage) -> String {
        switch client {
        case "antigravity": return string(.clientAntigravity, lang: lang)
        case "claude": return string(.clientClaude, lang: lang)
        case "cursor": return string(.clientCursor, lang: lang)
        case "codex": return string(.clientCodex, lang: lang)
        case "windsurf": return string(.clientWindsurf, lang: lang)
        case "agents_shared": return string(.clientAgentsShared, lang: lang)
        default: return client
        }
    }

    static func aiAssetType(_ type: String, lang: AppLanguage) -> String {
        switch type {
        case "mcp_server": return string(.aiTypeMCPServer, lang: lang)
        case "skill": return string(.aiTypeSkill, lang: lang)
        case "plugin": return string(.aiTypePlugin, lang: lang)
        case "hook": return string(.aiTypeHook, lang: lang)
        case "sidecar": return string(.aiTypeSidecar, lang: lang)
        default: return type
        }
    }

    static func credentialCategory(_ category: String, lang: AppLanguage) -> String {
        switch category {
        case "1password": return string(.credCat1Password, lang: lang)
        case "mcp_secret": return string(.credCatMCPSecret, lang: lang)
        case "shell_secret": return string(.credCatShellSecret, lang: lang)
        case "ssh_key": return string(.credCatSSHKey, lang: lang)
        case "env_file": return string(.credCatEnvFile, lang: lang)
        default: return category
        }
    }

    static func diffChangeType(_ changeType: String, lang: AppLanguage) -> String {
        switch changeType {
        case "added": return string(.baselineAdded, lang: lang)
        case "modified": return string(.baselineModified, lang: lang)
        case "removed": return string(.baselineRemoved, lang: lang)
        default: return changeType
        }
    }

    static func dimensionTitle(_ key: String, lang: AppLanguage) -> String {
        switch key {
        case "latent_risk": return string(.dimLatentRisk, lang: lang)
        case "software_sprawl": return string(.dimSoftwareSprawl, lang: lang)
        case "ai_supply_chain": return string(.dimAISupplyChain, lang: lang)
        case "ai_shadow_assets": return string(.dimAIShadowAssets, lang: lang)
        case "credential_safety": return string(.dimCredentialSafety, lang: lang)
        default: return key
        }
    }

    static func dimensionDescription(_ key: String, lang: AppLanguage) -> String {
        switch key {
        case "latent_risk": return string(.dimLatentRiskDesc, lang: lang)
        case "software_sprawl": return string(.dimSoftwareSprawlDesc, lang: lang)
        case "ai_supply_chain": return string(.dimAISupplyChainDesc, lang: lang)
        case "ai_shadow_assets": return string(.dimAIShadowAssetsDesc, lang: lang)
        case "credential_safety": return string(.dimCredentialSafetyDesc, lang: lang)
        default: return ""
        }
    }

    static func ledgerDecision(_ decision: String, lang: AppLanguage) -> String {
        switch decision {
        case "allowed": return string(.ledgerDecisionAllowed, lang: lang)
        case "approved_by_user": return string(.ledgerDecisionApproved, lang: lang)
        case "denied_by_user": return string(.ledgerDecisionDenied, lang: lang)
        case "blocked_policy": return string(.ledgerDecisionBlockedPolicy, lang: lang)
        case "blocked_timeout": return string(.ledgerDecisionBlockedTimeout, lang: lang)
        default: return decision
        }
    }

    static func cleanupOperation(_ op: String, lang: AppLanguage) -> String {
        switch op {
        case "quarantine_move": return string(.cleanupOpQuarantineMove, lang: lang)
        case "edit_config": return string(.cleanupOpEditConfig, lang: lang)
        case "uninstall_cmd": return string(.cleanupOpUninstallCmd, lang: lang)
        default: return op
        }
    }

    static func cleanupAction(_ action: String, lang: AppLanguage) -> String {
        switch action {
        case "remove_asset": return string(.cleanupActionRemoveAsset, lang: lang)
        case "purge_npx_cache": return string(.cleanupActionPurgeNpx, lang: lang)
        default: return action
        }
    }

    static func sentinelChangeType(_ changeType: String, lang: AppLanguage) -> String {
        switch changeType {
        case "added": return string(.sentinelChangeAdded, lang: lang)
        case "modified": return string(.sentinelChangeModified, lang: lang)
        case "removed": return string(.sentinelChangeRemoved, lang: lang)
        case "canary_triggered": return string(.sentinelChangeCanary, lang: lang)
        default: return changeType
        }
    }

    static func sentinelCategory(_ category: String, lang: AppLanguage) -> String {
        switch category {
        case "launch_agent": return string(.sentinelCatLaunchAgent, lang: lang)
        case "launch_daemon": return string(.sentinelCatLaunchDaemon, lang: lang)
        case "shell_rc": return string(.sentinelCatShellRC, lang: lang)
        case "mcp_config": return string(.sentinelCatMCPConfig, lang: lang)
        case "ssh_config": return string(.sentinelCatSSHConfig, lang: lang)
        case "canary": return string(.sentinelCatCanary, lang: lang)
        default: return category
        }
    }

    static let zhHansTable: [L10nKey: String] = [
        .appName: "RiskControl",
        .appSubtitle: "macOS 终端与 AI 资产安全控制台",
        .navOverview: "安全总览",
        .navPersistence: "潜伏风险",
        .navSoftware: "软件与依赖",
        .navAIAssets: "AI 资产清单",
        .navCredentials: "凭据防线",
        .navGateway: "拦截与记录",
        .navSandbox: "沙箱与哨兵",
        .navSettings: "策略与设置",
        .sidebarScoreLabel: "当前安全评分",
        .sidebarLastScanNever: "尚未执行扫描",

        .actionScanNow: "全局扫描",
        .actionScanning: "全局扫描中…",
        .actionSaveBaseline: "拍下安全快照",
        .actionRefresh: "刷新报告",
        .actionShowInspector: "显示检查器",
        .actionHideInspector: "隐藏检查器",
        .actionCopyPath: "复制路径",
        .actionCopied: "已复制",
        .actionRevealInFinder: "在访达中显示",
        .actionCopyEvidence: "复制脱敏证据",
        .actionOpenMainWindow: "打开主画布",
        .actionQuit: "彻底退出 RiskControl",
        .actionAddPath: "添加保护路径",
        .actionBrowseFolder: "选择路径…",
        .actionSavePolicy: "保存拦截策略",
        .actionOpenFullDiskAccess: "授权完全磁盘访问",

        .languageLabel: "界面语言",
        .languageSystem: "跟随系统",
        .languageZhHans: "简体中文",
        .languageEn: "English",
        .appearanceLabel: "外观主题",
        .appearanceSystem: "跟随系统",
        .appearanceLight: "日间模式",
        .appearanceDark: "夜间模式",

        .severityAll: "全部级别",
        .severityCritical: "严重",
        .severityHigh: "高危",
        .severityMedium: "中危",
        .severityLow: "低危",
        .severityInfo: "提示",

        .statusAll: "全部状态",
        .statusPass: "通过",
        .statusWarn: "告警",
        .statusFail: "失败",
        .statusInfo: "优化建议",
        .statusManualVerify: "需人工核验",

        .overviewTitle: "安全态势总览",
        .securityScoreTitle: "综合安全评分",
        .scoreGradeHealthy: "防护良好",
        .scoreGradeCaution: "存在隐患",
        .scoreGradeRisk: "亟需处置",
        .hostMetadataLabel: "终端环境",
        .scanDurationLabel: "扫描耗时",
        .dimensionBreakdownTitle: "五维风险评估",
        .dimLatentRisk: "潜伏持久化风险",
        .dimLatentRiskDesc: "LaunchAgent、LaunchDaemon、Cron、Shell 与监听端口",
        .dimSoftwareSprawl: "软件膨胀度",
        .dimSoftwareSprawlDesc: "系统应用、Homebrew 与全局包管理残留",
        .dimAISupplyChain: "AI 供应链风险",
        .dimAISupplyChainDesc: "未锁定版本的 npx、uv 与 MCP 动态执行链",
        .dimAIShadowAssets: "AI 影子资产",
        .dimAIShadowAssetsDesc: "多客户端沉淀的 MCP、Skill、Plugin、Hook 与 Sidecar",
        .dimCredentialSafety: "凭据防线稳固度",
        .dimCredentialSafetyDesc: "1Password 托管、SSH 权限及明文密钥暴露",
        .baselineSectionTitle: "安全快照变更对比",
        .baselineNoBaseline: "尚未拍下安全快照，拍下后可自动追踪新增、变更与移除项。",
        .baselineLatestLabel: "对比快照",
        .baselineAdded: "新增",
        .baselineModified: "变更",
        .baselineRemoved: "移除",
        .baselineHistoryCount: "已存快照数量",
        .baselineSavedToast: "已拍下当前安全快照",
        .priorityFindingsTitle: "优先处置风险发现",
        .warningsSectionTitle: "扫描器提示与权限告警",
        .searchPlaceholderFindings: "搜索风险标题、路径或处置建议…",

        .persistenceTitle: "潜伏风险与自启动项",
        .persistenceSubtitle: "监控后台常驻进程、登录自启动配置与异常网络监听",
        .searchPlaceholderPersistence: "搜索名称、路径、命令或签名方…",
        .catAll: "全部分类",
        .catUserLaunchAgent: "用户级 LaunchAgent",
        .catSystemLaunchAgent: "系统级 LaunchAgent",
        .catLaunchDaemon: "系统级 LaunchDaemon",
        .catCron: "Cron 定时任务",
        .catShellRC: "Shell 启动脚本",
        .catListeningPort: "本地监听端口",
        .catNetworkProcess: "活跃网络进程",
        .badgeSigned: "已签名",
        .badgeUnsigned: "未签名",
        .badgeRunAtLoad: "加载即运行",

        .softwareTitle: "全域软件与影子依赖",
        .softwareSubtitle: "盘点系统应用、Homebrew、npm、npx、uv 与本地二进制资产",
        .searchPlaceholderSoftware: "搜索软件名称、版本或安装路径…",
        .ecoAll: "全部生态",
        .ecoMacOSApp: "macOS 应用",
        .ecoHomebrewFormula: "Homebrew 命令行包",
        .ecoHomebrewCask: "Homebrew 桌面应用",
        .ecoNPMGlobal: "npm 全局包",
        .ecoNPXCache: "npx 缓存",
        .ecoUVTool: "uv 工具",
        .ecoPipx: "pipx 工具",
        .ecoLocalBin: "本地可执行文件",
        .filterInstallHookOnly: "含安装脚本",
        .filterStaleOnly: "长期未更新",
        .badgeInstallHook: "含安装钩子",
        .badgeStale: "超期未更新",
        .badgeNoSignature: "未检测到签名",

        .aiAssetsTitle: "AI 客户端专属资产清单",
        .aiAssetsSubtitle: "统一纳管 MCP 服务、Skill、Plugin、Hook 与 Sidecar 配置",
        .searchPlaceholderAI: "搜索资产名称、客户端、命令或环境变量键名…",
        .clientAll: "全部客户端",
        .clientAntigravity: "Antigravity",
        .clientClaude: "Claude",
        .clientCursor: "Cursor",
        .clientCodex: "Codex",
        .clientWindsurf: "Windsurf",
        .clientAgentsShared: "共享 Agent 目录",
        .aiTypeAll: "全部资产类型",
        .aiTypeMCPServer: "MCP 服务",
        .aiTypeSkill: "技能",
        .aiTypePlugin: "插件",
        .aiTypeHook: "钩子",
        .aiTypeSidecar: "后台任务",
        .badgeUnpinned: "未锁定版本",
        .labelEnvVarCount: "环境变量键",

        .credentialsTitle: "1Password 与凭据防线",
        .credentialsSubtitle: "检查密钥托管合规性、SSH 权限及配置文件脱敏状态",
        .searchPlaceholderCredentials: "搜索检查项标题、路径或脱敏详情…",
        .credCatAll: "全部防线",
        .credCat1Password: "1Password 托管",
        .credCatMCPSecret: "MCP 明文凭据",
        .credCatShellSecret: "Shell 环境变量密钥",
        .credCatSSHKey: "SSH 密钥权限",
        .credCatEnvFile: "环境配置文件",

        .settingsTitle: "策略配置与系统设置",
        .settingsSubtitle: "管理界面语言、外观主题、AI 拦截策略与敏感目录保护",
        .settingsGeneralSection: "常规显示设置",
        .settingsInterceptionSection: "AI 安装与命令拦截模式",
        .settingsModeALabel: "模式 A · 自动记录并拦截高危",
        .settingsModeADesc: "低风险静默放行并留痕，高危行为即时阻断。",
        .settingsModeBLabel: "模式 B · 所有 AI 安装均弹窗审批",
        .settingsModeBDesc: "每次 npx、pip 或 mcp 安装均需手动确认。",
        .settingsRecordAllAI: "记录全部 AI 资产变更日志",
        .settingsPromptHighRisk: "检测到高危行为时立即提示拦截",
        .settingsProtectedPathsSection: "受保护的敏感保险库路径",
        .settingsProtectedPathsDesc: "AI 工具或未授权进程访问以下路径时将被重点审计与阻断：",
        .settingsNewPathPlaceholder: "输入需要保护的目录或文件路径，例如 ~/.gnupg",
        .settingsPermissionsSection: "macOS 系统隐私权限",
        .settingsFullDiskAccessDesc: "为全面检查 Safari 数据库、系统级 LaunchDaemon 与受保护目录，请授予完全磁盘访问权限。",
        .settingsPolicySavedToast: "策略配置已保存到本地引擎",

        .inspectorTitle: "详情检查器",
        .inspectorEmptyTitle: "未选择检查项",
        .inspectorEmptySubtitle: "点击任意风险发现、自启动项、软件、AI 资产或凭据检查项即可查看完整上下文。",
        .inspectorSummaryLabel: "风险说明",
        .inspectorPathLabel: "文件路径",
        .inspectorCommandLabel: "执行命令",
        .inspectorArgsLabel: "启动参数",
        .inspectorTransportLabel: "传输协议",
        .inspectorEnvKeysLabel: "声明的环境变量键名",
        .inspectorHashLabel: "SHA-256 摘要",
        .inspectorSignatureLabel: "代码签名与启动属性",
        .inspectorProcessLabel: "进程与监听地址",
        .inspectorEvidenceLabel: "脱敏证据详情",
        .inspectorRemediationLabel: "修复与加固建议",
        .inspectorMetadataLabel: "资产属性",
        .inspectorScannerLabel: "扫描模块",
        .inspectorCategoryLabel: "分类标签",
        .inspectorClientLabel: "所属客户端",
        .inspectorEcosystemLabel: "软件生态",
        .inspectorVersionLabel: "版本号",
        .inspectorSizeLabel: "占用体积",
        .inspectorModifiedLabel: "最近修改",

        .emptyNoReportTitle: "正在等待扫描数据",
        .emptyNoReportSubtitle: "点击下方“全局扫描”以对本机终端、启动项与 AI 资产进行全面检测。",
        .emptyNoMatchesTitle: "没有符合筛选条件的记录",
        .emptyNoMatchesSubtitle: "请尝试清空搜索关键词或切换筛选标签。",
        .emptyAllClearTitle: "未发现异常风险项",
        .emptyAllClearSubtitle: "当前维度状态良好，未检测到需要立即处置的问题。",
        .errorBannerTitle: "操作未能完成",
        .menuBarScoreFormat: "安全指数 %d",
        .menuBarCriticalCountFormat: "严重风险 %d 项",
        .menuBarHighCountFormat: "高危风险 %d 项",
        .menuBarLastScanFormat: "上次扫描：%@",

        .gatewayTitle: "AI 安装拦截与记录",
        .gatewaySubtitle: "管理终端包安装拦截、模拟风险判定并查看 AI 安装记录",
        .shimCardTitle: "终端包安装拦截",
        .shimCardSubtitle: "在不修改原工具的前提下，自动检查 npm、npx、uv、pipx 与 Homebrew 等包安装请求",
        .shimEnabledBadge: "已启用",
        .shimDisabledBadge: "未启用",
        .shimEnableAction: "开启安装拦截",
        .shimDisableAction: "关闭安装拦截",
        .shimModeLabel: "当前模式",
        .shimModeA: "模式 A",
        .shimModeB: "模式 B",
        .shimShellRCPathLabel: "Shell 配置文件",
        .shimDirLabel: "拦截入口目录",
        .shimManagedToolsLabel: "受保护命令",
        .shimEnabledToast: "终端包安装拦截已开启",
        .shimDisabledToast: "终端包安装拦截已关闭",

        .simCardTitle: "交互式拦截判定模拟器",
        .simCardSubtitle: "输入测试命令以预览风险评级、拦截原因与模式 A/B 处置结论",
        .simPlaceholder: "输入命令，例如 npx -y reqeusts",
        .simCallerAIToggle: "模拟 AI 调用上下文",
        .simRunAction: "模拟评估",
        .simRunningAction: "评估中…",
        .simVerdictInstallOp: "安装操作",
        .simVerdictNonInstall: "非安装命令",
        .simVerdictWouldPrompt: "将弹窗确认",
        .simVerdictAutoAllow: "直接放行",
        .simVerdictWouldRecord: "写入记录",
        .simVerdictNoRecord: "不写入记录",
        .simPackagesLabel: "解析出的依赖包",
        .simReasonsLabel: "风险判定依据",
        .simGlobalFlag: "全局安装",

        .ledgerCardTitle: "AI 安装拦截记录",
        .ledgerCardSubtitle: "记录所有被安装拦截捕获的命令行装包请求、进程链与审批结果",
        .searchPlaceholderLedger: "搜索工具、包名、命令、AI 客户端或路径…",
        .ledgerFilterAll: "全部记录",
        .ledgerDecisionAllowed: "已记录放行",
        .ledgerDecisionApproved: "用户已批准",
        .ledgerDecisionDenied: "已拦截拒绝",
        .ledgerDecisionBlockedPolicy: "已拦截高危",
        .ledgerDecisionBlockedTimeout: "超时阻断",
        .ledgerClearAction: "清空记录",
        .ledgerClearedToast: "安装拦截记录已清空",
        .ledgerEmptyTitle: "暂无安装拦截记录",
        .ledgerEmptySubtitle: "开启安装拦截后，AI 客户端或终端发起的包安装请求将实时记录于此。",
        .ledgerCallerAI: "AI 调用",
        .ledgerCallerHuman: "终端",
        .ledgerRolledBackBadge: "已回滚",
        .inspectorDecisionLabel: "处置结论",
        .inspectorToolLabel: "执行工具",
        .inspectorCallerLabel: "调用来源",
        .inspectorWorkingDirLabel: "工作目录",
        .inspectorProcessChainLabel: "调用进程链",
        .inspectorPackagesLabel: "涉及软件包",
        .inspectorReasonsLabel: "风险依据",
        .inspectorExitCodeLabel: "退出码",
        .inspectorTimestampLabel: "发生时间",

        .actionPreviewCleanup: "安全清理预览",
        .actionPurgeNpxCache: "清理全部 npx 缓存",
        .actionQuarantineBackups: "隔离备份箱",
        .actionApplyCleanup: "执行安全清理",
        .actionApplyingCleanup: "正在清理…",
        .actionRestoreBackup: "一键原样恢复",
        .actionClose: "关闭",
        .actionCancel: "取消",
        .cleanupSheetTitle: "安全清理预览",
        .cleanupActionRemoveAsset: "移除单个资产",
        .cleanupActionPurgeNpx: "清理 npx 缓存",
        .cleanupOpQuarantineMove: "移入隔离区",
        .cleanupOpEditConfig: "安全编辑配置",
        .cleanupOpUninstallCmd: "包管理器卸载",
        .cleanupReclaimableLabel: "预计释放空间",
        .cleanupItemCountLabel: "待清理项目",
        .cleanupRestorableBadge: "支持隔离备份恢复",
        .cleanupNonRestorableBadge: "不可逆操作",
        .cleanupNotesLabel: "清理说明与注意事项",
        .cleanupNoItemsTitle: "未检测到可清理项目",
        .cleanupNoItemsSubtitle: "当前目标不存在可清理的缓存或配置条目。",
        .cleanupCompletedToast: "安全清理已完成并存入隔离备份箱",
        .cleanupBackupIdLabel: "隔离备份编号",
        .backupsSheetTitle: "隔离备份箱",
        .backupsSheetSubtitle: "所有清理操作均自动存入隔离备份箱，支持随时原样还原",
        .backupsEmptyTitle: "暂无隔离备份记录",
        .backupsEmptySubtitle: "执行安全清理后生成的隔离快照将显示在这里。",
        .backupRestoredBadge: "已恢复",
        .backupRestoredToast: "备份已原样恢复",
        .backupItemCountFormat: "%d 个项目",

        .sandboxTitle: "内核沙箱与后台哨兵",
        .sandboxSubtitle: "配置 Seatbelt 内核级访问围栏、MCP 服务隔离包装与持久化哨兵实时监控",
        .sentinelCardTitle: "后台守护与防窃密",
        .sentinelCardSubtitle: "持续监控开机项与关键配置文件指纹变化，及时捕获静默篡改",
        .sentinelEnabledBadge: "守护中",
        .sentinelDisabledBadge: "已静默",
        .sentinelRunningBadge: "运行中",
        .sentinelStoppedBadge: "未运行",
        .sentinelEnableAction: "启用后台守护",
        .sentinelDisableAction: "停用后台守护",
        .sentinelCheckNowAction: "立即检查",
        .sentinelCheckingAction: "正在检查…",
        .sentinelCanaryToggle: "防窃密诱饵文件",
        .sentinelCanaryPathLabel: "诱饵文件路径",
        .sentinelWatchedCountLabel: "受监控目标",
        .sentinelWatchedListTitle: "受监控目标清单",
        .sentinelWatchedListEmpty: "暂未记录受监控文件，点击右侧「立即检查」即可刷新目标清单。",
        .sentinelAlertCountLabel: "累计告警",
        .sentinelLastCheckLabel: "上次检查",
        .sentinelLastCheckNever: "尚未检查",
        .sentinelIntervalFormat: "每 %d 秒",
        .sentinelLaunchAgentLabel: "后台任务配置路径",
        .sentinelEnabledToast: "后台守护已开启",
        .sentinelDisabledToast: "后台守护已暂停",
        .sentinelCanaryEnabledToast: "防窃密诱饵文件已部署",
        .sentinelCanaryDisabledToast: "防窃密诱饵文件已停用",
        .sentinelCheckCleanToast: "检查完成，未发现文件篡改",
        .sentinelCheckAlertsToastFormat: "检查完成，新发现 %d 条异常告警",
        .sentinelNotificationTitle: "RiskControl 安全告警",
        .sentinelNotificationMultiFormat: "检测到 %d 项变更，最高风险：%@",

        .sentinelAlertsTitle: "实时异常告警",
        .sentinelAlertsSubtitle: "核查变更前后的 SHA-256 指纹、受影响路径与处置建议",
        .sentinelAlertsClearAction: "清空告警",
        .sentinelAlertsClearedToast: "异常告警已清空",
        .sentinelAlertsEmptyTitle: "暂无异常告警",
        .sentinelAlertsEmptySubtitle: "受监控的开机启动项、Shell 脚本、SSH 配置与 MCP 配置当前均与安全快照保持一致。",
        .sentinelChangeAdded: "+新增",
        .sentinelChangeModified: "~变更",
        .sentinelChangeRemoved: "-移除",
        .sentinelChangeCanary: "诱饵触发告警",
        .sentinelCatLaunchAgent: "LaunchAgent",
        .sentinelCatLaunchDaemon: "LaunchDaemon",
        .sentinelCatShellRC: "Shell 脚本",
        .sentinelCatMCPConfig: "MCP 配置",
        .sentinelCatSSHConfig: "SSH 配置",
        .sentinelCatCanary: "防窃密诱饵",
        .inspectorChangeTypeLabel: "变更类型",
        .inspectorOldHashLabel: "变更前 SHA-256",
        .inspectorNewHashLabel: "变更后 SHA-256",

        .sandboxCardTitle: "Seatbelt 内核沙箱围栏",
        .sandboxCardSubtitle: "为高风险 AI 进程与 MCP 服务生成 macOS SBPL 内核策略并即时验证路径与网络边界",
        .sandboxPresetLabel: "隔离强度",
        .sandboxPresetStandard: "标准",
        .sandboxPresetStrict: "严格",
        .sandboxNetLabel: "网络模式",
        .sandboxNetOutbound: "允许出站",
        .sandboxNetLoopback: "仅本地回环",
        .sandboxNetNone: "完全断网",
        .sandboxWorkDirLabel: "授权工作区",
        .sandboxWorkDirPlaceholder: "可选工作区路径，例如 ~/Projects/demo",
        .sandboxRefreshProfileAction: "生成策略",
        .sandboxVerifierTitle: "Seatbelt 规则测试器",
        .sandboxOpFileRead: "读取文件",
        .sandboxOpFileWrite: "写入文件",
        .sandboxOpNetwork: "网络访问",
        .sandboxTargetPlaceholder: "输入路径或主机名，例如 ~/.ssh/id_ed25519",
        .sandboxCheckAction: "测试规则",
        .sandboxCheckingAction: "测试中…",
        .sandboxVerdictAllowed: "ALLOW · 规则允许放行",
        .sandboxVerdictDenied: "DENY · 内核沙箱已阻断访问",
        .sandboxMatchedRuleLabel: "命中 SBPL 规则",
        .sandboxSBPLViewerTitle: "底层 SBPL 策略脚本（高级）",
        .sandboxCopySBPLAction: "复制 SBPL",
        .sandboxDeniedPathsLabel: "受阻断敏感路径",
        .sandboxWritableDirsLabel: "可写入目录",

        .mcpProtectionTitle: "MCP 隔离保护",
        .mcpProtectionSubtitle: "一键为本地 MCP 插件开启隔离保护，或随时无损还原原始命令",
        .mcpWrapAction: "开启隔离",
        .mcpUnwrapAction: "解除隔离",
        .mcpSandboxedBadge: "已隔离",
        .mcpUnwrappedBadge: "未隔离",
        .mcpIneligibleBadge: "无需隔离",
        .mcpEmptyTitle: "未检测到 MCP 插件",
        .mcpEmptySubtitle: "请先执行全局扫描或在 AI 客户端中配置 MCP 插件。",
        .mcpWrappedToastFormat: "已为 %@ 开启隔离保护",
        .mcpUnwrappedToastFormat: "已解除 %@ 的隔离并还原原始配置",
        .mcpWorkDirMenu: "项目目录",
        .mcpWorkDirChoose: "选择可写的项目目录…",
        .mcpWorkDirClear: "取消目录写入权限",
        .mcpWorkDirFormat: "可写目录：%@",
        .mcpWorkDirPanelMessage: "选择允许该插件写入的项目目录。不能选择用户主目录或更上层的目录。",
        .mcpWorkDirPanelPrompt: "允许写入",
        .mcpWorkDirSetToastFormat: "已更新 %@ 的可写目录，重启对应客户端后生效",
        .mcpWorkDirClearedToastFormat: "已取消 %@ 的目录写入权限，重启对应客户端后生效",
        .mcpOriginalCommandLabel: "原始命令",
        .mcpSectionInspectorTitle: "Seatbelt 内核沙箱状态",

        .menuBarShimGuardLabel: "包安装实时拦截",
        .menuBarSentinelLabel: "后台守护与防窃密",
        .menuBarStatusOn: "已开启",
        .menuBarStatusOff: "已暂停",
        .menuBarAlertsCountFormat: "%d 告警",

        .sidebarGroupMonitor: "态势监控",
        .sidebarGroupEngine: "主动防御",
        .sidebarGroupSystem: "系统",
        .sidebarScoreIndexLabel: "安全指数",
        .sidebarGatewayToggleLabel: "AI 安装拦截",
        .sidebarSentinelToggleLabel: "后台守护与防窃密",
        .actionSwitchToNight: "切换至夜间模式",
        .actionSwitchToDay: "切换至日间模式",
        .baselineExplainTitle: "什么是安全快照？",
        .baselineExplainBody: "在你确认电脑处于干净安全状态时拍下一份系统状态快照；之后每次体检都会与该快照自动比对，立即标出任何新增项或异常篡改。",
        .colStatus: "状态",
        .colName: "名称",
        .colCategory: "分类",
        .colVersion: "版本",
        .colSignature: "签名",
        .colSize: "体积",
        .colPath: "路径",
        .colClient: "客户端",
        .colType: "类型",
        .colProtection: "防护",
        .colTime: "时间",
        .colDecision: "处置",

        .topScorePrefix: "安全指数",
        .topScoreGuarding: "守护中",
        .topScoreCaution: "需关注",
        .topScoreRisk: "有风险",
        .topScoreIdle: "待扫描",
        .topScanningStatus: "正在全局扫描…",
        .topLastScannedFormat: "更新于 %@",
        .topSearchTooltip: "全局搜索",
        .topPrefsTooltip: "系统偏好设置",
        .dockFullScan: "全局扫描",
        .dockScanning: "全局扫描中…",
        .dockScanComplete: "扫描完成",
        .scanCompletedToastFormat: "全局扫描完成 · 安全指数 %d · 耗时 %.1fs · 发现 %d 项待关注",
        .scanCompletedClearToastFormat: "全局扫描完成 · 安全指数 %d · 耗时 %.1fs · 未发现风险项",
        .dockTakeBaseline: "拍下安全快照",
        .dockQuarantineVault: "隔离备份箱",

        .flowNode01Tag: "01 · 入口感知",
        .flowNode01Title: "AI 与终端入口",
        .flowNode01TerminalChip: "终端",
        .flowNode01MetricLabel: "今日指令流",
        .flowNode01CountFormat: "%d 次",
        .flowNode01PortsFormat: "%d 个监听端口",

        .flowNode02Tag: "02 · 安装防护",
        .flowNode02Title: "AI 安装拦截",
        .flowNode02Subtitle: "自动审查依赖安装与高危脚本执行请求",
        .flowNode02OnModeA: "ON · 模式 A",
        .flowNode02OnModeB: "ON · 模式 B",
        .flowNode02Paused: "已暂停",
        .flowNode02RecordedFormat: "已记录 %d 次安装",
        .flowNode02BlockedFormat: "拦截 %d 次高危",
        .flowNode02ClearPill: "运行平稳",

        .flowNode03Tag: "03 · 插件与软件",
        .flowNode03Title: "AI 插件与软件隔离",
        .flowNode03Subtitle: "管理已装软件、开机项，并为 MCP 插件开启隔离保护",
        .flowNode03PendingCleanupFormat: "%d 项待清理",
        .flowNode03HealthyPill: "状态良好",
        .flowNode03SandboxProtected: "MCP 隔离保护已开启",
        .flowNode03SandboxUnwrappedFormat: "%d 个 MCP 未隔离",

        .flowNode04Tag: "04 · 密码安全",
        .flowNode04Title: "1Password 与密码安全",
        .flowNode04Subtitle: "检查浏览器密码、1Password 与 SSH 私钥安全",
        .flowNode04IsolatedFooter: "1Password · 钥匙串 · SSH 已隔离保护",
        .flowNode04AlertFooterFormat: "发现 %d 项凭据风险待核查",

        .flowBypassBaselineTitle: "系统安全快照",
        .flowBypassBaselineNoSnapshot: "尚未拍快照",
        .flowBypassBaselineStampFormat: "%@ 快照",
        .flowBypassBaselineExplain: "记录确认安全时的系统状态，自动对比后续新增与篡改",
        .flowBypassBaselineCompareLabel: "较上次快照：",
        .flowBypassBaselineAddedFormat: "+%d 新增",
        .flowBypassBaselineModifiedFormat: "%d 篡改",

        .flowBypassSentinelTitle: "后台守护与防窃密",
        .flowBypassSentinelGuarding: "守护中",
        .flowBypassSentinelSilenced: "已静默",
        .flowBypassSentinelAlertPillFormat: "%d 条告警",
        .flowBypassSentinelSubtitle: "定时检查启动项、配置文件与防窃密诱饵文件",
        .flowBypassSentinelCanaryLabel: "防窃密诱饵状态",
        .flowBypassSentinelCanaryIntact: "完整未触发",
        .flowBypassSentinelCanaryTriggered: "诱饵已被触发",
        .flowBypassSentinelCanaryOff: "诱饵未部署",

        .overlayEscClose: "Esc 关闭",
        .focusEntryTitle: "AI 与终端入口",
        .focusEntrySearchPlaceholder: "搜索进程名、端口或路径…",
        .focusEntryFooterNote: "实时汇总本机已安装的 AI 客户端与活跃网络监听端口",
        .focusEntrySigGuideTitle: "为什么部分程序（如 Homebrew 工具）会显示未签名？",
        .focusEntrySigGuideSummary: "签名是 macOS 验证程序来源的数字身份证；Homebrew 等开源命令行工具常为本地临时签名，来源可信即可放心。",
        .focusEntrySigGuideExpand: "展开说明",
        .focusEntrySigGuideCollapse: "收起说明",
        .focusEntrySigWhatTitle: "什么是签名",
        .focusEntrySigWhatBody: "macOS 验证程序发布者身份与文件未被篡改的数字身份证。",
        .focusEntrySigWhyTitle: "为何部分无签名",
        .focusEntrySigWhyBody: "Homebrew 等开源命令行工具（如 cloudflared）常为本地临时签名，不含 Apple 开发者证书。",
        .focusEntrySigWorryTitle: "需不需要担心",
        .focusEntrySigWorryBody: "位于 /opt/homebrew 且主动安装的知名工具通常安全；陌生路径或 0.0.0.0 监听需警惕。",
        .focusEntrySigActionTitle: "建议如何处理",
        .focusEntrySigActionBody: "点右侧文件夹图标核对路径；确认无需使用时及时停用卸载，并拍下安全快照。",
        .focusGatewayTitle: "AI 安装拦截",
        .focusGatewayTabGateway: "拦截防护",
        .focusGatewayTabLedger: "安装拦截记录",
        .focusGatewayTabNetwork: "入口与网络监听",
        .focusGatewaySearchPlaceholder: "搜索包名、进程链或端口…",
        .focusGatewayModeAInline: "模式 A · 自动记录并拦截高危",
        .focusGatewayModeBInline: "模式 B · 全部弹窗审批",
        .focusGatewaySimulateBtn: "测试拦截效果",
        .focusGatewayFooterNote: "所有拦截记录与安装快照均本地留存，支持随时追溯与导出",
        .focusGatewayExportLedger: "导出记录",
        .focusGatewayExportEmptyHint: "暂无安装拦截记录可导出",
        .focusGatewayRefreshStatus: "刷新状态",
        .focusGatewayLedgerExportedToast: "安装拦截记录已导出",
        .focusGatewayProtectedToolsLabel: "受保护命令",
        .focusGatewayGuideTitle: "安装拦截是如何保护终端与 AI 的？会影响原有开发环境吗？",
        .focusGatewayGuideSummary: "在装包命令前自动进行安全检查，不修改原有开发工具，关闭开关即无痕恢复。",
        .focusGatewayGuideHowTitle: "工作原理",
        .focusGatewayGuideHowBody: "接管 brew、npm、npx、pip、uv 等装包入口，先做安全检查再放行；不修改原工具，关闭开关即无痕恢复。",
        .focusGatewayGuideRisksTitle: "拦截哪些风险",
        .focusGatewayGuideRisksBody: "自动识别仿冒包名（如把 requests 拼成 reqeusts 的投毒包）、未锁版本动态拉取与高危安装脚本。",
        .focusGatewayGuideModesTitle: "模式 A 与模式 B",
        .focusGatewayGuideModesBody: "模式 A 推荐日常开启，低风险静默记录、高危才弹窗拦截；模式 B 每次 AI 装包均需你弹窗确认。",
        .focusGatewayGuideSimTitle: "策略模拟测试卡",
        .focusGatewayGuideSimBody: "展开下方独立「策略模拟测试」卡片，输入任意安装命令并选择发起方，无需实际执行即可预览放行或拦截效果。",
        .focusGatewaySimCardTitle: "策略模拟测试",
        .focusGatewaySimDryRunBadge: "仅演练 · 不实际执行",
        .focusGatewaySimExpand: "展开测试",
        .focusGatewaySimCollapse: "收起",
        .focusGatewaySimCallerLabel: "发起方",
        .focusGatewaySimCallerAI: "AI 助手",
        .focusGatewaySimCallerTerminal: "手动终端",

        .focusAssetsTitle: "AI 插件与软件隔离",
        .focusAssetsTabMCP: "MCP 与 AI 插件",
        .focusAssetsTabSoftware: "已装软件与缓存",
        .focusAssetsTabPersistence: "开机启动项",
        .focusAssetsSearchPlaceholder: "搜索插件名、软件或路径…",
        .focusAssetsWrapOne: "开启隔离",
        .focusAssetsSandboxedTag: "已隔离",
        .focusAssetsCheckPolicy: "查看策略",
        .focusAssetsWrapAllBtn: "一键隔离全部 MCP",
        .focusAssetsWrappingAllBtn: "正在开启隔离…",
        .focusAssetsAllWrappedToast: "已为全部可用 MCP 插件开启隔离保护",
        .focusAssetsFooterSafeTip: "所有清理操作均自动存入隔离备份箱，支持随时原样还原",
        .focusAssetsGuideTitle: "什么是 MCP 隔离保护？会影响插件正常使用吗？",
        .focusAssetsGuideSummary: "基于 macOS 系统级沙箱限制插件访问敏感目录，写入权限可按项目目录单独开放，随时可无损解除。",
        .focusAssetsGuideHowTitle: "如何实现隔离",
        .focusAssetsGuideHowBody: "基于 macOS 系统级沙箱机制包装 MCP 启动命令，不改动原程序文件，拦截对敏感目录的读写。",
        .focusAssetsGuideImpactTitle: "会影响正常使用吗",
        .focusAssetsGuideImpactBody: "插件仍可读取普通文件，但读不到密码库、SSH 私钥、环境变量文件等敏感内容；需要写入项目时，在插件右侧的「项目目录」中指定。",
        .focusAssetsGuideScopeTitle: "为何仅部分支持",
        .focusAssetsGuideScopeBody: "只有以独立进程运行的本地 MCP 插件支持隔离；纯配置或提示词类「技能」「插件」无需隔离。",
        .focusAssetsGuideRestoreTitle: "清理能否还原",
        .focusAssetsGuideRestoreBody: "所有清理操作都会自动备份到「隔离备份箱」，随时可一键原样恢复。",
        .focusAssetsFilterAll: "全部",
        .focusAssetsFilterUnisolated: "未隔离",
        .focusAssetsFilterIsolated: "已隔离",
        .focusAssetsFilterOther: "技能与插件",

        .focusVaultTitle: "1Password 与密码安全",
        .focusVaultTabCredentials: "1Password 与密钥体检",
        .focusVaultTabProtectedPaths: "受保护金库禁区",
        .focusVaultTabSSH: "SSH 私钥卫生",
        .focusVaultRecheckBtn: "重新核验凭据",
        .focusVaultManagePathsBtn: "管理受保护目录",
        .focusVaultFooterPrivacyNote: "RiskControl 仅校验文件权限与配置结构，绝不读取或上传任何真实密码与私钥内容",
        .focusVaultGuideTitle: "为什么建议关闭浏览器密码库，并配合 1Password CLI 与 SSH Agent？",
        .focusVaultGuideSummary: "集中托管密码与私钥可大幅降低明文泄露风险；「优化建议」仅用于进阶加固，不代表已遭入侵。",
        .focusVaultGuideBrowserTitle: "浏览器密码库风险",
        .focusVaultGuideBrowserBody: "浏览器内置密码库易受恶意扩展或窃密木马批量读取；建议关闭自动保存并改由 1Password 集中加密托管。",
        .focusVaultGuideCLITitle: "1Password CLI 与 SSH Agent",
        .focusVaultGuideCLIBody: "开启后可在命令行与 Git 操作时按需通过生物识别解锁密钥，无需在 .env 或磁盘中留存明文私钥。",
        .focusVaultGuidePathsTitle: "受保护目录如何生效",
        .focusVaultGuidePathsBody: "添加到受保护目录列表的敏感路径会被纳入审计，并在开启 MCP 隔离保护时由系统沙箱自动拦截读写。",
        .focusVaultGuideLevelsTitle: "风险告警与优化建议",
        .focusVaultGuideLevelsBody: "「失败」与「告警」表示存在明文泄露或权限过宽，需及时修复；「优化建议」仅为进阶安全提示，不计入风险告警。",

        .focusBypassTitle: "旁路闭环 · 系统安全快照 & 后台守护与防窃密",
        .focusSnapshotTitle: "系统安全快照",
        .focusSnapshotSearchPlaceholder: "搜索快照变更项或路径…",
        .focusSentinelTitle: "后台守护与防窃密",
        .focusBypassTabBaseline: "安全快照对比",
        .focusBypassTabSentinel: "后台守护与防窃密",
        .focusBypassTabSeatbelt: "隔离保护规则（基于 macOS Seatbelt）",
        .focusBypassLiveListening: "实时监听中",
        .focusBypassTakeNewBaseline: "拍下新快照",
        .focusBypassQuickRuleTest: "Seatbelt 沙箱规则快速测试",
        .focusBypassRunRuleTest: "测试规则",
        .focusSentinelGuideTitle: "什么是后台守护与防窃密诱饵文件？定时检查会监控什么？",
        .focusSentinelGuideSummary: "定时核对启动项与关键配置是否被改动，并利用预先放置的伪装密钥文件感知异常偷读行为。",
        .focusSentinelGuideWatchTitle: "后台守护做什么",
        .focusSentinelGuideWatchBody: "通过轻量级 macOS 后台任务定期校验关键配置文件的 SHA-256 指纹，关闭主窗口后也能持续静默守护。",
        .focusSentinelGuideDecoyTitle: "什么是防窃密诱饵文件",
        .focusSentinelGuideDecoyBody: "一份预先放在本地、你自己不会打开的伪装密钥文件；一旦有恶意脚本或异常进程偷偷读取或篡改它，就会立刻触发高危告警。",
        .focusSentinelGuideScopeTitle: "定时检查范围",
        .focusSentinelGuideScopeBody: "覆盖用户与系统级开机启动项、Shell 启动脚本、AI 客户端 MCP 配置、SSH 配置文件以及防窃密诱饵文件。",
        .focusSentinelGuideAlertTitle: "触发告警后如何处理",
        .focusSentinelGuideAlertBody: "先核对告警路径与变更前后的哈希差异；确认是本人升级软件所致可拍下新快照，若属陌生篡改请立即断网并轮换密钥。",
        .focusSeatbeltGuideTitle: "什么是 macOS Seatbelt 隔离规则与 SBPL 策略脚本？怎么看、怎么用？",
        .focusSeatbeltGuideSummary: "Seatbelt 是 macOS 系统内置的内核级沙箱机制，SBPL 是它的底层规则语法；日常只需选强度并用底部工具验证即可。",
        .focusSeatbeltGuideWhatTitle: "什么是 Seatbelt",
        .focusSeatbeltGuideWhatBody: "Seatbelt 是 macOS 原生内核级沙箱引擎，可在系统底层强制约束进程能访问哪些文件与网络，被隔离的插件无法自行绕过。",
        .focusSeatbeltGuideUsageTitle: "如何选用隔离强度与网络策略",
        .focusSeatbeltGuideUsageBody: "「标准」放行常规运行所需目录并封锁敏感路径，「严格」进一步收紧读写范围；网络可按需设为允许出站、仅本地回环或完全断网。",
        .focusSeatbeltGuideSBPLTitle: "什么是 SBPL 策略脚本",
        .focusSeatbeltGuideSBPLBody: "SBPL（Sandbox Profile Language）是 Seatbelt 使用的类 Scheme 规则语法；日常无需手写，系统会根据上方选项自动生成。",
        .focusSeatbeltGuideRulesTitle: "如何读懂 SBPL 规则",
        .focusSeatbeltGuideRulesBody: "deny file-read* 表示禁止读取敏感目录，allow 用于放行工作区与常规调用，subpath 表示匹配整个目录树及其全部子文件。",
        .focusSeatbeltSBPLInlineExplain: "语法速读：version 1 声明规则版本；allow default 默认放行常规调用；deny file-read* 配合 subpath 强制禁止读取指定敏感目录树。",
        .focusSeatbeltExpandScript: "展开脚本",
        .focusSeatbeltCollapseScript: "收起脚本",

        .prefsTitle: "系统偏好设置",
        .prefsAppearanceTitle: "外观主题",
        .prefsLanguageTitle: "界面语言",
        .prefsInterceptModeTitle: "AI 安装与命令拦截模式",
        .prefsModeACardTitle: "模式 A · 自动记录并拦截高危",
        .prefsModeACardDesc: "低风险静默放行并留痕，高危行为即时阻断。",
        .prefsModeBCardTitle: "模式 B · 所有 AI 安装均弹窗审批",
        .prefsModeBCardDesc: "每次 npx、pip 或 mcp 安装均需手动确认。",
        .prefsResidentSection: "常驻与程序坞设置",
        .prefsLaunchAtLogin: "开机自动启动",
        .prefsKeepMenuBarIcon: "保留顶部菜单栏图标",
        .prefsHideDockIcon: "隐藏 Dock 图标，仅菜单栏轻量常驻",

        .searchModalPlaceholder: "搜索 MCP、软件、凭据、快照或安装记录…",
        .searchGroupMCP: "MCP 插件与隔离",
        .searchGroupVault: "核心凭据金库体检",
        .searchGroupLedger: "AI 安装拦截记录",
        .searchGroupPersistence: "开机启动项与安全快照",
        .searchJumpNode01: "跳转节点 01",
        .searchJumpNode02: "跳转节点 02",
        .searchJumpNode03: "跳转节点 03",
        .searchJumpNode04: "跳转节点 04",
        .searchJumpBypass: "查看快照对比",
        .searchJumpSentinel: "查看哨兵告警",
        .searchEmptyPrompt: "键入名称、路径、客户端或端口即可直达对应节点",
        .searchNoResult: "未找到匹配的安全条目",

        .cleanupModalCombinedTitle: "安全清理预览 & 隔离备份箱",
        .cleanupApplyWithBackupBtn: "备份并执行清理",
        .cleanupQuarantinedListTitle: "已隔离备份记录",
        .cleanupRestoreOneClick: "一键原样恢复",
        .cleanupPendingCountFormat: "待清理 %d 项",

        .menuBarAllClearSubtitle: "全链路快照比对正常 · 无未决高危",
        .menuBarCriticalSubtitleFormat: "发现 %d 项严重风险待处置",
        .menuBarModeASubtitle: "ON · 模式 A",
        .menuBarModeBSubtitle: "ON · 模式 B",
        .menuBarLowPowerRunning: "ON · 低功耗运行",
        .menuBarOpenCanvas: "主界面",
        .menuBarHideWindow: "隐藏主窗口",
        .menuBarHideDockIcon: "隐藏 Dock 图标",
        .menuBarShowDockIcon: "显示 Dock 图标",
        .menuBarShowDockToggle: "显示 Dock 图标",
        .menuBarToggleDockIcon: "隐藏 / 显示 Dock 图标",
        .menuBarQuitFull: "退出",
        .dockHiddenToast: "已隐藏 Dock 图标，可在顶部菜单栏继续使用",
        .dockShownToast: "已恢复显示 Dock 图标",
        .launchAtLoginEnabledToast: "已开启开机自动启动",
        .launchAtLoginDisabledToast: "已关闭开机自动启动",

        .trustStatusTrusted: "已信任",
        .trustStatusChanged: "指纹已变更",
        .trustActionTrust: "信任",
        .trustActionUntrust: "取消信任",
        .trustActionRetrust: "重新信任",
        .trustAddedToastFormat: "已绑定 SHA-256 指纹并信任 %@",
        .trustRemovedToastFormat: "已取消信任 %@",
        .prefsTrustedBinariesTitle: "已信任程序指纹",
        .prefsTrustedBinariesSubtitle: "绑定路径与 SHA-256 指纹；文件升级或被篡改时信任自动失效",
        .prefsTrustedBinariesEmpty: "暂无已信任的无签名程序",
        .prefsTrustedBinariesRevoke: "撤销",

        .entryFilterAll: "全部",
        .entryFilterUnsigned: "未签名",
        .entryFilterTrusted: "已信任",
        .entryFilterChanged: "指纹已变更",
        .entryFilterSigned: "已签名",
        .entrySortLabel: "排序",
        .entrySortRisk: "风险优先",
        .entrySortName: "按名称",
        .entrySortAddress: "按端口/地址",
        .entryDetailTrustedFingerprintLabel: "已信任指纹",
        .entryDetailChangedWarning: "文件 SHA-256 指纹已与已信任记录不一致；若为手动升级，请核对路径后点击右侧「重新信任」",
        .entryDetailCurrentHashLabel: "当前指纹",
        .entryDetailSignerLabel: "签名方",
        .entryDetailSignedVerified: "已通过 Apple / 开发者代码签名验证",
        .entryDetailUnsignedNotice: "未检测到 Apple 开发者证书签名；核对路径可信后可点击右侧「信任」绑定 SHA-256 指纹",

        .softwareFilterPendingCleanup: "待清理",
        .persistenceFilterUntrusted: "未信任",
        .persistenceFilterSeverityAll: "全部等级",
        .persistenceSeverityMenuLabel: "安全等级"
    ]

    static let enTable: [L10nKey: String] = [
        .appName: "RiskControl",
        .appSubtitle: "macOS Endpoint & AI Security Console",
        .navOverview: "Overview",
        .navPersistence: "Persistence",
        .navSoftware: "Software & Packages",
        .navAIAssets: "AI Assets",
        .navCredentials: "Credentials",
        .navGateway: "Install Guard & Log",
        .navSandbox: "Sandbox & Sentinel",
        .navSettings: "Policy & Settings",
        .sidebarScoreLabel: "Security Score",
        .sidebarLastScanNever: "Not scanned yet",

        .actionScanNow: "Global Scan",
        .actionScanning: "Scanning…",
        .actionSaveBaseline: "Take Snapshot",
        .actionRefresh: "Refresh",
        .actionShowInspector: "Show Inspector",
        .actionHideInspector: "Hide Inspector",
        .actionCopyPath: "Copy Path",
        .actionCopied: "Copied",
        .actionRevealInFinder: "Reveal in Finder",
        .actionCopyEvidence: "Copy Masked Evidence",
        .actionOpenMainWindow: "Open Main Canvas",
        .actionQuit: "Quit RiskControl",
        .actionAddPath: "Add Protected Path",
        .actionBrowseFolder: "Browse…",
        .actionSavePolicy: "Save Policy",
        .actionOpenFullDiskAccess: "Full Disk Access",

        .languageLabel: "Language",
        .languageSystem: "System Default",
        .languageZhHans: "Simplified Chinese",
        .languageEn: "English",
        .appearanceLabel: "Appearance",
        .appearanceSystem: "System",
        .appearanceLight: "Day Mode",
        .appearanceDark: "Night Mode",

        .severityAll: "All Severities",
        .severityCritical: "Critical",
        .severityHigh: "High",
        .severityMedium: "Medium",
        .severityLow: "Low",
        .severityInfo: "Info",

        .statusAll: "All Statuses",
        .statusPass: "Pass",
        .statusWarn: "Warning",
        .statusFail: "Fail",
        .statusInfo: "Suggestion",
        .statusManualVerify: "Manual Verify",

        .overviewTitle: "Security Overview",
        .securityScoreTitle: "Overall Security Score",
        .scoreGradeHealthy: "Guarding",
        .scoreGradeCaution: "Needs Review",
        .scoreGradeRisk: "At Risk",
        .hostMetadataLabel: "Endpoint",
        .scanDurationLabel: "Scan Duration",
        .dimensionBreakdownTitle: "Five-Dimension Risk Posture",
        .dimLatentRisk: "Latent Persistence",
        .dimLatentRiskDesc: "LaunchAgents, LaunchDaemons, Cron jobs, Shell RC, and listening ports",
        .dimSoftwareSprawl: "Software Sprawl",
        .dimSoftwareSprawlDesc: "macOS apps, Homebrew packages, and global runtime managers",
        .dimAISupplyChain: "AI Supply Chain",
        .dimAISupplyChainDesc: "Unpinned npx, uv, and dynamic MCP execution chains",
        .dimAIShadowAssets: "AI Shadow Assets",
        .dimAIShadowAssetsDesc: "MCP servers, Skills, Plugins, Hooks, and Sidecars across clients",
        .dimCredentialSafety: "Credential Safety",
        .dimCredentialSafetyDesc: "1Password custody, SSH permissions, and plaintext secret checks",
        .baselineSectionTitle: "Snapshot Diff",
        .baselineNoBaseline: "No security snapshot taken yet. Take a snapshot to track added, modified, and removed items.",
        .baselineLatestLabel: "Snapshot",
        .baselineAdded: "Added",
        .baselineModified: "Modified",
        .baselineRemoved: "Removed",
        .baselineHistoryCount: "Saved Snapshots",
        .baselineSavedToast: "Security snapshot saved",
        .priorityFindingsTitle: "Priority Findings",
        .warningsSectionTitle: "Scanner & Permission Warnings",
        .searchPlaceholderFindings: "Search finding title, path, or remediation…",

        .persistenceTitle: "Persistence & Auto-Start",
        .persistenceSubtitle: "Audit background daemons, login items, shell hooks, and listening sockets",
        .searchPlaceholderPersistence: "Search name, path, command, or signer…",
        .catAll: "All Categories",
        .catUserLaunchAgent: "User LaunchAgent",
        .catSystemLaunchAgent: "System LaunchAgent",
        .catLaunchDaemon: "LaunchDaemon",
        .catCron: "Cron Job",
        .catShellRC: "Shell RC",
        .catListeningPort: "Listening Port",
        .catNetworkProcess: "Network Process",
        .badgeSigned: "Signed",
        .badgeUnsigned: "Unsigned",
        .badgeRunAtLoad: "RunAtLoad",

        .softwareTitle: "Software & Shadow Packages",
        .softwareSubtitle: "Inventory macOS apps, Homebrew, npm, npx, uv, pipx, and local binaries",
        .searchPlaceholderSoftware: "Search software name, version, or path…",
        .ecoAll: "All Ecosystems",
        .ecoMacOSApp: "macOS App",
        .ecoHomebrewFormula: "Homebrew Formula",
        .ecoHomebrewCask: "Homebrew Cask",
        .ecoNPMGlobal: "npm Global",
        .ecoNPXCache: "npx Cache",
        .ecoUVTool: "uv Tool",
        .ecoPipx: "pipx Tool",
        .ecoLocalBin: "Local Binary",
        .filterInstallHookOnly: "Has Install Hook",
        .filterStaleOnly: "Stale Only",
        .badgeInstallHook: "Install Hook",
        .badgeStale: "Stale",
        .badgeNoSignature: "Unsigned",

        .aiAssetsTitle: "AI Client Asset Inventory",
        .aiAssetsSubtitle: "Unified governance for MCP servers, Skills, Plugins, Hooks, and Sidecars",
        .searchPlaceholderAI: "Search asset name, client, command, or env key…",
        .clientAll: "All Clients",
        .clientAntigravity: "Antigravity",
        .clientClaude: "Claude",
        .clientCursor: "Cursor",
        .clientCodex: "Codex",
        .clientWindsurf: "Windsurf",
        .clientAgentsShared: "Shared Agents",
        .aiTypeAll: "All Types",
        .aiTypeMCPServer: "MCP Server",
        .aiTypeSkill: "Skill",
        .aiTypePlugin: "Plugin",
        .aiTypeHook: "Hook",
        .aiTypeSidecar: "Sidecar Task",
        .badgeUnpinned: "Unpinned",
        .labelEnvVarCount: "Env Keys",

        .credentialsTitle: "1Password & Credential Guard",
        .credentialsSubtitle: "Verify secret vault custody, SSH key permissions, and masked configs",
        .searchPlaceholderCredentials: "Search check title, path, or masked detail…",
        .credCatAll: "All Checks",
        .credCat1Password: "1Password",
        .credCatMCPSecret: "MCP Secrets",
        .credCatShellSecret: "Shell Secrets",
        .credCatSSHKey: "SSH Keys",
        .credCatEnvFile: "Env Files",

        .settingsTitle: "Policy & Settings",
        .settingsSubtitle: "Configure language, appearance, AI interception, and protected paths",
        .settingsGeneralSection: "General Preferences",
        .settingsInterceptionSection: "AI Install & Command Interception",
        .settingsModeALabel: "Mode A · Auto-log & Block High-Risk",
        .settingsModeADesc: "Allow low-risk silently with logging; block high-risk immediately.",
        .settingsModeBLabel: "Mode B · Prompt All AI Installs",
        .settingsModeBDesc: "Require manual approval for every npx, pip, or mcp install.",
        .settingsRecordAllAI: "Record all AI asset changes",
        .settingsPromptHighRisk: "Prompt on high-risk actions",
        .settingsProtectedPathsSection: "Protected Vault Paths",
        .settingsProtectedPathsDesc: "Access to these sensitive directories by AI tools or untrusted processes is audited and guarded:",
        .settingsNewPathPlaceholder: "Enter a directory or file path, e.g. ~/.gnupg",
        .settingsPermissionsSection: "macOS Privacy Permissions",
        .settingsFullDiskAccessDesc: "Grant Full Disk Access to inspect Safari databases, system LaunchDaemons, and protected directories.",
        .settingsPolicySavedToast: "Policy saved to engine",

        .inspectorTitle: "Inspector",
        .inspectorEmptyTitle: "No Item Selected",
        .inspectorEmptySubtitle: "Select any item to inspect full details and remediation.",
        .inspectorSummaryLabel: "Summary",
        .inspectorPathLabel: "File Path",
        .inspectorCommandLabel: "Command",
        .inspectorArgsLabel: "Arguments",
        .inspectorTransportLabel: "Transport",
        .inspectorEnvKeysLabel: "Declared Environment Keys",
        .inspectorHashLabel: "SHA-256 Digest",
        .inspectorSignatureLabel: "Code Signature & Launch Flags",
        .inspectorProcessLabel: "Process & Socket",
        .inspectorEvidenceLabel: "Masked Evidence",
        .inspectorRemediationLabel: "Remediation",
        .inspectorMetadataLabel: "Metadata",
        .inspectorScannerLabel: "Scanner",
        .inspectorCategoryLabel: "Category",
        .inspectorClientLabel: "Client",
        .inspectorEcosystemLabel: "Ecosystem",
        .inspectorVersionLabel: "Version",
        .inspectorSizeLabel: "Size",
        .inspectorModifiedLabel: "Last Modified",

        .emptyNoReportTitle: "Awaiting Scan Report",
        .emptyNoReportSubtitle: "Click Global Scan below to audit macOS persistence, software sprawl, AI assets, and vault safety.",
        .emptyNoMatchesTitle: "No Matching Items",
        .emptyNoMatchesSubtitle: "Try clearing the search query or switching filter pills.",
        .emptyAllClearTitle: "All Clear",
        .emptyAllClearSubtitle: "No issues detected in this view.",
        .errorBannerTitle: "Action Failed",
        .menuBarScoreFormat: "Score %d",
        .menuBarCriticalCountFormat: "Critical: %d",
        .menuBarHighCountFormat: "High: %d",
        .menuBarLastScanFormat: "Last scan: %@",

        .gatewayTitle: "AI Install Guard & Log",
        .gatewaySubtitle: "Manage package install guard, simulate risk verdicts, and inspect AI install logs",
        .shimCardTitle: "Package Install Guard",
        .shimCardSubtitle: "Inspect npm, npx, uv, pipx, and Homebrew install requests before execution without altering native tools",
        .shimEnabledBadge: "Enabled",
        .shimDisabledBadge: "Disabled",
        .shimEnableAction: "Enable Install Guard",
        .shimDisableAction: "Disable Install Guard",
        .shimModeLabel: "Active Mode",
        .shimModeA: "Mode A",
        .shimModeB: "Mode B",
        .shimShellRCPathLabel: "Shell RC Path",
        .shimDirLabel: "Guard Entry Directory",
        .shimManagedToolsLabel: "Protected Tools",
        .shimEnabledToast: "Package install guard enabled",
        .shimDisabledToast: "Package install guard disabled",

        .simCardTitle: "Interactive Interception Simulator",
        .simCardSubtitle: "Enter a sample command to preview risk scoring, reasons, and Mode A/B verdict",
        .simPlaceholder: "Enter command, e.g. npx -y reqeusts",
        .simCallerAIToggle: "Simulate AI caller context",
        .simRunAction: "Simulate",
        .simRunningAction: "Simulating…",
        .simVerdictInstallOp: "Install Operation",
        .simVerdictNonInstall: "Non-Install Command",
        .simVerdictWouldPrompt: "Would Prompt User",
        .simVerdictAutoAllow: "Auto-Allow",
        .simVerdictWouldRecord: "Logged to Install Log",
        .simVerdictNoRecord: "Not Logged",
        .simPackagesLabel: "Detected Packages",
        .simReasonsLabel: "Risk Reasons",
        .simGlobalFlag: "Global Install",

        .ledgerCardTitle: "AI Install Log",
        .ledgerCardSubtitle: "Review package install requests, process chains, and approval verdicts captured by Install Guard",
        .searchPlaceholderLedger: "Search tool, package, command, AI agent, or path…",
        .ledgerFilterAll: "All",
        .ledgerDecisionAllowed: "Allowed",
        .ledgerDecisionApproved: "Approved by User",
        .ledgerDecisionDenied: "Denied by User",
        .ledgerDecisionBlockedPolicy: "Blocked High-Risk",
        .ledgerDecisionBlockedTimeout: "Blocked on Timeout",
        .ledgerClearAction: "Clear Log",
        .ledgerClearedToast: "Install log cleared",
        .ledgerEmptyTitle: "No Install Events Yet",
        .ledgerEmptySubtitle: "Once Install Guard is enabled, package install requests from AI clients or terminals appear here.",
        .ledgerCallerAI: "AI Caller",
        .ledgerCallerHuman: "Terminal",
        .ledgerRolledBackBadge: "Rolled Back",
        .inspectorDecisionLabel: "Decision",
        .inspectorToolLabel: "Tool",
        .inspectorCallerLabel: "Caller",
        .inspectorWorkingDirLabel: "Working Directory",
        .inspectorProcessChainLabel: "Process Chain",
        .inspectorPackagesLabel: "Packages",
        .inspectorReasonsLabel: "Risk Reasons",
        .inspectorExitCodeLabel: "Exit Code",
        .inspectorTimestampLabel: "Timestamp",

        .actionPreviewCleanup: "Preview Cleanup",
        .actionPurgeNpxCache: "Purge npx Caches",
        .actionQuarantineBackups: "Quarantine Vault",
        .actionApplyCleanup: "Apply Safe Cleanup",
        .actionApplyingCleanup: "Cleaning…",
        .actionRestoreBackup: "Restore",
        .actionClose: "Close",
        .actionCancel: "Cancel",
        .cleanupSheetTitle: "Safe Cleanup Preview",
        .cleanupActionRemoveAsset: "Remove Asset",
        .cleanupActionPurgeNpx: "Purge npx Cache",
        .cleanupOpQuarantineMove: "Quarantine Move",
        .cleanupOpEditConfig: "Edit Config",
        .cleanupOpUninstallCmd: "Uninstall Command",
        .cleanupReclaimableLabel: "Estimated Reclaimable",
        .cleanupItemCountLabel: "Items to Clean",
        .cleanupRestorableBadge: "Restorable Backup",
        .cleanupNonRestorableBadge: "Non-Restorable",
        .cleanupNotesLabel: "Cleanup Notes",
        .cleanupNoItemsTitle: "No Cleanable Items Found",
        .cleanupNoItemsSubtitle: "No matching cache directories or configuration entries were found.",
        .cleanupCompletedToast: "Safe cleanup completed and backed up",
        .cleanupBackupIdLabel: "Backup ID",
        .backupsSheetTitle: "Quarantine Vault",
        .backupsSheetSubtitle: "All cleanup actions are automatically stored in the Quarantine Vault for instant restore",
        .backupsEmptyTitle: "No Quarantine Backups",
        .backupsEmptySubtitle: "Snapshots created before safe cleanup actions will appear here.",
        .backupRestoredBadge: "Restored",
        .backupRestoredToast: "Backup restored successfully",
        .backupItemCountFormat: "%d items",

        .sandboxTitle: "Sandbox & Sentinel",
        .sandboxSubtitle: "Configure Seatbelt kernel isolation fences, MCP server wrapping, and background sentinel monitoring",
        .sentinelCardTitle: "Background Sentinel & Canary Tripwire",
        .sentinelCardSubtitle: "Continuously monitor persistence entries and sensitive files via LaunchAgent to detect silent tampering",
        .sentinelEnabledBadge: "Guarding",
        .sentinelDisabledBadge: "Silenced",
        .sentinelRunningBadge: "Running",
        .sentinelStoppedBadge: "Stopped",
        .sentinelEnableAction: "Enable Sentinel",
        .sentinelDisableAction: "Disable Sentinel",
        .sentinelCheckNowAction: "Check Now",
        .sentinelCheckingAction: "Checking…",
        .sentinelCanaryToggle: "Anti-Theft Decoy File",
        .sentinelCanaryPathLabel: "Canary File Path",
        .sentinelWatchedCountLabel: "Watched Targets",
        .sentinelWatchedListTitle: "Monitored Targets",
        .sentinelWatchedListEmpty: "No monitored targets recorded yet. Click Check Now to populate the list.",
        .sentinelAlertCountLabel: "Alerts",
        .sentinelLastCheckLabel: "Last Check",
        .sentinelLastCheckNever: "Never",
        .sentinelIntervalFormat: "Every %ds",
        .sentinelLaunchAgentLabel: "LaunchAgent Path",
        .sentinelEnabledToast: "Background sentinel enabled",
        .sentinelDisabledToast: "Background sentinel silenced",
        .sentinelCanaryEnabledToast: "Canary tripwire deployed",
        .sentinelCanaryDisabledToast: "Canary tripwire disabled",
        .sentinelCheckCleanToast: "Check complete, no tampering detected",
        .sentinelCheckAlertsToastFormat: "Check complete, %d new alert(s) detected",
        .sentinelNotificationTitle: "RiskControl Security Alert",
        .sentinelNotificationMultiFormat: "Detected %d changes; highest severity: %@",

        .sentinelAlertsTitle: "Sentinel Alerts",
        .sentinelAlertsSubtitle: "Inspect before/after SHA-256 hashes, affected path, and remediation",
        .sentinelAlertsClearAction: "Clear Alerts",
        .sentinelAlertsClearedToast: "Sentinel alerts cleared",
        .sentinelAlertsEmptyTitle: "No Sentinel Alerts",
        .sentinelAlertsEmptySubtitle: "All watched LaunchAgents, Shell RC files, SSH keys, and MCP configs match snapshot hashes.",
        .sentinelChangeAdded: "+Added",
        .sentinelChangeModified: "~Modified",
        .sentinelChangeRemoved: "-Removed",
        .sentinelChangeCanary: "Canary Alert",
        .sentinelCatLaunchAgent: "LaunchAgent",
        .sentinelCatLaunchDaemon: "LaunchDaemon",
        .sentinelCatShellRC: "Shell RC",
        .sentinelCatMCPConfig: "MCP Config",
        .sentinelCatSSHConfig: "SSH Config",
        .sentinelCatCanary: "Canary",
        .inspectorChangeTypeLabel: "Change Type",
        .inspectorOldHashLabel: "Previous SHA-256",
        .inspectorNewHashLabel: "Current SHA-256",

        .sandboxCardTitle: "Seatbelt Kernel Sandbox Fence",
        .sandboxCardSubtitle: "Generate macOS SBPL kernel policies for AI processes and MCP servers and verify path/network rules",
        .sandboxPresetLabel: "Isolation",
        .sandboxPresetStandard: "Standard",
        .sandboxPresetStrict: "Strict",
        .sandboxNetLabel: "Network",
        .sandboxNetOutbound: "Outbound",
        .sandboxNetLoopback: "Loopback",
        .sandboxNetNone: "None",
        .sandboxWorkDirLabel: "Workspace Dir",
        .sandboxWorkDirPlaceholder: "Optional workspace path, e.g. ~/Projects/demo",
        .sandboxRefreshProfileAction: "Refresh SBPL",
        .sandboxVerifierTitle: "Sandbox Rule Verifier",
        .sandboxOpFileRead: "File Read",
        .sandboxOpFileWrite: "File Write",
        .sandboxOpNetwork: "Network",
        .sandboxTargetPlaceholder: "Enter path or host, e.g. ~/.ssh/id_ed25519",
        .sandboxCheckAction: "Test Rule",
        .sandboxCheckingAction: "Testing…",
        .sandboxVerdictAllowed: "ALLOW · Rule Permits Access",
        .sandboxVerdictDenied: "DENY · Kernel Sandbox Blocked",
        .sandboxMatchedRuleLabel: "Matched SBPL Rule",
        .sandboxSBPLViewerTitle: "Raw SBPL Policy Script (Advanced)",
        .sandboxCopySBPLAction: "Copy SBPL",
        .sandboxDeniedPathsLabel: "Denied Sensitive Paths",
        .sandboxWritableDirsLabel: "Writable Directories",

        .mcpProtectionTitle: "MCP Isolation Protection",
        .mcpProtectionSubtitle: "Isolate local MCP plugins in one click, or restore original commands anytime",
        .mcpWrapAction: "Isolate",
        .mcpUnwrapAction: "Remove Isolation",
        .mcpSandboxedBadge: "Isolated",
        .mcpUnwrappedBadge: "Not Isolated",
        .mcpIneligibleBadge: "Not Applicable",
        .mcpEmptyTitle: "No MCP Plugins Found",
        .mcpEmptySubtitle: "Run a full scan or configure local MCP plugins in your AI clients first.",
        .mcpWrappedToastFormat: "Enabled isolation for %@",
        .mcpUnwrappedToastFormat: "Removed isolation and restored original config for %@",
        .mcpWorkDirMenu: "Project Folder",
        .mcpWorkDirChoose: "Choose Writable Project Folder…",
        .mcpWorkDirClear: "Remove Folder Access",
        .mcpWorkDirFormat: "Writable folder: %@",
        .mcpWorkDirPanelMessage: "Choose the project folder this plugin may write to. Your home folder and its parents are not allowed.",
        .mcpWorkDirPanelPrompt: "Allow Writing",
        .mcpWorkDirSetToastFormat: "Updated the writable folder for %@. Restart its client to apply.",
        .mcpWorkDirClearedToastFormat: "Removed folder access for %@. Restart its client to apply.",
        .mcpOriginalCommandLabel: "Original Command",
        .mcpSectionInspectorTitle: "Seatbelt Kernel Sandbox",

        .menuBarShimGuardLabel: "Package Install Guard",
        .menuBarSentinelLabel: "Background Guard & Anti-Theft",
        .menuBarStatusOn: "On",
        .menuBarStatusOff: "Off",
        .menuBarAlertsCountFormat: "%d alerts",

        .sidebarGroupMonitor: "MONITOR",
        .sidebarGroupEngine: "ENGINE",
        .sidebarGroupSystem: "SYSTEM",
        .sidebarScoreIndexLabel: "Security Index",
        .sidebarGatewayToggleLabel: "AI Install Guard",
        .sidebarSentinelToggleLabel: "Sentinel & Canary",
        .actionSwitchToNight: "Switch to Night Mode",
        .actionSwitchToDay: "Switch to Day Mode",
        .baselineExplainTitle: "What is a Security Snapshot?",
        .baselineExplainBody: "A point-in-time record taken when your Mac is clean and trusted, used to automatically spot any future additions or tampering.",
        .colStatus: "Status",
        .colName: "Name",
        .colCategory: "Category",
        .colVersion: "Version",
        .colSignature: "Signature",
        .colSize: "Size",
        .colPath: "Path",
        .colClient: "Client",
        .colType: "Type",
        .colProtection: "Protection",
        .colTime: "Time",
        .colDecision: "Decision",

        .topScorePrefix: "Score",
        .topScoreGuarding: "Guarding",
        .topScoreCaution: "Review",
        .topScoreRisk: "At Risk",
        .topScoreIdle: "Idle",
        .topScanningStatus: "Scanning system…",
        .topLastScannedFormat: "Updated %@",
        .topSearchTooltip: "Spotlight Search",
        .topPrefsTooltip: "Preferences",
        .dockFullScan: "Global Scan",
        .dockScanning: "Scanning…",
        .dockScanComplete: "Scan Complete",
        .scanCompletedToastFormat: "Global scan complete · Score %d · %.1fs · %d findings",
        .scanCompletedClearToastFormat: "Global scan complete · Score %d · %.1fs · All clear",
        .dockTakeBaseline: "Take Snapshot",
        .dockQuarantineVault: "Quarantine Vault",

        .flowNode01Tag: "01 · Entry",
        .flowNode01Title: "AI & Terminal Entry",
        .flowNode01TerminalChip: "Terminal",
        .flowNode01MetricLabel: "Activity Flow",
        .flowNode01CountFormat: "%d events",
        .flowNode01PortsFormat: "%d listening ports",

        .flowNode02Tag: "02 · Install Guard",
        .flowNode02Title: "AI Install Guard",
        .flowNode02Subtitle: "Audits dependency installs and risky script invocations",
        .flowNode02OnModeA: "ON · Mode A",
        .flowNode02OnModeB: "ON · Mode B",
        .flowNode02Paused: "Paused",
        .flowNode02RecordedFormat: "%d installs logged",
        .flowNode02BlockedFormat: "%d blocked",
        .flowNode02ClearPill: "All clear",

        .flowNode03Tag: "03 · Plugins & Apps",
        .flowNode03Title: "AI Plugins & App Isolation",
        .flowNode03Subtitle: "Manage apps, startup items, and isolate MCP plugins",
        .flowNode03PendingCleanupFormat: "%d to clean",
        .flowNode03HealthyPill: "Healthy",
        .flowNode03SandboxProtected: "MCP isolation active",
        .flowNode03SandboxUnwrappedFormat: "%d MCPs unisolated",

        .flowNode04Tag: "04 · Password Safety",
        .flowNode04Title: "1Password & Password Safety",
        .flowNode04Subtitle: "Audit browser passwords, 1Password, and SSH keys",
        .flowNode04IsolatedFooter: "1Password · Keychain · SSH Isolated",
        .flowNode04AlertFooterFormat: "%d credential risks need review",

        .flowBypassBaselineTitle: "Security Snapshot",
        .flowBypassBaselineNoSnapshot: "No snapshot",
        .flowBypassBaselineStampFormat: "%@ snap",
        .flowBypassBaselineExplain: "Records a trusted system state to automatically compare every future addition or change",
        .flowBypassBaselineCompareLabel: "Since snapshot:",
        .flowBypassBaselineAddedFormat: "+%d added",
        .flowBypassBaselineModifiedFormat: "%d modified",

        .flowBypassSentinelTitle: "Background Guard & Anti-Theft",
        .flowBypassSentinelGuarding: "Guarding",
        .flowBypassSentinelSilenced: "Silenced",
        .flowBypassSentinelAlertPillFormat: "%d alerts",
        .flowBypassSentinelSubtitle: "Monitor startup items, configs, and anti-theft decoys",
        .flowBypassSentinelCanaryLabel: "Anti-Theft Decoy",
        .flowBypassSentinelCanaryIntact: "Intact & Untouched",
        .flowBypassSentinelCanaryTriggered: "Decoy Triggered",
        .flowBypassSentinelCanaryOff: "Decoy Disabled",

        .overlayEscClose: "Esc Close",
        .focusEntryTitle: "AI & Terminal Entry",
        .focusEntrySearchPlaceholder: "Search process, port, or path…",
        .focusEntryFooterNote: "Live view of detected AI clients and active local listening ports",
        .focusEntrySigGuideTitle: "Why do some tools like Homebrew binaries show as unsigned?",
        .focusEntrySigGuideSummary: "Code signatures verify a binary's publisher on macOS; open-source CLI tools from Homebrew often use local ad-hoc signatures.",
        .focusEntrySigGuideExpand: "Show Guide",
        .focusEntrySigGuideCollapse: "Hide Guide",
        .focusEntrySigWhatTitle: "What is a Signature",
        .focusEntrySigWhatBody: "A cryptographic seal macOS uses to verify who published a binary and that it has not been tampered with.",
        .focusEntrySigWhyTitle: "Why Some Lack One",
        .focusEntrySigWhyBody: "Open-source CLIs installed via Homebrew such as cloudflared use local ad-hoc signing without an Apple Developer certificate.",
        .focusEntrySigWorryTitle: "Should You Worry",
        .focusEntrySigWorryBody: "Known tools in /opt/homebrew that you installed yourself are typically safe; investigate unknown paths or 0.0.0.0 listeners.",
        .focusEntrySigActionTitle: "Recommended Action",
        .focusEntrySigActionBody: "Click the folder icon to verify the binary path; stop or uninstall anything unrecognized, then take a security snapshot.",
        .focusGatewayTitle: "AI Install Guard",
        .focusGatewayTabGateway: "Guard",
        .focusGatewayTabLedger: "Install Log",
        .focusGatewayTabNetwork: "Entry & Listening",
        .focusGatewaySearchPlaceholder: "Search package, process chain, or port…",
        .focusGatewayModeAInline: "Mode A · Auto-log & Block High-Risk",
        .focusGatewayModeBInline: "Mode B · Prompt Every Install",
        .focusGatewaySimulateBtn: "Test Policy",
        .focusGatewayFooterNote: "All install records and snapshots remain encrypted locally for audit and export",
        .focusGatewayExportLedger: "Export Log",
        .focusGatewayExportEmptyHint: "No install records to export yet",
        .focusGatewayRefreshStatus: "Refresh Status",
        .focusGatewayLedgerExportedToast: "Install log exported",
        .focusGatewayProtectedToolsLabel: "Protected tools",
        .focusGatewayGuideTitle: "How does Install Guard protect your terminal and AI clients? Does it affect dev tools?",
        .focusGatewayGuideSummary: "Inspects package install commands before execution without altering native dev tools; toggle off to restore instantly.",
        .focusGatewayGuideHowTitle: "How It Works",
        .focusGatewayGuideHowBody: "Intercepts brew, npm, npx, pip, and uv install entries to inspect commands before running; native binaries stay untouched and toggling off restores everything cleanly.",
        .focusGatewayGuideRisksTitle: "What Risks Are Caught",
        .focusGatewayGuideRisksBody: "Automatically flags typosquatted package names (such as reqeusts instead of requests), unpinned dynamic fetches, and risky install scripts.",
        .focusGatewayGuideModesTitle: "Mode A vs Mode B",
        .focusGatewayGuideModesBody: "Mode A is recommended for daily use: logs low-risk installs silently and prompts only on high-risk actions. Mode B asks for confirmation on every AI package install.",
        .focusGatewayGuideSimTitle: "Policy Simulator Card",
        .focusGatewayGuideSimBody: "Expand the separate Policy Simulator card below, pick a caller, and test any install command without actually executing it.",
        .focusGatewaySimCardTitle: "Policy Simulator",
        .focusGatewaySimDryRunBadge: "Dry run only",
        .focusGatewaySimExpand: "Open Tester",
        .focusGatewaySimCollapse: "Hide",
        .focusGatewaySimCallerLabel: "Caller",
        .focusGatewaySimCallerAI: "AI Agent",
        .focusGatewaySimCallerTerminal: "Manual Terminal",

        .focusAssetsTitle: "AI Plugins & App Isolation",
        .focusAssetsTabMCP: "MCP & AI Plugins",
        .focusAssetsTabSoftware: "Apps & Caches",
        .focusAssetsTabPersistence: "Startup Items",
        .focusAssetsSearchPlaceholder: "Search plugin, app, or path…",
        .focusAssetsWrapOne: "Isolate",
        .focusAssetsSandboxedTag: "Isolated",
        .focusAssetsCheckPolicy: "View Policy",
        .focusAssetsWrapAllBtn: "Isolate All MCPs",
        .focusAssetsWrappingAllBtn: "Isolating…",
        .focusAssetsAllWrappedToast: "Isolation enabled for all eligible MCP plugins",
        .focusAssetsFooterSafeTip: "All cleanup actions are stored in the Quarantine Vault for one-click restore",
        .focusAssetsGuideTitle: "What is MCP Isolation? Does it affect how plugins work?",
        .focusAssetsGuideSummary: "Uses macOS system sandboxing to block sensitive directories; write access is granted per project folder. Removable anytime.",
        .focusAssetsGuideHowTitle: "How Isolation Works",
        .focusAssetsGuideHowBody: "Wraps MCP launch commands with macOS system sandboxing without modifying original binaries, blocking reads and writes to sensitive directories.",
        .focusAssetsGuideImpactTitle: "Any Impact on Daily Use",
        .focusAssetsGuideImpactBody: "Plugins can still read ordinary files, but not password vaults, SSH keys, or environment files. To let a plugin write to a project, choose it under Project Folder in the plugin row.",
        .focusAssetsGuideScopeTitle: "Why Only Some Are Eligible",
        .focusAssetsGuideScopeBody: "Only local MCP plugins running as standalone processes support isolation; config-only or prompt-based Skills and Plugins do not require it.",
        .focusAssetsGuideRestoreTitle: "Can Cleanups Be Restored",
        .focusAssetsGuideRestoreBody: "Every cleanup automatically backs up to the Quarantine Vault and can be restored in one click anytime.",
        .focusAssetsFilterAll: "All",
        .focusAssetsFilterUnisolated: "Not Isolated",
        .focusAssetsFilterIsolated: "Isolated",
        .focusAssetsFilterOther: "Skills & Plugins",

        .focusVaultTitle: "1Password & Password Safety",
        .focusVaultTabCredentials: "1Password & Secrets",
        .focusVaultTabProtectedPaths: "Protected Vault Paths",
        .focusVaultTabSSH: "SSH Key Hygiene",
        .focusVaultRecheckBtn: "Re-verify Vault",
        .focusVaultManagePathsBtn: "Protected Folders",
        .focusVaultFooterPrivacyNote: "RiskControl checks file permissions and structure only — never reads or uploads secret values",
        .focusVaultGuideTitle: "Why disable browser password storage and use 1Password CLI & SSH Agent?",
        .focusVaultGuideSummary: "Centralizing passwords and keys reduces plaintext exposure; Suggestions are optional hardening tips, not active breaches.",
        .focusVaultGuideBrowserTitle: "Browser Password Risks",
        .focusVaultGuideBrowserBody: "Built-in browser password stores are prime targets for malicious extensions and infostealers; disable autofill storage and centralize secrets in 1Password.",
        .focusVaultGuideCLITitle: "1Password CLI & SSH Agent",
        .focusVaultGuideCLIBody: "Unlocks secrets and SSH keys on demand with biometric approval in terminals and Git, avoiding plaintext keys in .env files or on disk.",
        .focusVaultGuidePathsTitle: "How Protected Folders Work",
        .focusVaultGuidePathsBody: "Paths added to Protected Folders are audited for exposure and automatically blocked from reads and writes by MCP isolation sandboxes.",
        .focusVaultGuideLevelsTitle: "Alerts vs. Suggestions",
        .focusVaultGuideLevelsBody: "Fail and Warning flag plaintext leaks or weak permissions that need action; Suggestion is an optional hardening tip and never triggers a vault alert.",

        .focusBypassTitle: "Bypass Loop · Security Snapshot & Background Guard",
        .focusSnapshotTitle: "Security Snapshot",
        .focusSnapshotSearchPlaceholder: "Search snapshot changes or paths…",
        .focusSentinelTitle: "Background Guard & Anti-Theft",
        .focusBypassTabBaseline: "Snapshot Diff",
        .focusBypassTabSentinel: "Background Guard & Anti-Theft",
        .focusBypassTabSeatbelt: "Isolation Rules (macOS Seatbelt)",
        .focusBypassLiveListening: "Live Listening",
        .focusBypassTakeNewBaseline: "Take New Snapshot",
        .focusBypassQuickRuleTest: "Quick Seatbelt Rule Check",
        .focusBypassRunRuleTest: "Test Rule",
        .focusSentinelGuideTitle: "What are Background Guard and Anti-Theft Decoy files? What gets checked?",
        .focusSentinelGuideSummary: "Periodically checks startup items and key configs, using a pre-placed decoy credential file to catch unauthorized reads immediately.",
        .focusSentinelGuideWatchTitle: "What Background Guard Does",
        .focusSentinelGuideWatchBody: "Runs a lightweight macOS background agent that periodically verifies SHA-256 hashes of key configs even when the main window is closed.",
        .focusSentinelGuideDecoyTitle: "What Is an Anti-Theft Decoy",
        .focusSentinelGuideDecoyBody: "A realistic dummy credential file placed locally that you never open; if malware or a rogue script reads or alters it, an immediate critical alert fires.",
        .focusSentinelGuideScopeTitle: "What Gets Monitored",
        .focusSentinelGuideScopeBody: "Monitors LaunchAgents, LaunchDaemons, Shell RC startup scripts, AI client MCP configs, SSH configuration files, and the anti-theft decoy.",
        .focusSentinelGuideAlertTitle: "How to Respond to Alerts",
        .focusSentinelGuideAlertBody: "Inspect the alerted path and hash diff first; take a fresh snapshot if you made the change yourself, or isolate the host and rotate keys if unexpected.",
        .focusSeatbeltGuideTitle: "What are macOS Seatbelt isolation rules and SBPL policy scripts?",
        .focusSeatbeltGuideSummary: "Seatbelt is macOS's built-in kernel sandbox engine and SBPL is its rule syntax; choose a preset and verify paths with the tester below.",
        .focusSeatbeltGuideWhatTitle: "What Is Seatbelt",
        .focusSeatbeltGuideWhatBody: "Seatbelt is macOS's native kernel-level sandbox engine that enforces file and network boundaries directly in the OS so isolated plugins cannot bypass them.",
        .focusSeatbeltGuideUsageTitle: "Presets & Network Policy",
        .focusSeatbeltGuideUsageBody: "Standard blocks sensitive paths while allowing normal tooling; Strict narrows filesystem access further. Network can be set to Outbound, Loopback only, or None.",
        .focusSeatbeltGuideSBPLTitle: "What Is an SBPL Policy Script",
        .focusSeatbeltGuideSBPLBody: "SBPL (Sandbox Profile Language) is the Scheme-like rule syntax read by Seatbelt. You do not need to write it by hand — it is generated from the controls above.",
        .focusSeatbeltGuideRulesTitle: "How to Read SBPL Rules",
        .focusSeatbeltGuideRulesBody: "(deny file-read* ...) blocks sensitive folders, (allow ...) permits workspace access, and (subpath ...) matches an entire directory tree.",
        .focusSeatbeltSBPLInlineExplain: "Quick guide: (version 1) sets profile version; (allow default) permits standard syscalls; (deny file-read* (subpath ...)) blocks sensitive paths.",
        .focusSeatbeltExpandScript: "Show Script",
        .focusSeatbeltCollapseScript: "Hide Script",

        .prefsTitle: "Preferences",
        .prefsAppearanceTitle: "Appearance",
        .prefsLanguageTitle: "Language",
        .prefsInterceptModeTitle: "AI Install & Command Interception Mode",
        .prefsModeACardTitle: "Mode A · Auto-log & Block High-Risk",
        .prefsModeACardDesc: "Allow low-risk silently with logging; block high-risk immediately.",
        .prefsModeBCardTitle: "Mode B · Prompt All AI Installs",
        .prefsModeBCardDesc: "Require manual approval for every npx, pip, or mcp install.",
        .prefsResidentSection: "Menu Bar & Dock Residency",
        .prefsLaunchAtLogin: "Launch at Login",
        .prefsKeepMenuBarIcon: "Keep Menu Bar Icon",
        .prefsHideDockIcon: "Hide Dock Icon, Menu Bar Only",

        .searchModalPlaceholder: "Search MCPs, software, secrets, snapshots, or install log…",
        .searchGroupMCP: "MCP Plugins & Isolation",
        .searchGroupVault: "Core Vault Checks",
        .searchGroupLedger: "AI Install Log",
        .searchGroupPersistence: "Startup Items & Snapshots",
        .searchJumpNode01: "Open Node 01",
        .searchJumpNode02: "Open Node 02",
        .searchJumpNode03: "Open Node 03",
        .searchJumpNode04: "Open Node 04",
        .searchJumpBypass: "View Snapshot Diff",
        .searchJumpSentinel: "Open Sentinel",
        .searchEmptyPrompt: "Type a name, path, client, or port to jump straight to that node",
        .searchNoResult: "No matching assets or logs found",

        .cleanupModalCombinedTitle: "Safe Cleanup Preview & Quarantine Vault",
        .cleanupApplyWithBackupBtn: "Backup & Clean",
        .cleanupQuarantinedListTitle: "Quarantined Backups",
        .cleanupRestoreOneClick: "One-Click Restore",
        .cleanupPendingCountFormat: "%d pending",

        .menuBarAllClearSubtitle: "All flow links healthy · No unresolved criticals",
        .menuBarCriticalSubtitleFormat: "%d critical risks need attention",
        .menuBarModeASubtitle: "ON · Mode A",
        .menuBarModeBSubtitle: "ON · Mode B",
        .menuBarLowPowerRunning: "ON · Low-Power Active",
        .menuBarOpenCanvas: "Dashboard",
        .menuBarHideWindow: "Hide Main Window",
        .menuBarHideDockIcon: "Hide Dock Icon",
        .menuBarShowDockIcon: "Show Dock Icon",
        .menuBarShowDockToggle: "Show Dock Icon",
        .menuBarToggleDockIcon: "Show / Hide Dock Icon",
        .menuBarQuitFull: "Quit",
        .dockHiddenToast: "Dock icon hidden — RiskControl remains active in Menu Bar",
        .dockShownToast: "Dock icon restored",
        .launchAtLoginEnabledToast: "Launch at Login enabled",
        .launchAtLoginDisabledToast: "Launch at Login disabled",

        .trustStatusTrusted: "Trusted",
        .trustStatusChanged: "Fingerprint Changed",
        .trustActionTrust: "Trust",
        .trustActionUntrust: "Untrust",
        .trustActionRetrust: "Re-trust",
        .trustAddedToastFormat: "Pinned SHA-256 fingerprint and trusted %@",
        .trustRemovedToastFormat: "Removed trust for %@",
        .prefsTrustedBinariesTitle: "Trusted Binary Fingerprints",
        .prefsTrustedBinariesSubtitle: "Pins path and SHA-256 digest; trust automatically expires if modified or upgraded",
        .prefsTrustedBinariesEmpty: "No unsigned binaries trusted yet",
        .prefsTrustedBinariesRevoke: "Revoke",

        .entryFilterAll: "All",
        .entryFilterUnsigned: "Unsigned",
        .entryFilterTrusted: "Trusted",
        .entryFilterChanged: "Fingerprint Changed",
        .entryFilterSigned: "Signed",
        .entrySortLabel: "Sort",
        .entrySortRisk: "Risk Priority",
        .entrySortName: "By Name",
        .entrySortAddress: "By Port / Address",
        .entryDetailTrustedFingerprintLabel: "Trusted Fingerprint",
        .entryDetailChangedWarning: "SHA-256 digest no longer matches the trusted fingerprint; verify the path and click Re-trust if you upgraded it.",
        .entryDetailCurrentHashLabel: "Current Digest",
        .entryDetailSignerLabel: "Signer",
        .entryDetailSignedVerified: "Verified code signature",
        .entryDetailUnsignedNotice: "No Apple Developer certificate signature detected; verify the path and click Trust on the right to pin its SHA-256 fingerprint.",

        .softwareFilterPendingCleanup: "Needs Cleanup",
        .persistenceFilterUntrusted: "Untrusted",
        .persistenceFilterSeverityAll: "All Levels",
        .persistenceSeverityMenuLabel: "Severity"
    ]
}
