import AppKit
import SwiftUI

struct NodeFocusOverlayView: View {
    enum EntryTrustFilter: String, CaseIterable, Identifiable {
        case all
        case unsigned
        case trusted
        case changed
        case signed

        var id: String { rawValue }
    }

    enum EntrySortOption: String, CaseIterable, Identifiable {
        case risk
        case name
        case address

        var id: String { rawValue }
    }

    private enum MCPFilterMode: String, CaseIterable {
        case all
        case unisolated
        case isolated
        case other
    }

    private enum PersistenceStatusFilter: String, CaseIterable {
        case all
        case unsigned
        case signed
        case untrusted
        case trusted
    }

    @ObservedObject var viewModel: AppViewModel
    let node: FocusedNode

    @State private var newProtectedPath: String = ""
    @State private var selectedAssetId: String? = nil
    @State private var expandedLedgerId: String? = nil
    @State private var expandedPersistenceId: String? = nil
    @State private var isSignatureGuideExpanded: Bool = false
    @State private var isGatewayGuideExpanded: Bool = false
    @State private var showAssetsGuide: Bool = false
    @State private var showVaultGuide: Bool = false
    @State private var showSentinelGuide: Bool = false
    @State private var showWatchedTargets: Bool = false
    @State private var showSeatbeltGuide: Bool = false
    @State private var isGatewaySimulatorExpanded: Bool = false
    @State private var showSBPLScript: Bool = false
    @State private var copiedSBPL: Bool = false
    @State private var entryFilter: EntryTrustFilter = .all
    @State private var entrySort: EntrySortOption = .risk
    @State private var mcpFilter: MCPFilterMode = .all
    @State private var persistenceStatusFilter: PersistenceStatusFilter = .all
    @State private var persistenceSeverityFilter: String = "all"

    private var lang: AppLanguage { viewModel.appLanguage }

    var body: some View {
        VStack(spacing: 0) {
            overlayHeader
            overlaySubHeader

            hairline

            Group {
                switch node {
                case .entry:
                    entryContent
                case .gateway:
                    gatewayContent
                case .assetsSandbox:
                    assetsContent
                case .vault:
                    vaultContent
                case .snapshot:
                    baselineComparisonContent
                case .sentinel:
                    sentinelContent
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            hairline

            overlayFooter
        }
        .background(RCColor.surfacePrimary)
        .clipShape(RoundedRectangle(cornerRadius: RCRadius.overlay, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: RCRadius.overlay, style: .continuous)
                .strokeBorder(RCColor.borderSubtle, lineWidth: 1)
        )
        .warmFloatingShadow(elevated: true)
    }

    // MARK: - Shared Header

    private var overlayHeader: some View {
        HStack(spacing: 12) {
            headerLeadingBadge

            Text(headerTitle)
                .font(RCTypography.overlayTitle)
                .foregroundStyle(RCColor.textPrimary)
                .lineLimit(1)

            headerPosturePills

            Spacer(minLength: 8)

            Button {
                viewModel.dismissOverlays()
            } label: {
                Text(viewModel.t(.overlayEscClose))
                    .font(.system(size: 11.5, weight: .medium, design: .rounded))
                    .foregroundStyle(RCColor.textSecondary)
            }
            .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 12, verticalPadding: 6))
        }
        .padding(.horizontal, 24)
        .padding(.top, 20)
        .padding(.bottom, 14)
    }

    @ViewBuilder
    private var headerLeadingBadge: some View {
        switch node {
        case .entry:
            iconBadge("terminal", tint: RCColor.accent, surface: RCColor.accentSurface, circular: false)
        case .gateway:
            iconBadge(
                "shield",
                tint: viewModel.shimIsEnabled ? RCColor.accent : RCColor.textTertiary,
                surface: viewModel.shimIsEnabled ? RCColor.accentSurface : RCColor.surfaceSecondary,
                circular: false
            )
        case .assetsSandbox:
            iconBadge("shippingbox", tint: RCColor.accent, surface: RCColor.accentSurface, circular: false)
        case .vault:
            iconBadge(
                "lock.shield",
                tint: viewModel.vaultIsHealthy ? RCColor.accent : RCColor.criticalText,
                surface: viewModel.vaultIsHealthy ? RCColor.accentSurface : RCColor.criticalSurface,
                circular: true
            )
        case .snapshot:
            iconBadge("camera.viewfinder", tint: RCColor.flowParticle, surface: RCColor.mediumSurface, circular: false)
        case .sentinel:
            iconBadge(
                "checkmark.shield",
                tint: viewModel.canaryState == .triggered ? RCColor.criticalText : RCColor.accent,
                surface: viewModel.canaryState == .triggered ? RCColor.criticalSurface : RCColor.accentSurface,
                circular: false
            )
        }
    }

    private func iconBadge(_ symbol: String, tint: Color, surface: Color, circular: Bool) -> some View {
        ZStack {
            if circular {
                Circle()
                    .fill(surface)
                    .frame(width: 34, height: 34)
            } else {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(surface)
                    .frame(width: 34, height: 34)
                    .overlay(
                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                            .strokeBorder(tint.opacity(0.24), lineWidth: 0.75)
                    )
            }
            Image(systemName: symbol)
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(tint)
        }
    }

    private var headerTitle: String {
        switch node {
        case .entry: return viewModel.t(.focusEntryTitle)
        case .gateway: return viewModel.t(.focusGatewayTitle)
        case .assetsSandbox: return viewModel.t(.focusAssetsTitle)
        case .vault: return viewModel.t(.focusVaultTitle)
        case .snapshot: return viewModel.t(.focusSnapshotTitle)
        case .sentinel: return viewModel.t(.focusSentinelTitle)
        }
    }

    @ViewBuilder
    private var headerPosturePills: some View {
        switch node {
        case .entry:
            FlowStatusPill(
                text: String(format: viewModel.t(.flowNode01PortsFormat), viewModel.listeningPortsCount),
                icon: "network",
                tint: RCColor.flowParticle,
                surface: RCColor.mediumSurface
            )

        case .gateway:
            let on = viewModel.shimIsEnabled
            let label = on
                ? (viewModel.shimModeDisplay == "B" ? viewModel.t(.flowNode02OnModeB) : viewModel.t(.flowNode02OnModeA))
                : viewModel.t(.flowNode02Paused)
            FlowStatusPill(
                text: label,
                dotColor: on ? RCColor.accent : RCColor.textTertiary,
                breathingDot: on,
                tint: on ? RCColor.accent : RCColor.textSecondary,
                surface: on ? RCColor.accentSurface : RCColor.surfaceSecondary
            )

        case .assetsSandbox:
            HStack(spacing: 8) {
                let sandboxed = viewModel.sandboxedMCPCount
                let pending = viewModel.pendingCleanupCount
                FlowStatusPill(
                    text: sandboxed > 0
                        ? "\(viewModel.t(.flowNode03SandboxProtected)) (\(sandboxed))"
                        : viewModel.t(.flowNode03SandboxProtected),
                    dotColor: sandboxed > 0 ? RCColor.healthy : RCColor.textTertiary,
                    breathingDot: sandboxed > 0,
                    tint: sandboxed > 0 ? RCColor.healthy : RCColor.textSecondary,
                    surface: sandboxed > 0 ? RCColor.healthySurface : RCColor.surfaceSecondary,
                    isCapsule: false
                )

                if pending > 0 {
                    Button {
                        withAnimation(.easeOut(duration: 0.18)) {
                            viewModel.assetsTab = .software
                            viewModel.softwareEcosystemFilter = "pending_cleanup"
                            viewModel.softwareInstallHookOnly = false
                            viewModel.softwareStaleOnly = false
                        }
                    } label: {
                        HStack(spacing: 5) {
                            BreathingStatusDot(color: RCColor.highText, size: 6, isBreathing: true)
                            Text(String(format: viewModel.t(.flowNode03PendingCleanupFormat), pending))
                                .font(.system(size: 11, weight: .medium, design: .rounded))
                                .lineLimit(1)
                            Image(systemName: "chevron.right")
                                .font(.system(size: 9, weight: .semibold))
                        }
                        .foregroundStyle(RCColor.highText)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(
                            RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous)
                                .fill(RCColor.highSurface)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous)
                                .strokeBorder(RCColor.highText.opacity(0.24), lineWidth: 0.75)
                        )
                    }
                    .buttonStyle(.warmPlain)
                    .pointerOnHover()
                }
            }

        case .vault:
            if viewModel.vaultIsHealthy {
                FlowStatusPill(
                    text: viewModel.t(.flowNode04IsolatedFooter),
                    dotColor: RCColor.healthy,
                    breathingDot: true,
                    tint: RCColor.healthy,
                    surface: RCColor.healthySurface
                )
            } else {
                FlowStatusPill(
                    text: String(format: viewModel.t(.flowNode04AlertFooterFormat), viewModel.credentialIssueCount),
                    dotColor: RCColor.criticalText,
                    breathingDot: true,
                    tint: RCColor.criticalText,
                    surface: RCColor.criticalSurface
                )
            }

        case .snapshot:
            let hasSnap = viewModel.hasBaselineSnapshot
            let stampText = hasSnap
                ? String(format: viewModel.t(.flowBypassBaselineStampFormat), viewModel.latestBaselineTimestampText)
                : viewModel.t(.flowBypassBaselineNoSnapshot)
            FlowStatusPill(
                text: stampText,
                dotColor: hasSnap ? RCColor.healthy : RCColor.textTertiary,
                breathingDot: false,
                tint: hasSnap ? RCColor.healthy : RCColor.textSecondary,
                surface: hasSnap ? RCColor.healthySurface : RCColor.surfaceSecondary
            )

        case .sentinel:
            let live = viewModel.sentinelIsEnabled
            let triggered = viewModel.canaryState == .triggered
            FlowStatusPill(
                text: triggered
                    ? viewModel.t(.flowBypassSentinelCanaryTriggered)
                    : (live ? viewModel.t(.focusBypassLiveListening) : viewModel.t(.sentinelDisabledBadge)),
                dotColor: triggered ? RCColor.criticalText : (live ? RCColor.healthy : RCColor.textTertiary),
                breathingDot: live || triggered,
                tint: triggered ? RCColor.criticalText : (live ? RCColor.healthy : RCColor.textSecondary),
                surface: triggered ? RCColor.criticalSurface : (live ? RCColor.healthySurface : RCColor.surfaceSecondary)
            )
        }
    }

    // MARK: - Shared Sub-Header (Tabs + Search / Quick Actions)

    private var overlaySubHeader: some View {
        HStack(spacing: 12) {
            switch node {
            case .entry:
                HStack(spacing: 6) {
                    ForEach(viewModel.detectedAIClientChips, id: \.self) { chip in
                        TagPill(text: chip, tint: RCColor.accent, surface: RCColor.accentSurface)
                    }
                }
                Spacer(minLength: 8)
                searchField(placeholder: viewModel.t(.focusEntrySearchPlaceholder))

            case .gateway:
                WarmSegmentedControl(
                    options: [
                        WarmSegmentedOption(id: GatewayFocusTab.gateway, label: viewModel.t(.focusGatewayTabGateway)),
                        WarmSegmentedOption(id: .ledger, label: viewModel.t(.focusGatewayTabLedger), count: viewModel.ledgerEvents.count)
                    ],
                    selection: $viewModel.gatewayTab,
                    compact: true
                )
                Spacer(minLength: 8)
                searchField(placeholder: viewModel.t(.focusGatewaySearchPlaceholder))

            case .assetsSandbox:
                WarmSegmentedControl(
                    options: [
                        WarmSegmentedOption(id: AssetsFocusTab.mcp, label: viewModel.t(.focusAssetsTabMCP), count: mcpDisplayRows.count),
                        WarmSegmentedOption(id: .software, label: viewModel.t(.focusAssetsTabSoftware), count: filteredSoftware.count),
                        WarmSegmentedOption(id: .persistence, label: viewModel.t(.focusAssetsTabPersistence), count: filteredPersistence.count)
                    ],
                    selection: $viewModel.assetsTab,
                    compact: true
                )
                Spacer(minLength: 8)
                searchField(placeholder: viewModel.t(.focusAssetsSearchPlaceholder))

            case .vault:
                WarmSegmentedControl(
                    options: [
                        WarmSegmentedOption(id: VaultFocusTab.credentials, label: viewModel.t(.focusVaultTabCredentials), count: nonSSHCredentials.count),
                        WarmSegmentedOption(id: .protectedPaths, label: viewModel.t(.focusVaultTabProtectedPaths), count: viewModel.policy.protectedPaths.count),
                        WarmSegmentedOption(id: .ssh, label: viewModel.t(.focusVaultTabSSH), count: sshCredentials.count)
                    ],
                    selection: $viewModel.vaultTab,
                    compact: true
                )
                Spacer(minLength: 8)
                Button {
                    Task { await viewModel.scanNow() }
                } label: {
                    HStack(spacing: 6) {
                        if viewModel.isScanning {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Image(systemName: "arrow.clockwise")
                                .font(.system(size: 11.5, weight: .semibold))
                        }
                        Text(viewModel.isScanning ? viewModel.t(.actionScanning) : viewModel.t(.focusVaultRecheckBtn))
                            .lineLimit(1)
                    }
                }
                .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 13, verticalPadding: 6))
                .disabled(viewModel.isScanning)

            case .snapshot:
                HStack(spacing: 8) {
                    TagPill(
                        text: "\(viewModel.t(.baselineHistoryCount)): \(viewModel.baselines.count)",
                        icon: "camera.viewfinder",
                        tint: RCColor.textSecondary,
                        surface: RCColor.surfaceSecondary
                    )
                }
                Spacer(minLength: 8)
                searchField(placeholder: viewModel.t(.focusSnapshotSearchPlaceholder))

            case .sentinel:
                WarmSegmentedControl(
                    options: [
                        WarmSegmentedOption(
                            id: BypassFocusTab.sentinel,
                            label: viewModel.t(.focusBypassTabSentinel),
                            count: viewModel.sentinelAlertCount > 0 ? viewModel.sentinelAlertCount : nil
                        ),
                        WarmSegmentedOption(id: .seatbelt, label: viewModel.t(.focusBypassTabSeatbelt))
                    ],
                    selection: $viewModel.bypassTab,
                    compact: true
                )
                Spacer(minLength: 8)
                bypassInlineSwitches
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 12)
        .background(RCColor.toolbarSurface.opacity(0.65))
    }

    private func searchField(placeholder: String) -> some View {
        HStack(spacing: 7) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(RCColor.textTertiary)

            TextField(placeholder, text: $viewModel.overlaySearchText)
                .textFieldStyle(.plain)
                .font(.system(size: 12, weight: .regular))
                .foregroundStyle(RCColor.textPrimary)

            if !viewModel.overlaySearchText.isEmpty {
                Button {
                    viewModel.overlaySearchText = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 12))
                        .foregroundStyle(RCColor.textTertiary)
                }
                .buttonStyle(.warmPlain)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6.5)
        .frame(width: 245)
        .background(Capsule(style: .continuous).fill(RCColor.surfacePrimary))
        .overlay(
            Capsule(style: .continuous)
                .strokeBorder(RCColor.hairline, lineWidth: 0.85)
        )
    }

    private var bypassInlineSwitches: some View {
        HStack(spacing: 8) {
            let sentinelOn = viewModel.sentinelIsEnabled
            let canaryOn = viewModel.sentinelStatus?.canaryEnabled ?? false

            Button {
                Task { await viewModel.toggleSentinel() }
            } label: {
                inlineSwitchPillLabel(
                    title: viewModel.t(.flowBypassSentinelTitle),
                    isOn: sentinelOn,
                    isBusy: viewModel.isTogglingSentinel,
                    alertTriggered: false
                )
            }
            .buttonStyle(.warmPlain)
            .disabled(viewModel.isTogglingSentinel)

            Button {
                Task { await viewModel.toggleCanary(!canaryOn) }
            } label: {
                inlineSwitchPillLabel(
                    title: viewModel.t(.sentinelCanaryToggle),
                    isOn: canaryOn,
                    isBusy: viewModel.isTogglingCanary,
                    alertTriggered: viewModel.canaryState == .triggered
                )
            }
            .buttonStyle(.warmPlain)
            .disabled(viewModel.isTogglingCanary)
        }
    }

    private func inlineSwitchPillLabel(title: String, isOn: Bool, isBusy: Bool, alertTriggered: Bool) -> some View {
        let dotColor: Color = alertTriggered ? RCColor.criticalText : (isOn ? RCColor.healthy : RCColor.textTertiary)
        let badgeFG: Color = alertTriggered ? RCColor.criticalText : (isOn ? RCColor.healthy : RCColor.textSecondary)
        let badgeBG: Color = alertTriggered ? RCColor.criticalSurface : (isOn ? RCColor.healthySurface : RCColor.surfaceSecondary)

        return HStack(spacing: 7) {
            if isBusy {
                ProgressView()
                    .controlSize(.mini)
            } else {
                Circle()
                    .fill(dotColor)
                    .frame(width: 7, height: 7)
            }

            Text(title)
                .font(.system(size: 11.5, weight: .medium, design: .rounded))
                .foregroundStyle(RCColor.textPrimary)
                .lineLimit(1)

            Text(isOn ? "ON" : "OFF")
                .font(RCTypography.monoSmall)
                .foregroundStyle(badgeFG)
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(Capsule(style: .continuous).fill(badgeBG))
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(Capsule(style: .continuous).fill(RCColor.surfacePrimary))
        .overlay(
            Capsule(style: .continuous)
                .strokeBorder(RCColor.hairline, lineWidth: 0.85)
        )
    }

    // MARK: - Shared Footer

    @ViewBuilder
    private var overlayFooter: some View {
        HStack(spacing: 12) {
            switch node {
            case .entry:
                Text(viewModel.t(.focusEntryFooterNote))
                    .font(RCTypography.caption)
                    .foregroundStyle(RCColor.textSecondary)
                    .lineLimit(2)

                Spacer(minLength: 8)

                Button {
                    Task { await viewModel.scanNow() }
                } label: {
                    HStack(spacing: 6) {
                        ZStack {
                            if viewModel.isScanning {
                                ProgressView()
                                    .controlSize(.small)
                                    .scaleEffect(0.75)
                                    .tint(.white)
                            } else {
                                Image(systemName: "dot.radiowaves.left.and.right")
                                    .font(.system(size: 12, weight: .semibold))
                            }
                        }
                        .frame(width: 14, height: 14)
                        Text(viewModel.isScanning ? viewModel.t(.actionScanning) : viewModel.t(.actionScanNow))
                            .lineLimit(1)
                    }
                }
                .buttonStyle(WarmCapsuleButtonStyle(horizontalPadding: 16, verticalPadding: 7.5))
                .disabledWithCursor(viewModel.isScanning)

            case .gateway:
                let isRefreshingGateway = viewModel.isLoadingShim || viewModel.isLoadingLedger

                Text(viewModel.t(.focusGatewayFooterNote))
                    .font(RCTypography.caption)
                    .foregroundStyle(RCColor.textSecondary)
                    .lineLimit(2)

                Spacer(minLength: 8)

                if viewModel.gatewayTab == .ledger && !viewModel.ledgerEvents.isEmpty {
                    Button(viewModel.t(.ledgerClearAction)) {
                        Task { await viewModel.clearLedger() }
                    }
                    .buttonStyle(WarmSecondaryButtonStyle(foreground: RCColor.criticalText, horizontalPadding: 13, verticalPadding: 7))
                }

                Button(viewModel.t(.focusGatewayExportLedger)) {
                    viewModel.exportLedgerJSON()
                }
                .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 14, verticalPadding: 7))
                .disabledWithCursor(viewModel.ledgerEvents.isEmpty)
                .help(viewModel.ledgerEvents.isEmpty ? viewModel.t(.focusGatewayExportEmptyHint) : viewModel.t(.focusGatewayExportLedger))

                Button {
                    guard !isRefreshingGateway else { return }
                    Task { await viewModel.refreshGatewayData() }
                } label: {
                    HStack(spacing: 6) {
                        ZStack {
                            if isRefreshingGateway {
                                ProgressView()
                                    .controlSize(.small)
                                    .scaleEffect(0.75)
                                    .tint(.white)
                            } else {
                                Image(systemName: "arrow.clockwise")
                                    .font(.system(size: 12, weight: .semibold))
                            }
                        }
                        .frame(width: 14, height: 14)
                        Text(viewModel.t(.focusGatewayRefreshStatus))
                            .lineLimit(1)
                    }
                }
                .buttonStyle(WarmCapsuleButtonStyle(horizontalPadding: 16, verticalPadding: 7.5))

            case .assetsSandbox:
                HStack(spacing: 7) {
                    Image(systemName: "checkmark.shield")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(RCColor.healthy)
                    Text(viewModel.t(.focusAssetsFooterSafeTip))
                        .font(RCTypography.caption)
                        .foregroundStyle(RCColor.textSecondary)
                        .lineLimit(2)
                }

                Spacer(minLength: 8)

                Button {
                    Task { await viewModel.openBackupsSheet() }
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "archivebox")
                            .font(.system(size: 11.5, weight: .medium))
                        Text(viewModel.t(.actionQuarantineBackups))
                            .lineLimit(1)
                    }
                }
                .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 14, verticalPadding: 7))

                Button {
                    Task { await viewModel.wrapAllUnwrappedMCPs() }
                } label: {
                    HStack(spacing: 6) {
                        ZStack {
                            if viewModel.isWrappingAllMCPs {
                                ProgressView()
                                    .controlSize(.small)
                                    .scaleEffect(0.75)
                                    .tint(.white)
                            } else {
                                Image(systemName: "lock.shield")
                                    .font(.system(size: 12, weight: .semibold))
                            }
                        }
                        .frame(width: 14, height: 14)
                        Text(viewModel.isWrappingAllMCPs ? viewModel.t(.focusAssetsWrappingAllBtn) : viewModel.t(.focusAssetsWrapAllBtn))
                            .lineLimit(1)
                    }
                }
                .buttonStyle(WarmCapsuleButtonStyle(horizontalPadding: 16, verticalPadding: 7.5))
                .disabledWithCursor(viewModel.eligibleUnwrappedMCPCount == 0 || viewModel.isWrappingAllMCPs)

            case .vault:
                Text(viewModel.t(.focusVaultFooterPrivacyNote))
                    .font(RCTypography.caption)
                    .foregroundStyle(RCColor.textSecondary)
                    .lineLimit(2)

                Spacer(minLength: 8)

                Button(viewModel.t(.focusVaultManagePathsBtn)) {
                    withAnimation(.spring(response: 0.28, dampingFraction: 0.82)) {
                        viewModel.vaultTab = .protectedPaths
                    }
                }
                .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 14, verticalPadding: 7))

                Button(viewModel.t(.actionOpenFullDiskAccess)) {
                    viewModel.openFullDiskAccessSettings()
                }
                .buttonStyle(WarmCapsuleButtonStyle(horizontalPadding: 16, verticalPadding: 7.5))

            case .snapshot:
                Text(viewModel.t(.flowBypassBaselineExplain))
                    .font(RCTypography.caption)
                    .foregroundStyle(RCColor.textSecondary)
                    .lineLimit(2)

                Spacer(minLength: 8)

                Button {
                    Task { await viewModel.saveBaseline() }
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "camera.viewfinder")
                            .font(.system(size: 12, weight: .semibold))
                        Text(viewModel.t(.focusBypassTakeNewBaseline))
                            .lineLimit(1)
                    }
                }
                .buttonStyle(WarmCapsuleButtonStyle(horizontalPadding: 16, verticalPadding: 7.5))
                .disabledWithCursor(viewModel.isScanning || viewModel.report == nil)

            case .sentinel:
                quickRuleTestStrip
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 14)
        .background(RCColor.toolbarSurface.opacity(0.65))
    }

    // MARK: - Node 01: AI & Terminal Entry

    private var entryContent: some View {
        let baseItems = networkItems
        let displayedItems = filteredSortedNetworkItems

        return VStack(spacing: 0) {
            signatureGuideBanner
                .padding(.horizontal, 24)
                .padding(.top, 14)
                .padding(.bottom, 10)

            hairline

            entryFilterSortBar(baseItems: baseItems)

            hairline

            if displayedItems.isEmpty {
                let isFilteredEmpty = !baseItems.isEmpty || !searchQuery.isEmpty
                EmptyStateView(
                    icon: "network",
                    title: isFilteredEmpty ? viewModel.t(.emptyNoMatchesTitle) : viewModel.t(.emptyAllClearTitle),
                    subtitle: isFilteredEmpty ? viewModel.t(.emptyNoMatchesSubtitle) : viewModel.t(.emptyAllClearSubtitle)
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(displayedItems) { item in
                            persistenceListRow(item)
                            hairline
                        }
                    }
                }
            }
        }
    }

    private func entryFilterSortBar(baseItems: [PersistenceItem]) -> some View {
        let allCount = baseItems.count
        var unsignedCount = 0
        var trustedCount = 0
        var changedCount = 0
        var signedCount = 0

        for item in baseItems {
            switch entryTrustBucket(for: item) {
            case .unsigned: unsignedCount += 1
            case .trusted: trustedCount += 1
            case .changed: changedCount += 1
            case .signed: signedCount += 1
            case .all: break
            }
        }

        let visibleFilters: [(filter: EntryTrustFilter, label: String, count: Int)] = [
            (.all, viewModel.t(.entryFilterAll), allCount),
            (.unsigned, viewModel.t(.entryFilterUnsigned), unsignedCount),
            (.trusted, viewModel.t(.entryFilterTrusted), trustedCount),
            (.changed, viewModel.t(.entryFilterChanged), changedCount),
            (.signed, viewModel.t(.entryFilterSigned), signedCount)
        ].filter { entry in
            entry.filter != .changed || changedCount > 0 || entryFilter == .changed
        }

        return HStack(spacing: 10) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    ForEach(visibleFilters, id: \.filter) { opt in
                        entryFilterPill(filter: opt.filter, label: opt.label, count: opt.count)
                    }
                }
            }

            Spacer(minLength: 8)

            Menu {
                ForEach(EntrySortOption.allCases) { option in
                    Button {
                        withAnimation(.easeOut(duration: 0.16)) {
                            entrySort = option
                        }
                    } label: {
                        if entrySort == option {
                            Label(entrySortTitle(option), systemImage: "checkmark")
                        } else {
                            Text(entrySortTitle(option))
                        }
                    }
                }
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "arrow.up.arrow.down")
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundStyle(RCColor.textSecondary)
                    Text(entrySortTitle(entrySort))
                        .font(.system(size: 11.5, weight: .medium, design: .rounded))
                        .foregroundStyle(RCColor.textPrimary)
                        .lineLimit(1)
                    Image(systemName: "chevron.down")
                        .font(.system(size: 9, weight: .semibold))
                        .foregroundStyle(RCColor.textTertiary)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(Capsule(style: .continuous).fill(RCColor.surfacePrimary))
                .overlay(
                    Capsule(style: .continuous)
                        .strokeBorder(RCColor.hairline, lineWidth: 0.8)
                )
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .pointerOnHover()
            .help(viewModel.t(.entrySortLabel))
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 9)
        .background(RCColor.canvasBackground.opacity(0.35))
    }

    private func entryFilterPill(filter: EntryTrustFilter, label: String, count: Int) -> some View {
        let isSelected = entryFilter == filter
        let isChangedPill = filter == .changed

        let fg: Color = {
            if isSelected { return .white }
            if isChangedPill { return RCColor.highText }
            return RCColor.textSecondary
        }()

        let bg: Color = {
            if isSelected {
                return isChangedPill ? RCColor.highText : RCColor.accent
            }
            if isChangedPill { return RCColor.highSurface }
            return RCColor.surfaceSecondary
        }()

        let stroke: Color = {
            if isSelected { return Color.clear }
            if isChangedPill { return RCColor.highText.opacity(0.35) }
            return RCColor.hairline
        }()

        return Button {
            withAnimation(.easeOut(duration: 0.16)) {
                entryFilter = filter
            }
        } label: {
            Text("\(label) (\(count))")
                .font(.system(size: 11.5, weight: .medium, design: .rounded))
                .foregroundStyle(fg)
                .lineLimit(1)
                .padding(.horizontal, 11)
                .padding(.vertical, 5)
                .background(Capsule(style: .continuous).fill(bg))
                .overlay(Capsule(style: .continuous).strokeBorder(stroke, lineWidth: 0.75))
        }
        .buttonStyle(.warmPlain)
    }

    private func entrySortTitle(_ option: EntrySortOption) -> String {
        switch option {
        case .risk: return viewModel.t(.entrySortRisk)
        case .name: return viewModel.t(.entrySortName)
        case .address: return viewModel.t(.entrySortAddress)
        }
    }

    private var signatureGuideBanner: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 10) {
                Image(systemName: "checkmark.seal")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(RCColor.accent)

                VStack(alignment: .leading, spacing: 2) {
                    Text(viewModel.t(.focusEntrySigGuideTitle))
                        .font(.system(size: 12.5, weight: .semibold, design: .rounded))
                        .foregroundStyle(RCColor.textPrimary)
                        .lineLimit(1)

                    if !isSignatureGuideExpanded {
                        Text(viewModel.t(.focusEntrySigGuideSummary))
                            .font(RCTypography.caption)
                            .foregroundStyle(RCColor.textSecondary)
                            .lineLimit(1)
                    }
                }

                Spacer(minLength: 8)

                Button {
                    withAnimation(.spring(response: 0.28, dampingFraction: 0.85)) {
                        isSignatureGuideExpanded.toggle()
                    }
                } label: {
                    HStack(spacing: 4) {
                        Text(isSignatureGuideExpanded ? viewModel.t(.focusEntrySigGuideCollapse) : viewModel.t(.focusEntrySigGuideExpand))
                            .font(.system(size: 11, weight: .medium, design: .rounded))
                        Image(systemName: isSignatureGuideExpanded ? "chevron.up" : "chevron.down")
                            .font(.system(size: 9.5, weight: .semibold))
                    }
                    .foregroundStyle(RCColor.textSecondary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 4.5)
                    .background(Capsule(style: .continuous).fill(RCColor.surfacePrimary.opacity(0.85)))
                    .overlay(Capsule(style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.75))
                }
                .buttonStyle(.warmPlain)
            }

            if isSignatureGuideExpanded {
                Rectangle()
                    .fill(RCColor.accent.opacity(0.14))
                    .frame(height: 0.75)
                    .padding(.vertical, 10)

                VStack(alignment: .leading, spacing: 10) {
                    HStack(alignment: .top, spacing: 20) {
                        signatureGuideCell(
                            title: viewModel.t(.focusEntrySigWhatTitle),
                            body: viewModel.t(.focusEntrySigWhatBody)
                        )
                        signatureGuideCell(
                            title: viewModel.t(.focusEntrySigWhyTitle),
                            body: viewModel.t(.focusEntrySigWhyBody)
                        )
                    }
                    HStack(alignment: .top, spacing: 20) {
                        signatureGuideCell(
                            title: viewModel.t(.focusEntrySigWorryTitle),
                            body: viewModel.t(.focusEntrySigWorryBody)
                        )
                        signatureGuideCell(
                            title: viewModel.t(.focusEntrySigActionTitle),
                            body: viewModel.t(.focusEntrySigActionBody)
                        )
                    }
                }
                .transition(.opacity.combined(with: .move(edge: .top)))
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(RCColor.accentSurface.opacity(0.65))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(RCColor.accent.opacity(0.18), lineWidth: 0.85)
        )
    }

    private func signatureGuideCell(title: String, body: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title)
                .font(.system(size: 11, weight: .semibold, design: .rounded))
                .foregroundStyle(RCColor.accent)
            Text(body)
                .font(.system(size: 11.5, weight: .regular))
                .foregroundStyle(RCColor.textSecondary)
                .lineSpacing(2)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
    }

    // MARK: - Node 02: AI Install Guard

    @ViewBuilder
    private var gatewayContent: some View {
        switch viewModel.gatewayTab {
        case .gateway:
            VStack(spacing: 0) {
                gatewayGuideBanner
                    .padding(.horizontal, 24)
                    .padding(.top, 14)
                    .padding(.bottom, 10)
                hairline
                gatewayControlStrip
                hairline
                gatewaySimulatorCard
                    .padding(.horizontal, 24)
                    .padding(.vertical, 10)
                hairline
                ledgerPreviewList(events: Array(filteredLedgerEvents.prefix(20)), allowExpand: true)
            }
        case .ledger:
            VStack(spacing: 0) {
                ledgerFilterStrip
                hairline
                ledgerPreviewList(events: filteredLedgerEvents, allowExpand: true)
            }
        }
    }

    private var gatewayGuideBanner: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 10) {
                Image(systemName: "shield.lefthalf.filled")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(RCColor.accent)

                VStack(alignment: .leading, spacing: 2) {
                    Text(viewModel.t(.focusGatewayGuideTitle))
                        .font(.system(size: 12.5, weight: .semibold, design: .rounded))
                        .foregroundStyle(RCColor.textPrimary)
                        .lineLimit(1)

                    if !isGatewayGuideExpanded {
                        Text(viewModel.t(.focusGatewayGuideSummary))
                            .font(RCTypography.caption)
                            .foregroundStyle(RCColor.textSecondary)
                            .lineLimit(1)
                    }
                }

                Spacer(minLength: 8)

                Button {
                    withAnimation(.spring(response: 0.28, dampingFraction: 0.85)) {
                        isGatewayGuideExpanded.toggle()
                    }
                } label: {
                    HStack(spacing: 4) {
                        Text(isGatewayGuideExpanded ? viewModel.t(.focusEntrySigGuideCollapse) : viewModel.t(.focusEntrySigGuideExpand))
                            .font(.system(size: 11, weight: .medium, design: .rounded))
                        Image(systemName: isGatewayGuideExpanded ? "chevron.up" : "chevron.down")
                            .font(.system(size: 9.5, weight: .semibold))
                    }
                    .foregroundStyle(RCColor.textSecondary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 4.5)
                    .background(Capsule(style: .continuous).fill(RCColor.surfacePrimary.opacity(0.85)))
                    .overlay(Capsule(style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.75))
                }
                .buttonStyle(.warmPlain)
            }

            if isGatewayGuideExpanded {
                Rectangle()
                    .fill(RCColor.accent.opacity(0.14))
                    .frame(height: 0.75)
                    .padding(.vertical, 10)

                VStack(alignment: .leading, spacing: 10) {
                    HStack(alignment: .top, spacing: 20) {
                        signatureGuideCell(
                            title: viewModel.t(.focusGatewayGuideHowTitle),
                            body: viewModel.t(.focusGatewayGuideHowBody)
                        )
                        signatureGuideCell(
                            title: viewModel.t(.focusGatewayGuideRisksTitle),
                            body: viewModel.t(.focusGatewayGuideRisksBody)
                        )
                    }
                    HStack(alignment: .top, spacing: 20) {
                        signatureGuideCell(
                            title: viewModel.t(.focusGatewayGuideModesTitle),
                            body: viewModel.t(.focusGatewayGuideModesBody)
                        )
                        signatureGuideCell(
                            title: viewModel.t(.focusGatewayGuideSimTitle),
                            body: viewModel.t(.focusGatewayGuideSimBody)
                        )
                    }
                }
                .transition(.opacity.combined(with: .move(edge: .top)))
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(RCColor.accentSurface.opacity(0.65))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(RCColor.accent.opacity(0.18), lineWidth: 0.85)
        )
    }

    private var gatewayControlStrip: some View {
        VStack(alignment: .leading, spacing: 10) {
            // Row 1: Master Switch + Mode A/B Selector
            HStack(spacing: 10) {
                HStack(spacing: 8) {
                    Text(viewModel.t(.shimCardTitle))
                        .font(.system(size: 12.5, weight: .semibold, design: .rounded))
                        .foregroundStyle(RCColor.textPrimary)
                        .lineLimit(1)
                        .fixedSize()

                    Toggle("", isOn: Binding(
                        get: { viewModel.shimIsEnabled },
                        set: { _ in Task { await viewModel.toggleShim() } }
                    ))
                    .toggleStyle(.switch)
                    .controlSize(.small)
                    .tint(RCColor.accent)
                    .labelsHidden()
                    .disabled(viewModel.isTogglingShim)
                    .pointerOnHover(enabled: !viewModel.isTogglingShim)
                }

                Spacer(minLength: 12)

                modeSegmentedSelector
            }

            // Row 2: Protected Commands Strip
            HStack(spacing: 10) {
                Text(viewModel.t(.focusGatewayProtectedToolsLabel))
                    .font(RCTypography.caption)
                    .foregroundStyle(RCColor.textTertiary)
                    .lineLimit(1)
                    .fixedSize()

                ScrollView(.horizontal, showsIndicators: false) {
                    toolManagerPills
                }
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 12)
        .background(RCColor.canvasBackground.opacity(0.45))
    }

    private var gatewaySimulatorCard: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 8) {
                Image(systemName: "terminal")
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundStyle(RCColor.textSecondary)

                Text(viewModel.t(.focusGatewaySimCardTitle))
                    .font(.system(size: 12.5, weight: .semibold, design: .rounded))
                    .foregroundStyle(RCColor.textPrimary)
                    .lineLimit(1)

                Text(viewModel.t(.focusGatewaySimDryRunBadge))
                    .font(.system(size: 10.5, weight: .medium, design: .rounded))
                    .foregroundStyle(RCColor.textTertiary)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2.5)
                    .background(Capsule(style: .continuous).fill(RCColor.surfacePrimary.opacity(0.75)))
                    .overlay(Capsule(style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.7))

                Spacer(minLength: 8)

                Button {
                    withAnimation(.spring(response: 0.28, dampingFraction: 0.85)) {
                        isGatewaySimulatorExpanded.toggle()
                    }
                } label: {
                    HStack(spacing: 4) {
                        Text(isGatewaySimulatorExpanded ? viewModel.t(.focusGatewaySimCollapse) : viewModel.t(.focusGatewaySimExpand))
                            .font(.system(size: 11, weight: .medium, design: .rounded))
                        Image(systemName: isGatewaySimulatorExpanded ? "chevron.up" : "chevron.down")
                            .font(.system(size: 9.5, weight: .semibold))
                    }
                    .foregroundStyle(RCColor.textSecondary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 4.5)
                    .background(Capsule(style: .continuous).fill(RCColor.surfacePrimary.opacity(0.85)))
                    .overlay(Capsule(style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.75))
                }
                .buttonStyle(.warmPlain)
            }

            if isGatewaySimulatorExpanded {
                VStack(alignment: .leading, spacing: 10) {
                    Rectangle()
                        .fill(RCColor.hairline)
                        .frame(height: 0.75)
                        .padding(.top, 10)

                    HStack(spacing: 10) {
                        HStack(spacing: 8) {
                            Image(systemName: "terminal")
                                .font(.system(size: 12.5, weight: .medium))
                                .foregroundStyle(RCColor.textTertiary)

                            TextField(viewModel.t(.simPlaceholder), text: $viewModel.simulatorCommand)
                                .textFieldStyle(.plain)
                                .font(RCTypography.mono)
                                .foregroundStyle(RCColor.textPrimary)
                                .onSubmit {
                                    Task { await viewModel.runSimulation() }
                                }
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 7)
                        .background(Capsule(style: .continuous).fill(RCColor.surfacePrimary))
                        .overlay(Capsule(style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.85))
                        .frame(minWidth: 190, maxWidth: .infinity)

                        HStack(spacing: 6) {
                            Text(viewModel.t(.focusGatewaySimCallerLabel))
                                .font(RCTypography.caption)
                                .foregroundStyle(RCColor.textTertiary)
                                .lineLimit(1)
                                .fixedSize()

                            HStack(spacing: 2) {
                                simulatorCallerPill(title: viewModel.t(.focusGatewaySimCallerAI), isAI: true)
                                simulatorCallerPill(title: viewModel.t(.focusGatewaySimCallerTerminal), isAI: false)
                            }
                            .padding(2.5)
                            .background(Capsule(style: .continuous).fill(RCColor.surfacePrimary))
                            .overlay(Capsule(style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.75))
                        }

                        Button {
                            Task { await viewModel.runSimulation() }
                        } label: {
                            HStack(spacing: 5) {
                                if viewModel.isSimulating {
                                    ProgressView()
                                        .controlSize(.small)
                                }
                                Text(viewModel.isSimulating ? viewModel.t(.simRunningAction) : viewModel.t(.focusGatewaySimulateBtn))
                                    .lineLimit(1)
                            }
                        }
                        .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 13, verticalPadding: 6.5))
                        .disabledWithCursor(viewModel.isSimulating || viewModel.simulatorCommand.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }

                    if let eval = viewModel.simulatorEval {
                        simulatorVerdictStrip(eval)
                    }
                }
                .transition(.opacity.combined(with: .move(edge: .top)))
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(RCColor.surfaceSecondary.opacity(0.62))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(RCColor.hairline, lineWidth: 0.8)
        )
    }

    private func simulatorCallerPill(title: String, isAI: Bool) -> some View {
        let selected = viewModel.simulatorCallerAI == isAI
        return Button {
            withAnimation(.easeOut(duration: 0.14)) {
                viewModel.simulatorCallerAI = isAI
            }
        } label: {
            Text(title)
                .font(.system(size: 11, weight: .medium, design: .rounded))
                .foregroundStyle(selected ? RCColor.accent : RCColor.textSecondary)
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
                .padding(.horizontal, 9)
                .padding(.vertical, 4)
                .background(
                    Capsule(style: .continuous)
                        .fill(selected ? RCColor.accentSurface : Color.clear)
                )
        }
        .buttonStyle(.warmPlain)
    }

    private var modeSegmentedSelector: some View {
        let currentMode = viewModel.shimModeDisplay
        return HStack(spacing: 3) {
            modeChip(mode: "A", label: viewModel.t(.focusGatewayModeAInline), selected: currentMode == "A")
            modeChip(mode: "B", label: viewModel.t(.focusGatewayModeBInline), selected: currentMode == "B")
        }
        .padding(3)
        .background(Capsule(style: .continuous).fill(RCColor.surfaceSecondary))
        .overlay(Capsule(style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.75))
        .fixedSize(horizontal: true, vertical: false)
    }

    private func modeChip(mode: String, label: String, selected: Bool) -> some View {
        Button {
            var updated = viewModel.policy
            updated.interceptMode = mode
            updated.promptHighRisk = true
            Task { await viewModel.savePolicy(updated) }
        } label: {
            Text(label)
                .font(.system(size: 11, weight: .medium, design: .rounded))
                .foregroundStyle(selected ? .white : RCColor.textSecondary)
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
                .padding(.horizontal, 10)
                .padding(.vertical, 4.5)
                .background(Capsule(style: .continuous).fill(selected ? RCColor.accent : Color.clear))
        }
        .buttonStyle(.warmPlain)
        .disabled(viewModel.isSavingPolicy)
    }

    private var toolManagerPills: some View {
        let managed = (viewModel.shimStatus?.managedTools ?? []).isEmpty
            ? ["brew", "npm", "npx", "uv", "pip"]
            : (viewModel.shimStatus?.managedTools ?? [])
        let active = Set((viewModel.shimStatus?.activeTools ?? []).map { $0.lowercased() })

        return HStack(spacing: 6) {
            ForEach(managed, id: \.self) { tool in
                let isActive = viewModel.shimIsEnabled && active.contains(tool.lowercased())
                Text(tool)
                    .font(RCTypography.monoSmall)
                    .foregroundStyle(isActive ? RCColor.accent : RCColor.textSecondary)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .background(
                        Capsule(style: .continuous)
                            .fill(isActive ? RCColor.accentSurface : RCColor.surfaceSecondary)
                    )
                    .overlay(
                        Capsule(style: .continuous)
                            .strokeBorder(isActive ? RCColor.accent.opacity(0.28) : RCColor.hairline, lineWidth: 0.75)
                    )
            }
        }
    }

    private func simulatorVerdictStrip(_ eval: InterceptEval) -> some View {
        let fg: Color = eval.wouldPrompt ? RCColor.severityForeground(eval.riskLevel) : RCColor.healthy
        let bg: Color = eval.wouldPrompt ? RCColor.severitySurface(eval.riskLevel) : RCColor.healthySurface
        let verdictLabel = eval.wouldPrompt ? viewModel.t(.simVerdictWouldPrompt) : viewModel.t(.simVerdictAutoAllow)
        let reasonText = eval.reasons.isEmpty ? eval.summary : eval.reasons.joined(separator: " · ")

        return HStack(spacing: 10) {
            Circle()
                .fill(fg)
                .frame(width: 7, height: 7)

            Text("\(L10n.severity(eval.riskLevel, lang: lang)) · \(verdictLabel)")
                .font(.system(size: 11.5, weight: .semibold, design: .rounded))
                .foregroundStyle(fg)

            if !reasonText.isEmpty {
                Text("— \(reasonText)")
                    .font(.system(size: 11.5, weight: .regular))
                    .foregroundStyle(RCColor.textPrimary)
                    .lineLimit(2)
            }

            Spacer(minLength: 6)

            if !eval.packages.isEmpty {
                Text(eval.packages.joined(separator: ", "))
                    .font(RCTypography.monoSmall)
                    .foregroundStyle(fg)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Capsule(style: .continuous).fill(RCColor.surfacePrimary.opacity(0.85)))
            }

            TagPill(
                text: eval.isInstallOp ? viewModel.t(.simVerdictInstallOp) : viewModel.t(.simVerdictNonInstall),
                tint: RCColor.textSecondary,
                surface: RCColor.surfacePrimary.opacity(0.8)
            )
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .background(RoundedRectangle(cornerRadius: RCRadius.md, style: .continuous).fill(bg))
        .overlay(
            RoundedRectangle(cornerRadius: RCRadius.md, style: .continuous)
                .strokeBorder(fg.opacity(0.25), lineWidth: 0.75)
        )
    }

    private var ledgerFilterStrip: some View {
        let options: [(id: String, label: String)] = [
            ("all", viewModel.t(.ledgerFilterAll)),
            ("blocked_policy", viewModel.t(.ledgerDecisionBlockedPolicy)),
            ("allowed", viewModel.t(.ledgerDecisionAllowed)),
            ("approved_by_user", viewModel.t(.ledgerDecisionApproved)),
            ("denied_by_user", viewModel.t(.ledgerDecisionDenied)),
            ("blocked_timeout", viewModel.t(.ledgerDecisionBlockedTimeout))
        ]

        return ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                ForEach(options, id: \.id) { opt in
                    let selected = viewModel.ledgerDecisionFilter == opt.id
                    Button {
                        viewModel.ledgerDecisionFilter = opt.id
                    } label: {
                        Text(opt.label)
                            .font(.system(size: 11.5, weight: .medium, design: .rounded))
                            .foregroundStyle(selected ? .white : RCColor.textSecondary)
                            .padding(.horizontal, 11)
                            .padding(.vertical, 5)
                            .background(
                                Capsule(style: .continuous)
                                    .fill(selected ? RCColor.accent : RCColor.surfaceSecondary)
                            )
                    }
                    .buttonStyle(.warmPlain)
                }
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 10)
        }
        .background(RCColor.canvasBackground.opacity(0.35))
    }

    @ViewBuilder
    private func ledgerPreviewList(events: [InstallEvent], allowExpand: Bool) -> some View {
        if events.isEmpty {
            EmptyStateView(
                icon: "list.bullet.rectangle",
                title: viewModel.ledgerEvents.isEmpty ? viewModel.t(.ledgerEmptyTitle) : viewModel.t(.emptyNoMatchesTitle),
                subtitle: viewModel.ledgerEvents.isEmpty ? viewModel.t(.ledgerEmptySubtitle) : viewModel.t(.emptyNoMatchesSubtitle),
                actionTitle: !viewModel.shimIsEnabled ? viewModel.t(.shimEnableAction) : nil,
                action: !viewModel.shimIsEnabled ? { Task { await viewModel.toggleShim() } } : nil
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            ScrollView {
                LazyVStack(spacing: 0) {
                    ForEach(events) { event in
                        ledgerRow(event, allowExpand: allowExpand)
                        hairline
                    }
                }
            }
        }
    }

    private func ledgerRow(_ event: InstallEvent, allowExpand: Bool) -> some View {
        let style = decisionBadgeStyle(event.decision)
        let isExpanded = expandedLedgerId == event.id
        let callerLabel = event.aiAgent.flatMap { $0.isEmpty ? nil : L10n.aiClient($0, lang: lang) }
            ?? (event.callerType.lowercased() == "ai" ? viewModel.t(.ledgerCallerAI) : viewModel.t(.ledgerCallerHuman))

        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 12) {
                SurgeStatusDot(level: event.riskLevel, size: 7.5)

                Text(event.commandLine)
                    .font(RCTypography.mono)
                    .foregroundStyle(RCColor.textPrimary)
                    .lineLimit(1)
                    .truncationMode(.tail)

                TagPill(text: callerLabel, tint: RCColor.textSecondary, surface: RCColor.surfaceSecondary)

                if let chain = event.processChain, !chain.isEmpty {
                    Text(chain)
                        .font(RCTypography.monoSmall)
                        .foregroundStyle(RCColor.textTertiary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }

                Spacer(minLength: 8)

                Text(Self.hmsFormatter.string(from: event.timestamp))
                    .font(RCTypography.monoSmall)
                    .foregroundStyle(RCColor.textTertiary)

                Text(L10n.ledgerDecision(event.decision, lang: lang))
                    .font(.system(size: 11, weight: .medium, design: .rounded))
                    .foregroundStyle(style.fg)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 4)
                    .background(Capsule(style: .continuous).fill(style.bg))
                    .overlay(Capsule(style: .continuous).strokeBorder(style.fg.opacity(0.22), lineWidth: 0.7))
            }
            .contentShape(Rectangle())
            .pointerOnHover(enabled: allowExpand)
            .onTapGesture {
                guard allowExpand else { return }
                withAnimation(.easeOut(duration: 0.18)) {
                    expandedLedgerId = isExpanded ? nil : event.id
                }
            }

            if isExpanded {
                VStack(alignment: .leading, spacing: 4) {
                    if let wd = event.workingDir, !wd.isEmpty {
                        Text("\(viewModel.t(.inspectorWorkingDirLabel)): \(wd)")
                            .font(RCTypography.monoSmall)
                            .foregroundStyle(RCColor.textSecondary)
                    }
                    if !event.packages.isEmpty {
                        Text("\(viewModel.t(.inspectorPackagesLabel)): \(event.packages.joined(separator: ", "))")
                            .font(RCTypography.monoSmall)
                            .foregroundStyle(RCColor.textSecondary)
                    }
                    if !event.reasons.isEmpty {
                        Text("\(viewModel.t(.inspectorReasonsLabel)): \(event.reasons.joined(separator: " · "))")
                            .font(RCTypography.caption)
                            .foregroundStyle(RCColor.textPrimary)
                    }
                }
                .padding(.leading, 20)
                .padding(.bottom, 4)
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 12)
        .background(isExpanded ? RCColor.rowSelected.opacity(0.45) : Color.clear)
    }

    private func decisionBadgeStyle(_ decision: String) -> (fg: Color, bg: Color) {
        switch decision {
        case "blocked_policy", "denied_by_user", "blocked_timeout":
            return (RCColor.criticalText, RCColor.criticalSurface)
        case "allowed", "approved_by_user":
            return (RCColor.healthy, RCColor.healthySurface)
        default:
            return (RCColor.mediumText, RCColor.mediumSurface)
        }
    }

    private var networkListeningContent: some View {
        VStack(spacing: 0) {
            // Detected AI clients summary bar
            HStack(spacing: 8) {
                Text(viewModel.t(.flowNode01Title))
                    .font(.system(size: 12, weight: .semibold, design: .rounded))
                    .foregroundStyle(RCColor.textPrimary)

                ForEach(viewModel.detectedAIClientChips, id: \.self) { chip in
                    TagPill(text: chip, tint: RCColor.accent, surface: RCColor.accentSurface)
                }

                Spacer(minLength: 8)

                TagPill(
                    text: String(format: viewModel.t(.flowNode01PortsFormat), viewModel.listeningPortsCount),
                    icon: "network",
                    tint: RCColor.flowParticle,
                    surface: RCColor.mediumSurface
                )
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 11)
            .background(RCColor.canvasBackground.opacity(0.4))

            hairline

            if networkItems.isEmpty {
                EmptyStateView(
                    icon: "network",
                    title: viewModel.t(.emptyAllClearTitle),
                    subtitle: viewModel.t(.emptyAllClearSubtitle)
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(networkItems) { item in
                            persistenceListRow(item)
                            hairline
                        }
                    }
                }
            }
        }
    }

    // MARK: - Node 03: Assets & Kernel Sandbox

    @ViewBuilder
    private var assetsContent: some View {
        switch viewModel.assetsTab {
        case .mcp:
            VStack(spacing: 0) {
                assetsGuideBanner
                    .padding(.horizontal, 24)
                    .padding(.top, 14)
                    .padding(.bottom, 10)
                hairline
                mcpBatchStrip
                hairline
                mcpListContent
            }
        case .software:
            VStack(spacing: 0) {
                softwareFilterStrip
                hairline
                softwareListContent
            }
        case .persistence:
            VStack(spacing: 0) {
                persistenceFilterBar
                hairline
                persistenceListContent
            }
        }
    }

    private var assetsGuideBanner: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 10) {
                Image(systemName: "lock.shield")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(RCColor.accent)

                VStack(alignment: .leading, spacing: 2) {
                    Text(viewModel.t(.focusAssetsGuideTitle))
                        .font(.system(size: 12.5, weight: .semibold, design: .rounded))
                        .foregroundStyle(RCColor.textPrimary)
                        .lineLimit(1)

                    if !showAssetsGuide {
                        Text(viewModel.t(.focusAssetsGuideSummary))
                            .font(RCTypography.caption)
                            .foregroundStyle(RCColor.textSecondary)
                            .lineLimit(1)
                    }
                }

                Spacer(minLength: 8)

                Button {
                    withAnimation(.spring(response: 0.28, dampingFraction: 0.85)) {
                        showAssetsGuide.toggle()
                    }
                } label: {
                    HStack(spacing: 4) {
                        Text(showAssetsGuide ? viewModel.t(.focusEntrySigGuideCollapse) : viewModel.t(.focusEntrySigGuideExpand))
                            .font(.system(size: 11, weight: .medium, design: .rounded))
                        Image(systemName: showAssetsGuide ? "chevron.up" : "chevron.down")
                            .font(.system(size: 9.5, weight: .semibold))
                    }
                    .foregroundStyle(RCColor.textSecondary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 4.5)
                    .background(Capsule(style: .continuous).fill(RCColor.surfacePrimary.opacity(0.85)))
                    .overlay(Capsule(style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.75))
                }
                .buttonStyle(.warmPlain)
            }

            if showAssetsGuide {
                Rectangle()
                    .fill(RCColor.accent.opacity(0.14))
                    .frame(height: 0.75)
                    .padding(.vertical, 10)

                VStack(alignment: .leading, spacing: 10) {
                    HStack(alignment: .top, spacing: 20) {
                        signatureGuideCell(
                            title: viewModel.t(.focusAssetsGuideHowTitle),
                            body: viewModel.t(.focusAssetsGuideHowBody)
                        )
                        signatureGuideCell(
                            title: viewModel.t(.focusAssetsGuideImpactTitle),
                            body: viewModel.t(.focusAssetsGuideImpactBody)
                        )
                    }
                    HStack(alignment: .top, spacing: 20) {
                        signatureGuideCell(
                            title: viewModel.t(.focusAssetsGuideScopeTitle),
                            body: viewModel.t(.focusAssetsGuideScopeBody)
                        )
                        signatureGuideCell(
                            title: viewModel.t(.focusAssetsGuideRestoreTitle),
                            body: viewModel.t(.focusAssetsGuideRestoreBody)
                        )
                    }
                }
                .transition(.opacity.combined(with: .move(edge: .top)))
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(RCColor.accentSurface.opacity(0.65))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(RCColor.accent.opacity(0.18), lineWidth: 0.85)
        )
    }

    private var mcpBatchStrip: some View {
        let baseRows = mcpDisplayRows
        let totalCount = baseRows.count
        let unisolatedCount = baseRows.filter { matchesMCPFilter($0, filter: .unisolated) }.count
        let isolatedCount = baseRows.filter { matchesMCPFilter($0, filter: .isolated) }.count
        let otherCount = baseRows.filter { matchesMCPFilter($0, filter: .other) }.count

        let filterOptions: [(filter: MCPFilterMode, label: String, count: Int)] = [
            (.all, viewModel.t(.focusAssetsFilterAll), totalCount),
            (.unisolated, viewModel.t(.focusAssetsFilterUnisolated), unisolatedCount),
            (.isolated, viewModel.t(.focusAssetsFilterIsolated), isolatedCount),
            (.other, viewModel.t(.focusAssetsFilterOther), otherCount)
        ]

        return HStack(spacing: 10) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    ForEach(filterOptions, id: \.filter) { opt in
                        mcpFilterPill(filter: opt.filter, label: opt.label, count: opt.count)
                    }
                }
            }

            Spacer(minLength: 8)

            HStack(spacing: 6) {
                Text(viewModel.t(.sandboxPresetLabel))
                    .font(RCTypography.caption)
                    .foregroundStyle(RCColor.textSecondary)
                    .lineLimit(1)
                    .fixedSize()

                WarmSegmentedControl(
                    options: [
                        WarmSegmentedOption(id: "standard", label: viewModel.t(.sandboxPresetStandard)),
                        WarmSegmentedOption(id: "strict", label: viewModel.t(.sandboxPresetStrict))
                    ],
                    selection: $viewModel.sandboxPreset,
                    compact: true
                )
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 9)
        .background(RCColor.canvasBackground.opacity(0.35))
    }

    private func mcpFilterPill(filter: MCPFilterMode, label: String, count: Int) -> some View {
        let isSelected = mcpFilter == filter
        let fg: Color = isSelected ? .white : RCColor.textSecondary
        let bg: Color = isSelected ? RCColor.accent : RCColor.surfaceSecondary
        let stroke: Color = isSelected ? RCColor.accent : RCColor.hairline

        return Button {
            withAnimation(.easeOut(duration: 0.16)) {
                mcpFilter = filter
            }
        } label: {
            Text("\(label) (\(count))")
                .font(.system(size: 11.5, weight: .medium, design: .rounded))
                .foregroundStyle(fg)
                .lineLimit(1)
                .padding(.horizontal, 11)
                .padding(.vertical, 5)
                .background(Capsule(style: .continuous).fill(bg))
                .overlay(Capsule(style: .continuous).strokeBorder(stroke, lineWidth: 0.75))
        }
        .buttonStyle(.warmPlain)
        .pointerOnHover()
    }

    private func matchesMCPFilter(_ row: MCPDisplayRow, filter: MCPFilterMode) -> Bool {
        switch filter {
        case .all:
            return true
        case .unisolated:
            return row.wrapStatus?.eligible == true && row.wrapStatus?.isWrapped == false
        case .isolated:
            return row.wrapStatus?.isWrapped == true
        case .other:
            return row.wrapStatus == nil || row.wrapStatus?.eligible == false
        }
    }

    @ViewBuilder
    private var mcpListContent: some View {
        let baseRows = mcpDisplayRows
        let rows = baseRows.filter { matchesMCPFilter($0, filter: mcpFilter) }
        if rows.isEmpty {
            let isFilteredEmpty = !baseRows.isEmpty || !searchQuery.isEmpty
            EmptyStateView(
                icon: "shippingbox",
                title: isFilteredEmpty ? viewModel.t(.emptyNoMatchesTitle) : viewModel.t(.mcpEmptyTitle),
                subtitle: isFilteredEmpty ? viewModel.t(.emptyNoMatchesSubtitle) : viewModel.t(.mcpEmptySubtitle)
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            ScrollView {
                LazyVStack(spacing: 0) {
                    ForEach(rows) { row in
                        mcpAssetRow(row)
                        hairline
                    }
                }
            }
        }
    }

    private func mcpWorkDirMenu(_ status: MCPWrapStatus) -> some View {
        Menu {
            Button(viewModel.t(.mcpWorkDirChoose)) {
                pickMCPWorkDir(status)
            }
            if status.workDir?.isEmpty == false {
                Button(viewModel.t(.mcpWorkDirClear)) {
                    Task { await viewModel.setMCPWorkDir(status, path: nil) }
                }
            }
        } label: {
            HStack(spacing: 5) {
                Image(systemName: "folder")
                    .font(.system(size: 10.5, weight: .semibold))
                Text(viewModel.t(.mcpWorkDirMenu))
                    .font(.system(size: 11.5, weight: .medium, design: .rounded))
                    .lineLimit(1)
                Image(systemName: "chevron.down")
                    .font(.system(size: 9, weight: .semibold))
            }
            .foregroundStyle(RCColor.textSecondary)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(Capsule(style: .continuous).fill(RCColor.surfacePrimary))
            .overlay(Capsule(style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.8))
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
        .disabledWithCursor(viewModel.wrappingAssetId != nil)
    }

    private func pickMCPWorkDir(_ status: MCPWrapStatus) {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.message = viewModel.t(.mcpWorkDirPanelMessage)
        panel.prompt = viewModel.t(.mcpWorkDirPanelPrompt)
        if let current = status.workDir, !current.isEmpty {
            panel.directoryURL = URL(fileURLWithPath: current)
        }
        if panel.runModal() == .OK, let url = panel.url {
            Task { await viewModel.setMCPWorkDir(status, path: url.path) }
        }
    }

    private func abbreviateHome(_ path: String) -> String {
        NSString(string: path).abbreviatingWithTildeInPath
    }

    private func mcpAssetRow(_ row: MCPDisplayRow) -> some View {
        let isSelected = selectedAssetId == row.id
        let isWrapped = row.wrapStatus?.isWrapped ?? false
        let isEligible = row.wrapStatus?.eligible ?? false
        let isBusy = viewModel.wrappingAssetId == row.id
        let dotLevel: RiskLevel = isWrapped ? .low : (row.riskLevel == .info ? .medium : row.riskLevel)

        return HStack(spacing: 12) {
            SurgeStatusDot(level: dotLevel, size: 7.5)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 8) {
                    Text("\(row.name) · \(L10n.aiClient(row.client, lang: lang))")
                        .font(.system(size: 13.5, weight: .medium, design: .rounded))
                        .foregroundStyle(RCColor.textPrimary)
                        .lineLimit(1)

                    if let wrap = row.wrapStatus {
                        if wrap.isWrapped {
                            SurgeBadge(
                                text: viewModel.t(.focusAssetsSandboxedTag),
                                tint: RCColor.healthy,
                                surface: RCColor.healthySurface
                            )
                        } else if wrap.eligible {
                            SurgeBadge(
                                text: viewModel.t(.mcpUnwrappedBadge),
                                tint: RCColor.highText,
                                surface: RCColor.highSurface
                            )
                        } else {
                            SurgeBadge(
                                text: viewModel.t(.mcpIneligibleBadge),
                                tint: RCColor.textTertiary,
                                surface: RCColor.surfaceSecondary
                            )
                        }
                    } else if let assetType = row.assetType {
                        SurgeBadge(
                            text: L10n.aiAssetType(assetType, lang: lang),
                            tint: RCColor.textSecondary,
                            surface: RCColor.surfaceSecondary
                        )
                    }
                }

                if !row.maskedSummary.isEmpty {
                    Text(row.maskedSummary)
                        .font(RCTypography.monoSmall)
                        .foregroundStyle(RCColor.textTertiary)
                        .lineLimit(1)
                }

                if isWrapped, let workDir = row.wrapStatus?.workDir, !workDir.isEmpty {
                    Text(String(format: viewModel.t(.mcpWorkDirFormat), abbreviateHome(workDir)))
                        .font(.system(size: 11, design: .rounded))
                        .foregroundStyle(RCColor.textSecondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help(workDir)
                }
            }
            .frame(minWidth: 160, alignment: .leading)

            Spacer(minLength: 8)

            if !row.configPath.isEmpty {
                Text(row.configPath)
                    .font(RCTypography.monoSmall)
                    .foregroundStyle(RCColor.textSecondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4.5)
                    .background(RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous).fill(RCColor.canvasBackground))
                    .overlay(RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.7))
                    .frame(maxWidth: 240, alignment: .trailing)
            }

            if isEligible {
                if isWrapped {
                    if let status = row.wrapStatus {
                        mcpWorkDirMenu(status)
                    }

                    Button {
                        Task { await viewModel.unwrapMCPSandbox(assetId: row.id, name: row.name) }
                    } label: {
                        if isBusy {
                            ProgressView().controlSize(.small)
                        } else {
                            Text(viewModel.t(.mcpUnwrapAction))
                                .font(.system(size: 11.5, weight: .medium, design: .rounded))
                                .lineLimit(1)
                        }
                    }
                    .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 11, verticalPadding: 5.5))
                    .disabledWithCursor(viewModel.wrappingAssetId != nil)
                } else {
                    Button {
                        Task { await viewModel.wrapMCPSandbox(assetId: row.id, name: row.name) }
                    } label: {
                        if isBusy {
                            ProgressView().controlSize(.small)
                        } else {
                            Text(viewModel.t(.focusAssetsWrapOne))
                                .font(.system(size: 11.5, weight: .medium, design: .rounded))
                                .foregroundStyle(RCColor.accent)
                                .lineLimit(1)
                        }
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 5.5)
                    .background(Capsule(style: .continuous).fill(RCColor.accentSurface))
                    .overlay(Capsule(style: .continuous).strokeBorder(RCColor.accent.opacity(0.30), lineWidth: 0.8))
                    .buttonStyle(.warmPlain)
                    .disabledWithCursor(viewModel.wrappingAssetId != nil)
                }
            }

            if row.canCleanup {
                Button {
                    Task {
                        await viewModel.openCleanupPreview(
                            request: CleanupRequest(action: "remove_asset", domain: "ai_asset", id: row.id),
                            title: row.name
                        )
                    }
                } label: {
                    Text(viewModel.t(.actionPreviewCleanup))
                        .font(.system(size: 11.5, weight: .medium, design: .rounded))
                        .foregroundStyle(RCColor.textSecondary)
                        .lineLimit(1)
                }
                .buttonStyle(WarmSecondaryButtonStyle(fill: .clear, horizontalPadding: 10, verticalPadding: 5.5))
            } else if isWrapped {
                Button {
                    viewModel.bypassTab = .seatbelt
                    viewModel.openNode(.sentinel)
                } label: {
                    Text(viewModel.t(.focusAssetsCheckPolicy))
                        .font(.system(size: 11.5, weight: .medium, design: .rounded))
                        .lineLimit(1)
                }
                .buttonStyle(WarmSecondaryButtonStyle(fill: .clear, horizontalPadding: 10, verticalPadding: 5.5))
            }

            if !row.configPath.isEmpty {
                Button {
                    viewModel.openInFinder(row.configPath)
                } label: {
                    Image(systemName: "folder")
                        .font(.system(size: 12, weight: .medium))
                }
                .buttonStyle(WarmIconButtonStyle())
                .help(viewModel.t(.actionRevealInFinder))
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 12)
        .frame(minHeight: 56)
        .background(isSelected ? RCColor.rowSelected.opacity(0.6) : Color.clear)
        .overlay(alignment: .leading) {
            if isSelected {
                Rectangle()
                    .fill(RCColor.accent)
                    .frame(width: 2.5)
            }
        }
        .contentShape(Rectangle())
        .pointerOnHover()
        .onTapGesture {
            selectedAssetId = isSelected ? nil : row.id
        }
    }

    private var softwareFilterStrip: some View {
        let allSoftware = viewModel.report?.softwareAssets ?? []
        let pendingCount = viewModel.pendingCleanupCount
        let showPendingPill = pendingCount > 0 || viewModel.softwareEcosystemFilter == "pending_cleanup"

        return HStack(spacing: 10) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    softwareScopePill(
                        id: "all",
                        label: viewModel.t(.focusAssetsFilterAll),
                        count: allSoftware.count,
                        isAmber: false
                    )

                    if showPendingPill {
                        softwareScopePill(
                            id: "pending_cleanup",
                            label: viewModel.t(.softwareFilterPendingCleanup),
                            count: pendingCount,
                            isAmber: true
                        )
                    }

                    filterTogglePill(
                        title: viewModel.t(.filterInstallHookOnly),
                        isOn: $viewModel.softwareInstallHookOnly
                    )
                    filterTogglePill(
                        title: viewModel.t(.filterStaleOnly),
                        isOn: $viewModel.softwareStaleOnly
                    )
                }
            }

            Spacer(minLength: 8)

            Button {
                Task {
                    await viewModel.openCleanupPreview(
                        request: CleanupRequest(action: "purge_npx_cache"),
                        title: viewModel.t(.actionPurgeNpxCache)
                    )
                }
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "trash")
                        .font(.system(size: 11, weight: .medium))
                    Text(viewModel.t(.actionPurgeNpxCache))
                        .font(.system(size: 11.5, weight: .medium, design: .rounded))
                        .lineLimit(1)
                }
            }
            .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 12, verticalPadding: 5.5))
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 10)
        .background(RCColor.canvasBackground.opacity(0.4))
    }

    private func softwareScopePill(id: String, label: String, count: Int, isAmber: Bool) -> some View {
        let isSelected = viewModel.softwareEcosystemFilter == id
        let fg: Color = {
            if isSelected { return .white }
            if isAmber { return RCColor.highText }
            return RCColor.textSecondary
        }()
        let bg: Color = {
            if isSelected { return isAmber ? RCColor.highText : RCColor.accent }
            if isAmber { return RCColor.highSurface }
            return RCColor.surfaceSecondary
        }()
        let stroke: Color = {
            if isSelected { return Color.clear }
            if isAmber { return RCColor.highText.opacity(0.35) }
            return RCColor.hairline
        }()

        return Button {
            withAnimation(.easeOut(duration: 0.16)) {
                viewModel.softwareEcosystemFilter = id
            }
        } label: {
            Text("\(label) (\(count))")
                .font(.system(size: 11.5, weight: .medium, design: .rounded))
                .foregroundStyle(fg)
                .lineLimit(1)
                .padding(.horizontal, 11)
                .padding(.vertical, 5)
                .background(Capsule(style: .continuous).fill(bg))
                .overlay(Capsule(style: .continuous).strokeBorder(stroke, lineWidth: 0.75))
        }
        .buttonStyle(.warmPlain)
        .pointerOnHover()
    }

    private func filterTogglePill(title: String, isOn: Binding<Bool>) -> some View {
        Button {
            isOn.wrappedValue.toggle()
        } label: {
            Text(title)
                .font(.system(size: 11.5, weight: .medium, design: .rounded))
                .foregroundStyle(isOn.wrappedValue ? .white : RCColor.textSecondary)
                .padding(.horizontal, 11)
                .padding(.vertical, 5)
                .background(Capsule(style: .continuous).fill(isOn.wrappedValue ? RCColor.accent : RCColor.surfaceSecondary))
        }
        .buttonStyle(.warmPlain)
        .pointerOnHover()
    }

    @ViewBuilder
    private var softwareListContent: some View {
        let items = filteredSoftware
        if items.isEmpty {
            EmptyStateView(
                icon: "shippingbox",
                title: viewModel.t(.emptyNoMatchesTitle),
                subtitle: viewModel.t(.emptyNoMatchesSubtitle)
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            ScrollView {
                LazyVStack(spacing: 0) {
                    ForEach(items) { item in
                        softwareRow(item)
                        hairline
                    }
                }
            }
        }
    }

    private func softwareRow(_ item: SoftwareAsset) -> some View {
        HStack(spacing: 12) {
            SurgeStatusDot(level: item.riskLevel, size: 7.5)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 7) {
                    Text(item.name)
                        .font(.system(size: 13.5, weight: .medium, design: .rounded))
                        .foregroundStyle(RCColor.textPrimary)
                        .lineLimit(1)

                    if let ver = item.version, !ver.isEmpty {
                        Text(ver)
                            .font(RCTypography.monoSmall)
                            .foregroundStyle(RCColor.textTertiary)
                    }

                    SurgeBadge(
                        text: L10n.softwareEcosystem(item.ecosystem, lang: lang),
                        tint: RCColor.textSecondary,
                        surface: RCColor.surfaceSecondary
                    )

                    if item.hasInstallHook {
                        SurgeBadge(
                            text: viewModel.t(.badgeInstallHook),
                            tint: RCColor.highText,
                            surface: RCColor.highSurface
                        )
                    }

                    if item.stale {
                        SurgeBadge(
                            text: viewModel.t(.badgeStale),
                            tint: RCColor.mediumText,
                            surface: RCColor.mediumSurface
                        )
                    }
                }

                if let notes = item.notes, !notes.isEmpty {
                    Text(notes)
                        .font(RCTypography.caption)
                        .foregroundStyle(RCColor.textSecondary)
                        .lineLimit(1)
                }
            }

            Spacer(minLength: 8)

            if let bytes = item.sizeBytes, bytes > 0 {
                Text(ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file))
                    .font(RCTypography.monoSmall)
                    .foregroundStyle(RCColor.textSecondary)
            }

            if !item.path.isEmpty {
                Text(item.path)
                    .font(RCTypography.monoSmall)
                    .foregroundStyle(RCColor.textSecondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4.5)
                    .background(RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous).fill(RCColor.canvasBackground))
                    .overlay(RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.7))
                    .frame(maxWidth: 210, alignment: .trailing)
            }

            if item.isCleanable {
                Button {
                    Task {
                        await viewModel.openCleanupPreview(
                            request: CleanupRequest(action: "remove_asset", domain: "software", id: item.id),
                            title: item.name
                        )
                    }
                } label: {
                    Text(viewModel.t(.actionPreviewCleanup))
                        .font(.system(size: 11.5, weight: .medium, design: .rounded))
                        .lineLimit(1)
                }
                .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 11, verticalPadding: 5.5))
            }

            if !item.path.isEmpty {
                Button {
                    viewModel.openInFinder(item.path)
                } label: {
                    Image(systemName: "folder")
                        .font(.system(size: 12, weight: .medium))
                }
                .buttonStyle(WarmIconButtonStyle())
                .help(viewModel.t(.actionRevealInFinder))
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 12)
        .frame(minHeight: 56)
    }

    private var persistenceFilterBar: some View {
        let baseItems = basePersistenceItems
        let allCount = baseItems.count
        let unsignedCount = baseItems.filter { !$0.signed }.count
        let signedCount = baseItems.filter { $0.signed }.count
        let untrustedCount = baseItems.filter { !$0.signed && !isPersistenceTrusted($0) }.count
        let trustedCount = baseItems.filter { isPersistenceTrusted($0) }.count

        let statusOptions: [(filter: PersistenceStatusFilter, label: String, count: Int)] = [
            (.all, viewModel.t(.entryFilterAll), allCount),
            (.unsigned, viewModel.t(.entryFilterUnsigned), unsignedCount),
            (.signed, viewModel.t(.entryFilterSigned), signedCount),
            (.untrusted, viewModel.t(.persistenceFilterUntrusted), untrustedCount),
            (.trusted, viewModel.t(.entryFilterTrusted), trustedCount)
        ]

        let severityOptions: [(id: String, label: String)] = [
            ("all", viewModel.t(.persistenceFilterSeverityAll)),
            (RiskLevel.critical.rawValue, L10n.severity(.critical, lang: lang)),
            (RiskLevel.high.rawValue, L10n.severity(.high, lang: lang)),
            (RiskLevel.medium.rawValue, L10n.severity(.medium, lang: lang)),
            (RiskLevel.low.rawValue, L10n.severity(.low, lang: lang)),
            (RiskLevel.info.rawValue, L10n.severity(.info, lang: lang))
        ]
        let isSeverityActive = persistenceSeverityFilter != "all"

        return HStack(spacing: 10) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    ForEach(statusOptions, id: \.filter) { opt in
                        persistenceStatusPill(filter: opt.filter, label: opt.label, count: opt.count)
                    }
                }
            }

            Spacer(minLength: 8)

            Menu {
                ForEach(severityOptions, id: \.id) { opt in
                    Button {
                        withAnimation(.easeOut(duration: 0.16)) {
                            persistenceSeverityFilter = opt.id
                        }
                    } label: {
                        if persistenceSeverityFilter == opt.id {
                            Label(opt.label, systemImage: "checkmark")
                        } else {
                            Text(opt.label)
                        }
                    }
                }
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "line.3.horizontal.decrease.circle")
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundStyle(isSeverityActive ? RCColor.accent : RCColor.textSecondary)
                    Text("\(viewModel.t(.persistenceSeverityMenuLabel)): \(persistenceSeverityTitle(persistenceSeverityFilter))")
                        .font(.system(size: 11.5, weight: .medium, design: .rounded))
                        .foregroundStyle(isSeverityActive ? RCColor.accent : RCColor.textPrimary)
                        .lineLimit(1)
                    Image(systemName: "chevron.down")
                        .font(.system(size: 9, weight: .semibold))
                        .foregroundStyle(isSeverityActive ? RCColor.accent : RCColor.textTertiary)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(Capsule(style: .continuous).fill(isSeverityActive ? RCColor.accentSurface : RCColor.surfacePrimary))
                .overlay(
                    Capsule(style: .continuous)
                        .strokeBorder(isSeverityActive ? RCColor.accent.opacity(0.35) : RCColor.hairline, lineWidth: 0.8)
                )
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .pointerOnHover()
            .help(viewModel.t(.persistenceSeverityMenuLabel))
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 9)
        .background(RCColor.canvasBackground.opacity(0.35))
    }

    private func persistenceStatusPill(filter: PersistenceStatusFilter, label: String, count: Int) -> some View {
        let isSelected = persistenceStatusFilter == filter
        let isWarningPill = filter == .untrusted
        let fg: Color = {
            if isSelected { return .white }
            if isWarningPill && count > 0 { return RCColor.highText }
            return RCColor.textSecondary
        }()
        let bg: Color = {
            if isSelected { return isWarningPill ? RCColor.highText : RCColor.accent }
            if isWarningPill && count > 0 { return RCColor.highSurface }
            return RCColor.surfaceSecondary
        }()
        let stroke: Color = {
            if isSelected { return Color.clear }
            if isWarningPill && count > 0 { return RCColor.highText.opacity(0.35) }
            return RCColor.hairline
        }()

        return Button {
            withAnimation(.easeOut(duration: 0.16)) {
                persistenceStatusFilter = filter
            }
        } label: {
            Text("\(label) (\(count))")
                .font(.system(size: 11.5, weight: .medium, design: .rounded))
                .foregroundStyle(fg)
                .lineLimit(1)
                .padding(.horizontal, 11)
                .padding(.vertical, 5)
                .background(Capsule(style: .continuous).fill(bg))
                .overlay(Capsule(style: .continuous).strokeBorder(stroke, lineWidth: 0.75))
        }
        .buttonStyle(.warmPlain)
        .pointerOnHover()
    }

    private func persistenceSeverityTitle(_ value: String) -> String {
        guard value != "all", let level = RiskLevel(rawValue: value) else {
            return viewModel.t(.persistenceFilterSeverityAll)
        }
        return L10n.severity(level, lang: lang)
    }

    private func isPersistenceTrusted(_ item: PersistenceItem) -> Bool {
        (item.trustStatus ?? "") == "trusted"
    }

    @ViewBuilder
    private var persistenceListContent: some View {
        let items = filteredPersistence
        let hasUnfilteredItems = !(viewModel.report?.persistenceItems ?? []).isEmpty
        if items.isEmpty {
            let isFilteredEmpty = hasUnfilteredItems
                || !searchQuery.isEmpty
                || persistenceStatusFilter != .all
                || persistenceSeverityFilter != "all"
            EmptyStateView(
                icon: "bolt.shield",
                title: isFilteredEmpty ? viewModel.t(.emptyNoMatchesTitle) : viewModel.t(.emptyAllClearTitle),
                subtitle: isFilteredEmpty ? viewModel.t(.emptyNoMatchesSubtitle) : viewModel.t(.emptyAllClearSubtitle)
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            ScrollView {
                LazyVStack(spacing: 0) {
                    ForEach(items) { item in
                        persistenceListRow(item)
                        hairline
                    }
                }
            }
        }
    }

    private func persistenceListRow(_ item: PersistenceItem) -> some View {
        let isExpanded = expandedPersistenceId == item.id
        let hasPath = !item.path.isEmpty
        let trustState = item.trustStatus ?? ""
        let isTrusted = trustState == "trusted"
        let isChanged = trustState == "changed"
        let isTrustBusy = hasPath && viewModel.trustingBinaryPath == item.path

        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 12) {
                Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(RCColor.textTertiary)
                    .frame(width: 12, alignment: .center)

                SurgeStatusDot(level: item.riskLevel, size: 7.5)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 7) {
                        Text(item.name)
                            .font(.system(size: 13.5, weight: .medium, design: .rounded))
                            .foregroundStyle(RCColor.textPrimary)
                            .lineLimit(1)

                        SurgeBadge(
                            text: L10n.persistenceCategory(item.category, lang: lang),
                            tint: RCColor.textSecondary,
                            surface: RCColor.surfaceSecondary
                        )

                        if isTrusted {
                            SurgeBadge(
                                text: viewModel.t(.trustStatusTrusted),
                                tint: RCColor.healthy,
                                surface: RCColor.healthySurface
                            )
                        } else if isChanged {
                            SurgeBadge(
                                text: viewModel.t(.trustStatusChanged),
                                tint: RCColor.highText,
                                surface: RCColor.highSurface
                            )
                        } else {
                            SurgeBadge(
                                text: item.signed ? viewModel.t(.badgeSigned) : viewModel.t(.badgeUnsigned),
                                tint: item.signed ? RCColor.healthy : RCColor.mediumText,
                                surface: item.signed ? RCColor.healthySurface : RCColor.mediumSurface
                            )
                        }

                        if item.runAtLoad {
                            SurgeBadge(
                                text: viewModel.t(.badgeRunAtLoad),
                                tint: RCColor.accent,
                                surface: RCColor.accentSurface
                            )
                        }
                    }

                    if let addr = item.address, !addr.isEmpty {
                        Text("\(addr)\(item.pid.map { " · PID \($0)" } ?? "")")
                            .font(RCTypography.monoSmall)
                            .foregroundStyle(RCColor.textSecondary)
                            .lineLimit(1)
                    } else if let cmd = item.command, !cmd.isEmpty {
                        Text(cmd)
                            .font(RCTypography.monoSmall)
                            .foregroundStyle(RCColor.textSecondary)
                            .lineLimit(1)
                    }
                }

                Spacer(minLength: 8)

                if hasPath {
                    Text(item.path)
                        .font(RCTypography.monoSmall)
                        .foregroundStyle(RCColor.textSecondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4.5)
                        .background(RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous).fill(RCColor.canvasBackground))
                        .overlay(RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.7))
                        .frame(maxWidth: 220, alignment: .trailing)

                    if isTrusted {
                        Button {
                            Task { await viewModel.untrustBinary(path: item.path, name: item.name) }
                        } label: {
                            HStack(spacing: 4) {
                                if isTrustBusy {
                                    ProgressView().controlSize(.mini)
                                }
                                Text(viewModel.t(.trustActionUntrust))
                                    .font(.system(size: 11, weight: .medium, design: .rounded))
                                    .lineLimit(1)
                            }
                        }
                        .buttonStyle(WarmSecondaryButtonStyle(foreground: RCColor.textSecondary, fill: .clear, horizontalPadding: 9, verticalPadding: 4.5))
                        .disabled(viewModel.trustingBinaryPath != nil)
                    } else if isChanged {
                        Button {
                            Task { await viewModel.trustBinary(path: item.path, name: item.name) }
                        } label: {
                            HStack(spacing: 4) {
                                if isTrustBusy {
                                    ProgressView().controlSize(.mini)
                                }
                                Text(viewModel.t(.trustActionRetrust))
                                    .font(.system(size: 11, weight: .medium, design: .rounded))
                                    .lineLimit(1)
                            }
                        }
                        .buttonStyle(WarmSecondaryButtonStyle(foreground: RCColor.accent, fill: RCColor.accentSurface, horizontalPadding: 10, verticalPadding: 4.5))
                        .disabled(viewModel.trustingBinaryPath != nil)
                    } else if !item.signed {
                        Button {
                            Task { await viewModel.trustBinary(path: item.path, name: item.name) }
                        } label: {
                            HStack(spacing: 4) {
                                if isTrustBusy {
                                    ProgressView().controlSize(.mini)
                                }
                                Text(viewModel.t(.trustActionTrust))
                                    .font(.system(size: 11, weight: .medium, design: .rounded))
                                    .lineLimit(1)
                            }
                        }
                        .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 10, verticalPadding: 4.5))
                        .disabled(viewModel.trustingBinaryPath != nil)
                    }
                }

                SeverityBadge(level: item.riskLevel, lang: lang)

                if hasPath {
                    Button {
                        viewModel.openInFinder(item.path)
                    } label: {
                        Image(systemName: "folder")
                            .font(.system(size: 12, weight: .medium))
                    }
                    .buttonStyle(WarmIconButtonStyle())
                    .help(viewModel.t(.actionRevealInFinder))
                }
            }
            .contentShape(Rectangle())
            .pointerOnHover()
            .onTapGesture {
                withAnimation(.easeOut(duration: 0.16)) {
                    expandedPersistenceId = isExpanded ? nil : item.id
                }
            }

            if isExpanded {
                persistenceDetailCard(item, isTrusted: isTrusted, isChanged: isChanged)
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 12)
        .frame(minHeight: 56)
    }

    private func persistenceDetailCard(_ item: PersistenceItem, isTrusted: Bool, isChanged: Bool) -> some View {
        let socketSummary: String = {
            var parts: [String] = []
            if let addr = item.address, !addr.isEmpty {
                parts.append(addr)
            }
            if let pid = item.pid {
                parts.append("PID \(pid)")
            }
            return parts.joined(separator: " · ")
        }()

        let pinnedHash: String? = (item.hash?.isEmpty == false ? item.hash : nil)
            ?? viewModel.trustedBinaries.first(where: { $0.path == item.path })?.hash

        return VStack(alignment: .leading, spacing: 7) {
            if !item.path.isEmpty {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    detailFieldLabel(viewModel.t(.inspectorPathLabel))
                    Text(item.path)
                        .font(RCTypography.monoSmall)
                        .foregroundStyle(RCColor.textPrimary)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)

                    Button {
                        viewModel.copyToPasteboard(item.path)
                    } label: {
                        Image(systemName: "doc.on.doc")
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(RCColor.textSecondary)
                            .frame(width: 22, height: 22)
                            .background(
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .fill(RCColor.surfacePrimary.opacity(0.9))
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .strokeBorder(RCColor.hairline, lineWidth: 0.7)
                            )
                    }
                    .buttonStyle(.warmPlain)
                    .help(viewModel.t(.actionCopyPath))
                }
            }

            if !socketSummary.isEmpty {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    detailFieldLabel(viewModel.t(.inspectorProcessLabel))
                    Text(socketSummary)
                        .font(RCTypography.monoSmall)
                        .foregroundStyle(RCColor.textPrimary)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            if let cmd = item.command, !cmd.isEmpty {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    detailFieldLabel(viewModel.t(.inspectorCommandLabel))
                    Text(cmd)
                        .font(RCTypography.monoSmall)
                        .foregroundStyle(RCColor.textSecondary)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            // Always render signature / trust status so no expanded row can ever appear empty
            HStack(alignment: .top, spacing: 8) {
                detailFieldLabel(viewModel.t(.colSignature))

                if isTrusted {
                    HStack(alignment: .firstTextBaseline, spacing: 5) {
                        Image(systemName: "checkmark.seal.fill")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(RCColor.healthy)
                        if let pinnedHash, !pinnedHash.isEmpty {
                            Text("\(viewModel.t(.entryDetailTrustedFingerprintLabel)): sha256:\(String(pinnedHash.prefix(16)))")
                                .font(RCTypography.monoSmall)
                                .foregroundStyle(RCColor.healthy)
                                .textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)
                        } else {
                            Text(viewModel.t(.trustStatusTrusted))
                                .font(RCTypography.caption)
                                .foregroundStyle(RCColor.healthy)
                        }
                    }
                } else if isChanged {
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(alignment: .top, spacing: 5) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(RCColor.highText)
                                .padding(.top, 1)
                            Text(viewModel.t(.entryDetailChangedWarning))
                                .font(RCTypography.caption)
                                .foregroundStyle(RCColor.highText)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        if let currentHash = item.hash, !currentHash.isEmpty {
                            Text("\(viewModel.t(.entryDetailCurrentHashLabel)): sha256:\(String(currentHash.prefix(16)))")
                                .font(RCTypography.monoSmall)
                                .foregroundStyle(RCColor.textSecondary)
                                .textSelection(.enabled)
                        }
                    }
                } else if item.signed {
                    VStack(alignment: .leading, spacing: 2) {
                        if let signer = item.signer, !signer.isEmpty {
                            Text("\(viewModel.t(.entryDetailSignerLabel)): \(signer)")
                                .font(RCTypography.monoSmall)
                                .foregroundStyle(RCColor.textPrimary)
                                .textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)
                        } else {
                            HStack(spacing: 5) {
                                Image(systemName: "checkmark.seal")
                                    .font(.system(size: 11, weight: .semibold))
                                    .foregroundStyle(RCColor.healthy)
                                Text(viewModel.t(.entryDetailSignedVerified))
                                    .font(RCTypography.caption)
                                    .foregroundStyle(RCColor.healthy)
                            }
                        }
                        if let hash = item.hash, !hash.isEmpty {
                            Text("sha256:\(String(hash.prefix(16)))")
                                .font(RCTypography.monoSmall)
                                .foregroundStyle(RCColor.textTertiary)
                                .textSelection(.enabled)
                        }
                    }
                } else {
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(alignment: .top, spacing: 5) {
                            Image(systemName: "info.circle")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(RCColor.mediumText)
                                .padding(.top, 1)
                            Text(viewModel.t(.entryDetailUnsignedNotice))
                                .font(RCTypography.caption)
                                .foregroundStyle(RCColor.textSecondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        if let hash = item.hash, !hash.isEmpty {
                            Text("sha256:\(String(hash.prefix(16)))")
                                .font(RCTypography.monoSmall)
                                .foregroundStyle(RCColor.textTertiary)
                                .textSelection(.enabled)
                        }
                    }
                }
            }

            if let reason = item.reason, !reason.isEmpty {
                HStack(alignment: .top, spacing: 8) {
                    detailFieldLabel(viewModel.t(.inspectorSummaryLabel))
                    Text(reason)
                        .font(RCTypography.caption)
                        .foregroundStyle(RCColor.textPrimary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(RCColor.canvasBackground.opacity(0.65))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(RCColor.hairline, lineWidth: 0.75)
        )
        .padding(.leading, 24)
        .padding(.top, 2)
    }

    private func detailFieldLabel(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 11, weight: .medium, design: .rounded))
            .foregroundStyle(RCColor.textTertiary)
            .frame(width: 104, alignment: .leading)
            .lineLimit(1)
    }

    // MARK: - Node 04: 1Password & Core Credential Vault

    @ViewBuilder
    private var vaultContent: some View {
        switch viewModel.vaultTab {
        case .credentials:
            VStack(spacing: 0) {
                vaultGuideBanner
                    .padding(.horizontal, 24)
                    .padding(.top, 14)
                    .padding(.bottom, 10)
                hairline
                credentialCheckList(nonSSHCredentials)
            }
        case .protectedPaths:
            protectedPathsEditor
        case .ssh:
            credentialCheckList(sshCredentials)
        }
    }

    private var vaultGuideBanner: some View {
        collapsible2x2GuideBanner(
            icon: "lock.shield",
            title: viewModel.t(.focusVaultGuideTitle),
            summary: viewModel.t(.focusVaultGuideSummary),
            isExpanded: $showVaultGuide,
            topRow: (
                (viewModel.t(.focusVaultGuideBrowserTitle), viewModel.t(.focusVaultGuideBrowserBody)),
                (viewModel.t(.focusVaultGuideCLITitle), viewModel.t(.focusVaultGuideCLIBody))
            ),
            bottomRow: (
                (viewModel.t(.focusVaultGuidePathsTitle), viewModel.t(.focusVaultGuidePathsBody)),
                (viewModel.t(.focusVaultGuideLevelsTitle), viewModel.t(.focusVaultGuideLevelsBody))
            )
        )
    }

    private var sentinelGuideBanner: some View {
        collapsible2x2GuideBanner(
            icon: "checkmark.shield",
            title: viewModel.t(.focusSentinelGuideTitle),
            summary: viewModel.t(.focusSentinelGuideSummary),
            isExpanded: $showSentinelGuide,
            topRow: (
                (viewModel.t(.focusSentinelGuideWatchTitle), viewModel.t(.focusSentinelGuideWatchBody)),
                (viewModel.t(.focusSentinelGuideDecoyTitle), viewModel.t(.focusSentinelGuideDecoyBody))
            ),
            bottomRow: (
                (viewModel.t(.focusSentinelGuideScopeTitle), viewModel.t(.focusSentinelGuideScopeBody)),
                (viewModel.t(.focusSentinelGuideAlertTitle), viewModel.t(.focusSentinelGuideAlertBody))
            )
        )
    }

    private var seatbeltGuideBanner: some View {
        collapsible2x2GuideBanner(
            icon: "lock.shield",
            title: viewModel.t(.focusSeatbeltGuideTitle),
            summary: viewModel.t(.focusSeatbeltGuideSummary),
            isExpanded: $showSeatbeltGuide,
            topRow: (
                (viewModel.t(.focusSeatbeltGuideWhatTitle), viewModel.t(.focusSeatbeltGuideWhatBody)),
                (viewModel.t(.focusSeatbeltGuideUsageTitle), viewModel.t(.focusSeatbeltGuideUsageBody))
            ),
            bottomRow: (
                (viewModel.t(.focusSeatbeltGuideSBPLTitle), viewModel.t(.focusSeatbeltGuideSBPLBody)),
                (viewModel.t(.focusSeatbeltGuideRulesTitle), viewModel.t(.focusSeatbeltGuideRulesBody))
            )
        )
    }

    private func collapsible2x2GuideBanner(
        icon: String,
        title: String,
        summary: String,
        isExpanded: Binding<Bool>,
        topRow: ((title: String, body: String), (title: String, body: String)),
        bottomRow: ((title: String, body: String), (title: String, body: String))
    ) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 10) {
                Image(systemName: icon)
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(RCColor.accent)

                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.system(size: 12.5, weight: .semibold, design: .rounded))
                        .foregroundStyle(RCColor.textPrimary)
                        .lineLimit(1)

                    if !isExpanded.wrappedValue {
                        Text(summary)
                            .font(RCTypography.caption)
                            .foregroundStyle(RCColor.textSecondary)
                            .lineLimit(1)
                    }
                }

                Spacer(minLength: 8)

                Button {
                    withAnimation(.spring(response: 0.28, dampingFraction: 0.85)) {
                        isExpanded.wrappedValue.toggle()
                    }
                } label: {
                    HStack(spacing: 4) {
                        Text(isExpanded.wrappedValue ? viewModel.t(.focusEntrySigGuideCollapse) : viewModel.t(.focusEntrySigGuideExpand))
                            .font(.system(size: 11, weight: .medium, design: .rounded))
                        Image(systemName: isExpanded.wrappedValue ? "chevron.up" : "chevron.down")
                            .font(.system(size: 9.5, weight: .semibold))
                    }
                    .foregroundStyle(RCColor.textSecondary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 4.5)
                    .background(Capsule(style: .continuous).fill(RCColor.surfacePrimary.opacity(0.85)))
                    .overlay(Capsule(style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.75))
                }
                .buttonStyle(.warmPlain)
                .pointerOnHover()
            }

            if isExpanded.wrappedValue {
                Rectangle()
                    .fill(RCColor.accent.opacity(0.14))
                    .frame(height: 0.75)
                    .padding(.vertical, 10)

                VStack(alignment: .leading, spacing: 10) {
                    HStack(alignment: .top, spacing: 20) {
                        signatureGuideCell(title: topRow.0.title, body: topRow.0.body)
                        signatureGuideCell(title: topRow.1.title, body: topRow.1.body)
                    }
                    HStack(alignment: .top, spacing: 20) {
                        signatureGuideCell(title: bottomRow.0.title, body: bottomRow.0.body)
                        signatureGuideCell(title: bottomRow.1.title, body: bottomRow.1.body)
                    }
                }
                .transition(.opacity.combined(with: .move(edge: .top)))
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(RCColor.accentSurface.opacity(0.65))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(RCColor.accent.opacity(0.18), lineWidth: 0.85)
        )
    }

    @ViewBuilder
    private func credentialCheckList(_ checks: [CredentialCheck]) -> some View {
        if checks.isEmpty {
            EmptyStateView(
                icon: "lock.shield",
                title: viewModel.t(.emptyAllClearTitle),
                subtitle: viewModel.t(.emptyAllClearSubtitle)
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            ScrollView {
                LazyVStack(spacing: 0) {
                    ForEach(checks) { check in
                        credentialCheckRow(check)
                        hairline
                    }
                }
            }
        }
    }

    private func credentialCheckRow(_ check: CredentialCheck) -> some View {
        let st = check.status.lowercased()
        let isWarnOrFail = st == "fail" || st == "warn"
        let dotLevel: RiskLevel = st == "fail" ? .critical : (st == "warn" ? .high : (st == "info" ? .info : .low))
        let evidenceText = check.path ?? (check.detail.isEmpty ? nil : check.detail)
        let guidance = check.remediation?.isEmpty == false ? check.remediation! : check.detail

        return HStack(alignment: .center, spacing: 14) {
            SurgeStatusDot(level: dotLevel, size: 8.5)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(check.title)
                        .font(.system(size: 13.5, weight: .semibold, design: .rounded))
                        .foregroundStyle(RCColor.textPrimary)

                    if let evidenceText, !evidenceText.isEmpty {
                        Text(evidenceText)
                            .font(RCTypography.monoSmall)
                            .foregroundStyle(isWarnOrFail ? RCColor.criticalText : RCColor.textSecondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(
                                RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous)
                                    .fill(isWarnOrFail ? RCColor.criticalSurface : RCColor.surfaceSecondary)
                            )
                    }
                }

                if !guidance.isEmpty {
                    Text(guidance)
                        .font(.system(size: 12, weight: .regular))
                        .foregroundStyle(RCColor.textSecondary)
                        .lineLimit(2)
                }
            }

            Spacer(minLength: 10)

            StatusBadge(status: check.status, lang: lang)

            if let path = check.path, !path.isEmpty {
                Button {
                    viewModel.openInFinder(path)
                } label: {
                    Image(systemName: "folder")
                        .font(.system(size: 12, weight: .medium))
                }
                .buttonStyle(WarmIconButtonStyle())
                .help(viewModel.t(.actionRevealInFinder))
            } else if st != "info" {
                Button {
                    withAnimation(.spring(response: 0.28, dampingFraction: 0.82)) {
                        viewModel.vaultTab = .protectedPaths
                    }
                } label: {
                    Text(viewModel.t(.focusVaultManagePathsBtn))
                        .font(.system(size: 11.5, weight: .medium, design: .rounded))
                        .lineLimit(1)
                }
                .buttonStyle(WarmSecondaryButtonStyle(fill: .clear, horizontalPadding: 10, verticalPadding: 5))
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 14)
    }

    private var protectedPathsEditor: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 10) {
                Text(viewModel.t(.settingsProtectedPathsDesc))
                    .font(RCTypography.callout)
                    .foregroundStyle(RCColor.textSecondary)

                HStack(spacing: 8) {
                    HStack(spacing: 8) {
                        Image(systemName: "lock")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(RCColor.accent)
                        TextField(viewModel.t(.settingsNewPathPlaceholder), text: $newProtectedPath)
                            .textFieldStyle(.plain)
                            .font(RCTypography.mono)
                            .foregroundStyle(RCColor.textPrimary)
                            .onSubmit {
                                addProtectedPath()
                            }
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .background(Capsule(style: .continuous).fill(RCColor.surfacePrimary))
                    .overlay(Capsule(style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.85))

                    Button(viewModel.t(.actionBrowseFolder)) {
                        pickProtectedFolder()
                    }
                    .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 12, verticalPadding: 7))

                    Button(viewModel.t(.actionAddPath)) {
                        addProtectedPath()
                    }
                    .buttonStyle(WarmCapsuleButtonStyle(horizontalPadding: 14, verticalPadding: 7))
                    .disabledWithCursor(newProtectedPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || viewModel.isSavingPolicy)
                }
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 14)
            .background(RCColor.canvasBackground.opacity(0.45))

            hairline

            ScrollView {
                LazyVStack(spacing: 0) {
                    ForEach(viewModel.policy.protectedPaths, id: \.self) { path in
                        HStack(spacing: 12) {
                            Image(systemName: "lock.shield")
                                .font(.system(size: 13.5, weight: .medium))
                                .foregroundStyle(RCColor.healthy)

                            Text(path)
                                .font(RCTypography.mono)
                                .foregroundStyle(RCColor.textPrimary)
                                .textSelection(.enabled)
                                .lineLimit(1)
                                .truncationMode(.middle)

                            Spacer(minLength: 8)

                            Button {
                                viewModel.openInFinder(path)
                            } label: {
                                Image(systemName: "folder")
                                    .font(.system(size: 12, weight: .medium))
                            }
                            .buttonStyle(WarmIconButtonStyle())
                            .help(viewModel.t(.actionRevealInFinder))

                            Button {
                                removeProtectedPath(path)
                            } label: {
                                Image(systemName: "minus.circle")
                                    .font(.system(size: 14, weight: .medium))
                                    .foregroundStyle(RCColor.criticalText)
                                    .frame(width: 28, height: 28)
                            }
                            .buttonStyle(.warmPlain)
                            .disabled(viewModel.isSavingPolicy)
                        }
                        .padding(.horizontal, 24)
                        .padding(.vertical, 11)

                        hairline
                    }
                }
            }
        }
    }

    private func addProtectedPath() {
        let trimmed = newProtectedPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        var updated = viewModel.policy
        if !updated.protectedPaths.contains(trimmed) {
            updated.protectedPaths.append(trimmed)
        }
        newProtectedPath = ""
        Task { await viewModel.savePolicy(updated) }
    }

    private func removeProtectedPath(_ path: String) {
        var updated = viewModel.policy
        updated.protectedPaths.removeAll { $0 == path }
        Task { await viewModel.savePolicy(updated) }
    }

    private func pickProtectedFolder() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = true
        panel.allowsMultipleSelection = false
        panel.showsHiddenFiles = true
        if panel.runModal() == .OK, let url = panel.url {
            let home = NSHomeDirectory()
            let path = url.path.hasPrefix(home) ? "~" + url.path.dropFirst(home.count) : url.path
            newProtectedPath = path
        }
    }

    // MARK: - Sentinel & Canary / Seatbelt

    @ViewBuilder
    private var sentinelContent: some View {
        switch viewModel.bypassTab {
        case .sentinel:
            sentinelAlertsContent
        case .seatbelt:
            seatbeltTesterContent
        }
    }

    private var baselineComparisonContent: some View {
        VStack(spacing: 12) {
            // Friendly Explanation Banner + Snapshot CTA
            HStack(spacing: 14) {
                Image(systemName: "info.circle")
                    .font(.system(size: 17, weight: .medium))
                    .foregroundStyle(RCColor.accent)

                VStack(alignment: .leading, spacing: 2) {
                    Text(viewModel.t(.flowBypassBaselineExplain))
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(RCColor.textPrimary)
                        .lineLimit(2)

                    Text("\(viewModel.t(.baselineLatestLabel)): \(viewModel.latestBaselineTimestampText)")
                        .font(RCTypography.monoSmall)
                        .foregroundStyle(RCColor.textSecondary)
                        .lineLimit(1)
                }

                Spacer(minLength: 8)

                HStack(spacing: 6) {
                    SurgeBadge(
                        text: "+\(viewModel.t(.baselineAdded)) \(viewModel.baselineAddedCount)",
                        tint: RCColor.highText,
                        surface: RCColor.highSurface
                    )
                    SurgeBadge(
                        text: "~\(viewModel.t(.baselineModified)) \(viewModel.baselineModifiedCount)",
                        tint: RCColor.mediumText,
                        surface: RCColor.mediumSurface
                    )
                    SurgeBadge(
                        text: "-\(viewModel.t(.baselineRemoved)) \(viewModel.baselineRemovedCount)",
                        tint: RCColor.textSecondary,
                        surface: RCColor.surfaceSecondary
                    )

                    Button {
                        Task { await viewModel.saveBaseline() }
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: "camera")
                                .font(.system(size: 12, weight: .semibold))
                            Text(viewModel.t(.focusBypassTakeNewBaseline))
                                .lineLimit(1)
                        }
                    }
                    .buttonStyle(WarmCapsuleButtonStyle(horizontalPadding: 14, verticalPadding: 7))
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .background(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(RCColor.accentSurface)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .strokeBorder(RCColor.accent.opacity(0.24), lineWidth: 0.85)
            )
            .padding(.horizontal, 24)
            .padding(.top, 14)

            let diffEntries = viewModel.report?.baselineDiff.entries ?? []
            if diffEntries.isEmpty {
                EmptyStateView(
                    icon: "checkmark.shield",
                    title: viewModel.hasBaselineSnapshot ? viewModel.t(.emptyAllClearTitle) : viewModel.t(.flowBypassBaselineNoSnapshot),
                    subtitle: viewModel.hasBaselineSnapshot ? viewModel.t(.emptyAllClearSubtitle) : viewModel.t(.baselineNoBaseline),
                    actionTitle: viewModel.t(.focusBypassTakeNewBaseline),
                    action: { Task { await viewModel.saveBaseline() } }
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 8) {
                        ForEach(diffEntries) { entry in
                            baselineDiffRow(entry)
                        }
                    }
                    .padding(.horizontal, 24)
                    .padding(.bottom, 14)
                }
            }
        }
    }

    private func baselineDiffRow(_ entry: DiffEntry) -> some View {
        let badgeColors: (fg: Color, bg: Color) = {
            switch entry.changeType {
            case "added": return (RCColor.highText, RCColor.highSurface)
            case "modified": return (RCColor.mediumText, RCColor.mediumSurface)
            case "removed": return (RCColor.criticalText, RCColor.criticalSurface)
            default: return (RCColor.textSecondary, RCColor.surfaceSecondary)
            }
        }()

        return HStack(spacing: 12) {
            SurgeBadge(
                text: L10n.diffChangeType(entry.changeType, lang: lang),
                tint: badgeColors.fg,
                surface: badgeColors.bg
            )

            Text(entry.path ?? entry.name)
                .font(RCTypography.mono)
                .foregroundStyle(RCColor.textPrimary)
                .lineLimit(1)
                .truncationMode(.middle)

            Spacer(minLength: 8)

            if let detail = entry.detail, !detail.isEmpty {
                Text(detail)
                    .font(RCTypography.monoSmall)
                    .foregroundStyle(RCColor.textSecondary)
                    .lineLimit(1)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous).fill(RCColor.canvasBackground))
                    .frame(maxWidth: 220, alignment: .trailing)
            }

            if let path = entry.path, !path.isEmpty {
                Button {
                    viewModel.openInFinder(path)
                } label: {
                    Text(viewModel.t(.actionRevealInFinder))
                        .font(.system(size: 11, weight: .medium, design: .rounded))
                        .lineLimit(1)
                }
                .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 11, verticalPadding: 5))
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(RCColor.canvasBackground.opacity(0.65)))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(RCColor.hairline, lineWidth: 0.8)
        )
    }

    private var sentinelAlertsContent: some View {
        VStack(spacing: 0) {
            sentinelGuideBanner
                .padding(.horizontal, 24)
                .padding(.top, 14)
                .padding(.bottom, 10)

            hairline

            VStack(spacing: 12) {
                // Canary & Sentinel Status Strip
                HStack(spacing: 12) {
                let canaryState = viewModel.canaryState
                let canaryTint: Color = canaryState == .triggered ? RCColor.criticalText : (canaryState == .intact ? RCColor.healthy : RCColor.textTertiary)
                let canaryBg: Color = canaryState == .triggered ? RCColor.criticalSurface : (canaryState == .intact ? RCColor.healthySurface : RCColor.surfaceSecondary)
                let canaryText: String = {
                    switch canaryState {
                    case .triggered: return viewModel.t(.flowBypassSentinelCanaryTriggered)
                    case .intact: return viewModel.t(.flowBypassSentinelCanaryIntact)
                    case .disabled: return viewModel.t(.flowBypassSentinelCanaryOff)
                    }
                }()

                FlowStatusPill(
                    text: "\(viewModel.t(.flowBypassSentinelCanaryLabel)): \(canaryText)",
                    dotColor: canaryTint,
                    breathingDot: canaryState != .disabled,
                    tint: canaryTint,
                    surface: canaryBg
                )

                if let status = viewModel.sentinelStatus {
                    Button {
                        withAnimation(.easeOut(duration: 0.18)) {
                            showWatchedTargets.toggle()
                        }
                    } label: {
                        HStack(spacing: 5) {
                            Text("\(viewModel.t(.sentinelWatchedCountLabel)): \(status.watchedCount)")
                                .font(.system(size: 11, weight: .medium, design: .rounded))
                                .lineLimit(1)
                            Image(systemName: showWatchedTargets ? "chevron.up" : "chevron.down")
                                .font(.system(size: 9.5, weight: .semibold))
                        }
                        .foregroundStyle(showWatchedTargets ? RCColor.accent : RCColor.textSecondary)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 3.5)
                        .background(
                            RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous)
                                .fill(showWatchedTargets ? RCColor.accentSurface : RCColor.surfaceSecondary)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous)
                                .strokeBorder(showWatchedTargets ? RCColor.accent.opacity(0.32) : RCColor.textSecondary.opacity(0.18), lineWidth: 0.7)
                        )
                    }
                    .buttonStyle(.warmPlain)
                    .pointerOnHover()

                    if let last = status.lastCheckAt {
                        TagPill(
                            text: "\(viewModel.t(.sentinelLastCheckLabel)): \(Self.fullDateTimeFormatter.string(from: last))",
                            tint: RCColor.textSecondary,
                            surface: RCColor.surfaceSecondary
                        )
                    }
                }

                Spacer(minLength: 8)

                Button {
                    Task { await viewModel.checkSentinelNow() }
                } label: {
                    HStack(spacing: 5) {
                        if viewModel.isCheckingSentinel {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: "arrow.clockwise")
                                .font(.system(size: 11, weight: .semibold))
                        }
                        Text(viewModel.isCheckingSentinel ? viewModel.t(.sentinelCheckingAction) : viewModel.t(.sentinelCheckNowAction))
                            .lineLimit(1)
                    }
                }
                .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 12, verticalPadding: 6))
                .disabled(viewModel.isCheckingSentinel)

                Button(viewModel.t(.sentinelAlertsClearAction)) {
                    Task { await viewModel.clearSentinelAlerts() }
                }
                .buttonStyle(WarmSecondaryButtonStyle(foreground: RCColor.criticalText, horizontalPadding: 12, verticalPadding: 6))
                .disabledWithCursor(viewModel.sentinelAlerts.isEmpty)
            }
            .padding(.horizontal, 24)
            .padding(.top, 14)

            if showWatchedTargets, let status = viewModel.sentinelStatus {
                watchedTargetsPanel(status.watchedTargets)
                    .padding(.horizontal, 24)
                    .transition(.opacity.combined(with: .move(edge: .top)))
            }

            if viewModel.sentinelAlerts.isEmpty {
                ScrollView {
                    VStack(spacing: 12) {
                        if let canaryPath = viewModel.sentinelStatus?.canaryPath,
                           !canaryPath.isEmpty,
                           viewModel.sentinelStatus?.canaryEnabled == true {
                            canaryIntactRow(path: canaryPath)
                                .padding(.horizontal, 24)
                        }

                        EmptyStateView(
                            icon: "checkmark.shield",
                            title: viewModel.t(.sentinelAlertsEmptyTitle),
                            subtitle: viewModel.t(.sentinelAlertsEmptySubtitle)
                        )
                    }
                    .padding(.bottom, 14)
                }
            } else {
                ScrollView {
                    LazyVStack(spacing: 10) {
                        if let canaryPath = viewModel.sentinelStatus?.canaryPath,
                           !canaryPath.isEmpty,
                           viewModel.canaryState == .intact {
                            canaryIntactRow(path: canaryPath)
                        }

                        ForEach(viewModel.sentinelAlerts) { alert in
                            sentinelAlertRow(alert)
                        }
                    }
                    .padding(.horizontal, 24)
                    .padding(.bottom, 14)
                }
            }
            }
        }
    }

    private func watchedTargetsPanel(_ targets: [SentinelWatchedTarget]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Image(systemName: "checklist")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(RCColor.accent)
                Text("\(viewModel.t(.sentinelWatchedListTitle)) (\(targets.count))")
                    .font(.system(size: 12.5, weight: .semibold, design: .rounded))
                    .foregroundStyle(RCColor.textPrimary)
                Spacer(minLength: 8)
                Button {
                    withAnimation(.easeOut(duration: 0.18)) {
                        showWatchedTargets = false
                    }
                } label: {
                    Text(viewModel.t(.focusGatewaySimCollapse))
                        .font(.system(size: 11, weight: .medium, design: .rounded))
                        .foregroundStyle(RCColor.textSecondary)
                }
                .buttonStyle(.warmPlain)
                .pointerOnHover()
            }

            if targets.isEmpty {
                Text(viewModel.t(.sentinelWatchedListEmpty))
                    .font(RCTypography.caption)
                    .foregroundStyle(RCColor.textSecondary)
                    .padding(.vertical, 6)
            } else {
                ScrollView {
                    LazyVStack(spacing: 6) {
                        ForEach(targets) { target in
                            HStack(spacing: 10) {
                                SurgeBadge(
                                    text: L10n.sentinelCategory(target.category, lang: lang),
                                    tint: target.category == "canary" ? RCColor.healthy : RCColor.textSecondary,
                                    surface: target.category == "canary" ? RCColor.healthySurface : RCColor.surfaceSecondary
                                )

                                Text(target.path)
                                    .font(RCTypography.monoSmall)
                                    .foregroundStyle(RCColor.textPrimary)
                                    .textSelection(.enabled)
                                    .lineLimit(1)
                                    .truncationMode(.middle)

                                Spacer(minLength: 8)

                                if let sha = target.sha256, !sha.isEmpty {
                                    Text(String(sha.prefix(12)))
                                        .font(RCTypography.monoSmall)
                                        .foregroundStyle(RCColor.textTertiary)
                                        .lineLimit(1)
                                }

                                Button {
                                    viewModel.openInFinder(target.path)
                                } label: {
                                    Image(systemName: "folder")
                                        .font(.system(size: 11.5, weight: .medium))
                                }
                                .buttonStyle(WarmIconButtonStyle(size: 24))
                                .help(viewModel.t(.actionRevealInFinder))
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(
                                RoundedRectangle(cornerRadius: 9, style: .continuous)
                                    .fill(RCColor.surfacePrimary.opacity(0.85))
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 9, style: .continuous)
                                    .strokeBorder(RCColor.hairline, lineWidth: 0.6)
                            )
                        }
                    }
                }
                .frame(maxHeight: 210)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(RCColor.canvasBackground.opacity(0.65))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(RCColor.accent.opacity(0.24), lineWidth: 0.85)
        )
    }

    private func canaryIntactRow(path: String) -> some View {
        HStack(spacing: 12) {
            SurgeBadge(
                text: viewModel.t(.flowBypassSentinelCanaryIntact),
                tint: RCColor.healthy,
                surface: RCColor.healthySurface
            )

            Text(path)
                .font(RCTypography.mono)
                .foregroundStyle(RCColor.textPrimary)
                .lineLimit(1)
                .truncationMode(.middle)

            Spacer(minLength: 8)

            Text(viewModel.t(.flowBypassSentinelGuarding))
                .font(RCTypography.monoSmall)
                .foregroundStyle(RCColor.healthy)

            Button {
                viewModel.openInFinder(path)
            } label: {
                Text(viewModel.t(.actionRevealInFinder))
                    .font(.system(size: 11, weight: .medium, design: .rounded))
                    .lineLimit(1)
            }
            .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 11, verticalPadding: 5))
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(RCColor.canvasBackground.opacity(0.65)))
        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.8))
    }

    private func sentinelAlertRow(_ alert: SentinelAlert) -> some View {
        let isCanary = alert.changeType == "canary_triggered" || alert.category == "canary"
        let badgeFG = isCanary ? RCColor.criticalText : RCColor.severityForeground(alert.riskLevel)
        let badgeBG = isCanary ? RCColor.criticalSurface : RCColor.severitySurface(alert.riskLevel)
        let hashSummary: String? = {
            if let newH = alert.newHash, !newH.isEmpty {
                return "SHA-256: \(String(newH.prefix(8)))…\(String(newH.suffix(4)))"
            }
            if let oldH = alert.oldHash, !oldH.isEmpty {
                return "SHA-256: \(String(oldH.prefix(8)))…\(String(oldH.suffix(4)))"
            }
            return nil
        }()

        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                SurgeBadge(
                    text: L10n.sentinelChangeType(alert.changeType, lang: lang),
                    tint: badgeFG,
                    surface: badgeBG
                )

                SurgeBadge(
                    text: L10n.sentinelCategory(alert.category, lang: lang),
                    tint: RCColor.textSecondary,
                    surface: RCColor.surfaceSecondary
                )

                Text(alert.path.isEmpty ? alert.title : alert.path)
                    .font(RCTypography.mono)
                    .foregroundStyle(RCColor.textPrimary)
                    .lineLimit(1)
                    .truncationMode(.middle)

                Spacer(minLength: 8)

                if let hashSummary {
                    Text(hashSummary)
                        .font(RCTypography.monoSmall)
                        .foregroundStyle(RCColor.textSecondary)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3.5)
                        .background(RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous).fill(RCColor.surfaceSecondary))
                }

                Text(Self.fullDateTimeFormatter.string(from: alert.timestamp))
                    .font(RCTypography.monoSmall)
                    .foregroundStyle(RCColor.textTertiary)

                if !alert.path.isEmpty {
                    Button {
                        viewModel.openInFinder(alert.path)
                    } label: {
                        Text(viewModel.t(.actionRevealInFinder))
                            .font(.system(size: 11, weight: .medium, design: .rounded))
                            .lineLimit(1)
                    }
                    .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 11, verticalPadding: 5))
                }
            }

            if !alert.detail.isEmpty {
                Text(alert.detail)
                    .font(RCTypography.caption)
                    .foregroundStyle(RCColor.textSecondary)
                    .lineLimit(2)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(RCColor.canvasBackground.opacity(0.65)))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(isCanary ? RCColor.criticalText.opacity(0.32) : RCColor.hairline, lineWidth: 0.85)
        )
    }

    private var seatbeltTesterContent: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                seatbeltGuideBanner

                // Preset & Network Policy Controls
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 16) {
                        HStack(spacing: 8) {
                            Text(viewModel.t(.sandboxPresetLabel))
                                .font(RCTypography.caption)
                                .foregroundStyle(RCColor.textSecondary)

                            WarmSegmentedControl(
                                options: [
                                    WarmSegmentedOption(id: "standard", label: viewModel.t(.sandboxPresetStandard)),
                                    WarmSegmentedOption(id: "strict", label: viewModel.t(.sandboxPresetStrict))
                                ],
                                selection: $viewModel.sandboxPreset,
                                compact: true
                            )
                        }

                        HStack(spacing: 8) {
                            Text(viewModel.t(.sandboxNetLabel))
                                .font(RCTypography.caption)
                                .foregroundStyle(RCColor.textSecondary)

                            WarmSegmentedControl(
                                options: [
                                    WarmSegmentedOption(id: "outbound", label: viewModel.t(.sandboxNetOutbound)),
                                    WarmSegmentedOption(id: "loopback", label: viewModel.t(.sandboxNetLoopback)),
                                    WarmSegmentedOption(id: "none", label: viewModel.t(.sandboxNetNone))
                                ],
                                selection: $viewModel.sandboxNetworkMode,
                                compact: true
                            )
                        }

                        Spacer(minLength: 8)

                        Button {
                            Task { await viewModel.refreshSandboxProfile() }
                        } label: {
                            HStack(spacing: 5) {
                                if viewModel.isLoadingSandboxProfile {
                                    ProgressView().controlSize(.small)
                                }
                                Text(viewModel.t(.sandboxRefreshProfileAction))
                            }
                        }
                        .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 13, verticalPadding: 6))
                    }

                    HStack(spacing: 10) {
                        Text(viewModel.t(.sandboxWorkDirLabel))
                            .font(RCTypography.caption)
                            .foregroundStyle(RCColor.textSecondary)
                            .frame(width: 78, alignment: .leading)

                        TextField(viewModel.t(.sandboxWorkDirPlaceholder), text: $viewModel.sandboxWorkDir)
                            .textFieldStyle(.plain)
                            .font(RCTypography.mono)
                            .foregroundStyle(RCColor.textPrimary)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6.5)
                            .background(Capsule(style: .continuous).fill(RCColor.surfacePrimary))
                            .overlay(Capsule(style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.85))
                            .onSubmit {
                                Task { await viewModel.refreshSandboxProfile() }
                            }
                    }
                }
                .padding(14)
                .background(RoundedRectangle(cornerRadius: 16, style: .continuous).fill(RCColor.canvasBackground.opacity(0.65)))
                .overlay(RoundedRectangle(cornerRadius: 16, style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.85))

                // Verdict Banner if checked
                if let result = viewModel.sandboxCheckResult {
                    let fg = result.allowed ? RCColor.healthy : RCColor.criticalText
                    let bg = result.allowed ? RCColor.healthySurface : RCColor.criticalSurface

                    VStack(alignment: .leading, spacing: 5) {
                        HStack(spacing: 8) {
                            Image(systemName: result.allowed ? "checkmark.circle.fill" : "xmark.octagon.fill")
                                .foregroundStyle(fg)
                            Text(result.allowed ? viewModel.t(.sandboxVerdictAllowed) : viewModel.t(.sandboxVerdictDenied))
                                .font(.system(size: 12.5, weight: .semibold, design: .rounded))
                                .foregroundStyle(fg)
                            Spacer()
                            Text(result.target)
                                .font(RCTypography.monoSmall)
                                .foregroundStyle(fg)
                        }

                        if !result.matchedRule.isEmpty {
                            Text("\(viewModel.t(.sandboxMatchedRuleLabel)): \(result.matchedRule)")
                                .font(RCTypography.monoSmall)
                                .foregroundStyle(RCColor.textPrimary)
                                .textSelection(.enabled)
                        }

                        if !result.reason.isEmpty {
                            Text(result.reason)
                                .font(RCTypography.caption)
                                .foregroundStyle(RCColor.textSecondary)
                        }
                    }
                    .padding(12)
                    .background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(bg))
                    .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(fg.opacity(0.25), lineWidth: 0.85))
                }

                // Live SBPL Profile Viewer (collapsed by default)
                if let profile = viewModel.sandboxProfile {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack(spacing: 10) {
                            Button {
                                withAnimation(.spring(response: 0.28, dampingFraction: 0.85)) {
                                    showSBPLScript.toggle()
                                }
                            } label: {
                                HStack(spacing: 6) {
                                    Image(systemName: showSBPLScript ? "chevron.down" : "chevron.right")
                                        .font(.system(size: 11, weight: .semibold))
                                    Text(viewModel.t(.sandboxSBPLViewerTitle))
                                        .font(.system(size: 12.5, weight: .semibold, design: .rounded))
                                }
                                .foregroundStyle(RCColor.textPrimary)
                            }
                            .buttonStyle(.warmPlain)
                            .pointerOnHover()

                            Spacer(minLength: 8)

                            TagPill(
                                text: "\(viewModel.t(.sandboxDeniedPathsLabel)): \(profile.deniedPaths.count)",
                                tint: RCColor.criticalText,
                                surface: RCColor.criticalSurface
                            )

                            TagPill(
                                text: "\(viewModel.t(.sandboxWritableDirsLabel)): \(profile.writableDirs.count)",
                                tint: RCColor.healthy,
                                surface: RCColor.healthySurface
                            )

                            Button {
                                withAnimation(.spring(response: 0.28, dampingFraction: 0.85)) {
                                    showSBPLScript.toggle()
                                }
                            } label: {
                                HStack(spacing: 4) {
                                    Text(showSBPLScript ? viewModel.t(.focusSeatbeltCollapseScript) : viewModel.t(.focusSeatbeltExpandScript))
                                        .font(.system(size: 11, weight: .medium, design: .rounded))
                                    Image(systemName: showSBPLScript ? "chevron.up" : "chevron.down")
                                        .font(.system(size: 9.5, weight: .semibold))
                                }
                                .foregroundStyle(RCColor.textSecondary)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 4.5)
                                .background(Capsule(style: .continuous).fill(RCColor.surfacePrimary.opacity(0.85)))
                                .overlay(Capsule(style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.75))
                            }
                            .buttonStyle(.warmPlain)
                            .pointerOnHover()
                        }

                        if showSBPLScript {
                            HStack(alignment: .center, spacing: 10) {
                                HStack(alignment: .top, spacing: 6) {
                                    Image(systemName: "info.circle")
                                        .font(.system(size: 11.5, weight: .medium))
                                        .foregroundStyle(RCColor.accent)
                                        .padding(.top, 1)
                                    Text(viewModel.t(.focusSeatbeltSBPLInlineExplain))
                                        .font(RCTypography.caption)
                                        .foregroundStyle(RCColor.textSecondary)
                                        .lineSpacing(2)
                                        .fixedSize(horizontal: false, vertical: true)
                                }

                                Spacer(minLength: 8)

                                Button {
                                    viewModel.copyToPasteboard(profile.sbpl, toast: viewModel.t(.actionCopied))
                                    copiedSBPL = true
                                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.4) {
                                        copiedSBPL = false
                                    }
                                } label: {
                                    Label(
                                        copiedSBPL ? viewModel.t(.actionCopied) : viewModel.t(.sandboxCopySBPLAction),
                                        systemImage: copiedSBPL ? "checkmark" : "doc.on.doc"
                                    )
                                    .font(RCTypography.caption)
                                }
                                .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 11, verticalPadding: 5))
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 8)
                            .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(RCColor.accentSurface.opacity(0.5)))
                            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(RCColor.accent.opacity(0.16), lineWidth: 0.75))

                            ScrollView {
                                Text(profile.sbpl)
                                    .font(RCTypography.monoSmall)
                                    .foregroundStyle(RCColor.textPrimary)
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .padding(12)
                            }
                            .frame(minHeight: 140, maxHeight: 210)
                            .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(RCColor.canvasBackground))
                            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.75))
                            .transition(.opacity.combined(with: .move(edge: .top)))
                        }
                    }
                    .padding(14)
                    .background(RoundedRectangle(cornerRadius: 16, style: .continuous).fill(RCColor.surfaceSecondary.opacity(0.45)))
                    .overlay(RoundedRectangle(cornerRadius: 16, style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.85))
                }
            }
            .padding(.horizontal, 24)
            .padding(.top, 14)
            .padding(.bottom, 24)
        }
    }

    private var quickRuleTestStrip: some View {
        HStack(spacing: 10) {
            HStack(spacing: 6) {
                Image(systemName: "terminal")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(RCColor.accent)
                Text(viewModel.t(.focusBypassQuickRuleTest))
                    .font(.system(size: 12, weight: .medium, design: .rounded))
                    .foregroundStyle(RCColor.textSecondary)
                    .lineLimit(1)
            }

            TextField(viewModel.t(.sandboxTargetPlaceholder), text: $viewModel.sandboxCheckTarget)
                .textFieldStyle(.plain)
                .font(RCTypography.monoSmall)
                .foregroundStyle(RCColor.textPrimary)
                .padding(.horizontal, 12)
                .padding(.vertical, 6.5)
                .background(Capsule(style: .continuous).fill(RCColor.surfacePrimary))
                .overlay(Capsule(style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.85))
                .frame(minWidth: 160, maxWidth: .infinity)
                .onSubmit {
                    Task { await viewModel.checkSandboxAccess() }
                }

            Picker("", selection: $viewModel.sandboxCheckOp) {
                Text(viewModel.t(.sandboxOpFileRead)).tag("file-read")
                Text(viewModel.t(.sandboxOpFileWrite)).tag("file-write")
                Text(viewModel.t(.sandboxOpNetwork)).tag("network-outbound")
            }
            .labelsHidden()
            .pickerStyle(.menu)
            .frame(width: 112)
            .pointerOnHover()

            Button {
                Task { await viewModel.checkSandboxAccess() }
            } label: {
                HStack(spacing: 5) {
                    if viewModel.isCheckingSandbox {
                        ProgressView()
                            .controlSize(.small)
                            .tint(.white)
                    }
                    Text(viewModel.isCheckingSandbox ? viewModel.t(.sandboxCheckingAction) : viewModel.t(.focusBypassRunRuleTest))
                        .lineLimit(1)
                }
            }
            .buttonStyle(WarmCapsuleButtonStyle(horizontalPadding: 14, verticalPadding: 6.5))
            .disabledWithCursor(viewModel.isCheckingSandbox || viewModel.sandboxCheckTarget.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

            if let verdict = viewModel.sandboxCheckResult {
                let fg = verdict.allowed ? RCColor.healthy : RCColor.criticalText
                let bg = verdict.allowed ? RCColor.healthySurface : RCColor.criticalSurface
                Text(verdict.allowed ? viewModel.t(.sandboxVerdictAllowed) : viewModel.t(.sandboxVerdictDenied))
                    .font(RCTypography.monoSmall)
                    .foregroundStyle(fg)
                    .lineLimit(1)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(Capsule(style: .continuous).fill(bg))
                    .overlay(Capsule(style: .continuous).strokeBorder(fg.opacity(0.24), lineWidth: 0.75))
            }
        }
    }

    // MARK: - Filtered Data Projections

    private var searchQuery: String {
        viewModel.overlaySearchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    private var filteredLedgerEvents: [InstallEvent] {
        viewModel.ledgerEvents.filter { ev in
            if viewModel.gatewayTab == .ledger && viewModel.ledgerDecisionFilter != "all" && ev.decision != viewModel.ledgerDecisionFilter {
                return false
            }
            guard !searchQuery.isEmpty else { return true }
            return [
                ev.commandLine,
                ev.tool,
                ev.aiAgent ?? "",
                ev.processChain ?? "",
                ev.packages.joined(separator: " "),
                ev.workingDir ?? ""
            ].contains { $0.lowercased().contains(searchQuery) }
        }
    }

    private var networkItems: [PersistenceItem] {
        let all = viewModel.report?.persistenceItems ?? []
        let prioritized = all.sorted { lhs, rhs in
            let lNet = (lhs.category == "listening_port" || lhs.category == "network_process")
            let rNet = (rhs.category == "listening_port" || rhs.category == "network_process")
            if lNet != rNet { return lNet }
            return lhs.riskLevel < rhs.riskLevel
        }
        guard !searchQuery.isEmpty else { return prioritized }
        return prioritized.filter { item in
            [item.name, item.path, item.command ?? "", item.address ?? "", item.category]
                .contains { $0.lowercased().contains(searchQuery) }
        }
    }

    private func entryTrustBucket(for item: PersistenceItem) -> EntryTrustFilter {
        let trustStatus = item.trustStatus ?? ""
        if trustStatus == "trusted" { return .trusted }
        if trustStatus == "changed" { return .changed }
        return item.signed ? .signed : .unsigned
    }

    private func entryRiskSortRank(for item: PersistenceItem) -> Int {
        switch entryTrustBucket(for: item) {
        case .changed: return 0
        case .unsigned: return 1
        case .signed: return 2
        case .trusted: return 3
        case .all: return 4
        }
    }

    private static func extractedPort(from address: String) -> Int? {
        let trimmed = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let localEndpoint = trimmed.components(separatedBy: "->").first ?? trimmed
        let cleanToken = localEndpoint.components(separatedBy: " ").first(where: { $0.contains(":") }) ?? localEndpoint

        guard let colonIdx = cleanToken.lastIndex(of: ":") else { return nil }
        let portSubstring = cleanToken[cleanToken.index(after: colonIdx)...]
        guard !portSubstring.isEmpty, portSubstring.allSatisfy({ $0.isASCII && $0.isNumber }) else {
            return nil
        }
        return Int(portSubstring)
    }

    private var filteredSortedNetworkItems: [PersistenceItem] {
        let filtered: [PersistenceItem]
        if entryFilter == .all {
            filtered = networkItems
        } else {
            filtered = networkItems.filter { entryTrustBucket(for: $0) == entryFilter }
        }

        return filtered.sorted { lhs, rhs in
            switch entrySort {
            case .risk:
                let lRank = entryRiskSortRank(for: lhs)
                let rRank = entryRiskSortRank(for: rhs)
                if lRank != rRank { return lRank < rRank }
                if lhs.riskLevel != rhs.riskLevel { return lhs.riskLevel < rhs.riskLevel }
                let nameCmp = lhs.name.localizedCaseInsensitiveCompare(rhs.name)
                if nameCmp != .orderedSame { return nameCmp == .orderedAscending }
                return lhs.id < rhs.id

            case .name:
                let nameCmp = lhs.name.localizedCaseInsensitiveCompare(rhs.name)
                if nameCmp != .orderedSame { return nameCmp == .orderedAscending }
                return lhs.id < rhs.id

            case .address:
                let lAddr = (lhs.address ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let rAddr = (rhs.address ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                if lAddr.isEmpty != rAddr.isEmpty {
                    return !lAddr.isEmpty
                }
                if !lAddr.isEmpty {
                    let lPort = Self.extractedPort(from: lAddr)
                    let rPort = Self.extractedPort(from: rAddr)
                    if let lp = lPort, let rp = rPort, lp != rp {
                        return lp < rp
                    }
                    if (lPort != nil) != (rPort != nil) {
                        return lPort != nil
                    }
                    let addrCmp = lAddr.localizedCaseInsensitiveCompare(rAddr)
                    if addrCmp != .orderedSame { return addrCmp == .orderedAscending }
                }
                let nameCmp = lhs.name.localizedCaseInsensitiveCompare(rhs.name)
                if nameCmp != .orderedSame { return nameCmp == .orderedAscending }
                return lhs.id < rhs.id
            }
        }
    }

    private struct MCPDisplayRow: Identifiable {
        let id: String
        let name: String
        let client: String
        let configPath: String
        let maskedSummary: String
        let riskLevel: RiskLevel
        let wrapStatus: MCPWrapStatus?
        let assetType: String?
        let canCleanup: Bool
    }

    private var mcpDisplayRows: [MCPDisplayRow] {
        var rows: [MCPDisplayRow] = []
        var seenIds = Set<String>()

        for status in viewModel.mcpWrapStatuses {
            seenIds.insert(status.assetId)
            let matchedAsset = viewModel.report?.aiAssets.first { $0.id == status.assetId }
            let cmdSummary = status.isWrapped
                ? (status.originalCommand ?? status.currentCommand)
                : status.currentCommand
            let envSummary = (matchedAsset?.envKeys.isEmpty == false)
                ? " · \(viewModel.t(.labelEnvVarCount)): \(matchedAsset!.envKeys.count)"
                : ""
            rows.append(MCPDisplayRow(
                id: status.assetId,
                name: status.name,
                client: status.client,
                configPath: status.configPath,
                maskedSummary: "\(cmdSummary)\(envSummary)",
                riskLevel: matchedAsset?.riskLevel ?? (status.isWrapped ? .low : .high),
                wrapStatus: status,
                assetType: "mcp_server",
                canCleanup: matchedAsset != nil
            ))
        }

        for asset in (viewModel.report?.aiAssets ?? []) where !seenIds.contains(asset.id) {
            let wrap = viewModel.mcpWrapStatus(for: asset)
            let cmd = [asset.command ?? "", asset.args.joined(separator: " ")].filter { !$0.isEmpty }.joined(separator: " ")
            let envSummary = asset.envKeys.isEmpty ? "" : " · \(viewModel.t(.labelEnvVarCount)): \(asset.envKeys.count)"
            rows.append(MCPDisplayRow(
                id: asset.id,
                name: asset.name,
                client: asset.client,
                configPath: asset.configPath,
                maskedSummary: "\(cmd)\(envSummary)",
                riskLevel: asset.riskLevel,
                wrapStatus: wrap,
                assetType: asset.assetType,
                canCleanup: true
            ))
        }

        guard !searchQuery.isEmpty else { return rows }
        return rows.filter { row in
            [row.name, row.client, row.configPath, row.maskedSummary]
                .contains { $0.lowercased().contains(searchQuery) }
        }
    }

    private var filteredSoftware: [SoftwareAsset] {
        let filtered = (viewModel.report?.softwareAssets ?? []).filter { item in
            if viewModel.softwareEcosystemFilter == "pending_cleanup" {
                guard viewModel.isSoftwarePendingCleanup(item) else { return false }
            } else if viewModel.softwareEcosystemFilter != "all" && item.ecosystem != viewModel.softwareEcosystemFilter {
                return false
            }
            if viewModel.softwareInstallHookOnly && !item.hasInstallHook { return false }
            if viewModel.softwareStaleOnly && !item.stale { return false }
            guard !searchQuery.isEmpty else { return true }
            return [item.name, item.ecosystem, item.path, item.version ?? "", item.notes ?? ""]
                .contains { $0.lowercased().contains(searchQuery) }
        }
        return filtered.sorted { lhs, rhs in
            let lPending = viewModel.isSoftwarePendingCleanup(lhs)
            let rPending = viewModel.isSoftwarePendingCleanup(rhs)
            if lPending != rPending { return lPending }
            if lhs.riskLevel != rhs.riskLevel { return lhs.riskLevel < rhs.riskLevel }
            let nameCmp = lhs.name.localizedCaseInsensitiveCompare(rhs.name)
            if nameCmp != .orderedSame { return nameCmp == .orderedAscending }
            return lhs.id < rhs.id
        }
    }

    private var basePersistenceItems: [PersistenceItem] {
        (viewModel.report?.persistenceItems ?? []).filter { item in
            guard !searchQuery.isEmpty else { return true }
            return [item.name, item.path, item.command ?? "", item.category, item.signer ?? ""]
                .contains { $0.lowercased().contains(searchQuery) }
        }
    }

    private var filteredPersistence: [PersistenceItem] {
        basePersistenceItems.filter { item in
            switch persistenceStatusFilter {
            case .all:
                break
            case .unsigned:
                guard !item.signed else { return false }
            case .signed:
                guard item.signed else { return false }
            case .untrusted:
                guard !item.signed && !isPersistenceTrusted(item) else { return false }
            case .trusted:
                guard isPersistenceTrusted(item) else { return false }
            }

            if persistenceSeverityFilter != "all" {
                guard item.riskLevel.rawValue == persistenceSeverityFilter else { return false }
            }
            return true
        }
    }

    private var nonSSHCredentials: [CredentialCheck] {
        (viewModel.report?.credentialChecks ?? []).filter {
            $0.category != "ssh_key" && !$0.category.lowercased().contains("ssh")
        }
    }

    private var sshCredentials: [CredentialCheck] {
        (viewModel.report?.credentialChecks ?? []).filter {
            $0.category == "ssh_key" || $0.category.lowercased().contains("ssh")
        }
    }

    // MARK: - Helpers

    private var hairline: some View {
        Rectangle()
            .fill(RCColor.hairline)
            .frame(height: 0.75)
    }

    private static let hmsFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    private static let fullDateTimeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return f
    }()
}
