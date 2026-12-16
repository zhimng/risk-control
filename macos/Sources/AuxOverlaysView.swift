import SwiftUI

// MARK: - Spotlight Global Quick Search Overlay (⌘K)

struct SpotlightSearchOverlayView: View {
    @ObservedObject var viewModel: AppViewModel
    @FocusState private var isSearchFocused: Bool
    @State private var hoveredHitId: String? = nil

    var body: some View {
        let hits = viewModel.globalSearchResults
        let queryEmpty = viewModel.globalSearchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty

        VStack(spacing: 0) {
            // Spotlight Search Input Bar
            HStack(spacing: 12) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(RCColor.accent)

                TextField(viewModel.t(.searchModalPlaceholder), text: $viewModel.globalSearchText)
                    .textFieldStyle(.plain)
                    .font(.system(size: 14.5, weight: .medium, design: .rounded))
                    .foregroundStyle(RCColor.textPrimary)
                    .focused($isSearchFocused)
                    .onSubmit {
                        if let first = hits.first {
                            jump(to: first)
                        }
                    }

                if !viewModel.globalSearchText.isEmpty {
                    Button {
                        viewModel.globalSearchText = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 14))
                            .foregroundStyle(RCColor.textTertiary)
                    }
                    .buttonStyle(.warmPlain)
                }

                HStack(spacing: 6) {
                    Text("⌘K")
                        .font(RCTypography.monoSmall)
                        .foregroundStyle(RCColor.textSecondary)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3.5)
                        .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(RCColor.canvasBackground))
                        .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.75))

                    Button {
                        viewModel.dismissOverlays()
                    } label: {
                        Text(viewModel.t(.overlayEscClose))
                            .font(RCTypography.monoSmall)
                            .foregroundStyle(RCColor.textSecondary)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3.5)
                            .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(RCColor.canvasBackground))
                            .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.75))
                    }
                    .buttonStyle(.warmPlain)
                }
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 16)

            hairline

            if queryEmpty {
                quickJumpStrip
                hairline
            }

            if hits.isEmpty {
                EmptyStateView(
                    icon: "magnifyingglass",
                    title: viewModel.t(.searchNoResult),
                    subtitle: viewModel.t(.searchEmptyPrompt)
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 14) {
                        ForEach(GlobalSearchGroup.allCases) { group in
                            let groupHits = hits.filter { $0.group == group }
                            if !groupHits.isEmpty {
                                VStack(alignment: .leading, spacing: 6) {
                                    Text(groupTitle(group))
                                        .font(.system(size: 11, weight: .semibold, design: .rounded))
                                        .foregroundStyle(RCColor.textTertiary)
                                        .padding(.horizontal, 8)

                                    ForEach(Array(groupHits.enumerated()), id: \.element.id) { idx, hit in
                                        let isHighlighted = hoveredHitId == hit.id || (hoveredHitId == nil && hit.id == hits.first?.id && idx == 0)
                                        searchHitRow(hit, isHighlighted: isHighlighted)
                                    }
                                }
                            }
                        }
                    }
                    .padding(16)
                }
            }
        }
        .background(RCColor.surfacePrimary)
        .clipShape(RoundedRectangle(cornerRadius: RCRadius.overlay, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: RCRadius.overlay, style: .continuous)
                .strokeBorder(RCColor.borderSubtle, lineWidth: 1)
        )
        .warmFloatingShadow(elevated: true)
        .onAppear {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) {
                isSearchFocused = true
            }
        }
    }

    private var quickJumpStrip: some View {
        HStack(spacing: 8) {
            Text(viewModel.t(.searchEmptyPrompt))
                .font(RCTypography.caption)
                .foregroundStyle(RCColor.textSecondary)
                .lineLimit(1)

            Spacer(minLength: 6)

            quickJumpPill(viewModel.t(.searchJumpNode02)) {
                viewModel.gatewayTab = .gateway
                viewModel.openNode(.gateway)
            }
            quickJumpPill(viewModel.t(.searchJumpNode03)) {
                viewModel.assetsTab = .mcp
                viewModel.openNode(.assetsSandbox)
            }
            quickJumpPill(viewModel.t(.searchJumpNode04)) {
                viewModel.vaultTab = .credentials
                viewModel.openNode(.vault)
            }
            quickJumpPill(viewModel.t(.searchJumpBypass)) {
                viewModel.openNode(.snapshot)
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 10)
        .background(RCColor.canvasBackground.opacity(0.45))
    }

    private func quickJumpPill(_ title: String, action: @escaping () -> Void) -> some View {
        Button(title, action: action)
            .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 10, verticalPadding: 4.5))
    }

    private func searchHitRow(_ hit: GlobalSearchHit, isHighlighted: Bool) -> some View {
        Button {
            jump(to: hit)
        } label: {
            HStack(spacing: 10) {
                Circle()
                    .fill(hit.isWarning ? RCColor.accent : RCColor.healthy)
                    .frame(width: 6.5, height: 6.5)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 7) {
                        Text(hit.title)
                            .font(RCTypography.mono)
                            .foregroundStyle(RCColor.textPrimary)
                            .lineLimit(1)
                            .truncationMode(.middle)

                        if let badge = hit.badgeText, !badge.isEmpty {
                            Text(badge)
                                .font(.system(size: 10.5, weight: .medium, design: .rounded))
                                .foregroundStyle(hit.isWarning ? RCColor.criticalText : RCColor.textSecondary)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(
                                    Capsule(style: .continuous)
                                        .fill(hit.isWarning ? RCColor.criticalSurface : RCColor.surfaceSecondary)
                                )
                        }
                    }

                    if !hit.subtitle.isEmpty {
                        Text(hit.subtitle)
                            .font(RCTypography.monoSmall)
                            .foregroundStyle(RCColor.textSecondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }

                Spacer(minLength: 8)

                Text(jumpLabel(for: hit))
                    .font(.system(size: 11.5, weight: isHighlighted ? .semibold : .medium, design: .rounded))
                    .foregroundStyle(isHighlighted ? RCColor.accent : RCColor.textSecondary)
                    .lineLimit(1)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .background(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(isHighlighted ? RCColor.accentSurface : RCColor.canvasBackground.opacity(0.55))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .strokeBorder(isHighlighted ? RCColor.accent.opacity(0.28) : RCColor.hairline, lineWidth: 0.75)
            )
        }
        .buttonStyle(.warmPlain)
        .onHover { hovering in
            hoveredHitId = hovering ? hit.id : nil
        }
    }

    private func groupTitle(_ group: GlobalSearchGroup) -> String {
        switch group {
        case .mcp: return viewModel.t(.searchGroupMCP)
        case .vault: return viewModel.t(.searchGroupVault)
        case .ledger: return viewModel.t(.searchGroupLedger)
        case .persistence: return viewModel.t(.searchGroupPersistence)
        }
    }

    private func jumpLabel(for hit: GlobalSearchHit) -> String {
        switch hit.targetNode {
        case .entry: return viewModel.t(.searchJumpNode01)
        case .gateway: return viewModel.t(.searchJumpNode02)
        case .assetsSandbox: return viewModel.t(.searchJumpNode03)
        case .vault: return viewModel.t(.searchJumpNode04)
        case .snapshot: return viewModel.t(.searchJumpBypass)
        case .sentinel: return viewModel.t(.searchJumpSentinel)
        }
    }

    private func jump(to hit: GlobalSearchHit) {
        if let tab = hit.gatewayTab { viewModel.gatewayTab = tab }
        if let tab = hit.assetsTab { viewModel.assetsTab = tab }
        if let tab = hit.vaultTab { viewModel.vaultTab = tab }
        if let tab = hit.bypassTab { viewModel.bypassTab = tab }
        viewModel.openNode(hit.targetNode)
    }

    private var hairline: some View {
        Rectangle()
            .fill(RCColor.hairline)
            .frame(height: 0.75)
    }
}

// MARK: - Preferences Overlay

struct PreferencesOverlayView: View {
    @ObservedObject var viewModel: AppViewModel

    var body: some View {
        VStack(spacing: 0) {
            // Header
            HStack(spacing: 12) {
                ZStack {
                    Circle()
                        .fill(RCColor.accentSurface)
                        .frame(width: 34, height: 34)
                    Image(systemName: "slider.horizontal.3")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(RCColor.accent)
                }

                Text(viewModel.t(.prefsTitle))
                    .font(RCTypography.overlayTitle)
                    .foregroundStyle(RCColor.textPrimary)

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

            hairline

            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    // Appearance & Language Row
                    HStack(alignment: .top, spacing: 16) {
                        VStack(alignment: .leading, spacing: 8) {
                            Text(viewModel.t(.prefsAppearanceTitle))
                                .font(RCTypography.caption)
                                .foregroundStyle(RCColor.textSecondary)

                            WarmSegmentedControl(
                                options: [
                                    WarmSegmentedOption(id: AppAppearance.system, label: viewModel.t(.appearanceSystem)),
                                    WarmSegmentedOption(id: .light, label: viewModel.t(.appearanceLight)),
                                    WarmSegmentedOption(id: .dark, label: viewModel.t(.appearanceDark))
                                ],
                                selection: $viewModel.appearance,
                                compact: true
                            )
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)

                        VStack(alignment: .leading, spacing: 8) {
                            Text(viewModel.t(.prefsLanguageTitle))
                                .font(RCTypography.caption)
                                .foregroundStyle(RCColor.textSecondary)

                            WarmSegmentedControl(
                                options: [
                                    WarmSegmentedOption(id: AppLanguage.system, label: viewModel.t(.languageSystem)),
                                    WarmSegmentedOption(id: .zhHans, label: viewModel.t(.languageZhHans)),
                                    WarmSegmentedOption(id: .en, label: viewModel.t(.languageEn))
                                ],
                                selection: Binding(
                                    get: { viewModel.appLanguage },
                                    set: { newLang in
                                        Task { await viewModel.changeLanguage(newLang) }
                                    }
                                ),
                                compact: true
                            )
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    // AI Interception Mode Cards
                    VStack(alignment: .leading, spacing: 8) {
                        Text(viewModel.t(.prefsInterceptModeTitle))
                            .font(RCTypography.caption)
                            .foregroundStyle(RCColor.textSecondary)

                        let currentMode = viewModel.policy.interceptMode.uppercased() == "B" ? "B" : "A"
                        HStack(spacing: 12) {
                            modeSelectionCard(
                                title: viewModel.t(.prefsModeACardTitle),
                                description: viewModel.t(.prefsModeACardDesc),
                                isSelected: currentMode == "A"
                            ) {
                                selectInterceptMode("A")
                            }

                            modeSelectionCard(
                                title: viewModel.t(.prefsModeBCardTitle),
                                description: viewModel.t(.prefsModeBCardDesc),
                                isSelected: currentMode == "B"
                            ) {
                                selectInterceptMode("B")
                            }
                        }
                    }

                    hairline

                    // Resident & Dock Settings
                    VStack(alignment: .leading, spacing: 12) {
                        Text(viewModel.t(.prefsResidentSection))
                            .font(RCTypography.caption)
                            .foregroundStyle(RCColor.textSecondary)

                        preferenceToggleRow(
                            title: viewModel.t(.prefsLaunchAtLogin),
                            isOn: Binding(
                                get: { viewModel.launchAtLogin },
                                set: { viewModel.setLaunchAtLogin($0) }
                            )
                        )

                        preferenceToggleRow(
                            title: viewModel.t(.prefsKeepMenuBarIcon),
                            isOn: $viewModel.showMenuBarIcon
                        )

                        preferenceToggleRow(
                            title: viewModel.t(.prefsHideDockIcon),
                            isOn: Binding(
                                get: { viewModel.hideDockIcon },
                                set: { _ in viewModel.toggleDockIconVisibility() }
                            )
                        )
                    }

                    hairline

                    trustedBinariesSection
                }
                .padding(24)
            }

            hairline

            // Footer Shortcuts
            HStack(spacing: 10) {
                Button(viewModel.t(.focusVaultManagePathsBtn)) {
                    viewModel.vaultTab = .protectedPaths
                    viewModel.openNode(.vault)
                }
                .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 13, verticalPadding: 7))

                Button(viewModel.t(.actionQuarantineBackups)) {
                    Task { await viewModel.openBackupsSheet() }
                }
                .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 13, verticalPadding: 7))

                Spacer(minLength: 8)

                Button(viewModel.t(.actionOpenFullDiskAccess)) {
                    viewModel.openFullDiskAccessSettings()
                }
                .buttonStyle(WarmCapsuleButtonStyle(horizontalPadding: 15, verticalPadding: 7.5))
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 14)
            .background(RCColor.toolbarSurface.opacity(0.65))
        }
        .background(RCColor.surfacePrimary)
        .clipShape(RoundedRectangle(cornerRadius: RCRadius.overlay, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: RCRadius.overlay, style: .continuous)
                .strokeBorder(RCColor.borderSubtle, lineWidth: 1)
        )
        .warmFloatingShadow(elevated: true)
        .task {
            await viewModel.refreshPolicySilently()
        }
    }

    private var trustedBinariesSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text(viewModel.t(.prefsTrustedBinariesTitle))
                    .font(RCTypography.caption)
                    .foregroundStyle(RCColor.textSecondary)

                Text(viewModel.t(.prefsTrustedBinariesSubtitle))
                    .font(.system(size: 11.5, weight: .regular))
                    .foregroundStyle(RCColor.textTertiary)
                    .lineLimit(1)
            }

            if viewModel.trustedBinaries.isEmpty {
                Text(viewModel.t(.prefsTrustedBinariesEmpty))
                    .font(.system(size: 12, weight: .regular))
                    .foregroundStyle(RCColor.textTertiary)
                    .padding(.vertical, 4)
            } else {
                VStack(spacing: 8) {
                    ForEach(viewModel.trustedBinaries) { binary in
                        trustedBinaryRow(binary)
                    }
                }
            }
        }
    }

    private func trustedBinaryRow(_ binary: TrustedBinary) -> some View {
        let displayName = (binary.name?.isEmpty == false ? binary.name! : URL(fileURLWithPath: binary.path).lastPathComponent)
        let isBusy = viewModel.trustingBinaryPath == binary.path

        return HStack(spacing: 10) {
            Circle()
                .fill(RCColor.healthy)
                .frame(width: 6.5, height: 6.5)

            VStack(alignment: .leading, spacing: 2) {
                Text(displayName)
                    .font(.system(size: 12.5, weight: .medium, design: .rounded))
                    .foregroundStyle(RCColor.textPrimary)
                    .lineLimit(1)

                Text(binary.path)
                    .font(RCTypography.monoSmall)
                    .foregroundStyle(RCColor.textSecondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }

            Spacer(minLength: 8)

            Text("sha256:\(String(binary.hash.prefix(10)))")
                .font(RCTypography.monoSmall)
                .foregroundStyle(RCColor.healthy)
                .padding(.horizontal, 8)
                .padding(.vertical, 3.5)
                .background(RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous).fill(RCColor.healthySurface))

            Button {
                Task { await viewModel.untrustBinary(path: binary.path, name: displayName) }
            } label: {
                HStack(spacing: 4) {
                    if isBusy {
                        ProgressView().controlSize(.mini)
                    }
                    Text(viewModel.t(.prefsTrustedBinariesRevoke))
                        .font(.system(size: 11, weight: .medium, design: .rounded))
                        .lineLimit(1)
                }
            }
            .buttonStyle(WarmSecondaryButtonStyle(foreground: RCColor.criticalText, fill: .clear, horizontalPadding: 10, verticalPadding: 4.5))
            .disabled(viewModel.trustingBinaryPath != nil)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(RCColor.canvasBackground.opacity(0.65))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(RCColor.hairline, lineWidth: 0.75)
        )
    }

    private func modeSelectionCard(
        title: String,
        description: String,
        isSelected: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .center, spacing: 8) {
                    Text(title)
                        .font(.system(size: 12.5, weight: .semibold, design: .rounded))
                        .foregroundStyle(isSelected ? RCColor.accent : RCColor.textPrimary)
                        .lineLimit(2)

                    Spacer(minLength: 4)

                    Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(isSelected ? RCColor.accent : RCColor.textTertiary)
                }

                Text(description)
                    .font(.system(size: 11.5, weight: .regular))
                    .foregroundStyle(RCColor.textSecondary)
                    .lineLimit(3)
                    .multilineTextAlignment(.leading)
            }
            .padding(14)
            .frame(maxWidth: .infinity, minHeight: 84, alignment: .topLeading)
            .background(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .fill(isSelected ? RCColor.accentSurface : RCColor.canvasBackground.opacity(0.75))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .strokeBorder(isSelected ? RCColor.accent.opacity(0.45) : RCColor.hairline, lineWidth: isSelected ? 1.1 : 0.85)
            )
        }
        .buttonStyle(.warmPlain)
        .disabled(viewModel.isSavingPolicy)
    }

    private func preferenceToggleRow(title: String, isOn: Binding<Bool>) -> some View {
        HStack(spacing: 12) {
            Text(title)
                .font(.system(size: 13.5, weight: .medium, design: .rounded))
                .foregroundStyle(RCColor.textPrimary)

            Spacer(minLength: 8)

            Toggle("", isOn: isOn)
                .toggleStyle(.switch)
                .controlSize(.regular)
                .tint(RCColor.accent)
                .labelsHidden()
                .pointerOnHover()
        }
        .padding(.vertical, 2)
    }

    private func selectInterceptMode(_ mode: String) {
        var updated = viewModel.policy
        updated.interceptMode = mode
        updated.promptHighRisk = true
        Task { await viewModel.savePolicy(updated) }
    }

    private var hairline: some View {
        Rectangle()
            .fill(RCColor.hairline)
            .frame(height: 0.75)
    }
}
