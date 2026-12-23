import AppKit
import SwiftUI

struct MainWindowView: View {
    @ObservedObject var viewModel: AppViewModel
    @Environment(\.colorScheme) private var systemColorScheme
    @State private var isWindowActive: Bool = NSApplication.shared.isActive

    private var isCurrentlyDark: Bool {
        switch viewModel.appearance {
        case .dark:
            return true
        case .light:
            return false
        case .system:
            return systemColorScheme == .dark
        }
    }

    var body: some View {
        GeometryReader { windowGeo in
            let isCompact = windowGeo.size.width < 980

            ZStack {
                // Spatial Interactive Security Flow Canvas
                SpatialFlowCanvasView(
                    viewModel: viewModel,
                    isAnimationAllowed: isWindowActive && !viewModel.hasActiveOverlay
                )
                .opacity(viewModel.hasActiveOverlay ? 0.55 : 1.0)
                .scaleEffect(viewModel.hasActiveOverlay ? 0.988 : 1.0)
                .animation(.spring(response: 0.34, dampingFraction: 0.88), value: viewModel.hasActiveOverlay)

                // Top Minimal Floating Bar + Bottom Centered Floating Dock
                VStack(spacing: 0) {
                    topFloatingBar(isCompact: isCompact)
                        .padding(.top, 6)
                        .padding(.horizontal, 9)

                    Spacer(minLength: 0)

                    bottomFloatingDock(isCompact: isCompact)
                        .padding(.bottom, isCompact ? 14 : 22)
                        .padding(.horizontal, 16)
                }
                .opacity(viewModel.hasActiveOverlay ? 0.72 : 1.0)
                .allowsHitTesting(!viewModel.hasActiveOverlay)
                .animation(.easeOut(duration: 0.22), value: viewModel.hasActiveOverlay)

                // Centered Dimmed Backdrop + Active Floating Overlay
                if viewModel.hasActiveOverlay {
                    RCColor.overlayBackdrop
                        .ignoresSafeArea()
                        .transition(.opacity)
                        .zIndex(10)
                        .onTapGesture {
                            viewModel.dismissOverlays()
                        }

                    activeOverlayContent(windowSize: windowGeo.size)
                        .padding(isCompact ? 16 : 32)
                        .transition(.scale(scale: 0.95).combined(with: .opacity))
                        .zIndex(20)
                }

                // Floating Toast & Error Banner (always above overlays)
                VStack(spacing: 8) {
                    if let errorMessage = viewModel.errorMessage {
                        errorBanner(errorMessage)
                            .transition(.move(edge: .top).combined(with: .opacity))
                    }
                    if let toast = viewModel.toastMessage {
                        toastBanner(toast)
                            .transition(.move(edge: .top).combined(with: .opacity))
                    }
                    Spacer()
                }
                .padding(.top, 76)
                .padding(.horizontal, 24)
                .allowsHitTesting(viewModel.errorMessage != nil)
                .animation(.spring(response: 0.3, dampingFraction: 0.85), value: viewModel.toastMessage)
                .animation(.spring(response: 0.3, dampingFraction: 0.85), value: viewModel.errorMessage)
                .zIndex(50)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .ignoresSafeArea(.container, edges: .top)
        .task {
            refreshWindowActivityState()
            await viewModel.loadInitialDataIfNeeded()
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            refreshWindowActivityState()
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in
            refreshWindowActivityState()
        }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didChangeOcclusionStateNotification)) { _ in
            refreshWindowActivityState()
        }
    }

    private func refreshWindowActivityState() {
        let appActive = NSApplication.shared.isActive
        let hasVisibleUnoccludedMain = NSApplication.shared.windows.contains { win in
            win.canBecomeMain && !(win is NSPanel) && win.isVisible && win.occlusionState.contains(.visible)
        }
        let next = appActive || hasVisibleUnoccludedMain
        if isWindowActive != next {
            isWindowActive = next
        }
    }

    // MARK: - Top Minimal Floating Frosted Capsule Bar

    private func topFloatingBar(isCompact: Bool) -> some View {
        let score = viewModel.report?.summary.securityScore
        let scoreTint = score.map { RCColor.scoreColor($0) } ?? RCColor.textSecondary
        let scoreBg = score.map { RCColor.scoreSurface($0) } ?? RCColor.surfaceSecondary
        let statusWord: String = {
            guard let score else { return viewModel.t(.topScoreIdle) }
            if score >= 80 { return viewModel.t(.topScoreGuarding) }
            if score >= 60 { return viewModel.t(.topScoreCaution) }
            return viewModel.t(.topScoreRisk)
        }()

        return HStack(spacing: isCompact ? 10 : 12) {
            // Concentric clearance & divider for native macOS unified-toolbar traffic lights
            if !viewModel.isMainWindowFullScreen {
                Spacer()
                    .frame(width: isCompact ? 56 : 58)

                Rectangle()
                    .fill(RCColor.hairline)
                    .frame(width: 1, height: 16)
            }

            Text(viewModel.t(.appName))
                .font(RCTypography.display(16.5, weight: .bold))
                .foregroundStyle(RCColor.textPrimary)

            // Breathing Score Capsule
            HStack(spacing: 6) {
                BreathingStatusDot(
                    color: scoreTint,
                    size: 6.5,
                    isBreathing: score != nil
                )

                Text(viewModel.t(.topScorePrefix))
                    .font(.system(size: 11.5, weight: .medium, design: .rounded))

                if let score {
                    Text("\(score)")
                        .font(RCTypography.scoreSerif(14, weight: .semibold))
                } else {
                    Text("--")
                        .font(RCTypography.monoFont(12, weight: .semibold))
                }

                if !isCompact {
                    Text("·")
                        .opacity(0.6)
                    Text(statusWord)
                        .font(.system(size: 11.5, weight: .medium, design: .rounded))
                }
            }
            .foregroundStyle(scoreTint)
            .padding(.horizontal, 12)
            .padding(.vertical, 5)
            .background(Capsule(style: .continuous).fill(scoreBg))
            .overlay(
                Capsule(style: .continuous)
                    .strokeBorder(scoreTint.opacity(0.20), lineWidth: 0.75)
            )

            if viewModel.isScanning {
                HStack(spacing: 6) {
                    ProgressView()
                        .controlSize(.mini)
                        .tint(RCColor.accent)
                    Text(viewModel.t(.topScanningStatus))
                        .font(.system(size: 11.5, weight: .medium, design: .rounded))
                        .foregroundStyle(RCColor.accent)
                        .lineLimit(1)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 4)
                .background(Capsule(style: .continuous).fill(RCColor.accentSurface))
                .overlay(
                    Capsule(style: .continuous)
                        .strokeBorder(RCColor.accent.opacity(0.24), lineWidth: 0.75)
                )
                .transition(.opacity.combined(with: .scale(scale: 0.94)))
            } else if !isCompact, let updatedClock = viewModel.lastScanClockText {
                Text(String(format: viewModel.t(.topLastScannedFormat), updatedClock))
                    .font(RCTypography.monoSmall)
                    .foregroundStyle(RCColor.textTertiary)
                    .lineLimit(1)
                    .transition(.opacity)
            }

            Spacer(minLength: 8)

            // Strictly 3 Lightweight Rounded Icon Buttons: Search (⌘K), Day/Night Toggle, Preferences
            HStack(spacing: 4) {
                Button {
                    viewModel.openSearchModal()
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "magnifyingglass")
                            .font(.system(size: 13.5, weight: .medium))
                        if !isCompact {
                            Text("⌘K")
                                .font(RCTypography.monoSmall)
                                .foregroundStyle(RCColor.textTertiary)
                        }
                    }
                    .foregroundStyle(RCColor.textSecondary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(Capsule(style: .continuous).fill(RCColor.surfaceSecondary.opacity(0.65)))
                }
                .buttonStyle(.warmPlain)
                .help(viewModel.t(.topSearchTooltip))
                .accessibilityLabel(viewModel.t(.topSearchTooltip))

                Button {
                    let effectiveDark = NSApplication.shared.effectiveAppearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
                    viewModel.toggleDayNightQuick(systemIsDark: effectiveDark || systemColorScheme == .dark)
                } label: {
                    Image(systemName: isCurrentlyDark ? "sun.max" : "moon")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(RCColor.textSecondary)
                        .frame(width: 32, height: 32)
                        .contentShape(Circle())
                }
                .buttonStyle(.warmPlain)
                .help(isCurrentlyDark ? viewModel.t(.actionSwitchToDay) : viewModel.t(.actionSwitchToNight))
                .accessibilityLabel(isCurrentlyDark ? viewModel.t(.actionSwitchToDay) : viewModel.t(.actionSwitchToNight))

                Button {
                    viewModel.openPreferencesModal()
                } label: {
                    Image(systemName: "gearshape")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(RCColor.textSecondary)
                        .frame(width: 32, height: 32)
                        .contentShape(Circle())
                }
                .buttonStyle(.warmPlain)
                .help(viewModel.t(.topPrefsTooltip))
                .accessibilityLabel(viewModel.t(.topPrefsTooltip))
            }
        }
        .padding(.horizontal, 12)
        .frame(height: 40)
        .warmGlassPill(cornerRadius: RCRadius.pill)
    }

    // MARK: - Bottom Centered Floating Action Dock

    private func bottomFloatingDock(isCompact: Bool) -> some View {
        HStack(spacing: isCompact ? 6 : 8) {
            Button {
                Task { await viewModel.scanNow() }
            } label: {
                HStack(spacing: 7) {
                    if viewModel.isScanning {
                        ProgressView()
                            .controlSize(.small)
                            .tint(.white)
                    } else if viewModel.justFinishedScan {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.system(size: 13.5, weight: .semibold))
                    } else {
                        Image(systemName: "dot.radiowaves.left.and.right")
                            .font(.system(size: 13.5, weight: .semibold))
                    }
                    Text(
                        viewModel.isScanning
                            ? viewModel.t(.dockScanning)
                            : (viewModel.justFinishedScan ? viewModel.t(.dockScanComplete) : viewModel.t(.dockFullScan))
                    )
                    .lineLimit(1)
                }
            }
            .buttonStyle(
                WarmCapsuleButtonStyle(
                    fill: viewModel.justFinishedScan ? RCColor.healthy : RCColor.accent,
                    hoverFill: viewModel.justFinishedScan ? RCColor.healthy : RCColor.accentHover,
                    horizontalPadding: isCompact ? 14 : 20,
                    verticalPadding: isCompact ? 8 : 9.5
                )
            )
            .disabled(viewModel.isScanning)

            Button {
                Task { await viewModel.saveBaseline() }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "camera.viewfinder")
                        .font(.system(size: 13, weight: .medium))
                    Text(viewModel.t(.dockTakeBaseline))
                        .lineLimit(1)
                }
            }
            .buttonStyle(
                WarmSecondaryButtonStyle(
                    foreground: RCColor.textSecondary,
                    fill: Color.clear,
                    horizontalPadding: isCompact ? 12 : 16,
                    verticalPadding: isCompact ? 8 : 9.5
                )
            )
            .disabled(viewModel.isScanning || viewModel.report == nil)

            Button {
                Task { await viewModel.openBackupsSheet() }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "archivebox")
                        .font(.system(size: 13, weight: .medium))
                    Text(viewModel.t(.dockQuarantineVault))
                        .lineLimit(1)
                }
            }
            .buttonStyle(
                WarmSecondaryButtonStyle(
                    foreground: RCColor.textSecondary,
                    fill: Color.clear,
                    horizontalPadding: isCompact ? 12 : 16,
                    verticalPadding: isCompact ? 8 : 9.5
                )
            )
        }
        .padding(6)
        .warmGlassPill(cornerRadius: RCRadius.pill)
    }

    // MARK: - Overlay Router

    @ViewBuilder
    private func activeOverlayContent(windowSize: CGSize) -> some View {
        if let focused = viewModel.focusedNode {
            NodeFocusOverlayView(viewModel: viewModel, node: focused)
                .frame(
                    maxWidth: min(980, max(680, windowSize.width - 72)),
                    maxHeight: min(680, max(460, windowSize.height - 92))
                )
        } else if viewModel.isSearchPresented {
            SpotlightSearchOverlayView(viewModel: viewModel)
                .frame(
                    maxWidth: min(700, max(540, windowSize.width - 72)),
                    maxHeight: min(560, max(400, windowSize.height - 92))
                )
        } else if viewModel.isPreferencesPresented {
            PreferencesOverlayView(viewModel: viewModel)
                .frame(
                    maxWidth: min(680, max(520, windowSize.width - 72)),
                    maxHeight: min(580, max(420, windowSize.height - 92))
                )
        } else if viewModel.isCleanupSheetPresented {
            CleanupSheetView(viewModel: viewModel)
                .clipShape(RoundedRectangle(cornerRadius: RCRadius.overlay, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: RCRadius.overlay, style: .continuous)
                        .strokeBorder(RCColor.hairline, lineWidth: 1)
                )
                .warmFloatingShadow(elevated: true)
        } else if viewModel.isBackupsSheetPresented {
            QuarantineBackupsSheetView(viewModel: viewModel)
                .clipShape(RoundedRectangle(cornerRadius: RCRadius.overlay, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: RCRadius.overlay, style: .continuous)
                        .strokeBorder(RCColor.hairline, lineWidth: 1)
                )
                .warmFloatingShadow(elevated: true)
        }
    }

    // MARK: - Warm Floating Banners

    private func errorBanner(_ message: String) -> some View {
        HStack(spacing: RCSpacing.sm) {
            Image(systemName: "exclamationmark.octagon.fill")
                .foregroundStyle(RCColor.criticalText)
            VStack(alignment: .leading, spacing: 2) {
                Text(viewModel.t(.errorBannerTitle))
                    .font(RCTypography.callout)
                    .foregroundStyle(RCColor.criticalText)
                Text(message)
                    .font(RCTypography.caption)
                    .foregroundStyle(RCColor.textPrimary)
                    .lineLimit(6)
                    .fixedSize(horizontal: false, vertical: true)
                    .help(message)
            }
            Spacer(minLength: 8)
            Button {
                viewModel.errorMessage = nil
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(RCColor.textSecondary)
                    .padding(6)
            }
            .buttonStyle(.warmPlain)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .frame(maxWidth: 580)
        .background(
            RoundedRectangle(cornerRadius: RCRadius.md, style: .continuous)
                .fill(RCColor.criticalSurface)
        )
        // The tint is translucent; without an opaque layer the panel title shows through the text.
        .background(
            RoundedRectangle(cornerRadius: RCRadius.md, style: .continuous)
                .fill(RCColor.surfacePrimary)
        )
        .overlay(
            RoundedRectangle(cornerRadius: RCRadius.md, style: .continuous)
                .strokeBorder(RCColor.criticalText.opacity(0.32), lineWidth: 0.9)
        )
        .warmFloatingShadow(elevated: false)
    }

    private func toastBanner(_ message: String) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "checkmark.circle.fill")
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(RCColor.healthy)
            Text(message)
                .font(RCTypography.callout)
                .foregroundStyle(RCColor.textPrimary)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 9)
        .warmGlassPill(cornerRadius: RCRadius.pill)
    }
}
