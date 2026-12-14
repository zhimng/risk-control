import AppKit
import SwiftUI

struct MenuBarView: View {
    @ObservedObject var viewModel: AppViewModel
    var onClosePopover: (() -> Void)? = nil

    var body: some View {
        let score = viewModel.report?.summary.securityScore
        let criticals = viewModel.report?.summary.criticalCount ?? 0
        let scoreTint = score.map { RCColor.scoreColor($0) } ?? RCColor.healthy
        let shimOn = viewModel.shimIsEnabled
        let sentinelOn = viewModel.sentinelIsEnabled
        let alertCount = viewModel.sentinelAlertCount

        VStack(alignment: .leading, spacing: 14) {
            // Header: Shield + Score + Status
            HStack(alignment: .center, spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(scoreTint.opacity(0.14))
                        .frame(width: 34, height: 34)
                    Image(systemName: "checkmark.shield")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(scoreTint)
                }

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(
                            score.map { "\(viewModel.t(.topScorePrefix)) \($0) · \(statusWord(for: $0))" }
                                ?? "\(viewModel.t(.appName)) · \(viewModel.t(.topScoreIdle))"
                        )
                        .font(RCTypography.display(14, weight: .semibold))
                        .foregroundStyle(RCColor.textPrimary)

                        BreathingStatusDot(color: scoreTint, size: 6, isBreathing: score != nil)
                    }

                    Text(
                        criticals > 0
                            ? String(format: viewModel.t(.menuBarCriticalSubtitleFormat), criticals)
                            : viewModel.t(.menuBarAllClearSubtitle)
                    )
                    .font(RCTypography.caption)
                    .foregroundStyle(criticals > 0 ? RCColor.criticalText : RCColor.textSecondary)
                    .lineLimit(1)
                }

                Spacer(minLength: 0)
            }

            // Live Toggle Cards (Gateway + Sentinel)
            VStack(spacing: 8) {
                menuBarToggleCard(
                    title: viewModel.t(.menuBarShimGuardLabel),
                    subtitle: shimOn
                        ? (viewModel.shimModeDisplay == "B" ? viewModel.t(.menuBarModeBSubtitle) : viewModel.t(.menuBarModeASubtitle))
                        : viewModel.t(.flowNode02Paused),
                    subtitleColor: shimOn ? RCColor.accent : RCColor.textTertiary,
                    isOn: Binding(
                        get: { shimOn },
                        set: { _ in Task { await viewModel.toggleShim() } }
                    ),
                    disabled: viewModel.isTogglingShim
                )

                menuBarToggleCard(
                    title: viewModel.t(.menuBarSentinelLabel),
                    subtitle: alertCount > 0
                        ? String(format: viewModel.t(.flowBypassSentinelAlertPillFormat), alertCount)
                        : (sentinelOn ? viewModel.t(.menuBarLowPowerRunning) : viewModel.t(.flowBypassSentinelSilenced)),
                    subtitleColor: alertCount > 0 ? RCColor.criticalText : (sentinelOn ? RCColor.healthy : RCColor.textTertiary),
                    isOn: Binding(
                        get: { sentinelOn },
                        set: { _ in Task { await viewModel.toggleSentinel() } }
                    ),
                    disabled: viewModel.isTogglingSentinel
                )
            }

            // Quick Actions
            VStack(spacing: 2) {
                menuBarActionRow(
                    icon: "macwindow",
                    title: viewModel.t(.menuBarOpenCanvas),
                    trailing: "⌘O"
                ) {
                    onClosePopover?()
                    viewModel.openMainWindow()
                }

                menuBarActionRow(
                    icon: "dot.radiowaves.left.and.right",
                    title: viewModel.isScanning ? viewModel.t(.dockScanning) : viewModel.t(.dockFullScan),
                    disabled: viewModel.isScanning
                ) {
                    Task { await viewModel.scanNow() }
                }

                HStack(spacing: 9) {
                    Image(systemName: "dock.rectangle")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(RCColor.textSecondary)
                        .frame(width: 18)

                    Text(viewModel.t(.menuBarShowDockToggle))
                        .font(.system(size: 12.5, weight: .medium, design: .rounded))
                        .foregroundStyle(RCColor.textPrimary)

                    Spacer(minLength: 8)

                    Toggle(
                        "",
                        isOn: Binding(
                            get: { !viewModel.hideDockIcon },
                            set: { show in
                                if viewModel.hideDockIcon == show {
                                    viewModel.toggleDockIconVisibility()
                                }
                            }
                        )
                    )
                    .toggleStyle(.switch)
                    .controlSize(.small)
                    .tint(RCColor.accent)
                    .labelsHidden()
                    .pointerOnHover()
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
            }

            Rectangle()
                .fill(RCColor.hairline)
                .frame(height: 0.75)

            Button(role: .destructive) {
                NSApplication.shared.terminate(nil)
            } label: {
                HStack(spacing: 7) {
                    Spacer()
                    Image(systemName: "power")
                        .font(.system(size: 12, weight: .medium))
                    Text(viewModel.t(.menuBarQuitFull))
                        .font(.system(size: 12.5, weight: .medium, design: .rounded))
                    Spacer()
                }
                .foregroundStyle(RCColor.criticalText)
                .padding(.vertical, 4)
                .contentShape(Rectangle())
            }
            .buttonStyle(.warmPlain)
        }
        .padding(16)
        .frame(width: 300)
        .background(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(RCColor.surfacePrimary)
        )
        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(RCColor.borderSubtle, lineWidth: 1)
        )
    }

    private func statusWord(for score: Int) -> String {
        if score >= 80 { return viewModel.t(.topScoreGuarding) }
        if score >= 60 { return viewModel.t(.topScoreCaution) }
        return viewModel.t(.topScoreRisk)
    }

    private func menuBarToggleCard(
        title: String,
        subtitle: String,
        subtitleColor: Color,
        isOn: Binding<Bool>,
        disabled: Bool
    ) -> some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(RCTypography.callout)
                    .foregroundStyle(RCColor.textPrimary)
                Text(subtitle)
                    .font(RCTypography.caption)
                    .foregroundStyle(subtitleColor)
            }

            Spacer(minLength: 8)

            Toggle("", isOn: isOn)
                .toggleStyle(.switch)
                .controlSize(.small)
                .tint(RCColor.accent)
                .labelsHidden()
                .disabled(disabled)
                .pointerOnHover(enabled: !disabled)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(
            RoundedRectangle(cornerRadius: RCRadius.md, style: .continuous)
                .fill(RCColor.canvasBackground)
        )
        .overlay(
            RoundedRectangle(cornerRadius: RCRadius.md, style: .continuous)
                .strokeBorder(RCColor.hairline, lineWidth: 0.75)
        )
    }

    private func menuBarActionRow(
        icon: String,
        title: String,
        trailing: String? = nil,
        disabled: Bool = false,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 9) {
                Image(systemName: icon)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(RCColor.textSecondary)
                    .frame(width: 18)

                Text(title)
                    .font(.system(size: 12.5, weight: .medium, design: .rounded))
                    .foregroundStyle(disabled ? RCColor.textTertiary : RCColor.textPrimary)

                Spacer()

                if let trailing {
                    Text(trailing)
                        .font(RCTypography.monoSmall)
                        .foregroundStyle(RCColor.textTertiary)
                }

                Image(systemName: "chevron.right")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(RCColor.textTertiary)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .contentShape(Rectangle())
        }
        .buttonStyle(.warmPlain)
        .disabledWithCursor(disabled)
    }
}
