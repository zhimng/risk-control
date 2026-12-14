import SwiftUI

// MARK: - Safe Cleanup Dry-Run & Apply Overlay

struct CleanupSheetView: View {
    @ObservedObject var viewModel: AppViewModel

    private var lang: AppLanguage { viewModel.appLanguage }

    var body: some View {
        VStack(spacing: 0) {
            // Header
            HStack(spacing: 12) {
                ZStack {
                    Circle()
                        .fill(RCColor.highSurface)
                        .frame(width: 34, height: 34)
                    Image(systemName: "archivebox")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(RCColor.highText)
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text(viewModel.t(.cleanupSheetTitle))
                        .font(RCTypography.overlayTitle)
                        .foregroundStyle(RCColor.textPrimary)

                    if !viewModel.activeCleanupTitle.isEmpty {
                        Text(viewModel.activeCleanupTitle)
                            .font(RCTypography.caption)
                            .foregroundStyle(RCColor.textSecondary)
                            .lineLimit(1)
                    }
                }

                if let plan = viewModel.cleanupPlan, viewModel.cleanupResult == nil {
                    HStack(spacing: 6) {
                        SurgeBadge(
                            text: String(format: viewModel.t(.cleanupPendingCountFormat), plan.items.count),
                            tint: RCColor.mediumText,
                            surface: RCColor.mediumSurface
                        )
                        SurgeBadge(
                            text: "\(viewModel.t(.cleanupReclaimableLabel)): \(ByteCountFormatter.string(fromByteCount: plan.reclaimBytes, countStyle: .file))",
                            tint: RCColor.healthy,
                            surface: RCColor.healthySurface
                        )
                    }
                }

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

            // Reassurance Banner
            reassuranceBanner(text: viewModel.t(.focusAssetsFooterSafeTip))
                .padding(.horizontal, 24)
                .padding(.top, 14)

            // Main Body
            Group {
                if viewModel.isPreviewingCleanup {
                    VStack(spacing: 10) {
                        Spacer()
                        ProgressView()
                            .controlSize(.regular)
                        Text(viewModel.t(.cleanupSheetTitle))
                            .font(RCTypography.callout)
                            .foregroundStyle(RCColor.textSecondary)
                        Spacer()
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if let result = viewModel.cleanupResult {
                    resultContent(result)
                } else if let plan = viewModel.cleanupPlan {
                    planContent(plan)
                } else {
                    EmptyStateView(
                        icon: "exclamationmark.triangle",
                        title: viewModel.t(.cleanupNoItemsTitle),
                        subtitle: viewModel.errorMessage ?? viewModel.t(.cleanupNoItemsSubtitle)
                    )
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            hairline

            // Footer
            HStack(spacing: 10) {
                if let plan = viewModel.cleanupPlan, viewModel.cleanupResult == nil {
                    SurgeStatusDot(level: plan.canRestore ? .low : .medium, size: 7)
                    SurgeBadge(
                        text: plan.canRestore ? viewModel.t(.cleanupRestorableBadge) : viewModel.t(.cleanupNonRestorableBadge),
                        tint: plan.canRestore ? RCColor.healthy : RCColor.mediumText,
                        surface: plan.canRestore ? RCColor.healthySurface : RCColor.mediumSurface
                    )
                } else if viewModel.cleanupResult != nil {
                    Button {
                        Task { await viewModel.openBackupsSheet() }
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "archivebox")
                                .font(.system(size: 11.5, weight: .medium))
                            Text(viewModel.t(.actionQuarantineBackups))
                        }
                    }
                    .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 13, verticalPadding: 7))
                }

                Spacer(minLength: 8)

                Button(viewModel.cleanupResult == nil ? viewModel.t(.actionCancel) : viewModel.t(.actionClose)) {
                    viewModel.dismissOverlays()
                }
                .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 14, verticalPadding: 7))

                if viewModel.cleanupResult == nil {
                    Button {
                        Task { await viewModel.applyActiveCleanup() }
                    } label: {
                        HStack(spacing: 6) {
                            if viewModel.isApplyingCleanup {
                                ProgressView()
                                    .controlSize(.small)
                                    .tint(.white)
                            } else {
                                Image(systemName: "checkmark.shield")
                                    .font(.system(size: 12, weight: .semibold))
                            }
                            Text(viewModel.isApplyingCleanup ? viewModel.t(.actionApplyingCleanup) : viewModel.t(.cleanupApplyWithBackupBtn))
                                .lineLimit(1)
                        }
                    }
                    .buttonStyle(WarmCapsuleButtonStyle(horizontalPadding: 16, verticalPadding: 7.5))
                    .disabled(
                        viewModel.isPreviewingCleanup
                            || viewModel.isApplyingCleanup
                            || (viewModel.cleanupPlan?.items.isEmpty ?? true)
                    )
                }
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 14)
            .background(RCColor.toolbarSurface.opacity(0.65))
        }
        .frame(minWidth: 520, idealWidth: 660, maxWidth: 680, minHeight: 380, idealHeight: 500, maxHeight: 530)
        .background(RCColor.surfacePrimary)
    }

    @ViewBuilder
    private func planContent(_ plan: CleanupPlan) -> some View {
        if plan.items.isEmpty {
            EmptyStateView(
                icon: "checkmark.circle.fill",
                title: viewModel.t(.cleanupNoItemsTitle),
                subtitle: viewModel.t(.cleanupNoItemsSubtitle)
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    if !plan.notes.isEmpty {
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(Array(plan.notes.enumerated()), id: \.offset) { _, note in
                                HStack(alignment: .top, spacing: 6) {
                                    Image(systemName: "info.circle")
                                        .font(.system(size: 11.5, weight: .medium))
                                        .foregroundStyle(RCColor.infoText)
                                        .padding(.top, 1.5)
                                    Text(note)
                                        .font(RCTypography.caption)
                                        .foregroundStyle(RCColor.textSecondary)
                                }
                            }
                        }
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(RCColor.infoSurface.opacity(0.7)))
                    }

                    ForEach(plan.items) { item in
                        HStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 8) {
                                    Text(item.name)
                                        .font(.system(size: 13, weight: .semibold, design: .rounded))
                                        .foregroundStyle(RCColor.textPrimary)
                                        .lineLimit(1)

                                    SurgeBadge(
                                        text: L10n.cleanupOperation(item.operation, lang: lang),
                                        tint: RCColor.accent,
                                        surface: RCColor.accentSurface
                                    )
                                }

                                Text(item.path.isEmpty ? item.description : item.path)
                                    .font(RCTypography.monoSmall)
                                    .foregroundStyle(RCColor.textSecondary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                    .textSelection(.enabled)
                            }

                            Spacer(minLength: 8)

                            Text(
                                item.sizeBytes > 0
                                    ? ByteCountFormatter.string(fromByteCount: item.sizeBytes, countStyle: .file)
                                    : "—"
                            )
                            .font(RCTypography.monoSmall)
                            .foregroundStyle(RCColor.textSecondary)
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 11)
                        .background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(RCColor.canvasBackground.opacity(0.65)))
                        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.8))
                    }
                }
                .padding(.horizontal, 24)
                .padding(.vertical, 14)
            }
        }
    }

    private func resultContent(_ result: CleanupResult) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 10) {
                    Image(systemName: result.success ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(result.success ? RCColor.healthy : RCColor.criticalText)

                    Text(result.message.isEmpty ? viewModel.t(.cleanupCompletedToast) : result.message)
                        .font(.system(size: 13.5, weight: .semibold, design: .rounded))
                        .foregroundStyle(RCColor.textPrimary)

                    Spacer(minLength: 8)

                    Text(result.completedAt.formatted(date: .abbreviated, time: .standard))
                        .font(RCTypography.monoSmall)
                        .foregroundStyle(RCColor.textTertiary)
                }
                .padding(14)
                .background(
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .fill(result.success ? RCColor.healthySurface : RCColor.criticalSurface)
                )

                VStack(alignment: .leading, spacing: 0) {
                    SurgeKVRow(label: viewModel.t(.cleanupItemCountLabel), value: "\(result.cleanedCount)", monospaced: true)
                    hairline
                    SurgeKVRow(
                        label: viewModel.t(.cleanupReclaimableLabel),
                        value: ByteCountFormatter.string(fromByteCount: result.reclaimedBytes, countStyle: .file),
                        monospaced: true
                    )
                    if let backupId = result.backupId, !backupId.isEmpty {
                        hairline
                        SurgeKVRow(label: viewModel.t(.cleanupBackupIdLabel), value: backupId, monospaced: true)
                    }
                    if let backupPath = result.backupPath, !backupPath.isEmpty {
                        hairline
                        SurgeKVRow(label: viewModel.t(.colPath), value: backupPath, monospaced: true)
                    }
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 6)
                .background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(RCColor.canvasBackground.opacity(0.65)))
                .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.8))
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 14)
        }
    }

    private func reassuranceBanner(text: String) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "checkmark.shield")
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(RCColor.healthy)
            Text(text)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(RCColor.textSecondary)
                .lineLimit(2)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(RCColor.healthySurface.opacity(0.65)))
        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(RCColor.healthy.opacity(0.20), lineWidth: 0.75))
    }

    private var hairline: some View {
        Rectangle()
            .fill(RCColor.hairline)
            .frame(height: 0.75)
    }
}

// MARK: - Quarantine Vault Backups Overlay

struct QuarantineBackupsSheetView: View {
    @ObservedObject var viewModel: AppViewModel

    private var lang: AppLanguage { viewModel.appLanguage }

    var body: some View {
        VStack(spacing: 0) {
            // Header
            HStack(spacing: 12) {
                ZStack {
                    Circle()
                        .fill(RCColor.highSurface)
                        .frame(width: 34, height: 34)
                    Image(systemName: "archivebox")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(RCColor.highText)
                }

                Text(viewModel.t(.backupsSheetTitle))
                    .font(RCTypography.overlayTitle)
                    .foregroundStyle(RCColor.textPrimary)

                SurgeBadge(
                    text: "\(viewModel.backups.count)",
                    tint: RCColor.accent,
                    surface: RCColor.accentSurface
                )

                Spacer(minLength: 8)

                Button {
                    Task { await viewModel.refreshBackups() }
                } label: {
                    if viewModel.isLoadingBackups {
                        ProgressView().controlSize(.small)
                    } else {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 12, weight: .medium))
                    }
                }
                .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 10, verticalPadding: 6))
                .disabled(viewModel.isLoadingBackups)
                .help(viewModel.t(.actionRefresh))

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

            // Reassurance Banner
            HStack(spacing: 10) {
                Image(systemName: "checkmark.shield")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(RCColor.healthy)
                Text(viewModel.t(.backupsSheetSubtitle))
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(RCColor.textSecondary)
                    .lineLimit(2)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(RCColor.healthySurface.opacity(0.65)))
            .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(RCColor.healthy.opacity(0.20), lineWidth: 0.75))
            .padding(.horizontal, 24)
            .padding(.top, 14)

            // Backups List
            Group {
                if viewModel.isLoadingBackups && viewModel.backups.isEmpty {
                    VStack {
                        Spacer()
                        ProgressView()
                        Spacer()
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if viewModel.backups.isEmpty {
                    EmptyStateView(
                        icon: "archivebox",
                        title: viewModel.t(.backupsEmptyTitle),
                        subtitle: viewModel.t(.backupsEmptySubtitle)
                    )
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollView {
                        LazyVStack(spacing: 10) {
                            ForEach(viewModel.backups) { backup in
                                backupRow(backup)
                            }
                        }
                        .padding(.horizontal, 24)
                        .padding(.vertical, 14)
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            hairline

            // Footer
            HStack(spacing: 12) {
                Text(viewModel.t(.cleanupQuarantinedListTitle))
                    .font(RCTypography.caption)
                    .foregroundStyle(RCColor.textTertiary)

                Spacer(minLength: 8)

                Button(viewModel.t(.actionClose)) {
                    viewModel.dismissOverlays()
                }
                .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 14, verticalPadding: 7))
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 14)
            .background(RCColor.toolbarSurface.opacity(0.65))
        }
        .frame(minWidth: 520, idealWidth: 660, maxWidth: 680, minHeight: 380, idealHeight: 500, maxHeight: 530)
        .background(RCColor.surfacePrimary)
    }

    private func backupRow(_ backup: BackupMeta) -> some View {
        let sizePart = backup.sizeBytes > 0
            ? " · \(ByteCountFormatter.string(fromByteCount: backup.sizeBytes, countStyle: .file))"
            : ""
        let countText = String(format: viewModel.t(.backupItemCountFormat), backup.itemCount)
        let metaLine = "\(backup.id) · \(countText)\(sizePart) · \(Self.timestampFormatter.string(from: backup.createdAt))"

        return HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(backup.summary.isEmpty ? backup.id : backup.summary)
                        .font(.system(size: 13, weight: .semibold, design: .rounded))
                        .foregroundStyle(RCColor.textPrimary)
                        .lineLimit(1)

                    SurgeBadge(
                        text: L10n.cleanupAction(backup.action, lang: lang),
                        tint: RCColor.textSecondary,
                        surface: RCColor.surfaceSecondary
                    )
                }

                Text(metaLine)
                    .font(RCTypography.monoSmall)
                    .foregroundStyle(RCColor.textSecondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }

            Spacer(minLength: 8)

            if backup.restored {
                SurgeBadge(
                    text: viewModel.t(.backupRestoredBadge),
                    tint: RCColor.healthy,
                    surface: RCColor.healthySurface
                )
            } else {
                Button {
                    Task { await viewModel.restoreBackup(backup) }
                } label: {
                    HStack(spacing: 5) {
                        if viewModel.isRestoringBackupId == backup.id {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Image(systemName: "arrow.uturn.backward")
                                .font(.system(size: 11, weight: .semibold))
                        }
                        Text(viewModel.t(.cleanupRestoreOneClick))
                            .font(.system(size: 11.5, weight: .medium, design: .rounded))
                            .lineLimit(1)
                    }
                    .foregroundStyle(RCColor.accent)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(Capsule(style: .continuous).fill(RCColor.surfacePrimary))
                    .overlay(Capsule(style: .continuous).strokeBorder(RCColor.accent.opacity(0.32), lineWidth: 0.85))
                }
                .buttonStyle(.warmPlain)
                .disabled(viewModel.isRestoringBackupId != nil)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .background(RoundedRectangle(cornerRadius: 16, style: .continuous).fill(RCColor.canvasBackground.opacity(0.65)))
        .overlay(RoundedRectangle(cornerRadius: 16, style: .continuous).strokeBorder(RCColor.hairline, lineWidth: 0.8))
    }

    private var hairline: some View {
        Rectangle()
            .fill(RCColor.hairline)
            .frame(height: 0.75)
    }

    private static let timestampFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "MM-dd HH:mm:ss"
        return f
    }()
}
