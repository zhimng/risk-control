import AppKit
import SwiftUI

// MARK: - Anchor Geometry PreferenceKey for Flow Connectors

private struct FlowNodeAnchorPreferenceKey: PreferenceKey {
    static var defaultValue: [FlowNodeID: CGRect] = [:]

    static func reduce(value: inout [FlowNodeID: CGRect], nextValue: () -> [FlowNodeID: CGRect]) {
        value.merge(nextValue(), uniquingKeysWith: { _, new in new })
    }
}

private extension View {
    func trackFlowNode(_ id: FlowNodeID, in space: String = "flowCanvas") -> some View {
        background(
            GeometryReader { geo in
                Color.clear.preference(
                    key: FlowNodeAnchorPreferenceKey.self,
                    value: [id: geo.frame(in: .named(space))]
                )
            }
        )
    }
}

// MARK: - Stateless Batched Dot-Matrix Backdrop

private struct DotMatrixBackgroundView: View, Equatable {
    let colorScheme: ColorScheme

    static func == (lhs: DotMatrixBackgroundView, rhs: DotMatrixBackgroundView) -> Bool {
        lhs.colorScheme == rhs.colorScheme
    }

    var body: some View {
        ZStack {
            RCColor.canvasBackground

            Canvas(rendersAsynchronously: true) { context, size in
                let step: CGFloat = 22
                let dotRadius: CGFloat = 1.0
                var path = Path()

                var y: CGFloat = 11
                while y < size.height {
                    var x: CGFloat = 11
                    while x < size.width {
                        let rect = CGRect(
                            x: x - dotRadius,
                            y: y - dotRadius,
                            width: dotRadius * 2,
                            height: dotRadius * 2
                        )
                        path.addEllipse(in: rect)
                        x += step
                    }
                    y += step
                }
                context.fill(path, with: .color(RCColor.dotMatrixDot))
            }
        }
    }
}

// MARK: - Connector Snapshot & Canvas

private struct FlowConnectorSnapshot {
    let isCompact: Bool
    let nodeFrames: [FlowNodeID: CGRect]
    let hoveredNode: FlowNodeID?
    let shimActive: Bool
    let sentinelActive: Bool
    let hasBaselineSnapshot: Bool
    let isScanning: Bool
    let scanWaveStart: Date?
    let gatewayColor: Color
    let assetsColor: Color
    let vaultColor: Color
    let baselineColor: Color
    let sentinelColor: Color
    let isAnimationAllowed: Bool
    let shouldAnimate: Bool
}

private struct FlowConnectorsCanvasView: View {
    let snapshot: FlowConnectorSnapshot

    var body: some View {
        TimelineView(.animation(minimumInterval: 1.0 / 20.0, paused: !snapshot.shouldAnimate)) { timeline in
            Canvas { context, _ in
                let now = timeline.date.timeIntervalSinceReferenceDate
                let scanProgress = activeScanWaveProgress(at: timeline.date)

                if snapshot.isCompact {
                    let orderedPairs: [(FlowNodeID, FlowNodeID, Color, Bool, ClosedRange<Double>)] = [
                        (.entry, .gateway, snapshot.gatewayColor, snapshot.shimActive, 0.0...0.22),
                        (.gateway, .assets, snapshot.assetsColor, snapshot.shimActive, 0.20...0.44),
                        (.assets, .vault, snapshot.vaultColor, true, 0.42...0.66),
                        (.vault, .baseline, snapshot.baselineColor, snapshot.hasBaselineSnapshot, 0.64...0.82),
                        (.baseline, .sentinel, snapshot.sentinelColor, snapshot.sentinelActive, 0.80...1.0)
                    ]

                    for (fromID, toID, color, active, waveRange) in orderedPairs {
                        guard let fromRect = snapshot.nodeFrames[fromID], let toRect = snapshot.nodeFrames[toID] else { continue }
                        let start = CGPoint(x: fromRect.midX, y: fromRect.maxY)
                        let end = CGPoint(x: toRect.midX, y: toRect.minY)
                        let dy = max(16, (end.y - start.y) * 0.5)
                        let c1 = CGPoint(x: start.x, y: start.y + dy)
                        let c2 = CGPoint(x: end.x, y: end.y - dy)
                        let highlighted = snapshot.hoveredNode == fromID || snapshot.hoveredNode == toID
                        let localWave = localWaveValue(progress: scanProgress, range: waveRange)

                        drawConnector(
                            in: &context,
                            start: start,
                            c1: c1,
                            c2: c2,
                            end: end,
                            color: color,
                            active: active,
                            highlighted: highlighted,
                            time: now,
                            scanPulse: localWave
                        )
                    }
                } else {
                    if let r1 = snapshot.nodeFrames[.entry], let r2 = snapshot.nodeFrames[.gateway] {
                        let start = CGPoint(x: r1.maxX, y: r1.midY)
                        let end = CGPoint(x: r2.minX, y: r2.midY)
                        let dx = max(14, (end.x - start.x) * 0.5)
                        drawConnector(
                            in: &context,
                            start: start,
                            c1: CGPoint(x: start.x + dx, y: start.y),
                            c2: CGPoint(x: end.x - dx, y: end.y),
                            end: end,
                            color: snapshot.shimActive ? RCColor.flowParticle : RCColor.textTertiary,
                            active: snapshot.shimActive,
                            highlighted: snapshot.hoveredNode == .entry || snapshot.hoveredNode == .gateway,
                            time: now,
                            scanPulse: localWaveValue(progress: scanProgress, range: 0.05...0.35)
                        )
                    }

                    if let r2 = snapshot.nodeFrames[.gateway], let r3 = snapshot.nodeFrames[.assets] {
                        let start = CGPoint(x: r2.maxX, y: r2.midY)
                        let end = CGPoint(x: r3.minX, y: r3.midY)
                        let dx = max(14, (end.x - start.x) * 0.5)
                        drawConnector(
                            in: &context,
                            start: start,
                            c1: CGPoint(x: start.x + dx, y: start.y),
                            c2: CGPoint(x: end.x - dx, y: end.y),
                            end: end,
                            color: snapshot.shimActive ? RCColor.accent : RCColor.textTertiary,
                            active: snapshot.shimActive,
                            highlighted: snapshot.hoveredNode == .gateway || snapshot.hoveredNode == .assets,
                            time: now,
                            scanPulse: localWaveValue(progress: scanProgress, range: 0.30...0.65)
                        )
                    }

                    if let r3 = snapshot.nodeFrames[.assets], let r4 = snapshot.nodeFrames[.vault] {
                        let start = CGPoint(x: r3.maxX, y: r3.midY)
                        let end = CGPoint(x: r4.minX, y: r4.midY)
                        let dx = max(14, (end.x - start.x) * 0.5)
                        drawConnector(
                            in: &context,
                            start: start,
                            c1: CGPoint(x: start.x + dx, y: start.y),
                            c2: CGPoint(x: end.x - dx, y: end.y),
                            end: end,
                            color: snapshot.vaultColor,
                            active: true,
                            highlighted: snapshot.hoveredNode == .assets || snapshot.hoveredNode == .vault,
                            time: now,
                            scanPulse: localWaveValue(progress: scanProgress, range: 0.60...0.95)
                        )
                    }

                    if let rBase = snapshot.nodeFrames[.baseline], let r2 = snapshot.nodeFrames[.gateway] {
                        let start = CGPoint(x: rBase.midX + rBase.width * 0.14, y: rBase.minY)
                        let end = CGPoint(x: r2.midX, y: r2.maxY)
                        let midY = (start.y + end.y) * 0.5
                        drawConnector(
                            in: &context,
                            start: start,
                            c1: CGPoint(x: start.x, y: midY),
                            c2: CGPoint(x: end.x, y: midY),
                            end: end,
                            color: snapshot.hasBaselineSnapshot ? RCColor.flowParticle : RCColor.textTertiary,
                            active: snapshot.hasBaselineSnapshot,
                            highlighted: snapshot.hoveredNode == .baseline || snapshot.hoveredNode == .gateway,
                            time: now * 0.72,
                            scanPulse: localWaveValue(progress: scanProgress, range: 0.35...0.75)
                        )
                    }

                    if let rSent = snapshot.nodeFrames[.sentinel], let r3 = snapshot.nodeFrames[.assets] {
                        let start = CGPoint(x: rSent.midX - rSent.width * 0.14, y: rSent.minY)
                        let end = CGPoint(x: r3.midX, y: r3.maxY)
                        let midY = (start.y + end.y) * 0.5
                        drawConnector(
                            in: &context,
                            start: start,
                            c1: CGPoint(x: start.x, y: midY),
                            c2: CGPoint(x: end.x, y: midY),
                            end: end,
                            color: snapshot.sentinelColor,
                            active: snapshot.sentinelActive,
                            highlighted: snapshot.hoveredNode == .sentinel || snapshot.hoveredNode == .assets,
                            time: now * 0.78,
                            scanPulse: localWaveValue(progress: scanProgress, range: 0.50...0.90)
                        )
                    }
                }
            }
        }
    }

    private func activeScanWaveProgress(at date: Date) -> Double? {
        guard snapshot.isAnimationAllowed, let start = snapshot.scanWaveStart else { return nil }
        let elapsed = date.timeIntervalSince(start)
        let cycle = 1.65
        if snapshot.isScanning {
            return elapsed.truncatingRemainder(dividingBy: cycle) / cycle
        }
        if elapsed <= cycle {
            return elapsed / cycle
        }
        return nil
    }

    private func localWaveValue(progress: Double?, range: ClosedRange<Double>) -> Double? {
        guard let progress, range.contains(progress) else { return nil }
        return (progress - range.lowerBound) / max(0.001, range.upperBound - range.lowerBound)
    }

    private func drawConnector(
        in context: inout GraphicsContext,
        start: CGPoint,
        c1: CGPoint,
        c2: CGPoint,
        end: CGPoint,
        color: Color,
        active: Bool,
        highlighted: Bool,
        time: TimeInterval,
        scanPulse: Double?
    ) {
        var path = Path()
        path.move(to: start)
        path.addCurve(to: end, control1: c1, control2: c2)

        if active {
            let baseOpacity = highlighted ? 0.55 : 0.28
            let lineWidth: CGFloat = highlighted ? 2.2 : 1.5
            context.stroke(
                path,
                with: .color(color.opacity(baseOpacity)),
                style: StrokeStyle(lineWidth: lineWidth, lineCap: .round)
            )

            if snapshot.shouldAnimate {
                let particleCount = 2
                for i in 0..<particleCount {
                    let offset = Double(i) / Double(particleCount)
                    let t = (time * 0.42 + offset).truncatingRemainder(dividingBy: 1.0)
                    let pt = cubicBezierPoint(t: t, p0: start, p1: c1, p2: c2, p3: end)

                    let glowRect = CGRect(x: pt.x - 5.5, y: pt.y - 5.5, width: 11, height: 11)
                    context.fill(Path(ellipseIn: glowRect), with: .color(color.opacity(highlighted ? 0.34 : 0.22)))

                    let coreRect = CGRect(x: pt.x - 2.3, y: pt.y - 2.3, width: 4.6, height: 4.6)
                    context.fill(Path(ellipseIn: coreRect), with: .color(color))
                }
            } else {
                let midpoint = cubicBezierPoint(t: 0.5, p0: start, p1: c1, p2: c2, p3: end)
                let restRect = CGRect(x: midpoint.x - 2.4, y: midpoint.y - 2.4, width: 4.8, height: 4.8)
                context.fill(Path(ellipseIn: restRect), with: .color(color.opacity(0.65)))
            }
        } else {
            context.stroke(
                path,
                with: .color(RCColor.textTertiary.opacity(highlighted ? 0.55 : 0.35)),
                style: StrokeStyle(lineWidth: 1.4, lineCap: .round, dash: [4, 6])
            )
        }

        if let scanPulse {
            let pt = cubicBezierPoint(t: scanPulse, p0: start, p1: c1, p2: c2, p3: end)
            let waveColor = RCColor.flowParticle
            let outerRect = CGRect(x: pt.x - 10, y: pt.y - 10, width: 20, height: 20)
            context.fill(Path(ellipseIn: outerRect), with: .color(waveColor.opacity(0.30)))
            let innerRect = CGRect(x: pt.x - 4, y: pt.y - 4, width: 8, height: 8)
            context.fill(Path(ellipseIn: innerRect), with: .color(waveColor))
        }

        let anchorColor = active ? color : RCColor.textTertiary.opacity(0.6)
        let r: CGFloat = highlighted ? 3.5 : 2.8
        context.fill(
            Path(ellipseIn: CGRect(x: start.x - r, y: start.y - r, width: r * 2, height: r * 2)),
            with: .color(anchorColor)
        )
        context.fill(
            Path(ellipseIn: CGRect(x: end.x - r, y: end.y - r, width: r * 2, height: r * 2)),
            with: .color(anchorColor)
        )
    }

    private func cubicBezierPoint(t: Double, p0: CGPoint, p1: CGPoint, p2: CGPoint, p3: CGPoint) -> CGPoint {
        let u = 1.0 - t
        let tt = t * t
        let uu = u * u
        let uuu = uu * u
        let ttt = tt * t

        let x = uuu * p0.x + 3 * uu * t * p1.x + 3 * u * tt * p2.x + ttt * p3.x
        let y = uuu * p0.y + 3 * uu * t * p1.y + 3 * u * tt * p2.y + ttt * p3.y
        return CGPoint(x: x, y: y)
    }
}

// MARK: - Spatial Flow Canvas View

struct SpatialFlowCanvasView: View {
    @ObservedObject var viewModel: AppViewModel
    var isAnimationAllowed: Bool = true

    @Environment(\.colorScheme) private var colorScheme
    @State private var nodeFrames: [FlowNodeID: CGRect] = [:]
    @State private var hoveredNode: FlowNodeID? = nil
    @State private var scanWaveStart: Date? = nil

    private let spaceName = "flowCanvas"

    private static func framesApproximatelyEqual(
        _ a: [FlowNodeID: CGRect],
        _ b: [FlowNodeID: CGRect],
        epsilon: CGFloat = 0.5
    ) -> Bool {
        guard a.count == b.count else { return false }
        for (key, rectA) in a {
            guard let rectB = b[key] else { return false }
            if abs(rectA.origin.x - rectB.origin.x) > epsilon
                || abs(rectA.origin.y - rectB.origin.y) > epsilon
                || abs(rectA.size.width - rectB.size.width) > epsilon
                || abs(rectA.size.height - rectB.size.height) > epsilon {
                return false
            }
        }
        return true
    }

    var body: some View {
        ZStack {
            DotMatrixBackgroundView(colorScheme: colorScheme)
                .equatable()
                .ignoresSafeArea()

            GeometryReader { geo in
                let isCompact = geo.size.width < 980
                let isWide = geo.size.width >= 1320

                if isCompact {
                    ScrollView(.vertical, showsIndicators: false) {
                        ZStack(alignment: .topLeading) {
                            connectorOverlay(isCompact: true)

                            verticalWaterfallLayout(width: geo.size.width)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.top, 92)
                        .padding(.bottom, 108)
                        .coordinateSpace(name: spaceName)
                        .onPreferenceChange(FlowNodeAnchorPreferenceKey.self) { frames in
                            if !Self.framesApproximatelyEqual(nodeFrames, frames) {
                                nodeFrames = frames
                            }
                        }
                    }
                } else {
                    ZStack {
                        connectorOverlay(isCompact: false)

                        horizontalFlowLayout(size: geo.size, isWide: isWide)
                    }
                    .frame(width: geo.size.width, height: geo.size.height)
                    .coordinateSpace(name: spaceName)
                    .onPreferenceChange(FlowNodeAnchorPreferenceKey.self) { frames in
                        if !Self.framesApproximatelyEqual(nodeFrames, frames) {
                            nodeFrames = frames
                        }
                    }
                }
            }
        }
        .onChange(of: viewModel.scanWaveCount) { _, _ in
            scanWaveStart = Date()
        }
        .onChange(of: viewModel.isScanning) { _, scanning in
            if scanning {
                scanWaveStart = Date()
            }
        }
    }

    private func connectorOverlay(isCompact: Bool) -> some View {
        let health = viewModel.nodeHealthColors
        let shimActive = viewModel.shimIsEnabled
        let sentinelActive = viewModel.sentinelIsEnabled
        let hasBaseline = viewModel.hasBaselineSnapshot
        let scanning = viewModel.isScanning
        let reduceMotion = NSWorkspace.shared.accessibilityDisplayShouldReduceMotion
        let shouldAnimate = isAnimationAllowed
            && !reduceMotion
            && (shimActive || sentinelActive || hasBaseline || scanning)

        let snapshot = FlowConnectorSnapshot(
            isCompact: isCompact,
            nodeFrames: nodeFrames,
            hoveredNode: hoveredNode,
            shimActive: shimActive,
            sentinelActive: sentinelActive,
            hasBaselineSnapshot: hasBaseline,
            isScanning: scanning,
            scanWaveStart: scanWaveStart,
            gatewayColor: health.gateway,
            assetsColor: health.assets,
            vaultColor: health.vault,
            baselineColor: health.baseline,
            sentinelColor: health.sentinel,
            isAnimationAllowed: isAnimationAllowed,
            shouldAnimate: shouldAnimate
        )

        return FlowConnectorsCanvasView(snapshot: snapshot)
            .allowsHitTesting(false)
    }

    // MARK: - Wide & Standard Horizontal Layouts

    @ViewBuilder
    private func horizontalFlowLayout(size: CGSize, isWide: Bool) -> some View {
        let sidePadding: CGFloat = isWide ? 64 : 32
        let maxContentWidth: CGFloat = isWide ? 1200 : max(880, size.width - sidePadding * 2)
        let availableWidth = min(maxContentWidth, size.width - sidePadding * 2)
        let mainGap: CGFloat = isWide ? 36 : 20
        let cardWidth = floor((availableWidth - mainGap * 3) / 4)
        let cardHeight: CGFloat = isWide ? 196 : 186

        let bypassMaxWidth = min(isWide ? 840 : 760, availableWidth * 0.80)
        let bypassGap: CGFloat = isWide ? 48 : 30
        let bypassWidth = floor((bypassMaxWidth - bypassGap) / 2)
        let bypassHeight: CGFloat = isWide ? 156 : 150
        let verticalGap: CGFloat = size.height < 700 ? 34 : (isWide ? 56 : 44)

        VStack(spacing: verticalGap) {
            HStack(alignment: .center, spacing: mainGap) {
                entryNodeCard
                    .frame(width: cardWidth, height: cardHeight)
                    .trackFlowNode(.entry, in: spaceName)

                gatewayNodeCard
                    .frame(width: cardWidth, height: cardHeight)
                    .trackFlowNode(.gateway, in: spaceName)

                assetsNodeCard
                    .frame(width: cardWidth, height: cardHeight)
                    .trackFlowNode(.assets, in: spaceName)

                vaultNodeCard
                    .frame(width: cardWidth, height: cardHeight)
                    .trackFlowNode(.vault, in: spaceName)
            }

            HStack(alignment: .center, spacing: bypassGap) {
                baselineNodeCard
                    .frame(width: bypassWidth, height: bypassHeight)
                    .trackFlowNode(.baseline, in: spaceName)

                sentinelNodeCard
                    .frame(width: bypassWidth, height: bypassHeight)
                    .trackFlowNode(.sentinel, in: spaceName)
            }
        }
        .padding(.top, 36)
        .padding(.bottom, 42)
    }

    // MARK: - Compact Vertical Waterfall Layout (< 980pt)

    @ViewBuilder
    private func verticalWaterfallLayout(width: CGFloat) -> some View {
        let cardWidth = min(560, max(320, width - 64))

        VStack(spacing: 28) {
            entryNodeCard
                .frame(width: cardWidth)
                .trackFlowNode(.entry, in: spaceName)

            gatewayNodeCard
                .frame(width: cardWidth)
                .trackFlowNode(.gateway, in: spaceName)

            assetsNodeCard
                .frame(width: cardWidth)
                .trackFlowNode(.assets, in: spaceName)

            vaultNodeCard
                .frame(width: cardWidth)
                .trackFlowNode(.vault, in: spaceName)

            baselineNodeCard
                .frame(width: cardWidth)
                .trackFlowNode(.baseline, in: spaceName)

            sentinelNodeCard
                .frame(width: cardWidth)
                .trackFlowNode(.sentinel, in: spaceName)
        }
        .padding(.horizontal, 24)
    }

    // MARK: - Node 01: AI & Terminal Entry

    private func cardShell<Content: View>(
        nodeID: FlowNodeID,
        borderTint: Color,
        borderWidth: CGFloat = 1.0,
        hasAlertRipple: Bool = false,
        @ViewBuilder content: @escaping () -> Content
    ) -> some View {
        FlowNodeCardShell(
            isHovered: hoveredNode == nodeID,
            isScanning: viewModel.isScanning,
            isAnimationAllowed: isAnimationAllowed,
            borderTint: borderTint,
            borderWidth: borderWidth,
            hasAlertRipple: hasAlertRipple,
            onHoverChange: { hovering in
                if hovering {
                    if hoveredNode != nodeID { hoveredNode = nodeID }
                } else if hoveredNode == nodeID {
                    hoveredNode = nil
                }
            },
            onTap: {
                viewModel.openFlowNode(nodeID)
            },
            content: content
        )
    }

    private var entryNodeCard: some View {
        cardShell(
            nodeID: .entry,
            borderTint: RCColor.hairline,
            hasAlertRipple: false
        ) {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 6) {
                    BreathingStatusDot(color: viewModel.nodeHealthColors.entry, size: 7, isBreathing: true)
                    Text(viewModel.t(.flowNode01Tag))
                        .font(RCTypography.caption)
                        .foregroundStyle(RCColor.textTertiary)
                    Spacer()
                    Image(systemName: "terminal")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(RCColor.textTertiary)
                }

                Text(viewModel.t(.flowNode01Title))
                    .font(RCTypography.nodeTitle)
                    .foregroundStyle(RCColor.textPrimary)
                    .lineLimit(1)
                    .padding(.top, 10)

                HStack(spacing: 6) {
                    ForEach(viewModel.detectedAIClientChips, id: \.self) { chip in
                        Text(chip)
                            .font(.system(size: 11, weight: .medium, design: .rounded))
                            .foregroundStyle(RCColor.textSecondary)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3.5)
                            .background(
                                RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous)
                                    .fill(RCColor.surfaceSecondary)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous)
                                    .strokeBorder(RCColor.hairline, lineWidth: 0.6)
                            )
                    }
                }
                .padding(.top, 10)

                Spacer(minLength: 10)

                Rectangle()
                    .fill(RCColor.hairline)
                    .frame(height: 0.75)

                HStack(spacing: 6) {
                    Text(viewModel.t(.flowNode01MetricLabel))
                        .font(RCTypography.caption)
                        .foregroundStyle(RCColor.textSecondary)
                    Spacer()
                    Text(String(format: viewModel.t(.flowNode01CountFormat), viewModel.dailyCommandStreamCount))
                        .font(RCTypography.monoFont(12, weight: .semibold))
                        .foregroundStyle(RCColor.textPrimary)
                }
                .padding(.top, 10)
            }
        }
    }

    // MARK: - Node 02: AI Install Gateway

    private var gatewayNodeCard: some View {
        let shimOn = viewModel.shimIsEnabled
        let blocked = viewModel.blockedHighRiskCount
        let borderColor = shimOn ? RCColor.accent.opacity(0.42) : RCColor.hairline

        return cardShell(
            nodeID: .gateway,
            borderTint: borderColor,
            borderWidth: shimOn ? 1.4 : 1.0,
            hasAlertRipple: blocked > 0
        ) {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 6) {
                    BreathingStatusDot(
                        color: shimOn ? RCColor.accent : RCColor.textTertiary,
                        size: 7,
                        isBreathing: shimOn
                    )
                    Text(viewModel.t(.flowNode02Tag))
                        .font(RCTypography.caption)
                        .foregroundStyle(shimOn ? RCColor.accent : RCColor.textTertiary)

                    Spacer(minLength: 4)

                    // Inline Pill Switch
                    Button {
                        Task { await viewModel.toggleShim() }
                    } label: {
                        HStack(spacing: 5) {
                            Circle()
                                .fill(shimOn ? Color.white : RCColor.textTertiary)
                                .frame(width: 5.5, height: 5.5)
                            Text(
                                shimOn
                                    ? (viewModel.shimModeDisplay == "B" ? viewModel.t(.flowNode02OnModeB) : viewModel.t(.flowNode02OnModeA))
                                    : viewModel.t(.flowNode02Paused)
                            )
                            .font(.system(size: 10.5, weight: .semibold, design: .rounded))
                        }
                        .foregroundStyle(shimOn ? Color.white : RCColor.textSecondary)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                        .background(
                            Capsule(style: .continuous)
                                .fill(shimOn ? RCColor.accent : RCColor.surfaceSecondary)
                        )
                        .overlay(
                            Capsule(style: .continuous)
                                .strokeBorder(shimOn ? Color.clear : RCColor.hairline, lineWidth: 0.75)
                        )
                    }
                    .buttonStyle(.warmPlain)
                    .disabled(viewModel.isTogglingShim)
                }

                Text(viewModel.t(.flowNode02Title))
                    .font(RCTypography.nodeTitle)
                    .foregroundStyle(RCColor.textPrimary)
                    .lineLimit(1)
                    .padding(.top, 10)

                Text(viewModel.t(.flowNode02Subtitle))
                    .font(RCTypography.caption)
                    .foregroundStyle(RCColor.textSecondary)
                    .lineSpacing(2)
                    .lineLimit(2)
                    .padding(.top, 5)

                Spacer(minLength: 10)

                Rectangle()
                    .fill(shimOn ? RCColor.accent.opacity(0.18) : RCColor.hairline)
                    .frame(height: 0.75)

                HStack(spacing: 6) {
                    Text(String(format: viewModel.t(.flowNode02RecordedFormat), viewModel.totalLedgerCount))
                        .font(RCTypography.caption)
                        .foregroundStyle(RCColor.textSecondary)
                        .lineLimit(1)

                    Spacer(minLength: 4)

                    if blocked > 0 {
                        FlowStatusPill(
                            text: String(format: viewModel.t(.flowNode02BlockedFormat), blocked),
                            tint: RCColor.criticalText,
                            surface: RCColor.criticalSurface,
                            isCapsule: false
                        )
                    } else {
                        FlowStatusPill(
                            text: viewModel.t(.flowNode02ClearPill),
                            tint: RCColor.healthy,
                            surface: RCColor.healthySurface,
                            isCapsule: false
                        )
                    }
                }
                .padding(.top, 10)
            }
        }
    }

    // MARK: - Node 03: System & AI Assets · Sandbox

    private var assetsNodeCard: some View {
        let pending = viewModel.pendingCleanupCount
        let unwrapped = viewModel.eligibleUnwrappedMCPCount

        return cardShell(
            nodeID: .assets,
            borderTint: RCColor.hairline,
            hasAlertRipple: false
        ) {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 6) {
                    BreathingStatusDot(color: viewModel.nodeHealthColors.assets, size: 7, isBreathing: false)
                    Text(viewModel.t(.flowNode03Tag))
                        .font(RCTypography.caption)
                        .foregroundStyle(RCColor.textTertiary)

                    Spacer(minLength: 4)

                    if pending > 0 {
                        FlowStatusPill(
                            text: String(format: viewModel.t(.flowNode03PendingCleanupFormat), pending),
                            dotColor: RCColor.highText,
                            tint: RCColor.highText,
                            surface: RCColor.highSurface
                        )
                    } else {
                        FlowStatusPill(
                            text: viewModel.t(.flowNode03HealthyPill),
                            dotColor: RCColor.healthy,
                            tint: RCColor.healthy,
                            surface: RCColor.healthySurface
                        )
                    }
                }

                Text(viewModel.t(.flowNode03Title))
                    .font(RCTypography.nodeTitle)
                    .foregroundStyle(RCColor.textPrimary)
                    .lineLimit(1)
                    .padding(.top, 10)

                Text(viewModel.t(.flowNode03Subtitle))
                    .font(RCTypography.caption)
                    .foregroundStyle(RCColor.textSecondary)
                    .lineSpacing(2)
                    .lineLimit(2)
                    .padding(.top, 5)

                Spacer(minLength: 10)

                Rectangle()
                    .fill(RCColor.hairline)
                    .frame(height: 0.75)

                HStack {
                    if unwrapped > 0 {
                        FlowStatusPill(
                            text: String(format: viewModel.t(.flowNode03SandboxUnwrappedFormat), unwrapped),
                            icon: "checkmark.shield",
                            tint: RCColor.highText,
                            surface: RCColor.highSurface,
                            isCapsule: false
                        )
                    } else {
                        FlowStatusPill(
                            text: viewModel.t(.flowNode03SandboxProtected),
                            icon: "checkmark.shield",
                            tint: RCColor.healthy,
                            surface: RCColor.healthySurface,
                            isCapsule: false
                        )
                    }
                    Spacer()
                }
                .padding(.top, 10)
            }
        }
    }

    // MARK: - Node 04: 1Password & Core Vault

    private var vaultNodeCard: some View {
        let healthy = viewModel.vaultIsHealthy
        let issueCount = viewModel.credentialIssueCount
        let accent = healthy ? RCColor.healthy : RCColor.criticalText

        return cardShell(
            nodeID: .vault,
            borderTint: accent.opacity(0.32),
            hasAlertRipple: !healthy
        ) {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 6) {
                    BreathingStatusDot(color: accent, size: 7, isBreathing: !healthy)
                    Text(viewModel.t(.flowNode04Tag))
                        .font(RCTypography.caption)
                        .foregroundStyle(accent)
                        .lineLimit(1)
                    Spacer()
                    Image(systemName: "lock.shield")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(accent)
                }

                Text(viewModel.t(.flowNode04Title))
                    .font(RCTypography.nodeTitle)
                    .foregroundStyle(RCColor.textPrimary)
                    .lineLimit(1)
                    .padding(.top, 10)

                Text(viewModel.t(.flowNode04Subtitle))
                    .font(RCTypography.caption)
                    .foregroundStyle(RCColor.textSecondary)
                    .lineSpacing(2)
                    .lineLimit(2)
                    .padding(.top, 5)

                Spacer(minLength: 10)

                Rectangle()
                    .fill(accent.opacity(0.18))
                    .frame(height: 0.75)

                HStack(spacing: 6) {
                    Circle()
                        .fill(accent)
                        .frame(width: 6, height: 6)
                    Text(
                        healthy
                            ? viewModel.t(.flowNode04IsolatedFooter)
                            : String(format: viewModel.t(.flowNode04AlertFooterFormat), issueCount)
                    )
                    .font(.system(size: 11.5, weight: .medium, design: .rounded))
                    .foregroundStyle(accent)
                    .lineLimit(1)
                    Spacer()
                }
                .padding(.top, 10)
            }
        }
    }

    // MARK: - Bypass Left: Security Baseline Snapshot

    private var baselineNodeCard: some View {
        let stampText = viewModel.hasBaselineSnapshot
            ? String(format: viewModel.t(.flowBypassBaselineStampFormat), viewModel.latestBaselineTimestampText)
            : viewModel.t(.flowBypassBaselineNoSnapshot)

        return cardShell(
            nodeID: .baseline,
            borderTint: RCColor.hairline,
            hasAlertRipple: false
        ) {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 7) {
                    Image(systemName: "camera.viewfinder")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(RCColor.flowParticle)
                    Text(viewModel.t(.flowBypassBaselineTitle))
                        .font(RCTypography.display(14.5, weight: .semibold))
                        .foregroundStyle(RCColor.textPrimary)
                        .lineLimit(1)
                    Spacer(minLength: 6)
                    Text(stampText)
                        .font(RCTypography.monoSmall)
                        .foregroundStyle(RCColor.textTertiary)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                }

                Text(viewModel.t(.flowBypassBaselineExplain))
                    .font(RCTypography.caption)
                    .foregroundStyle(RCColor.textSecondary)
                    .lineLimit(2)
                    .padding(.top, 6)

                Spacer(minLength: 8)

                HStack(spacing: 6) {
                    Text(viewModel.t(.flowBypassBaselineCompareLabel))
                        .font(RCTypography.caption)
                        .foregroundStyle(RCColor.textSecondary)
                    Spacer()
                    Text(String(format: viewModel.t(.flowBypassBaselineAddedFormat), viewModel.baselineAddedCount))
                        .font(RCTypography.monoFont(11.5, weight: .semibold))
                        .foregroundStyle(RCColor.textPrimary)
                    Text("·")
                        .foregroundStyle(RCColor.textTertiary)
                    Text(String(format: viewModel.t(.flowBypassBaselineModifiedFormat), viewModel.baselineModifiedCount))
                        .font(RCTypography.monoFont(11.5, weight: .semibold))
                        .foregroundStyle(viewModel.baselineModifiedCount > 0 ? RCColor.highText : RCColor.healthy)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(
                    RoundedRectangle(cornerRadius: RCRadius.md, style: .continuous)
                        .fill(RCColor.canvasBackground)
                )
            }
        }
    }

    // MARK: - Bypass Right: Background Sentinel & Canary

    private var sentinelNodeCard: some View {
        let sentinelOn = viewModel.sentinelIsEnabled
        let alerts = viewModel.sentinelAlertCount
        let canary = viewModel.canaryState
        let hasAlert = alerts > 0 || canary == .triggered

        return cardShell(
            nodeID: .sentinel,
            borderTint: hasAlert ? RCColor.criticalText.opacity(0.45) : RCColor.hairline,
            hasAlertRipple: hasAlert
        ) {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 7) {
                    Image(systemName: "dot.radiowaves.left.and.right")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(hasAlert ? RCColor.criticalText : (sentinelOn ? RCColor.healthy : RCColor.textTertiary))
                    Text(viewModel.t(.flowBypassSentinelTitle))
                        .font(RCTypography.display(14.5, weight: .semibold))
                        .foregroundStyle(RCColor.textPrimary)
                        .lineLimit(1)

                    Spacer(minLength: 4)

                    // Inline mini toggle pill
                    Button {
                        Task { await viewModel.toggleSentinel() }
                    } label: {
                        FlowStatusPill(
                            text: hasAlert
                                ? String(format: viewModel.t(.flowBypassSentinelAlertPillFormat), alerts)
                                : (sentinelOn ? viewModel.t(.flowBypassSentinelGuarding) : viewModel.t(.flowBypassSentinelSilenced)),
                            dotColor: hasAlert ? RCColor.criticalText : (sentinelOn ? RCColor.healthy : RCColor.textTertiary),
                            breathingDot: sentinelOn || hasAlert,
                            tint: hasAlert ? RCColor.criticalText : (sentinelOn ? RCColor.healthy : RCColor.textSecondary),
                            surface: hasAlert ? RCColor.criticalSurface : (sentinelOn ? RCColor.healthySurface : RCColor.surfaceSecondary)
                        )
                    }
                    .buttonStyle(.warmPlain)
                    .disabled(viewModel.isTogglingSentinel)
                }

                Text(viewModel.t(.flowBypassSentinelSubtitle))
                    .font(RCTypography.caption)
                    .foregroundStyle(RCColor.textSecondary)
                    .lineLimit(2)
                    .padding(.top, 6)

                Spacer(minLength: 8)

                HStack(spacing: 6) {
                    Text(viewModel.t(.flowBypassSentinelCanaryLabel))
                        .font(RCTypography.caption)
                        .foregroundStyle(RCColor.textSecondary)
                    Spacer()
                    Text(canaryLabel(canary))
                        .font(.system(size: 11.5, weight: .medium, design: .rounded))
                        .foregroundStyle(canaryColor(canary))
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(
                    RoundedRectangle(cornerRadius: RCRadius.md, style: .continuous)
                        .fill(RCColor.canvasBackground)
                )
            }
        }
    }

    private func canaryLabel(_ state: CanaryState) -> String {
        switch state {
        case .intact: return viewModel.t(.flowBypassSentinelCanaryIntact)
        case .triggered: return viewModel.t(.flowBypassSentinelCanaryTriggered)
        case .disabled: return viewModel.t(.flowBypassSentinelCanaryOff)
        }
    }

    private func canaryColor(_ state: CanaryState) -> Color {
        switch state {
        case .intact: return RCColor.healthy
        case .triggered: return RCColor.criticalText
        case .disabled: return RCColor.textTertiary
        }
    }
}

// MARK: - Interactive Flow Node Card Shell (Hover Lift, Scan Wave, Alert Ripple)

private struct FlowNodeCardShell<Content: View>: View {
    let isHovered: Bool
    let isScanning: Bool
    let isAnimationAllowed: Bool
    let borderTint: Color
    var borderWidth: CGFloat = 1.0
    var hasAlertRipple: Bool = false
    let onHoverChange: (Bool) -> Void
    let onTap: () -> Void
    @ViewBuilder let content: () -> Content

    @State private var ripplePhase: Bool = false

    private var shouldRipple: Bool {
        hasAlertRipple && isAnimationAllowed && !NSWorkspace.shared.accessibilityDisplayShouldReduceMotion
    }

    var body: some View {
        ZStack {
            if shouldRipple {
                RoundedRectangle(cornerRadius: RCRadius.node + 6, style: .continuous)
                    .strokeBorder(RCColor.criticalText.opacity(ripplePhase ? 0.0 : 0.42), lineWidth: 1.5)
                    .scaleEffect(ripplePhase ? 1.045 : 0.995)
                    .allowsHitTesting(false)
            }

            content()
                .padding(18)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                .warmCardSurface(
                    cornerRadius: RCRadius.node,
                    borderColor: isHovered ? RCColor.accent.opacity(0.65) : borderTint,
                    borderWidth: isHovered ? 1.5 : borderWidth,
                    elevated: isHovered
                )
                .offset(y: isHovered ? -2 : 0)
                .scaleEffect(isScanning ? 1.01 : 1.0)
                .animation(.spring(response: 0.28, dampingFraction: 0.8), value: isHovered)
                .animation(.easeInOut(duration: 0.45), value: isScanning)
        }
        .contentShape(RoundedRectangle(cornerRadius: RCRadius.node, style: .continuous))
        .pointerOnHover()
        .onHover { hovering in
            onHoverChange(hovering)
        }
        .onTapGesture {
            onTap()
        }
        .onAppear {
            syncRippleAnimation()
        }
        .onDisappear {
            var tx = Transaction()
            tx.disablesAnimations = true
            withTransaction(tx) {
                ripplePhase = false
            }
        }
        .onChange(of: shouldRipple) { _, _ in
            syncRippleAnimation()
        }
    }

    private func syncRippleAnimation() {
        if shouldRipple {
            guard !ripplePhase else { return }
            withAnimation(.easeOut(duration: 2.2).repeatForever(autoreverses: false)) {
                ripplePhase = true
            }
        } else {
            var tx = Transaction()
            tx.disablesAnimations = true
            withTransaction(tx) {
                ripplePhase = false
            }
        }
    }
}
