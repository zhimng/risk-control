import AppKit
import SwiftUI

// MARK: - Adaptive Warm Terracotta Color Tokens (Day & Night, WCAG AA)

enum RCColor {
    private static func adaptive(light: NSColor, dark: NSColor) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let match = appearance.bestMatch(from: [.darkAqua, .aqua])
            return match == .darkAqua ? dark : light
        })
    }

    private static func rgb(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1.0) -> NSColor {
        NSColor(srgbRed: r / 255.0, green: g / 255.0, blue: b / 255.0, alpha: a)
    }

    // MARK: Canvas & Surfaces
    static let canvasBackground = adaptive(
        light: rgb(250, 247, 242),        // #FAF7F2 Warm Oat Paper
        dark: rgb(23, 20, 18)             // #171412 Deep Roasted Charcoal
    )
    static let windowBackground = canvasBackground

    static let surfacePrimary = adaptive(
        light: rgb(255, 253, 249),        // #FFFDF9 Warm Ivory
        dark: rgb(33, 29, 26)             // #211D1A Deep Walnut
    )
    static let surfaceSecondary = adaptive(
        light: rgb(244, 239, 231),        // #F4EFE7 Elevated Warm Pill
        dark: rgb(43, 37, 33)             // #2B2521 Elevated Charcoal Pill
    )
    static let surfaceElevated = adaptive(
        light: rgb(255, 253, 249),
        dark: rgb(43, 37, 33)
    )
    static let floatingGlass = adaptive(
        light: rgb(255, 252, 246, 0.94),
        dark: rgb(33, 29, 26, 0.94)
    )
    static let overlayBackdrop = adaptive(
        light: rgb(43, 33, 26, 0.22),
        dark: rgb(18, 15, 13, 0.56)
    )

    // Table & Overlay Inset Surfaces
    static let toolbarSurface = adaptive(
        light: rgb(250, 246, 239),
        dark: rgb(37, 32, 29)
    )
    static let tableHeaderSurface = adaptive(
        light: rgb(244, 239, 231),
        dark: rgb(40, 35, 31)
    )
    static let rowAlternate = adaptive(
        light: rgb(250, 246, 240, 0.65),
        dark: rgb(244, 236, 226, 0.025)
    )
    static let rowSelected = adaptive(
        light: rgb(200, 90, 50, 0.10),
        dark: rgb(232, 122, 72, 0.16)
    )

    // MARK: Hairlines, Texture & Shadows
    static let hairline = adaptive(
        light: rgb(130, 100, 70, 0.14),
        dark: rgb(244, 236, 226, 0.10)
    )
    static let separator = hairline
    static let borderSubtle = hairline
    static let borderStrong = adaptive(
        light: rgb(130, 100, 70, 0.28),
        dark: rgb(244, 236, 226, 0.20)
    )
    static let dotMatrixDot = adaptive(
        light: rgb(130, 100, 70, 0.12),
        dark: rgb(244, 236, 226, 0.08)
    )
    static let warmShadow = adaptive(
        light: rgb(95, 65, 35, 0.09),
        dark: rgb(18, 14, 12, 0.45)
    )
    static let warmElevatedShadow = adaptive(
        light: rgb(95, 65, 35, 0.14),
        dark: rgb(18, 14, 12, 0.58)
    )

    // MARK: Typography Colors
    static let textPrimary = adaptive(
        light: rgb(43, 33, 26),           // #2B211A Deep Espresso
        dark: rgb(244, 236, 226)          // #F4ECE2 Warm Parchment
    )
    static let textSecondary = adaptive(
        light: rgb(110, 90, 75),          // #6E5A4B Warm Walnut
        dark: rgb(184, 165, 149)          // #B8A595 Warm Gravel
    )
    static let textTertiary = adaptive(
        light: rgb(160, 141, 126),        // #A08D7E Light Cinnamon
        dark: rgb(133, 115, 101)          // #857365 Muted Ash
    )

    // MARK: Primary & Flow Accents
    static let accent = adaptive(
        light: rgb(200, 90, 50),          // #C85A32 Terracotta Amber
        dark: rgb(232, 122, 72)           // #E87A48 Ember Orange
    )
    static let accentHover = adaptive(
        light: rgb(173, 71, 34),          // #AD4722 Deep Terracotta
        dark: rgb(243, 146, 101)          // #F39265 Bright Ember
    )
    static let accentSurface = adaptive(
        light: rgb(200, 90, 50, 0.10),
        dark: rgb(232, 122, 72, 0.16)
    )
    static let flowParticle = adaptive(
        light: rgb(217, 138, 43),         // #D98A2B Caramel Gold
        dark: rgb(229, 169, 82)           // #E5A952 Amber Shimmer
    )

    // MARK: Semantic Health & Severities
    static let healthy = adaptive(
        light: rgb(47, 125, 87),          // #2F7D57 Sage
        dark: rgb(82, 183, 136)           // #52B788 Mint
    )
    static let healthySurface = adaptive(
        light: rgb(236, 247, 240),        // #ECF7F0
        dark: rgb(82, 183, 136, 0.16)
    )

    static let criticalText = adaptive(
        light: rgb(197, 48, 48),          // #C53030 Cinnabar
        dark: rgb(240, 106, 106)          // #F06A6A Coral
    )
    static let criticalSurface = adaptive(
        light: rgb(253, 240, 238),        // #FDF0EE
        dark: rgb(240, 106, 106, 0.16)
    )

    static let highText = adaptive(
        light: rgb(217, 107, 39),         // #D96B27 Amber
        dark: rgb(242, 153, 74)           // #F2994A Tangerine
    )
    static let highSurface = adaptive(
        light: rgb(255, 243, 232),        // #FFF3E8
        dark: rgb(242, 153, 74, 0.16)
    )

    static let mediumText = adaptive(
        light: rgb(183, 121, 31),         // #B7791F Ginger
        dark: rgb(229, 184, 82)           // #E5B852 Wheat
    )
    static let mediumSurface = adaptive(
        light: rgb(254, 247, 228),        // #FEF7E4
        dark: rgb(229, 184, 82, 0.16)
    )

    static let lowText = healthy
    static let lowSurface = healthySurface

    static let infoText = adaptive(
        light: rgb(156, 74, 43),
        dark: rgb(229, 169, 82)
    )
    static let infoSurface = adaptive(
        light: rgb(250, 241, 234),
        dark: rgb(229, 169, 82, 0.16)
    )

    static let suggestionText = adaptive(
        light: rgb(56, 108, 158),          // #386C9E Calm Slate Blue
        dark: rgb(126, 182, 232)           // #7EB6E8 Soft Sky Blue
    )
    static let suggestionSurface = adaptive(
        light: rgb(235, 243, 250),         // #EBF3FA Soft Mist Blue
        dark: rgb(126, 182, 232, 0.16)
    )

    static let caution = mediumText
    static let danger = criticalText

    static func severityForeground(_ level: RiskLevel) -> Color {
        switch level {
        case .critical: return criticalText
        case .high: return highText
        case .medium: return mediumText
        case .low: return lowText
        case .info: return infoText
        }
    }

    static func severitySurface(_ level: RiskLevel) -> Color {
        switch level {
        case .critical: return criticalSurface
        case .high: return highSurface
        case .medium: return mediumSurface
        case .low: return lowSurface
        case .info: return infoSurface
        }
    }

    static func scoreColor(_ score: Int) -> Color {
        if score >= 80 { return healthy }
        if score >= 60 { return highText }
        return danger
    }

    static func scoreSurface(_ score: Int) -> Color {
        if score >= 80 { return healthySurface }
        if score >= 60 { return highSurface }
        return criticalSurface
    }
}

// MARK: - Spacing & Organic Curvature Tokens

enum RCSpacing {
    static let xxs: CGFloat = 4
    static let xs: CGFloat = 8
    static let sm: CGFloat = 12
    static let md: CGFloat = 16
    static let lg: CGFloat = 20
    static let xl: CGFloat = 24
    static let xxl: CGFloat = 32
}

enum RCRadius {
    static let sm: CGFloat = 8
    static let md: CGFloat = 12
    static let lg: CGFloat = 20
    static let node: CGFloat = 20
    static let overlay: CGFloat = 24
    static let pill: CGFloat = 999
}

// MARK: - Warm Humanist Typography Helpers

enum RCTypography {
    static func display(_ size: CGFloat, weight: Font.Weight = .semibold) -> Font {
        Font.system(size: size, weight: weight, design: .rounded)
    }

    static func scoreSerif(_ size: CGFloat, weight: Font.Weight = .semibold) -> Font {
        Font.system(size: size, weight: weight, design: .serif).monospacedDigit()
    }

    static func monoFont(_ size: CGFloat = 11.5, weight: Font.Weight = .regular) -> Font {
        Font.system(size: size, weight: weight, design: .monospaced).monospacedDigit()
    }

    static let heroScore = scoreSerif(28, weight: .semibold)
    static let pillScore = scoreSerif(14, weight: .semibold)
    static let overlayTitle = display(17, weight: .semibold)
    static let nodeTitle = display(15.5, weight: .semibold)
    static let pageTitle = display(18, weight: .semibold)
    static let sectionTitle = display(13.5, weight: .semibold)
    static let cardTitle = display(13, weight: .medium)
    static let body = Font.system(size: 12.5, weight: .regular, design: .default)
    static let callout = Font.system(size: 12, weight: .medium, design: .default)
    static let caption = Font.system(size: 11, weight: .medium, design: .default)
    static let mono = monoFont(11.5, weight: .regular)
    static let monoBody = monoFont(11.5, weight: .regular)
    static let monoSmall = monoFont(10.5, weight: .medium)
}

// MARK: - Warm Surface & Shadow Modifiers

extension View {
    func warmFloatingShadow(elevated: Bool = false) -> some View {
        shadow(
            color: elevated ? RCColor.warmElevatedShadow : RCColor.warmShadow,
            radius: elevated ? 26 : 16,
            x: 0,
            y: elevated ? 14 : 8
        )
    }

    func warmGlassPill(cornerRadius: CGFloat = RCRadius.pill) -> some View {
        background(
            RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                .fill(RCColor.floatingGlass)
                .warmFloatingShadow(elevated: false)
        )
        .overlay(
            RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                .strokeBorder(RCColor.hairline, lineWidth: 1)
        )
    }

    func warmCardSurface(
        cornerRadius: CGFloat = RCRadius.node,
        borderColor: Color = RCColor.hairline,
        borderWidth: CGFloat = 1,
        elevated: Bool = false
    ) -> some View {
        background(
            RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                .fill(RCColor.surfacePrimary)
                .warmFloatingShadow(elevated: elevated)
        )
        .overlay(
            RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                .strokeBorder(borderColor, lineWidth: borderWidth)
        )
    }

    func pointerOnHover(enabled: Bool = true) -> some View {
        modifier(PointerOnHoverModifier(enabled: enabled))
    }

    /// Disables the view and presents macOS's native `not-allowed` (`🚫`) cursor on hover.
    func disabledWithCursor(_ isDisabled: Bool) -> some View {
        modifier(DisabledNotAllowedModifier(isDisabled: isDisabled))
    }
}

// MARK: - Native Hover & Not-Allowed Cursor Coordinator

@MainActor
private enum PointerCursorCoordinator {
    private static var pointerTokens = Set<UUID>()
    private static var notAllowedTokens = Set<UUID>()

    static func setHovering(_ hovering: Bool, token: UUID) {
        if hovering {
            pointerTokens.insert(token)
        } else {
            pointerTokens.remove(token)
        }
        syncCursor()
    }

    static func setNotAllowed(_ active: Bool, token: UUID) {
        if active {
            notAllowedTokens.insert(token)
        } else {
            notAllowedTokens.remove(token)
        }
        syncCursor()
    }

    private static func syncCursor() {
        if !notAllowedTokens.isEmpty {
            if NSCursor.current != NSCursor.operationNotAllowed {
                NSCursor.operationNotAllowed.set()
            }
        } else if !pointerTokens.isEmpty {
            if NSCursor.current != NSCursor.pointingHand {
                NSCursor.pointingHand.set()
            }
        } else {
            if NSCursor.current != NSCursor.arrow {
                NSCursor.arrow.set()
            }
        }
    }
}

private struct DisabledNotAllowedModifier: ViewModifier {
    let isDisabled: Bool
    @State private var token = UUID()

    @available(macOS 15.0, *)
    @MainActor
    private static let notAllowedPointerStyle: PointerStyle = {
        let cursor = NSCursor.operationNotAllowed
        let image = cursor.image
        let size = image.size
        let hotSpot = UnitPoint(
            x: size.width > 0 ? cursor.hotSpot.x / size.width : 0.5,
            y: size.height > 0 ? cursor.hotSpot.y / size.height : 0.5
        )
        return .image(Image(nsImage: image), hotSpot: hotSpot)
    }()

    func body(content: Content) -> some View {
        content
            .disabled(isDisabled)
            .overlay {
                if isDisabled {
                    notAllowedSensor
                }
            }
            .onChange(of: isDisabled) { _, disabled in
                if !disabled {
                    PointerCursorCoordinator.setNotAllowed(false, token: token)
                }
            }
            .onDisappear {
                PointerCursorCoordinator.setNotAllowed(false, token: token)
            }
    }

    @ViewBuilder
    private var notAllowedSensor: some View {
        let sensor = Color.clear
            .contentShape(Rectangle())
            .onHover { hovering in
                PointerCursorCoordinator.setNotAllowed(hovering && isDisabled, token: token)
            }

        if #available(macOS 15.0, *) {
            sensor.pointerStyle(Self.notAllowedPointerStyle)
        } else {
            sensor
        }
    }
}

private struct PointerOnHoverModifier: ViewModifier {
    var enabled: Bool = true
    @Environment(\.isEnabled) private var envEnabled
    @State private var token = UUID()

    private var isInteractive: Bool {
        enabled && envEnabled
    }

    func body(content: Content) -> some View {
        let base = content
            .onHover { hovering in
                PointerCursorCoordinator.setHovering(hovering && isInteractive, token: token)
            }
            .onChange(of: isInteractive) { _, active in
                if !active {
                    PointerCursorCoordinator.setHovering(false, token: token)
                }
            }
            .onDisappear {
                PointerCursorCoordinator.setHovering(false, token: token)
            }

        if #available(macOS 15.0, *) {
            base.pointerStyle(isInteractive ? .link : .default)
        } else {
            base
        }
    }
}

struct WarmPlainButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        WarmPlainButtonBody(configuration: configuration)
    }

    private struct WarmPlainButtonBody: View {
        let configuration: Configuration

        var body: some View {
            configuration.label
                .opacity(configuration.isPressed ? 0.80 : 1.0)
                .pointerOnHover()
        }
    }
}

extension ButtonStyle where Self == WarmPlainButtonStyle {
    static var warmPlain: WarmPlainButtonStyle { WarmPlainButtonStyle() }
}

struct WarmIconButtonStyle: ButtonStyle {
    var normalForeground: Color = RCColor.textSecondary
    var hoverForeground: Color = RCColor.accent
    var hoverFill: Color = RCColor.accentSurface
    var size: CGFloat = 28

    func makeBody(configuration: Configuration) -> some View {
        WarmIconButtonBody(
            configuration: configuration,
            normalForeground: normalForeground,
            hoverForeground: hoverForeground,
            hoverFill: hoverFill,
            size: size
        )
    }

    private struct WarmIconButtonBody: View {
        let configuration: Configuration
        let normalForeground: Color
        let hoverForeground: Color
        let hoverFill: Color
        let size: CGFloat

        @Environment(\.isEnabled) private var isEnabled
        @State private var isHovering = false

        var body: some View {
            let activeHover = isHovering && isEnabled
            configuration.label
                .foregroundStyle(isEnabled ? (activeHover ? hoverForeground : normalForeground) : RCColor.textTertiary)
                .frame(width: size, height: size)
                .background(
                    Circle()
                        .fill(activeHover ? hoverFill : Color.clear)
                )
                .overlay(
                    Circle()
                        .strokeBorder(activeHover ? hoverForeground.opacity(0.28) : Color.clear, lineWidth: 0.75)
                )
                .opacity(isEnabled ? 1.0 : 0.45)
                .scaleEffect((configuration.isPressed && isEnabled) ? 0.92 : 1.0)
                .contentShape(Circle())
                .animation(.easeOut(duration: 0.15), value: configuration.isPressed)
                .animation(.easeOut(duration: 0.15), value: isHovering)
                .onHover { hovering in
                    isHovering = hovering
                }
                .pointerOnHover()
        }
    }
}

// MARK: - Spatial Tactile Reusable Components

struct BreathingStatusDot: View {
    let color: Color
    var size: CGFloat = 8
    var isBreathing: Bool = true

    @State private var pulse = false

    private var shouldAnimate: Bool {
        isBreathing && !NSWorkspace.shared.accessibilityDisplayShouldReduceMotion
    }

    var body: some View {
        ZStack {
            if isBreathing {
                Circle()
                    .fill(color.opacity(pulse ? 0.14 : 0.34))
                    .frame(width: size * 2.0, height: size * 2.0)
            }

            Circle()
                .fill(color)
                .frame(width: size, height: size)
        }
        .frame(width: size * 2.1, height: size * 2.1)
        .onAppear {
            syncAnimation()
        }
        .onDisappear {
            var tx = Transaction()
            tx.disablesAnimations = true
            withTransaction(tx) {
                pulse = false
            }
        }
        .onChange(of: isBreathing) { _, _ in
            syncAnimation()
        }
    }

    private func syncAnimation() {
        if shouldAnimate {
            guard !pulse else { return }
            withAnimation(.easeInOut(duration: 2.6).repeatForever(autoreverses: true)) {
                pulse = true
            }
        } else {
            var tx = Transaction()
            tx.disablesAnimations = true
            withTransaction(tx) {
                pulse = false
            }
        }
    }
}

struct FlowStatusPill: View {
    let text: String
    var icon: String? = nil
    var dotColor: Color? = nil
    var breathingDot: Bool = false
    var tint: Color = RCColor.textSecondary
    var surface: Color = RCColor.surfaceSecondary
    var isCapsule: Bool = true

    var body: some View {
        HStack(spacing: 5) {
            if let dotColor {
                BreathingStatusDot(color: dotColor, size: 6, isBreathing: breathingDot)
            } else if let icon {
                Image(systemName: icon)
                    .font(.system(size: 10.5, weight: .semibold))
            }

            Text(text)
                .font(.system(size: 11, weight: .medium, design: .rounded))
                .lineLimit(1)
        }
        .foregroundStyle(tint)
        .padding(.horizontal, isCapsule ? 10 : 8)
        .padding(.vertical, 4)
        .background(
            RoundedRectangle(cornerRadius: isCapsule ? RCRadius.pill : RCRadius.sm, style: .continuous)
                .fill(surface)
        )
        .overlay(
            RoundedRectangle(cornerRadius: isCapsule ? RCRadius.pill : RCRadius.sm, style: .continuous)
                .strokeBorder(tint.opacity(0.18), lineWidth: 0.75)
        )
    }
}

struct WarmCapsuleButtonStyle: ButtonStyle {
    var fill: Color = RCColor.accent
    var hoverFill: Color = RCColor.accentHover
    var foreground: Color = .white
    var horizontalPadding: CGFloat = 18
    var verticalPadding: CGFloat = 9

    func makeBody(configuration: Configuration) -> some View {
        WarmCapsuleButtonBody(
            configuration: configuration,
            fill: fill,
            hoverFill: hoverFill,
            foreground: foreground,
            horizontalPadding: horizontalPadding,
            verticalPadding: verticalPadding
        )
    }

    private struct WarmCapsuleButtonBody: View {
        let configuration: Configuration
        let fill: Color
        let hoverFill: Color
        let foreground: Color
        let horizontalPadding: CGFloat
        let verticalPadding: CGFloat

        @Environment(\.isEnabled) private var isEnabled
        @State private var isHovering = false

        var body: some View {
            let activeHover = isHovering && isEnabled
            configuration.label
                .font(.system(size: 13, weight: .medium, design: .rounded))
                .foregroundStyle(foreground)
                .padding(.horizontal, horizontalPadding)
                .padding(.vertical, verticalPadding)
                .background(
                    Capsule(style: .continuous)
                        .fill(activeHover ? hoverFill : fill)
                        .shadow(color: fill.opacity(isEnabled ? 0.24 : 0.0), radius: 8, x: 0, y: 4)
                )
                .saturation(isEnabled ? 1.0 : 0.25)
                .opacity(isEnabled ? 1.0 : 0.45)
                .scaleEffect((configuration.isPressed && isEnabled) ? 0.965 : 1.0)
                .contentShape(Capsule(style: .continuous))
                .animation(.easeOut(duration: 0.16), value: configuration.isPressed)
                .animation(.easeOut(duration: 0.16), value: isHovering)
                .onHover { hovering in
                    isHovering = hovering
                }
                .pointerOnHover()
        }
    }
}

struct WarmSecondaryButtonStyle: ButtonStyle {
    var foreground: Color = RCColor.textPrimary
    var fill: Color = RCColor.surfaceSecondary
    var horizontalPadding: CGFloat = 14
    var verticalPadding: CGFloat = 8

    func makeBody(configuration: Configuration) -> some View {
        WarmSecondaryButtonBody(
            configuration: configuration,
            foreground: foreground,
            fill: fill,
            horizontalPadding: horizontalPadding,
            verticalPadding: verticalPadding
        )
    }

    private struct WarmSecondaryButtonBody: View {
        let configuration: Configuration
        let foreground: Color
        let fill: Color
        let horizontalPadding: CGFloat
        let verticalPadding: CGFloat

        @Environment(\.isEnabled) private var isEnabled
        @State private var isHovering = false

        var body: some View {
            let activeHover = isHovering && isEnabled
            configuration.label
                .font(.system(size: 12.5, weight: .medium, design: .rounded))
                .foregroundStyle(isEnabled ? (activeHover ? RCColor.accent : foreground) : RCColor.textTertiary)
                .padding(.horizontal, horizontalPadding)
                .padding(.vertical, verticalPadding)
                .background(
                    Capsule(style: .continuous)
                        .fill(isEnabled ? (activeHover ? RCColor.accentSurface : fill) : fill.opacity(0.35))
                )
                .overlay(
                    Capsule(style: .continuous)
                        .strokeBorder(
                            isEnabled ? (activeHover ? RCColor.accent.opacity(0.35) : RCColor.hairline) : RCColor.hairline.opacity(0.55),
                            lineWidth: 0.85
                        )
                )
                .opacity(isEnabled ? 1.0 : 0.58)
                .scaleEffect((configuration.isPressed && isEnabled) ? 0.965 : 1.0)
                .contentShape(Capsule(style: .continuous))
                .animation(.easeOut(duration: 0.16), value: configuration.isPressed)
                .animation(.easeOut(duration: 0.16), value: isHovering)
                .onHover { hovering in
                    isHovering = hovering
                }
                .pointerOnHover()
        }
    }
}

struct WarmSegmentedOption<ID: Hashable>: Identifiable {
    let id: ID
    let label: String
    var count: Int? = nil
}

struct WarmSegmentedControl<ID: Hashable>: View {
    let options: [WarmSegmentedOption<ID>]
    @Binding var selection: ID
    var compact: Bool = false

    var body: some View {
        HStack(spacing: 4) {
            ForEach(options) { option in
                let isSelected = option.id == selection
                Button {
                    withAnimation(.spring(response: 0.28, dampingFraction: 0.82)) {
                        selection = option.id
                    }
                } label: {
                    HStack(spacing: 5) {
                        Text(option.label)
                            .font(.system(size: compact ? 11.5 : 12.5, weight: .medium, design: .rounded))
                            .lineLimit(1)
                        if let count = option.count {
                            Text("\(count)")
                                .font(RCTypography.monoSmall)
                                .foregroundStyle(isSelected ? Color.white.opacity(0.88) : RCColor.textTertiary)
                        }
                    }
                    .foregroundStyle(isSelected ? Color.white : RCColor.textSecondary)
                    .padding(.horizontal, compact ? 10 : 14)
                    .padding(.vertical, compact ? 5 : 6.5)
                    .background(
                        Capsule(style: .continuous)
                            .fill(isSelected ? RCColor.accent : Color.clear)
                    )
                }
                .buttonStyle(.warmPlain)
            }
        }
        .padding(4)
        .background(
            Capsule(style: .continuous)
                .fill(RCColor.surfaceSecondary)
        )
        .overlay(
            Capsule(style: .continuous)
                .strokeBorder(RCColor.hairline, lineWidth: 0.75)
        )
    }
}

// MARK: - Shared Warm Badges & Utility Views

struct SurgeStatusDot: View {
    let level: RiskLevel
    var size: CGFloat = 7

    init(level: RiskLevel, size: CGFloat = 7) {
        self.level = level
        self.size = size
    }

    private var dotColor: Color {
        switch level {
        case .critical: return RCColor.danger
        case .high: return RCColor.highText
        case .medium: return RCColor.caution
        case .low: return RCColor.healthy
        case .info: return RCColor.accent
        }
    }

    var body: some View {
        Circle()
            .fill(dotColor)
            .frame(width: size, height: size)
    }
}

struct SurgeBadge: View {
    let text: String
    var tint: Color = RCColor.textSecondary
    var surface: Color = RCColor.surfaceSecondary

    init(text: String, tint: Color = RCColor.textSecondary, surface: Color = RCColor.surfaceSecondary) {
        self.text = text
        self.tint = tint
        self.surface = surface
    }

    var body: some View {
        Text(text)
            .font(.system(size: 11, weight: .medium, design: .rounded))
            .foregroundStyle(tint)
            .lineLimit(1)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(
                RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous)
                    .fill(surface)
            )
            .overlay(
                RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous)
                    .strokeBorder(tint.opacity(0.18), lineWidth: 0.6)
            )
    }
}

struct SurgeSectionBox<Header: View, Content: View>: View {
    let header: Header
    let content: Content

    init(@ViewBuilder content: () -> Content, @ViewBuilder header: () -> Header) {
        self.content = content()
        self.header = header()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: RCSpacing.xs) {
                header
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .background(RCColor.tableHeaderSurface)

            Rectangle()
                .fill(RCColor.hairline)
                .frame(height: 0.75)

            content
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(
            RoundedRectangle(cornerRadius: RCRadius.md, style: .continuous)
                .fill(RCColor.surfacePrimary)
        )
        .clipShape(RoundedRectangle(cornerRadius: RCRadius.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: RCRadius.md, style: .continuous)
                .strokeBorder(RCColor.hairline, lineWidth: 0.85)
        )
    }
}

struct SurgeKVRow: View {
    let label: String
    let value: String
    var monospaced: Bool = false

    init(label: String, value: String, monospaced: Bool = false) {
        self.label = label
        self.value = value
        self.monospaced = monospaced
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: RCSpacing.sm) {
            Text(label)
                .font(RCTypography.caption)
                .foregroundStyle(RCColor.textSecondary)
                .frame(minWidth: 84, alignment: .leading)

            Spacer(minLength: 6)

            Text(value)
                .font(monospaced ? RCTypography.mono : RCTypography.callout)
                .foregroundStyle(RCColor.textPrimary)
                .textSelection(.enabled)
                .multilineTextAlignment(.trailing)
                .lineLimit(2)
        }
        .padding(.vertical, 5)
    }
}

struct SeverityBadge: View {
    let level: RiskLevel
    let lang: AppLanguage

    var body: some View {
        HStack(spacing: 5) {
            SurgeStatusDot(level: level, size: 6)
            Text(L10n.severity(level, lang: lang))
                .font(.system(size: 11, weight: .medium, design: .rounded))
        }
        .foregroundStyle(RCColor.severityForeground(level))
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(
            RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous)
                .fill(RCColor.severitySurface(level))
        )
        .overlay(
            RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous)
                .strokeBorder(RCColor.severityForeground(level).opacity(0.22), lineWidth: 0.6)
        )
        .accessibilityLabel(L10n.severity(level, lang: lang))
    }
}

struct StatusBadge: View {
    let status: String
    let lang: AppLanguage

    private var style: (icon: String, fg: Color, bg: Color) {
        switch status.lowercased() {
        case "pass":
            return ("checkmark.circle.fill", RCColor.lowText, RCColor.lowSurface)
        case "warn":
            return ("exclamationmark.triangle.fill", RCColor.mediumText, RCColor.mediumSurface)
        case "fail":
            return ("xmark.octagon.fill", RCColor.criticalText, RCColor.criticalSurface)
        case "info":
            return ("lightbulb", RCColor.suggestionText, RCColor.suggestionSurface)
        case "manual_verify":
            return ("info.circle.fill", RCColor.infoText, RCColor.infoSurface)
        default:
            return ("questionmark.circle", RCColor.textSecondary, RCColor.surfaceSecondary)
        }
    }

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: style.icon)
                .font(.system(size: 10, weight: .semibold))
            Text(L10n.credentialStatus(status, lang: lang))
                .font(.system(size: 11, weight: .medium, design: .rounded))
        }
        .foregroundStyle(style.fg)
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(
            RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous)
                .fill(style.bg)
        )
        .overlay(
            RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous)
                .strokeBorder(style.fg.opacity(0.22), lineWidth: 0.6)
        )
    }
}

struct TagPill: View {
    let text: String
    var icon: String? = nil
    var tint: Color = RCColor.textSecondary
    var surface: Color = RCColor.surfaceSecondary

    var body: some View {
        HStack(spacing: 4) {
            if let icon {
                Image(systemName: icon)
                    .font(.system(size: 10, weight: .semibold))
            }
            Text(text)
                .font(.system(size: 11, weight: .medium, design: .rounded))
        }
        .foregroundStyle(tint)
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous).fill(surface))
        .overlay(
            RoundedRectangle(cornerRadius: RCRadius.sm, style: .continuous)
                .strokeBorder(tint.opacity(0.16), lineWidth: 0.6)
        )
    }
}

struct EmptyStateView: View {
    let icon: String
    let title: String
    let subtitle: String
    var actionTitle: String? = nil
    var action: (() -> Void)? = nil

    var body: some View {
        VStack(spacing: RCSpacing.xs) {
            Image(systemName: icon)
                .font(.system(size: 26, weight: .regular))
                .foregroundStyle(RCColor.textTertiary)

            Text(title)
                .font(RCTypography.sectionTitle)
                .foregroundStyle(RCColor.textPrimary)

            Text(subtitle)
                .font(RCTypography.callout)
                .foregroundStyle(RCColor.textSecondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 360)

            if let actionTitle, let action {
                Button(actionTitle, action: action)
                    .buttonStyle(WarmCapsuleButtonStyle(horizontalPadding: 16, verticalPadding: 7))
                    .padding(.top, RCSpacing.xxs)
            }
        }
        .frame(maxWidth: .infinity, minHeight: 160)
        .padding(RCSpacing.xl)
    }
}

struct PathActionRow: View {
    let path: String
    let lang: AppLanguage
    @State private var copied = false

    private var expandedPath: String {
        NSString(string: path).expandingTildeInPath
    }

    private var fileExists: Bool {
        FileManager.default.fileExists(atPath: expandedPath)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: RCSpacing.xs) {
            Text(path)
                .font(RCTypography.mono)
                .foregroundStyle(RCColor.textPrimary)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(10)
                .background(
                    RoundedRectangle(cornerRadius: RCRadius.md, style: .continuous)
                        .fill(RCColor.surfaceSecondary)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: RCRadius.md, style: .continuous)
                        .strokeBorder(RCColor.hairline, lineWidth: 0.75)
                )

            HStack(spacing: RCSpacing.xs) {
                Button {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(path, forType: .string)
                    copied = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                        copied = false
                    }
                } label: {
                    Label(
                        copied ? L10n.string(.actionCopied, lang: lang) : L10n.string(.actionCopyPath, lang: lang),
                        systemImage: copied ? "checkmark" : "doc.on.doc"
                    )
                    .font(RCTypography.caption)
                }
                .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 12, verticalPadding: 5))

                Button {
                    let url = URL(fileURLWithPath: expandedPath)
                    NSWorkspace.shared.activateFileViewerSelecting([url])
                } label: {
                    Label(L10n.string(.actionRevealInFinder, lang: lang), systemImage: "folder")
                        .font(RCTypography.caption)
                }
                .buttonStyle(WarmSecondaryButtonStyle(horizontalPadding: 12, verticalPadding: 5))
                .disabledWithCursor(!fileExists)
            }
        }
    }
}
