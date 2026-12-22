import AppKit
import ServiceManagement
import SwiftUI

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    static weak var shared: AppDelegate?

    let viewModel = AppViewModel()

    private var statusItem: NSStatusItem?
    private var statusPanel: StatusMenuPanel?
    private var statusHostingController: NSHostingController<MenuBarView>?
    private var globalDismissMonitor: Any?
    private var localDismissMonitor: Any?
    private var hasSyncedStatus = false
    private var lastStatusVisible = true
    private var lastStatusScore: Int? = nil

    private static var lastAppliedAppearance: AppAppearance?
    private weak var primaryWindow: NSWindow?
    private var configuredWindowNumbers = Set<Int>()
    private var keyMonitor: Any?
    private var launchedForBackgroundNotification = false

    override init() {
        super.init()
        Self.shared = self
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        Self.shared = self
        Self.applyAppearance(viewModel.appearance)
        Self.applyBundleAppIcon()
        Self.migrateLegacyLoginAgentIfNeeded()
        Self.refreshBundledSentinelRegistrationIfUpgraded()
        viewModel.launchAtLogin = Self.isLaunchAtLoginEnabled()

        setupStatusBarItem()
        syncStatusBar(
            visible: viewModel.showMenuBarIcon,
            score: viewModel.report?.summary.securityScore
        )
        installEscapeKeyMonitor()
        SentinelNotificationManager.shared.start(viewModel: viewModel)

        let startedHidden = NSApplication.shared.isHidden || launchedForBackgroundNotification
        Self.syncDockVisibility(activateIfShown: !startedHidden)
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        for url in urls {
            if let comps = URLComponents(url: url, resolvingAgainstBaseURL: false),
               comps.queryItems?.contains(where: { $0.name == "notify" && $0.value == "1" }) == true {
                if primaryWindow?.isVisible != true {
                    launchedForBackgroundNotification = true
                }
            }
            _ = SentinelNotificationManager.shared.handleIncomingURL(url)
        }
    }

    func markInteractiveForegroundUse() {
        launchedForBackgroundNotification = false
    }

    func applicationWillTerminate(_ notification: Notification) {
        SentinelNotificationManager.shared.stop()
        removePopoverDismissMonitors()
        if let monitor = keyMonitor {
            NSEvent.removeMonitor(monitor)
            keyMonitor = nil
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        Self.showMainWindow()
        return false
    }

    // MARK: - Main NSWindow Chrome & Lifecycle

    private static let mainToolbarIdentifier = NSToolbar.Identifier("RiskControlUnifiedToolbar")

    func configureMainWindow(_ window: NSWindow) {
        if let existing = primaryWindow, existing !== window {
            window.isReleasedWhenClosed = true
            window.orderOut(nil)
            window.close()
            Self.showMainWindow()
            return
        }

        primaryWindow = window
        let number = window.windowNumber
        if number > 0 {
            guard !configuredWindowNumbers.contains(number) else {
                enforceWindowChrome(window)
                return
            }
            configuredWindowNumbers.insert(number)
        } else if window.delegate === self {
            enforceWindowChrome(window)
            return
        }

        enforceWindowChrome(window)
        window.isReleasedWhenClosed = false
        window.isRestorable = false
        window.minSize = NSSize(width: 760, height: 580)
        window.delegate = self
        let fullScreen = window.styleMask.contains(.fullScreen)
        if viewModel.isMainWindowFullScreen != fullScreen {
            viewModel.isMainWindowFullScreen = fullScreen
        }
        if launchedForBackgroundNotification || NSApplication.shared.isHidden {
            window.orderOut(nil)
            Self.syncDockVisibility(activateIfShown: false)
        } else {
            Self.syncDockVisibility(activateIfShown: true)
        }
    }

    private func enforceWindowChrome(_ window: NSWindow) {
        if !window.styleMask.contains(.fullSizeContentView) {
            window.styleMask.insert(.fullSizeContentView)
        }
        if window.titleVisibility != .hidden {
            window.titleVisibility = .hidden
        }
        if !window.titlebarAppearsTransparent {
            window.titlebarAppearsTransparent = true
        }
        if window.titlebarSeparatorStyle != .none {
            window.titlebarSeparatorStyle = .none
        }
        if !window.isMovableByWindowBackground {
            window.isMovableByWindowBackground = true
        }
        if window.toolbar?.identifier != Self.mainToolbarIdentifier {
            let toolbar = NSToolbar(identifier: Self.mainToolbarIdentifier)
            toolbar.showsBaselineSeparator = false
            window.toolbar = toolbar
        }
        if window.toolbarStyle != .unified {
            window.toolbarStyle = .unified
        }
    }

    func windowDidBecomeKey(_ notification: Notification) {
        if let window = notification.object as? NSWindow, window === primaryWindow {
            enforceWindowChrome(window)
            Self.syncDockVisibility()
        }
    }

    func windowWillEnterFullScreen(_ notification: Notification) {
        if !viewModel.isMainWindowFullScreen {
            viewModel.isMainWindowFullScreen = true
        }
    }

    func windowDidExitFullScreen(_ notification: Notification) {
        if viewModel.isMainWindowFullScreen {
            viewModel.isMainWindowFullScreen = false
        }
        if let window = notification.object as? NSWindow {
            enforceWindowChrome(window)
        }
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        guard sender === primaryWindow else {
            return true
        }
        sender.orderOut(nil)
        Self.syncDockVisibility()
        return false
    }

    // MARK: - Native AppKit Appearance & Dock Policy

    static func applyBundleAppIcon() {
        if let iconURL = Bundle.main.url(forResource: "AppIcon", withExtension: "icns"),
           let iconImage = NSImage(contentsOf: iconURL) {
            NSApplication.shared.applicationIconImage = iconImage
        }
    }

    static func applyAppearance(_ appearance: AppAppearance) {
        guard lastAppliedAppearance != appearance else { return }
        lastAppliedAppearance = appearance

        switch appearance {
        case .system:
            NSApplication.shared.appearance = nil
        case .light:
            NSApplication.shared.appearance = NSAppearance(named: .aqua)
        case .dark:
            NSApplication.shared.appearance = NSAppearance(named: .darkAqua)
        }
    }

    static func applyDockVisibility(hidden: Bool) {
        syncDockVisibility(activateIfShown: !hidden)
    }

    /// Shows the Dock icon whenever the user enables persistent Dock residency OR the main window is currently open/minimized.
    /// When `hideDockIcon` is enabled, closing the main window transitions back to `.accessory` (Menu Bar only).
    static func syncDockVisibility(activateIfShown: Bool = false) {
        let hideWhenClosed = shared?.viewModel.hideDockIcon ?? false
        let hasActiveMainWindow = mainAppWindows().contains { $0.isVisible || $0.isMiniaturized }
        let shouldShowDock = !hideWhenClosed || hasActiveMainWindow
        let targetPolicy: NSApplication.ActivationPolicy = shouldShowDock ? .regular : .accessory
        let policyChanged = NSApplication.shared.activationPolicy() != targetPolicy

        if policyChanged {
            NSApplication.shared.setActivationPolicy(targetPolicy)
        }
        if shouldShowDock {
            if policyChanged {
                applyBundleAppIcon()
            }
            if activateIfShown {
                DispatchQueue.main.async {
                    NSApplication.shared.activate(ignoringOtherApps: true)
                }
            }
        }
    }

    // MARK: - Native SMAppService Background Agent (Bundles Under RiskControl App Icon in Login Items)

    private static let sentinelBundledPlistName = "com.riskcontrol.sentinel.plist"
    private static let registeredSentinelBundleVersionKey = "RiskControl.RegisteredSentinelBundleVersion"

    static var bundledSentinelPlistURL: URL {
        Bundle.main.bundleURL
            .appendingPathComponent("Contents/Library/LaunchAgents/\(sentinelBundledPlistName)")
    }

    static var hasBundledSentinelAgent: Bool {
        FileManager.default.fileExists(atPath: bundledSentinelPlistURL.path)
    }

    static func isBundledSentinelEnabled() -> Bool {
        guard hasBundledSentinelAgent else { return false }
        return SMAppService.agent(plistName: sentinelBundledPlistName).status == .enabled
    }

    static func refreshBundledSentinelRegistrationIfUpgraded() {
        guard hasBundledSentinelAgent else { return }
        let svc = SMAppService.agent(plistName: sentinelBundledPlistName)
        guard svc.status == .enabled else { return }
        let currentVersion = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? ""
        guard !currentVersion.isEmpty else { return }
        let lastVersion = UserDefaults.standard.string(forKey: registeredSentinelBundleVersionKey)
        if lastVersion != currentVersion {
            try? svc.unregister()
            try? svc.register()
            UserDefaults.standard.set(currentVersion, forKey: registeredSentinelBundleVersionKey)
        }
    }

    static func setBundledSentinel(enabled: Bool) throws {
        let svc = SMAppService.agent(plistName: sentinelBundledPlistName)
        let currentVersion = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? ""
        if enabled {
            if svc.status != .enabled {
                try svc.register()
            }
            if !currentVersion.isEmpty {
                UserDefaults.standard.set(currentVersion, forKey: registeredSentinelBundleVersionKey)
            }
        } else {
            if svc.status == .enabled || svc.status == .requiresApproval {
                try svc.unregister()
            }
        }
    }

    // MARK: - Native Launch at Login (SMAppService.mainApp)

    private static let legacyLoginAgentLabel = "com.riskcontrol.app.login"

    private static var legacyLoginAgentPlistURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/LaunchAgents/\(legacyLoginAgentLabel).plist")
    }

    static func migrateLegacyLoginAgentIfNeeded() {
        let fm = FileManager.default
        let plistURL = legacyLoginAgentPlistURL
        guard fm.fileExists(atPath: plistURL.path) else { return }
        if SMAppService.mainApp.status != .enabled {
            try? SMAppService.mainApp.register()
        }
        try? fm.removeItem(at: plistURL)
    }

    static func isLaunchAtLoginEnabled() -> Bool {
        SMAppService.mainApp.status == .enabled
            || FileManager.default.fileExists(atPath: legacyLoginAgentPlistURL.path)
    }

    static func setLaunchAtLogin(enabled: Bool) throws {
        let fm = FileManager.default
        let legacyURL = legacyLoginAgentPlistURL
        if fm.fileExists(atPath: legacyURL.path) {
            try? fm.removeItem(at: legacyURL)
        }
        if enabled {
            if SMAppService.mainApp.status != .enabled {
                try SMAppService.mainApp.register()
            }
        } else {
            if SMAppService.mainApp.status == .enabled || SMAppService.mainApp.status == .requiresApproval {
                try SMAppService.mainApp.unregister()
            }
        }
    }

    private static func mainAppWindows() -> [NSWindow] {
        NSApplication.shared.windows.filter { window in
            !(window is NSPanel) && (window.canBecomeMain || window === shared?.primaryWindow)
        }
    }

    static func showMainWindow() {
        shared?.markInteractiveForegroundUse()
        shared?.closePopover()
        if NSApplication.shared.isHidden {
            NSApplication.shared.unhide(nil)
        }
        let wasAccessory = NSApplication.shared.activationPolicy() != .regular
        if wasAccessory {
            NSApplication.shared.setActivationPolicy(.regular)
            applyBundleAppIcon()
        }
        if let target = shared?.primaryWindow ?? mainAppWindows().first {
            if target.isMiniaturized {
                target.deminiaturize(nil)
            }
            target.makeKeyAndOrderFront(nil)
            NSApplication.shared.activate(ignoringOtherApps: true)
            if wasAccessory {
                DispatchQueue.main.async {
                    target.makeKeyAndOrderFront(nil)
                    NSApplication.shared.activate(ignoringOtherApps: true)
                }
            }
        }
    }

    static func hideMainWindow() {
        shared?.closePopover()
        if let primary = shared?.primaryWindow, primary.isVisible {
            primary.orderOut(nil)
        }
        for window in mainAppWindows() where window.isVisible {
            window.orderOut(nil)
        }
        syncDockVisibility()
    }

    // MARK: - Native NSStatusItem + Left-Aligned Floating Panel

    private func setupStatusBarItem() {
        guard statusItem == nil else { return }
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = item.button {
            let icon = NSImage(systemSymbolName: "shield.lefthalf.filled", accessibilityDescription: "RiskControl")
            icon?.isTemplate = true
            button.image = icon
            button.imagePosition = .imageLeading
            button.font = NSFont.monospacedDigitSystemFont(ofSize: 12, weight: .medium)
            button.target = self
            button.action = #selector(toggleStatusPopover(_:))
        }
        statusItem = item
    }

    func syncStatusBar(visible: Bool, score: Int?) {
        guard let item = statusItem else { return }
        if !hasSyncedStatus || lastStatusVisible != visible {
            item.isVisible = visible
            lastStatusVisible = visible
        }
        if !hasSyncedStatus || lastStatusScore != score {
            item.button?.title = score.map { " \($0)" } ?? ""
            lastStatusScore = score
        }
        hasSyncedStatus = true
    }

    @objc private func toggleStatusPopover(_ sender: Any?) {
        if statusPanel?.isVisible == true {
            closePopover()
            return
        }
        guard let button = statusItem?.button,
              let buttonWindow = button.window else { return }

        if statusHostingController == nil {
            let root = MenuBarView(
                viewModel: viewModel,
                onClosePopover: { [weak self] in
                    self?.closePopover()
                }
            )
            statusHostingController = NSHostingController(rootView: root)
        }
        guard let hosting = statusHostingController else { return }

        let panel: StatusMenuPanel
        if let existing = statusPanel {
            panel = existing
        } else {
            let created = StatusMenuPanel(
                contentRect: NSRect(x: 0, y: 0, width: 300, height: 320),
                styleMask: [.borderless, .nonactivatingPanel],
                backing: .buffered,
                defer: false
            )
            created.isOpaque = false
            created.backgroundColor = .clear
            created.hasShadow = true
            created.level = .statusBar
            created.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient, .ignoresCycle]
            created.isMovable = false
            created.hidesOnDeactivate = false
            created.isReleasedWhenClosed = false
            created.contentViewController = hosting
            statusPanel = created
            panel = created
        }

        hosting.view.layoutSubtreeIfNeeded()
        let fitted = hosting.view.fittingSize
        let panelWidth: CGFloat = max(300, fitted.width)
        let panelHeight: CGFloat = max(220, fitted.height)

        let buttonRectInWindow = button.convert(button.bounds, to: nil)
        let buttonScreenRect = buttonWindow.convertToScreen(buttonRectInWindow)

        var originX = buttonScreenRect.minX
        if let screen = buttonWindow.screen ?? NSScreen.main {
            let visible = screen.visibleFrame
            originX = min(originX, visible.maxX - panelWidth - 8)
            originX = max(originX, visible.minX + 8)
        }
        let originY = buttonScreenRect.minY - panelHeight - 6

        panel.setFrame(NSRect(x: originX, y: originY, width: panelWidth, height: panelHeight), display: true)
        panel.makeKeyAndOrderFront(nil)
        button.highlight(true)
        installPopoverDismissMonitors()
    }

    func closePopover() {
        removePopoverDismissMonitors()
        statusPanel?.orderOut(nil)
        statusItem?.button?.highlight(false)
    }

    private func installPopoverDismissMonitors() {
        removePopoverDismissMonitors()
        globalDismissMonitor = NSEvent.addGlobalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown]) { [weak self] _ in
            Task { @MainActor in
                self?.closePopover()
            }
        }
        localDismissMonitor = NSEvent.addLocalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown]) { [weak self] event in
            guard let self, let panel = self.statusPanel, panel.isVisible else { return event }
            if event.window === panel || event.window === self.statusItem?.button?.window {
                return event
            }
            self.closePopover()
            return event
        }
    }

    private func removePopoverDismissMonitors() {
        if let monitor = globalDismissMonitor {
            NSEvent.removeMonitor(monitor)
            globalDismissMonitor = nil
        }
        if let monitor = localDismissMonitor {
            NSEvent.removeMonitor(monitor)
            localDismissMonitor = nil
        }
    }

    // MARK: - Escape Key Overlay Dismissal Monitor

    private func installEscapeKeyMonitor() {
        guard keyMonitor == nil else { return }
        keyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            guard let self else { return event }
            if event.keyCode == 53 {
                if self.statusPanel?.isVisible == true {
                    self.closePopover()
                    return nil
                }
                if self.viewModel.hasActiveOverlay {
                    self.viewModel.dismissOverlays()
                    return nil
                }
            }
            return event
        }
    }
}

private final class StatusMenuPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }
}

// MARK: - One-Shot AppKit Window Hook (Runs Outside AttributeGraph Updates)

struct MainWindowConfigurator: NSViewRepresentable {
    func makeNSView(context: Context) -> WindowObserverNSView {
        WindowObserverNSView()
    }

    func updateNSView(_ nsView: WindowObserverNSView, context: Context) {}

    final class WindowObserverNSView: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            guard let window else { return }
            DispatchQueue.main.async { [weak window] in
                guard let window else { return }
                AppDelegate.shared?.configureMainWindow(window)
            }
        }
    }
}

// MARK: - Static App Entry Point (Zero Dynamic @StateObject / @Environment on App)

@main
struct RiskControlApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    private var bootLanguage: AppLanguage {
        let raw = UserDefaults.standard.string(forKey: "RiskControl.AppLanguage") ?? AppLanguage.system.rawValue
        return AppLanguage(rawValue: raw) ?? .system
    }

    var body: some Scene {
        let lang = bootLanguage

        Window("RiskControl", id: "main") {
            MainWindowView(viewModel: appDelegate.viewModel)
                .frame(minWidth: 760, minHeight: 580)
                .background(MainWindowConfigurator().frame(width: 0, height: 0))
                .ignoresSafeArea(.container, edges: .top)
        }
        .defaultSize(width: 1360, height: 840)
        .handlesExternalEvents(matching: [])
        .commands {
            CommandGroup(replacing: .appSettings) {
                Button(L10n.string(.prefsTitle, lang: lang)) {
                    AppDelegate.shared?.viewModel.openPreferencesModal()
                }
                .keyboardShortcut(",", modifiers: .command)
            }

            CommandGroup(replacing: .newItem) {
                Button(L10n.string(.menuBarOpenCanvas, lang: lang)) {
                    AppDelegate.showMainWindow()
                }
                .keyboardShortcut("o", modifiers: .command)

                Button(L10n.string(.actionScanNow, lang: lang)) {
                    guard let vm = AppDelegate.shared?.viewModel, !vm.isScanning else { return }
                    Task { await vm.scanNow() }
                }
                .keyboardShortcut("r", modifiers: .command)

                Button(L10n.string(.actionSaveBaseline, lang: lang)) {
                    guard let vm = AppDelegate.shared?.viewModel, !vm.isScanning, vm.report != nil else { return }
                    Task { await vm.saveBaseline() }
                }
                .keyboardShortcut("s", modifiers: [.command, .shift])

                Divider()

                Button(L10n.string(.topSearchTooltip, lang: lang)) {
                    AppDelegate.shared?.viewModel.openSearchModal()
                }
                .keyboardShortcut("k", modifiers: .command)
            }
        }
    }
}
