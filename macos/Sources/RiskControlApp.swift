import AppKit
import SwiftUI

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    static weak var shared: AppDelegate?

    let viewModel = AppViewModel()

    private var statusItem: NSStatusItem?
    private let statusPopover = NSPopover()
    private var statusHostingController: NSHostingController<MenuBarView>?
    private var hasSyncedStatus = false
    private var lastStatusVisible = true
    private var lastStatusScore: Int? = nil

    private static var lastAppliedAppearance: AppAppearance?
    private weak var primaryWindow: NSWindow?
    private var configuredWindowNumbers = Set<Int>()
    private var keyMonitor: Any?

    override init() {
        super.init()
        Self.shared = self
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        Self.shared = self
        Self.applyAppearance(viewModel.appearance)
        if let iconURL = Bundle.main.url(forResource: "AppIcon", withExtension: "icns"),
           let iconImage = NSImage(contentsOf: iconURL) {
            NSApplication.shared.applicationIconImage = iconImage
        }

        let hideDock = viewModel.hideDockIcon
        Self.applyDockVisibility(hidden: hideDock)

        setupStatusBarItem()
        syncStatusBar(
            visible: viewModel.showMenuBarIcon,
            score: viewModel.report?.summary.securityScore
        )
        installEscapeKeyMonitor()

        if !hideDock {
            NSApplication.shared.activate(ignoringOtherApps: true)
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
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
        return false
    }

    // MARK: - Native AppKit Appearance & Dock Policy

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
        let targetPolicy: NSApplication.ActivationPolicy = hidden ? .accessory : .regular
        if NSApplication.shared.activationPolicy() != targetPolicy {
            NSApplication.shared.setActivationPolicy(targetPolicy)
        }
        if !hidden {
            DispatchQueue.main.async {
                NSApplication.shared.activate(ignoringOtherApps: true)
            }
        }
    }

    private static func mainAppWindows() -> [NSWindow] {
        NSApplication.shared.windows.filter { window in
            !(window is NSPanel) && (window.canBecomeMain || window === shared?.primaryWindow)
        }
    }

    static func showMainWindow() {
        shared?.closePopover()
        if let target = shared?.primaryWindow ?? mainAppWindows().first {
            if target.isMiniaturized {
                target.deminiaturize(nil)
            }
            target.makeKeyAndOrderFront(nil)
            NSApplication.shared.activate(ignoringOtherApps: true)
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
    }

    // MARK: - Native NSStatusItem + NSPopover (Zero SwiftUI MenuBarExtra Scene Loop)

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
        statusPopover.behavior = .transient
        statusPopover.animates = true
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
        if statusPopover.isShown {
            closePopover()
            return
        }
        guard let button = statusItem?.button else { return }
        if statusHostingController == nil {
            let root = MenuBarView(
                viewModel: viewModel,
                onClosePopover: { [weak self] in
                    self?.closePopover()
                }
            )
            statusHostingController = NSHostingController(rootView: root)
        }
        statusPopover.contentViewController = statusHostingController
        statusPopover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        statusPopover.contentViewController?.view.window?.makeKey()
    }

    func closePopover() {
        if statusPopover.isShown {
            statusPopover.performClose(nil)
        }
    }

    // MARK: - Escape Key Overlay Dismissal Monitor

    private func installEscapeKeyMonitor() {
        guard keyMonitor == nil else { return }
        keyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            guard let self else { return event }
            if event.keyCode == 53 && self.viewModel.hasActiveOverlay {
                self.viewModel.dismissOverlays()
                return nil
            }
            return event
        }
    }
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
