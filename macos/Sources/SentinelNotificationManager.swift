import AppKit
import Foundation
@preconcurrency import UserNotifications

/// Delivers native macOS UserNotifications owned by RiskControl.app (`com.riskcontrol.app`)
/// by watching `~/.riskcontrol/sentinel_alerts.jsonl` via kernel DispatchSource events and
/// handling notification click callbacks to open the Sentinel Alerts panel directly.
@MainActor
final class SentinelNotificationManager: NSObject, UNUserNotificationCenterDelegate {
    static let shared = SentinelNotificationManager()

    private static let lastNotifiedAlertIDKey = "RiskControl.SentinelLastNotifiedAlertID"
    private static let lastNotifiedTimestampKey = "RiskControl.SentinelLastNotifiedTimestamp"
    private static let freshStartupWindowSeconds: TimeInterval = 300
    private static let debounceInterval: TimeInterval = 0.25

    private weak var viewModel: AppViewModel?
    private let watchQueue = DispatchQueue(label: "com.riskcontrol.sentinel.notify.watch", qos: .utility)

    private var dirSource: DispatchSourceFileSystemObject?
    private var fileSource: DispatchSourceFileSystemObject?
    private var dirFD: Int32 = -1
    private var fileFD: Int32 = -1
    private var watchedFileInode: UInt64 = 0
    private var pendingScanWorkItem: DispatchWorkItem?

    private var notifiedIDs = Set<String>()
    private var isStarted = false
    private var isRunningInAppBundle: Bool {
        Bundle.main.bundleURL.pathExtension == "app" && Bundle.main.bundleIdentifier != nil
    }

    private override init() {
        super.init()
    }

    func start(viewModel: AppViewModel) {
        self.viewModel = viewModel
        guard !isStarted else { return }
        isStarted = true

        if isRunningInAppBundle {
            let center = UNUserNotificationCenter.current()
            center.delegate = self
            requestAuthorizationIfNeeded(center: center)
        }

        bootstrapCursorAndCheckFreshAlerts()
        startWatchingAlertsFile()
    }

    func stop() {
        isStarted = false
        watchQueue.sync {
            pendingScanWorkItem?.cancel()
            pendingScanWorkItem = nil
            teardownFileWatcherLocked()
            teardownDirWatcherLocked()
        }
    }

    /// Handles `riskcontrol://sentinel-alert` URLs (both daemon background wake `?notify=1&id=...`
    /// and user-initiated navigation).
    @discardableResult
    func handleIncomingURL(_ url: URL) -> Bool {
        guard url.scheme?.lowercased() == "riskcontrol" else { return false }
        let host = (url.host ?? "").lowercased()
        let path = url.path.lowercased()
        guard host == "sentinel-alert" || path.contains("sentinel-alert") else { return false }

        let comps = URLComponents(url: url, resolvingAgainstBaseURL: false)
        let queryItems = comps?.queryItems ?? []
        let notifyOnly = queryItems.first(where: { $0.name == "notify" })?.value == "1"
        let alertID = queryItems.first(where: { $0.name == "id" })?.value

        if notifyOnly {
            scheduleAlertScan(forceAlertID: alertID, immediate: true)
            return true
        }

        openSentinelAlertsPanel(alertID: alertID)
        return true
    }

    /// Sends a live test/forced native notification for a specific alert ID (if present in `sentinel_alerts.jsonl`).
    func deliverAlertNow(alertID: String?) {
        scheduleAlertScan(forceAlertID: alertID, immediate: true)
    }

    // MARK: - UNUserNotificationCenterDelegate

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .list, .sound])
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let alertID = response.notification.request.content.userInfo["alert_id"] as? String
        DispatchQueue.main.async {
            SentinelNotificationManager.shared.openSentinelAlertsPanel(alertID: alertID)
            completionHandler()
        }
    }

    // MARK: - Navigation on Click

    private func openSentinelAlertsPanel(alertID: String?) {
        AppDelegate.shared?.markInteractiveForegroundUse()
        AppDelegate.showMainWindow()
        viewModel?.openSentinelAlertsFromNotification(alertID: alertID)
    }

    // MARK: - Authorization

    private func requestAuthorizationIfNeeded(center: UNUserNotificationCenter) {
        Task { @MainActor in
            let settings = await center.notificationSettings()
            if settings.authorizationStatus == .notDetermined {
                _ = try? await center.requestAuthorization(options: [.alert, .sound, .badge])
            }
        }
    }

    // MARK: - State Dir & File Watching

    private nonisolated static func resolveStateDirURL() -> URL {
        if let custom = ProcessInfo.processInfo.environment["RISKCTL_HOME"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !custom.isEmpty {
            return URL(fileURLWithPath: custom, isDirectory: true)
        }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".riskcontrol", isDirectory: true)
    }

    private nonisolated static func resolveAlertsFileURL() -> URL {
        resolveStateDirURL().appendingPathComponent("sentinel_alerts.jsonl", isDirectory: false)
    }

    private func startWatchingAlertsFile() {
        let stateDir = Self.resolveStateDirURL()
        try? FileManager.default.createDirectory(at: stateDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])

        watchQueue.async { [weak self] in
            guard let self else { return }
            self.setupDirWatcherLocked(dirURL: stateDir)
            self.setupFileWatcherIfNeededLocked(fileURL: Self.resolveAlertsFileURL())
        }
    }

    private nonisolated func setupDirWatcherLocked(dirURL: URL) {
        let fd = open(dirURL.path, O_EVTONLY)
        guard fd >= 0 else { return }

        let source = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .rename, .extend],
            queue: watchQueue
        )
        source.setEventHandler { [weak self] in
            guard let self else { return }
            self.setupFileWatcherIfNeededLocked(fileURL: Self.resolveAlertsFileURL())
            Task { @MainActor in
                self.scheduleAlertScan(forceAlertID: nil, immediate: false)
            }
        }
        source.setCancelHandler {
            close(fd)
        }

        Task { @MainActor in
            self.dirFD = fd
            self.dirSource = source
        }
        source.resume()
    }

    private nonisolated func setupFileWatcherIfNeededLocked(fileURL: URL) {
        var st = stat()
        guard stat(fileURL.path, &st) == 0 else {
            return
        }
        let inode = st.st_ino

        Task { @MainActor in
            if self.fileSource != nil && self.watchedFileInode == inode {
                return
            }
            self.watchQueue.async {
                self.bindFileWatcherLocked(fileURL: fileURL, inode: inode)
            }
        }
    }

    private nonisolated func bindFileWatcherLocked(fileURL: URL, inode: UInt64) {
        let fd = open(fileURL.path, O_EVTONLY)
        guard fd >= 0 else { return }

        let source = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .extend, .rename, .delete, .attrib],
            queue: watchQueue
        )
        source.setEventHandler { [weak self] in
            guard let self else { return }
            let flags = source.data
            if flags.contains(.delete) || flags.contains(.rename) {
                self.setupFileWatcherIfNeededLocked(fileURL: Self.resolveAlertsFileURL())
            }
            Task { @MainActor in
                self.scheduleAlertScan(forceAlertID: nil, immediate: false)
            }
        }
        source.setCancelHandler {
            close(fd)
        }

        Task { @MainActor in
            self.fileSource?.cancel()
            self.fileSource = source
            self.fileFD = fd
            self.watchedFileInode = inode
        }
        source.resume()
    }

    private func teardownFileWatcherLocked() {
        fileSource?.cancel()
        fileSource = nil
        fileFD = -1
        watchedFileInode = 0
    }

    private func teardownDirWatcherLocked() {
        dirSource?.cancel()
        dirSource = nil
        dirFD = -1
    }

    // MARK: - Alert Reading, Cursor & Delivery

    private func bootstrapCursorAndCheckFreshAlerts() {
        let alerts = Self.readAlertsFromDisk()
        let defaults = UserDefaults.standard
        let hasSavedCursor = defaults.object(forKey: Self.lastNotifiedTimestampKey) != nil

        guard !hasSavedCursor else {
            // Cursor already initialized: deliver only brand-new fresh alerts (e.g., daemon cold wake).
            let cutoff = Date().addingTimeInterval(-Self.freshStartupWindowSeconds)
            let lastTS = defaults.double(forKey: Self.lastNotifiedTimestampKey)
            let lastID = defaults.string(forKey: Self.lastNotifiedAlertIDKey)
            let freshNew = filterUnnotifiedAlerts(alerts, lastID: lastID, lastTimestamp: lastTS)
                .filter { $0.timestamp >= cutoff }

            if !freshNew.isEmpty {
                advanceCursor(to: alerts)
                deliverNotification(for: freshNew)
            } else {
                advanceCursor(to: alerts)
            }
            return
        }

        // First run after upgrade: seed cursor to existing latest alert so historical alerts do not flood.
        if let newest = alerts.max(by: { $0.timestamp < $1.timestamp }) {
            defaults.set(newest.id, forKey: Self.lastNotifiedAlertIDKey)
            defaults.set(newest.timestamp.timeIntervalSince1970, forKey: Self.lastNotifiedTimestampKey)
            notifiedIDs.formUnion(alerts.map(\.id))
        } else {
            defaults.set(Date().timeIntervalSince1970, forKey: Self.lastNotifiedTimestampKey)
        }
    }

    private func scheduleAlertScan(forceAlertID: String?, immediate: Bool) {
        pendingScanWorkItem?.cancel()
        let item = DispatchWorkItem { [weak self] in
            Task { @MainActor in
                self?.scanAndDeliverNewAlerts(forceAlertID: forceAlertID)
            }
        }
        pendingScanWorkItem = item
        if immediate {
            watchQueue.async(execute: item)
        } else {
            watchQueue.asyncAfter(deadline: .now() + Self.debounceInterval, execute: item)
        }
    }

    private func scanAndDeliverNewAlerts(forceAlertID: String?) {
        let alerts = Self.readAlertsFromDisk()
        guard !alerts.isEmpty else { return }

        let defaults = UserDefaults.standard
        let lastTS = defaults.double(forKey: Self.lastNotifiedTimestampKey)
        let lastID = defaults.string(forKey: Self.lastNotifiedAlertIDKey)

        var newAlerts = filterUnnotifiedAlerts(alerts, lastID: lastID, lastTimestamp: lastTS)

        if newAlerts.isEmpty, let forceID = forceAlertID, !forceID.isEmpty, !notifiedIDs.contains(forceID) {
            if let matched = alerts.first(where: { $0.id == forceID }) {
                newAlerts = [matched]
            }
        }

        guard !newAlerts.isEmpty else { return }

        advanceCursor(to: alerts)
        for alert in newAlerts {
            notifiedIDs.insert(alert.id)
        }
        if notifiedIDs.count > 500 {
            let recentIDs = Set(alerts.suffix(200).map(\.id))
            notifiedIDs = recentIDs
        }

        deliverNotification(for: newAlerts)

        if let vm = viewModel {
            Task {
                await vm.refreshSentinelAlerts()
                await vm.refreshSentinelStatus()
            }
        }
    }

    private func filterUnnotifiedAlerts(
        _ alerts: [SentinelAlert],
        lastID: String?,
        lastTimestamp: TimeInterval
    ) -> [SentinelAlert] {
        if let lastID, !lastID.isEmpty, let idx = alerts.lastIndex(where: { $0.id == lastID }) {
            let tail = alerts.suffix(from: alerts.index(after: idx))
            return tail.filter { !notifiedIDs.contains($0.id) }
        }
        return alerts.filter { alert in
            !notifiedIDs.contains(alert.id) && alert.timestamp.timeIntervalSince1970 > lastTimestamp + 0.001
        }
    }

    private func advanceCursor(to alerts: [SentinelAlert]) {
        guard let latest = alerts.last else { return }
        let defaults = UserDefaults.standard
        let maxTS = max(
            defaults.double(forKey: Self.lastNotifiedTimestampKey),
            latest.timestamp.timeIntervalSince1970
        )
        defaults.set(latest.id, forKey: Self.lastNotifiedAlertIDKey)
        defaults.set(maxTS, forKey: Self.lastNotifiedTimestampKey)
    }

    private func deliverNotification(for alerts: [SentinelAlert]) {
        guard isRunningInAppBundle, let rep = selectRepresentative(from: alerts) else { return }

        let lang = viewModel?.appLanguage ?? .system
        let content = UNMutableNotificationContent()
        content.title = L10n.string(.sentinelNotificationTitle, lang: lang)

        let subtitle = rep.title.trimmingCharacters(in: .whitespacesAndNewlines)
        content.subtitle = subtitle.isEmpty ? rep.category : subtitle

        let repBody = rep.detail.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? rep.path
            : rep.detail.trimmingCharacters(in: .whitespacesAndNewlines)

        if alerts.count == 1 {
            content.body = repBody
        } else {
            content.body = String(
                format: L10n.string(.sentinelNotificationMultiFormat, lang: lang),
                alerts.count,
                repBody
            )
        }

        content.sound = .default
        content.threadIdentifier = "com.riskcontrol.sentinel"
        content.userInfo = [
            "alert_id": rep.id,
            "category": rep.category,
            "path": rep.path
        ]
        if rep.riskLevel == .critical || rep.riskLevel == .high {
            content.interruptionLevel = .timeSensitive
        } else {
            content.interruptionLevel = .active
        }

        let request = UNNotificationRequest(
            identifier: "riskcontrol.sentinel.\(rep.id)",
            content: content,
            trigger: nil
        )

        let center = UNUserNotificationCenter.current()
        Task { @MainActor in
            let settings = await center.notificationSettings()
            switch settings.authorizationStatus {
            case .authorized, .provisional:
                try? await center.add(request)
            case .notDetermined:
                if (try? await center.requestAuthorization(options: [.alert, .sound, .badge])) == true {
                    try? await center.add(request)
                }
            default:
                break
            }
        }
    }

    private func selectRepresentative(from alerts: [SentinelAlert]) -> SentinelAlert? {
        alerts.max { lhs, rhs in
            let lRank = riskSeverityRank(lhs.riskLevel)
            let rRank = riskSeverityRank(rhs.riskLevel)
            if lRank != rRank {
                return lRank < rRank
            }
            return lhs.timestamp < rhs.timestamp
        }
    }

    private func riskSeverityRank(_ level: RiskLevel) -> Int {
        switch level {
        case .critical: return 4
        case .high: return 3
        case .medium: return 2
        case .low: return 1
        case .info: return 0
        }
    }

    private nonisolated static func readAlertsFromDisk() -> [SentinelAlert] {
        let url = resolveAlertsFileURL()
        guard let data = try? Data(contentsOf: url),
              let content = String(data: data, encoding: .utf8) else {
            return []
        }

        let decoder = JSONDecoder.riskControlDecoder
        var out: [SentinelAlert] = []
        for rawLine in content.split(whereSeparator: \.isNewline) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, let lineData = trimmed.data(using: .utf8) else { continue }
            if let alert = try? decoder.decode(SentinelAlert.self, from: lineData) {
                out.append(alert)
            }
        }
        return out
    }
}
