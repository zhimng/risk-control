import Foundation

enum EngineClientError: LocalizedError {
    case binaryNotFound([String])
    case commandFailed(command: String, exitCode: Int32, stderr: String)
    case invalidJSON(command: String, underlying: Error)

    var errorDescription: String? {
        switch self {
        case .binaryNotFound(let searched):
            return "Could not locate riskctl binary. Searched: \(searched.joined(separator: ", "))"
        case .commandFailed(let command, let exitCode, let stderr):
            let msg = stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            return msg.isEmpty
                ? "riskctl \(command) failed with exit code \(exitCode)"
                : "riskctl \(command) failed (\(exitCode)): \(msg)"
        case .invalidJSON(let command, let underlying):
            return "Failed to parse JSON from riskctl \(command): \(underlying.localizedDescription)"
        }
    }
}

final class EngineClient: Sendable {
    private let decoder = JSONDecoder.riskControlDecoder
    private let encoder = JSONEncoder.riskControlEncoder

    func resolveBinaryURL() throws -> URL {
        var searched: [String] = []
        let fm = FileManager.default

        // 1. RISKCTL_BIN env var
        if let envBin = ProcessInfo.processInfo.environment["RISKCTL_BIN"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !envBin.isEmpty {
            searched.append(envBin)
            if fm.isExecutableFile(atPath: envBin) {
                return URL(fileURLWithPath: envBin)
            }
        }

        // 2. Bundled inside RiskControl.app/Contents/Helpers/RiskControlCore.app (preferred for macOS Login Items icon)
        let helperBin = Bundle.main.bundleURL
            .appendingPathComponent("Contents/Helpers/RiskControlCore.app/Contents/MacOS/riskcontrol-core")
        searched.append(helperBin.path)
        if fm.isExecutableFile(atPath: helperBin.path) {
            return helperBin
        }

        // 2b. Fallback: RiskControl.app/Contents/MacOS/riskcontrol-core or riskctl
        if let execURL = Bundle.main.executableURL {
            let macOSDir = execURL.deletingLastPathComponent()
            for name in ["riskcontrol-core", "riskctl"] {
                let sibling = macOSDir.appendingPathComponent(name)
                searched.append(sibling.path)
                if fm.isExecutableFile(atPath: sibling.path) {
                    return sibling
                }
            }
        }

        // 3. Workspace ./bin/riskctl
        let cwdBin = URL(fileURLWithPath: fm.currentDirectoryPath)
            .appendingPathComponent("bin")
            .appendingPathComponent("riskctl")
        searched.append(cwdBin.path)
        if fm.isExecutableFile(atPath: cwdBin.path) {
            return cwdBin
        }

        // Fallback check relative to app bundle parent (e.g. dist/RiskControl.app -> ../../bin/riskctl)
        if let bundleURL = Bundle.main.bundleURL as URL? {
            let repoBin = bundleURL
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .appendingPathComponent("bin")
                .appendingPathComponent("riskctl")
            if !searched.contains(repoBin.path) {
                searched.append(repoBin.path)
                if fm.isExecutableFile(atPath: repoBin.path) {
                    return repoBin
                }
            }
        }

        throw EngineClientError.binaryNotFound(searched)
    }

    func fetchReport(lang: String) async throws -> ScanReport {
        do {
            let data = try await run(arguments: ["report", "--json", "--lang", lang])
            return try decode(ScanReport.self, from: data, command: "report --json")
        } catch EngineClientError.commandFailed(_, _, let stderr) where isUnknownCommand(stderr) {
            return try await runScan(lang: lang)
        }
    }

    func runScan(lang: String) async throws -> ScanReport {
        let data = try await run(arguments: ["scan", "--json", "--lang", lang])
        return try decode(ScanReport.self, from: data, command: "scan --json")
    }

    func listBaselines() async throws -> [BaselineMeta] {
        let data = try await run(arguments: ["baseline", "list", "--json"])
        return try decode([BaselineMeta].self, from: data, command: "baseline list --json")
    }

    func saveBaseline(lang: String) async throws -> BaselineMeta {
        let data = try await run(arguments: ["baseline", "save", "--json", "--lang", lang])
        return try decode(BaselineMeta.self, from: data, command: "baseline save --json")
    }

    func fetchPolicy() async throws -> PolicyConfig {
        let data = try await run(arguments: ["policy", "show"])
        return try decode(PolicyConfig.self, from: data, command: "policy show")
    }

    func updatePolicy(_ policy: PolicyConfig) async throws -> PolicyConfig {
        let payload = try encoder.encode(policy)
        do {
            let data = try await run(arguments: ["policy", "update"], stdinData: payload)
            return try decode(PolicyConfig.self, from: data, command: "policy update")
        } catch EngineClientError.commandFailed(_, _, let stderr) where isUnknownCommand(stderr) {
            // Backward-compatible fallback if an older riskctl binary is used
            let data = try await run(arguments: ["policy", "set-mode", policy.interceptMode])
            var updated = try decode(PolicyConfig.self, from: data, command: "policy set-mode")
            if let lang = policy.language, !lang.isEmpty {
                updated = (try? await setPolicyLanguage(lang)) ?? updated
            }
            return updated
        }
    }

    func setPolicyLanguage(_ lang: String) async throws -> PolicyConfig {
        do {
            let data = try await run(arguments: ["policy", "set-lang", lang])
            return try decode(PolicyConfig.self, from: data, command: "policy set-lang")
        } catch EngineClientError.commandFailed(_, _, let stderr) where isUnknownCommand(stderr) {
            var current = try await fetchPolicy()
            current.language = lang
            return try await updatePolicy(current)
        }
    }

    // MARK: - Phase 2: Safe Cleanup & Quarantine Backups

    func previewCleanup(request: CleanupRequest, lang: String) async throws -> CleanupPlan {
        var args = ["cleanup", "preview", "--json", "--lang", lang, "--action", request.action]
        if let domain = request.domain, !domain.isEmpty {
            args.append(contentsOf: ["--domain", domain])
        }
        if let id = request.id, !id.isEmpty {
            args.append(contentsOf: ["--id", id])
        }
        let data = try await run(arguments: args)
        return try decode(CleanupPlan.self, from: data, command: "cleanup preview --json")
    }

    func applyCleanup(request: CleanupRequest, lang: String) async throws -> CleanupResult {
        var args = ["cleanup", "apply", "--json", "--lang", lang, "--action", request.action]
        if let domain = request.domain, !domain.isEmpty {
            args.append(contentsOf: ["--domain", domain])
        }
        if let id = request.id, !id.isEmpty {
            args.append(contentsOf: ["--id", id])
        }
        let data = try await run(arguments: args)
        return try decode(CleanupResult.self, from: data, command: "cleanup apply --json")
    }

    func listBackups() async throws -> [BackupMeta] {
        let data = try await run(arguments: ["cleanup", "backups", "--json"])
        if isNullOrEmptyJSON(data) {
            return []
        }
        return try decode([BackupMeta].self, from: data, command: "cleanup backups --json")
    }

    func restoreBackup(id: String, lang: String) async throws -> CleanupResult {
        let data = try await run(arguments: ["cleanup", "restore", id, "--json", "--lang", lang])
        return try decode(CleanupResult.self, from: data, command: "cleanup restore --json")
    }

    // MARK: - Phase 2: Shim Guard & Interception Gateway

    func fetchShimStatus() async throws -> ShimStatus {
        let data = try await run(arguments: ["shim", "status", "--json"])
        return try decode(ShimStatus.self, from: data, command: "shim status --json")
    }

    func enableShim() async throws -> ShimStatus {
        let data = try await run(arguments: ["shim", "enable", "--json"])
        return try decode(ShimStatus.self, from: data, command: "shim enable --json")
    }

    func disableShim() async throws -> ShimStatus {
        let data = try await run(arguments: ["shim", "disable", "--json"])
        return try decode(ShimStatus.self, from: data, command: "shim disable --json")
    }

    func evaluateIntercept(tool: String, args: [String], callerAI: Bool, lang: String) async throws -> InterceptEval {
        var cliArgs = ["intercept", "evaluate", "--json", "--lang", lang]
        if callerAI {
            cliArgs.append("--caller-ai")
        }
        cliArgs.append("--")
        cliArgs.append(tool)
        cliArgs.append(contentsOf: args)
        let data = try await run(arguments: cliArgs)
        return try decode(InterceptEval.self, from: data, command: "intercept evaluate --json")
    }

    // MARK: - Phase 2: Audit Ledger

    func listLedger(limit: Int = 200) async throws -> [InstallEvent] {
        let data = try await run(arguments: ["ledger", "list", "--json", "--limit", "\(limit)"])
        if isNullOrEmptyJSON(data) {
            return []
        }
        return try decode([InstallEvent].self, from: data, command: "ledger list --json")
    }

    func clearLedger() async throws {
        _ = try await run(arguments: ["ledger", "clear", "--json"])
    }

    // MARK: - Phase 3: Seatbelt Kernel Sandbox & MCP Wrapping

    func fetchSandboxProfile(
        preset: String,
        workDir: String?,
        networkMode: String,
        lang: String
    ) async throws -> SandboxProfileResult {
        var args = ["sandbox", "profile", "--json", "--lang", lang, "--preset", preset, "--net", networkMode]
        if let workDir, !workDir.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            args.append(contentsOf: ["--workdir", workDir.trimmingCharacters(in: .whitespacesAndNewlines)])
        }
        let data = try await run(arguments: args)
        return try decode(SandboxProfileResult.self, from: data, command: "sandbox profile --json")
    }

    func checkSandboxAccess(
        operation: String,
        target: String,
        preset: String,
        workDir: String?,
        networkMode: String,
        lang: String
    ) async throws -> SandboxAccessEval {
        var args = [
            "sandbox", "check", "--json",
            "--lang", lang,
            "--op", operation,
            "--target", target,
            "--preset", preset,
            "--net", networkMode
        ]
        if let workDir, !workDir.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            args.append(contentsOf: ["--workdir", workDir.trimmingCharacters(in: .whitespacesAndNewlines)])
        }
        let data = try await run(arguments: args)
        return try decode(SandboxAccessEval.self, from: data, command: "sandbox check --json")
    }

    func listMCPSandboxStatus(lang: String) async throws -> [MCPWrapStatus] {
        let data = try await run(arguments: ["sandbox", "list-mcp", "--json", "--lang", lang])
        if isNullOrEmptyJSON(data) {
            return []
        }
        return try decode([MCPWrapStatus].self, from: data, command: "sandbox list-mcp --json")
    }

    func wrapMCPSandbox(id: String, preset: String, lang: String) async throws -> MCPWrapResult {
        let data = try await run(arguments: [
            "sandbox", "wrap-mcp", "--json",
            "--lang", lang,
            "--id", id,
            "--preset", preset
        ])
        return try decode(MCPWrapResult.self, from: data, command: "sandbox wrap-mcp --json")
    }

    func unwrapMCPSandbox(id: String, lang: String) async throws -> MCPWrapResult {
        let data = try await run(arguments: [
            "sandbox", "unwrap-mcp", "--json",
            "--lang", lang,
            "--id", id
        ])
        return try decode(MCPWrapResult.self, from: data, command: "sandbox unwrap-mcp --json")
    }

    // MARK: - Phase 3: Background Sentinel & Canary Tripwire

    func fetchSentinelStatus(lang: String) async throws -> SentinelStatus {
        let data = try await run(arguments: ["sentinel", "status", "--json", "--lang", lang])
        return try decode(SentinelStatus.self, from: data, command: "sentinel status --json")
    }

    func enableSentinel(lang: String) async throws -> SentinelStatus {
        let data = try await run(arguments: ["sentinel", "enable", "--json", "--lang", lang])
        return try decode(SentinelStatus.self, from: data, command: "sentinel enable --json")
    }

    func disableSentinel(lang: String) async throws -> SentinelStatus {
        let data = try await run(arguments: ["sentinel", "disable", "--json", "--lang", lang])
        return try decode(SentinelStatus.self, from: data, command: "sentinel disable --json")
    }

    func setSentinelCanary(enabled: Bool, lang: String) async throws -> SentinelStatus {
        let flag = enabled ? "--enable" : "--disable"
        let data = try await run(arguments: ["sentinel", "canary", "--json", flag, "--lang", lang])
        return try decode(SentinelStatus.self, from: data, command: "sentinel canary --json")
    }

    func runSentinelCheck(lang: String) async throws -> [SentinelAlert] {
        let data = try await run(arguments: ["sentinel", "check", "--json", "--lang", lang])
        if isNullOrEmptyJSON(data) {
            return []
        }
        return try decode([SentinelAlert].self, from: data, command: "sentinel check --json")
    }

    func listSentinelAlerts(limit: Int = 200) async throws -> [SentinelAlert] {
        let data = try await run(arguments: ["sentinel", "alerts", "--json", "--limit", "\(limit)"])
        if isNullOrEmptyJSON(data) {
            return []
        }
        return try decode([SentinelAlert].self, from: data, command: "sentinel alerts --json")
    }

    func clearSentinelAlerts() async throws {
        _ = try await run(arguments: ["sentinel", "clear-alerts", "--json"])
    }

    // MARK: - Hash-Pinned Binary Trust

    func listTrustedBinaries() async throws -> [TrustedBinary] {
        let data = try await run(arguments: ["trust", "list", "--json"])
        if isNullOrEmptyJSON(data) {
            return []
        }
        return try decode([TrustedBinary].self, from: data, command: "trust list --json")
    }

    func addTrustedBinary(path: String, name: String, lang: String) async throws -> TrustedBinary {
        var args = ["trust", "add", "--path", path]
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedName.isEmpty {
            args.append(contentsOf: ["--name", trimmedName])
        }
        args.append(contentsOf: ["--lang", lang, "--json"])
        let data = try await run(arguments: args)
        return try decode(TrustedBinary.self, from: data, command: "trust add --json")
    }

    func removeTrustedBinary(path: String) async throws -> TrustRemoveResult {
        let data = try await run(arguments: ["trust", "remove", "--path", path, "--json"])
        return try decode(TrustRemoveResult.self, from: data, command: "trust remove --json")
    }

    static func splitCommandTokens(_ input: String) -> [String] {
        var tokens: [String] = []
        var current = ""
        var quote: Character? = nil
        var escaped = false

        for ch in input {
            if escaped {
                current.append(ch)
                escaped = false
                continue
            }
            if ch == "\\" && quote != "'" {
                escaped = true
                continue
            }
            if let q = quote {
                if ch == q {
                    quote = nil
                } else {
                    current.append(ch)
                }
            } else if ch == "\"" || ch == "'" {
                quote = ch
            } else if ch.isWhitespace {
                if !current.isEmpty {
                    tokens.append(current)
                    current = ""
                }
            } else {
                current.append(ch)
            }
        }
        if !current.isEmpty {
            tokens.append(current)
        }
        return tokens
    }

    private func isNullOrEmptyJSON(_ data: Data) -> Bool {
        guard let str = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) else {
            return true
        }
        return str.isEmpty || str == "null"
    }

    private func isUnknownCommand(_ stderr: String) -> Bool {
        let lower = stderr.lowercased()
        return lower.contains("unknown command") || lower.contains("unknown policy subcommand") || lower.contains("flag provided but not defined")
    }

    private func decode<T: Decodable>(_ type: T.Type, from data: Data, command: String) throws -> T {
        do {
            return try decoder.decode(T.self, from: data)
        } catch {
            throw EngineClientError.invalidJSON(command: command, underlying: error)
        }
    }

    private func run(arguments: [String], stdinData: Data? = nil) async throws -> Data {
        let binaryURL = try resolveBinaryURL()
        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let process = Process()
                process.executableURL = binaryURL
                process.arguments = arguments

                let stdoutPipe = Pipe()
                let stderrPipe = Pipe()
                process.standardOutput = stdoutPipe
                process.standardError = stderrPipe

                var stdinPipe: Pipe?
                if stdinData != nil {
                    let pipe = Pipe()
                    process.standardInput = pipe
                    stdinPipe = pipe
                }

                do {
                    try process.run()
                } catch {
                    try? stdoutPipe.fileHandleForReading.close()
                    try? stderrPipe.fileHandleForReading.close()
                    try? stdinPipe?.fileHandleForWriting.close()
                    continuation.resume(throwing: error)
                    return
                }

                if let stdinData, let stdinPipe {
                    stdinPipe.fileHandleForWriting.write(stdinData)
                    try? stdinPipe.fileHandleForWriting.close()
                }

                // Watchdog guard prevents hung child processes from leaking threads or file descriptors
                let watchdogLock = NSLock()
                var timedOut = false
                let watchdog = DispatchWorkItem {
                    watchdogLock.lock()
                    let shouldTerminate = process.isRunning
                    if shouldTerminate {
                        timedOut = true
                    }
                    watchdogLock.unlock()
                    if shouldTerminate {
                        process.terminate()
                    }
                }
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 45.0, execute: watchdog)

                // Read stdout & stderr concurrently to prevent pipe buffer deadlocks on large JSON
                let group = DispatchGroup()
                var stdoutData = Data()
                var stderrData = Data()

                group.enter()
                DispatchQueue.global(qos: .utility).async {
                    defer {
                        try? stdoutPipe.fileHandleForReading.close()
                        group.leave()
                    }
                    stdoutData = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
                }

                group.enter()
                DispatchQueue.global(qos: .utility).async {
                    defer {
                        try? stderrPipe.fileHandleForReading.close()
                        group.leave()
                    }
                    stderrData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
                }

                process.waitUntilExit()
                watchdog.cancel()
                group.wait()

                watchdogLock.lock()
                let didTimeOut = timedOut
                watchdogLock.unlock()

                if didTimeOut {
                    continuation.resume(throwing: EngineClientError.commandFailed(
                        command: arguments.joined(separator: " "),
                        exitCode: -1,
                        stderr: "subprocess timed out after 45s"
                    ))
                } else if process.terminationStatus == 0 {
                    continuation.resume(returning: stdoutData)
                } else {
                    let errStr = String(data: stderrData, encoding: .utf8) ?? ""
                    continuation.resume(throwing: EngineClientError.commandFailed(
                        command: arguments.joined(separator: " "),
                        exitCode: process.terminationStatus,
                        stderr: errStr
                    ))
                }
            }
        }
    }
}
