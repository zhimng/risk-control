import Foundation

enum RiskLevel: String, Codable, CaseIterable, Hashable, Comparable {
    case critical
    case high
    case medium
    case low
    case info

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = (try? container.decode(String.self))?.lowercased() ?? "info"
        self = RiskLevel(rawValue: raw) ?? .info
    }

    var sortOrder: Int {
        switch self {
        case .critical: return 0
        case .high: return 1
        case .medium: return 2
        case .low: return 3
        case .info: return 4
        }
    }

    static func < (lhs: RiskLevel, rhs: RiskLevel) -> Bool {
        lhs.sortOrder < rhs.sortOrder
    }
}

struct Finding: Codable, Identifiable, Hashable {
    let id: String
    let scanner: String
    let category: String
    let riskLevel: RiskLevel
    let title: String
    let description: String
    let path: String?
    let evidence: String?
    let remediation: String?

    enum CodingKeys: String, CodingKey {
        case id, scanner, category
        case riskLevel = "risk_level"
        case title, description, path, evidence, remediation
    }

    init(
        id: String,
        scanner: String,
        category: String,
        riskLevel: RiskLevel,
        title: String,
        description: String,
        path: String? = nil,
        evidence: String? = nil,
        remediation: String? = nil
    ) {
        self.id = id
        self.scanner = scanner
        self.category = category
        self.riskLevel = riskLevel
        self.title = title
        self.description = description
        self.path = path
        self.evidence = evidence
        self.remediation = remediation
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? UUID().uuidString
        scanner = try c.decodeIfPresent(String.self, forKey: .scanner) ?? ""
        category = try c.decodeIfPresent(String.self, forKey: .category) ?? ""
        riskLevel = try c.decodeIfPresent(RiskLevel.self, forKey: .riskLevel) ?? .info
        title = try c.decodeIfPresent(String.self, forKey: .title) ?? ""
        description = try c.decodeIfPresent(String.self, forKey: .description) ?? ""
        path = try c.decodeIfPresent(String.self, forKey: .path)
        evidence = try c.decodeIfPresent(String.self, forKey: .evidence)
        remediation = try c.decodeIfPresent(String.self, forKey: .remediation)
    }
}

struct PersistenceItem: Codable, Identifiable, Hashable {
    let id: String
    let category: String
    let name: String
    let path: String
    let command: String?
    let hash: String?
    let signed: Bool
    let signer: String?
    let runAtLoad: Bool
    let pid: Int?
    let address: String?
    let riskLevel: RiskLevel
    let reason: String?
    let trustStatus: String?

    enum CodingKeys: String, CodingKey {
        case id, category, name, path, command, hash, signed, signer
        case runAtLoad = "run_at_load"
        case pid, address
        case riskLevel = "risk_level"
        case reason
        case trustStatus = "trust_status"
    }

    init(
        id: String,
        category: String,
        name: String,
        path: String,
        command: String? = nil,
        hash: String? = nil,
        signed: Bool = false,
        signer: String? = nil,
        runAtLoad: Bool = false,
        pid: Int? = nil,
        address: String? = nil,
        riskLevel: RiskLevel,
        reason: String? = nil,
        trustStatus: String? = nil
    ) {
        self.id = id
        self.category = category
        self.name = name
        self.path = path
        self.command = command
        self.hash = hash
        self.signed = signed
        self.signer = signer
        self.runAtLoad = runAtLoad
        self.pid = pid
        self.address = address
        self.riskLevel = riskLevel
        self.reason = reason
        self.trustStatus = trustStatus
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? UUID().uuidString
        category = try c.decodeIfPresent(String.self, forKey: .category) ?? ""
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        path = try c.decodeIfPresent(String.self, forKey: .path) ?? ""
        command = try c.decodeIfPresent(String.self, forKey: .command)
        hash = try c.decodeIfPresent(String.self, forKey: .hash)
        signed = try c.decodeIfPresent(Bool.self, forKey: .signed) ?? false
        signer = try c.decodeIfPresent(String.self, forKey: .signer)
        runAtLoad = try c.decodeIfPresent(Bool.self, forKey: .runAtLoad) ?? false
        pid = try c.decodeIfPresent(Int.self, forKey: .pid)
        address = try c.decodeIfPresent(String.self, forKey: .address)
        riskLevel = try c.decodeIfPresent(RiskLevel.self, forKey: .riskLevel) ?? .info
        reason = try c.decodeIfPresent(String.self, forKey: .reason)
        trustStatus = try c.decodeIfPresent(String.self, forKey: .trustStatus)
    }
}

struct SoftwareAsset: Codable, Identifiable, Hashable {
    let id: String
    let ecosystem: String
    let name: String
    let version: String?
    let path: String
    let sizeBytes: Int64?
    let lastModified: Date?
    let hasInstallHook: Bool
    let signed: Bool?
    let stale: Bool
    let riskLevel: RiskLevel
    let notes: String?

    enum CodingKeys: String, CodingKey {
        case id, ecosystem, name, version, path
        case sizeBytes = "size_bytes"
        case lastModified = "last_modified"
        case hasInstallHook = "has_install_hook"
        case signed, stale
        case riskLevel = "risk_level"
        case notes
    }

    init(
        id: String,
        ecosystem: String,
        name: String,
        version: String? = nil,
        path: String,
        sizeBytes: Int64? = nil,
        lastModified: Date? = nil,
        hasInstallHook: Bool = false,
        signed: Bool? = nil,
        stale: Bool = false,
        riskLevel: RiskLevel,
        notes: String? = nil
    ) {
        self.id = id
        self.ecosystem = ecosystem
        self.name = name
        self.version = version
        self.path = path
        self.sizeBytes = sizeBytes
        self.lastModified = lastModified
        self.hasInstallHook = hasInstallHook
        self.signed = signed
        self.stale = stale
        self.riskLevel = riskLevel
        self.notes = notes
    }

    var isCleanable: Bool {
        switch ecosystem {
        case "npx_cache", "local_bin", "uv_tool", "pipx", "npm_global", "homebrew_formula", "homebrew_cask":
            return true
        case "macos_app":
            let expanded = NSString(string: path).expandingTildeInPath
            return !expanded.hasPrefix("/System/")
        default:
            return false
        }
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? UUID().uuidString
        ecosystem = try c.decodeIfPresent(String.self, forKey: .ecosystem) ?? ""
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        version = try c.decodeIfPresent(String.self, forKey: .version)
        path = try c.decodeIfPresent(String.self, forKey: .path) ?? ""
        sizeBytes = try c.decodeIfPresent(Int64.self, forKey: .sizeBytes)
        lastModified = try c.decodeIfPresent(Date.self, forKey: .lastModified)
        hasInstallHook = try c.decodeIfPresent(Bool.self, forKey: .hasInstallHook) ?? false
        signed = try c.decodeIfPresent(Bool.self, forKey: .signed)
        stale = try c.decodeIfPresent(Bool.self, forKey: .stale) ?? false
        riskLevel = try c.decodeIfPresent(RiskLevel.self, forKey: .riskLevel) ?? .info
        notes = try c.decodeIfPresent(String.self, forKey: .notes)
    }
}

struct AIAsset: Codable, Identifiable, Hashable {
    let id: String
    let client: String
    let assetType: String
    let name: String
    let configPath: String
    let command: String?
    let args: [String]
    let transport: String?
    let unpinned: Bool
    let envKeys: [String]
    let riskLevel: RiskLevel
    let notes: String?

    enum CodingKeys: String, CodingKey {
        case id, client
        case assetType = "asset_type"
        case name
        case configPath = "config_path"
        case command, args, transport, unpinned
        case envKeys = "env_keys"
        case riskLevel = "risk_level"
        case notes
    }

    init(
        id: String,
        client: String,
        assetType: String,
        name: String,
        configPath: String,
        command: String? = nil,
        args: [String] = [],
        transport: String? = nil,
        unpinned: Bool = false,
        envKeys: [String] = [],
        riskLevel: RiskLevel,
        notes: String? = nil
    ) {
        self.id = id
        self.client = client
        self.assetType = assetType
        self.name = name
        self.configPath = configPath
        self.command = command
        self.args = args
        self.transport = transport
        self.unpinned = unpinned
        self.envKeys = envKeys
        self.riskLevel = riskLevel
        self.notes = notes
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? UUID().uuidString
        client = try c.decodeIfPresent(String.self, forKey: .client) ?? ""
        assetType = try c.decodeIfPresent(String.self, forKey: .assetType) ?? ""
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        configPath = try c.decodeIfPresent(String.self, forKey: .configPath) ?? ""
        command = try c.decodeIfPresent(String.self, forKey: .command)
        args = try c.decodeIfPresent([String].self, forKey: .args) ?? []
        transport = try c.decodeIfPresent(String.self, forKey: .transport)
        unpinned = try c.decodeIfPresent(Bool.self, forKey: .unpinned) ?? false
        envKeys = try c.decodeIfPresent([String].self, forKey: .envKeys) ?? []
        riskLevel = try c.decodeIfPresent(RiskLevel.self, forKey: .riskLevel) ?? .info
        notes = try c.decodeIfPresent(String.self, forKey: .notes)
    }
}

struct CredentialCheck: Codable, Identifiable, Hashable {
    let id: String
    let category: String
    let title: String
    let status: String
    let riskLevel: RiskLevel
    let path: String?
    let detail: String
    let remediation: String?

    enum CodingKeys: String, CodingKey {
        case id, category, title, status
        case riskLevel = "risk_level"
        case path, detail, remediation
    }

    init(
        id: String,
        category: String,
        title: String,
        status: String,
        riskLevel: RiskLevel,
        path: String? = nil,
        detail: String,
        remediation: String? = nil
    ) {
        self.id = id
        self.category = category
        self.title = title
        self.status = status
        self.riskLevel = riskLevel
        self.path = path
        self.detail = detail
        self.remediation = remediation
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? UUID().uuidString
        category = try c.decodeIfPresent(String.self, forKey: .category) ?? ""
        title = try c.decodeIfPresent(String.self, forKey: .title) ?? ""
        status = try c.decodeIfPresent(String.self, forKey: .status) ?? "warn"
        riskLevel = try c.decodeIfPresent(RiskLevel.self, forKey: .riskLevel) ?? .info
        path = try c.decodeIfPresent(String.self, forKey: .path)
        detail = try c.decodeIfPresent(String.self, forKey: .detail) ?? ""
        remediation = try c.decodeIfPresent(String.self, forKey: .remediation)
    }
}

struct ScanWarning: Codable, Identifiable, Hashable {
    var id: String { "\(scanner):\(path ?? ""):\(message)" }
    let scanner: String
    let path: String?
    let message: String

    init(scanner: String, path: String? = nil, message: String) {
        self.scanner = scanner
        self.path = path
        self.message = message
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        scanner = try c.decodeIfPresent(String.self, forKey: .scanner) ?? ""
        path = try c.decodeIfPresent(String.self, forKey: .path)
        message = try c.decodeIfPresent(String.self, forKey: .message) ?? ""
    }
}

struct DiffEntry: Codable, Identifiable, Hashable {
    let changeType: String
    let domain: String
    let id: String
    let name: String
    let path: String?
    let detail: String?

    enum CodingKeys: String, CodingKey {
        case changeType = "change_type"
        case domain, id, name, path, detail
    }

    init(changeType: String, domain: String, id: String, name: String, path: String? = nil, detail: String? = nil) {
        self.changeType = changeType
        self.domain = domain
        self.id = id
        self.name = name
        self.path = path
        self.detail = detail
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        changeType = try c.decodeIfPresent(String.self, forKey: .changeType) ?? ""
        domain = try c.decodeIfPresent(String.self, forKey: .domain) ?? ""
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? UUID().uuidString
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        path = try c.decodeIfPresent(String.self, forKey: .path)
        detail = try c.decodeIfPresent(String.self, forKey: .detail)
    }
}

struct BaselineDiff: Codable, Hashable {
    let baselineId: String
    let baselineTime: Date?
    let hasBaseline: Bool
    let addedCount: Int
    let modifiedCount: Int
    let removedCount: Int
    let entries: [DiffEntry]

    enum CodingKeys: String, CodingKey {
        case baselineId = "baseline_id"
        case baselineTime = "baseline_time"
        case hasBaseline = "has_baseline"
        case addedCount = "added_count"
        case modifiedCount = "modified_count"
        case removedCount = "removed_count"
        case entries
    }

    init(
        baselineId: String = "",
        baselineTime: Date? = nil,
        hasBaseline: Bool = false,
        addedCount: Int = 0,
        modifiedCount: Int = 0,
        removedCount: Int = 0,
        entries: [DiffEntry] = []
    ) {
        self.baselineId = baselineId
        self.baselineTime = baselineTime
        self.hasBaseline = hasBaseline
        self.addedCount = addedCount
        self.modifiedCount = modifiedCount
        self.removedCount = removedCount
        self.entries = entries
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        baselineId = try c.decodeIfPresent(String.self, forKey: .baselineId) ?? ""
        baselineTime = try c.decodeIfPresent(Date.self, forKey: .baselineTime)
        hasBaseline = try c.decodeIfPresent(Bool.self, forKey: .hasBaseline) ?? false
        addedCount = try c.decodeIfPresent(Int.self, forKey: .addedCount) ?? 0
        modifiedCount = try c.decodeIfPresent(Int.self, forKey: .modifiedCount) ?? 0
        removedCount = try c.decodeIfPresent(Int.self, forKey: .removedCount) ?? 0
        entries = try c.decodeIfPresent([DiffEntry].self, forKey: .entries) ?? []
    }
}

struct RiskSummary: Codable, Hashable {
    let securityScore: Int
    let criticalCount: Int
    let highCount: Int
    let mediumCount: Int
    let lowCount: Int
    let persistenceCount: Int
    let softwareCount: Int
    let aiAssetCount: Int
    let credIssueCount: Int
    let byDimension: [String: Int]

    enum CodingKeys: String, CodingKey {
        case securityScore = "security_score"
        case criticalCount = "critical_count"
        case highCount = "high_count"
        case mediumCount = "medium_count"
        case lowCount = "low_count"
        case persistenceCount = "persistence_count"
        case softwareCount = "software_count"
        case aiAssetCount = "ai_asset_count"
        case credIssueCount = "cred_issue_count"
        case byDimension = "by_dimension"
    }

    init(
        securityScore: Int = 0,
        criticalCount: Int = 0,
        highCount: Int = 0,
        mediumCount: Int = 0,
        lowCount: Int = 0,
        persistenceCount: Int = 0,
        softwareCount: Int = 0,
        aiAssetCount: Int = 0,
        credIssueCount: Int = 0,
        byDimension: [String: Int] = [:]
    ) {
        self.securityScore = securityScore
        self.criticalCount = criticalCount
        self.highCount = highCount
        self.mediumCount = mediumCount
        self.lowCount = lowCount
        self.persistenceCount = persistenceCount
        self.softwareCount = softwareCount
        self.aiAssetCount = aiAssetCount
        self.credIssueCount = credIssueCount
        self.byDimension = byDimension
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        securityScore = try c.decodeIfPresent(Int.self, forKey: .securityScore) ?? 0
        criticalCount = try c.decodeIfPresent(Int.self, forKey: .criticalCount) ?? 0
        highCount = try c.decodeIfPresent(Int.self, forKey: .highCount) ?? 0
        mediumCount = try c.decodeIfPresent(Int.self, forKey: .mediumCount) ?? 0
        lowCount = try c.decodeIfPresent(Int.self, forKey: .lowCount) ?? 0
        persistenceCount = try c.decodeIfPresent(Int.self, forKey: .persistenceCount) ?? 0
        softwareCount = try c.decodeIfPresent(Int.self, forKey: .softwareCount) ?? 0
        aiAssetCount = try c.decodeIfPresent(Int.self, forKey: .aiAssetCount) ?? 0
        credIssueCount = try c.decodeIfPresent(Int.self, forKey: .credIssueCount) ?? 0
        byDimension = try c.decodeIfPresent([String: Int].self, forKey: .byDimension) ?? [:]
    }
}

struct ScanReport: Codable, Hashable {
    let reportId: String
    let generatedAt: Date
    let durationMs: Int64
    let hostname: String
    let osVersion: String
    let arch: String
    let language: String?
    let summary: RiskSummary
    let findings: [Finding]
    let persistenceItems: [PersistenceItem]
    let softwareAssets: [SoftwareAsset]
    let aiAssets: [AIAsset]
    let credentialChecks: [CredentialCheck]
    let warnings: [ScanWarning]
    let baselineDiff: BaselineDiff

    enum CodingKeys: String, CodingKey {
        case reportId = "report_id"
        case generatedAt = "generated_at"
        case durationMs = "duration_ms"
        case hostname
        case osVersion = "os_version"
        case arch, language, summary, findings
        case persistenceItems = "persistence_items"
        case softwareAssets = "software_assets"
        case aiAssets = "ai_assets"
        case credentialChecks = "credential_checks"
        case warnings
        case baselineDiff = "baseline_diff"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        reportId = try c.decodeIfPresent(String.self, forKey: .reportId) ?? ""
        generatedAt = try c.decodeIfPresent(Date.self, forKey: .generatedAt) ?? Date()
        durationMs = try c.decodeIfPresent(Int64.self, forKey: .durationMs) ?? 0
        hostname = try c.decodeIfPresent(String.self, forKey: .hostname) ?? ""
        osVersion = try c.decodeIfPresent(String.self, forKey: .osVersion) ?? ""
        arch = try c.decodeIfPresent(String.self, forKey: .arch) ?? ""
        language = try c.decodeIfPresent(String.self, forKey: .language)
        summary = try c.decodeIfPresent(RiskSummary.self, forKey: .summary) ?? RiskSummary()
        findings = try c.decodeIfPresent([Finding].self, forKey: .findings) ?? []
        persistenceItems = try c.decodeIfPresent([PersistenceItem].self, forKey: .persistenceItems) ?? []
        softwareAssets = try c.decodeIfPresent([SoftwareAsset].self, forKey: .softwareAssets) ?? []
        aiAssets = try c.decodeIfPresent([AIAsset].self, forKey: .aiAssets) ?? []
        credentialChecks = try c.decodeIfPresent([CredentialCheck].self, forKey: .credentialChecks) ?? []
        warnings = try c.decodeIfPresent([ScanWarning].self, forKey: .warnings) ?? []
        baselineDiff = try c.decodeIfPresent(BaselineDiff.self, forKey: .baselineDiff) ?? BaselineDiff()
    }
}

struct BaselineMeta: Codable, Identifiable, Hashable {
    let id: String
    let createdAt: Date
    let score: Int
    let itemCount: Int

    enum CodingKeys: String, CodingKey {
        case id
        case createdAt = "created_at"
        case score
        case itemCount = "item_count"
    }

    init(id: String, createdAt: Date, score: Int, itemCount: Int) {
        self.id = id
        self.createdAt = createdAt
        self.score = score
        self.itemCount = itemCount
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? UUID().uuidString
        createdAt = try c.decodeIfPresent(Date.self, forKey: .createdAt) ?? Date()
        score = try c.decodeIfPresent(Int.self, forKey: .score) ?? 0
        itemCount = try c.decodeIfPresent(Int.self, forKey: .itemCount) ?? 0
    }
}

struct TrustedBinary: Codable, Identifiable, Hashable {
    var id: String { path }
    let path: String
    let hash: String
    let name: String?
    let trustedAt: Date

    enum CodingKeys: String, CodingKey {
        case path, hash, name
        case trustedAt = "trusted_at"
    }

    init(
        path: String,
        hash: String,
        name: String? = nil,
        trustedAt: Date = Date()
    ) {
        self.path = path
        self.hash = hash
        self.name = name
        self.trustedAt = trustedAt
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        path = try c.decodeIfPresent(String.self, forKey: .path) ?? ""
        hash = try c.decodeIfPresent(String.self, forKey: .hash) ?? ""
        name = try c.decodeIfPresent(String.self, forKey: .name)
        trustedAt = try c.decodeIfPresent(Date.self, forKey: .trustedAt) ?? Date()
    }
}

struct TrustRemoveResult: Codable, Hashable {
    let removed: Bool
    let path: String

    init(removed: Bool = false, path: String = "") {
        self.removed = removed
        self.path = path
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        removed = try c.decodeIfPresent(Bool.self, forKey: .removed) ?? false
        path = try c.decodeIfPresent(String.self, forKey: .path) ?? ""
    }
}

struct PolicyConfig: Codable, Hashable {
    var interceptMode: String
    var recordAllAI: Bool
    var promptHighRisk: Bool
    var protectedPaths: [String]
    var trustedBinaries: [TrustedBinary]
    var language: String?
    var updatedAt: Date?

    enum CodingKeys: String, CodingKey {
        case interceptMode = "intercept_mode"
        case recordAllAI = "record_all_ai"
        case promptHighRisk = "prompt_high_risk"
        case protectedPaths = "protected_paths"
        case trustedBinaries = "trusted_binaries"
        case language
        case updatedAt = "updated_at"
    }

    static let `default` = PolicyConfig(
        interceptMode: "A",
        recordAllAI: true,
        promptHighRisk: true,
        protectedPaths: [
            "~/.ssh",
            "~/.aws",
            "~/Library/Keychains",
            "~/Library/Group Containers/2BUA8C4S2C.com.1password",
            "~/Library/Application Support/1Password"
        ],
        trustedBinaries: [],
        language: "zh-Hans",
        updatedAt: nil
    )

    init(
        interceptMode: String,
        recordAllAI: Bool,
        promptHighRisk: Bool,
        protectedPaths: [String],
        trustedBinaries: [TrustedBinary] = [],
        language: String? = nil,
        updatedAt: Date? = nil
    ) {
        self.interceptMode = interceptMode
        self.recordAllAI = recordAllAI
        self.promptHighRisk = promptHighRisk
        self.protectedPaths = protectedPaths
        self.trustedBinaries = trustedBinaries
        self.language = language
        self.updatedAt = updatedAt
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        interceptMode = try c.decodeIfPresent(String.self, forKey: .interceptMode) ?? "A"
        recordAllAI = try c.decodeIfPresent(Bool.self, forKey: .recordAllAI) ?? true
        promptHighRisk = try c.decodeIfPresent(Bool.self, forKey: .promptHighRisk) ?? true
        protectedPaths = try c.decodeIfPresent([String].self, forKey: .protectedPaths) ?? []
        trustedBinaries = try c.decodeIfPresent([TrustedBinary].self, forKey: .trustedBinaries) ?? []
        language = try c.decodeIfPresent(String.self, forKey: .language)
        updatedAt = try c.decodeIfPresent(Date.self, forKey: .updatedAt)
    }
}

struct CleanupRequest: Codable, Hashable {
    let action: String
    let domain: String?
    let id: String?

    init(action: String, domain: String? = nil, id: String? = nil) {
        self.action = action
        self.domain = domain
        self.id = id
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        action = try c.decodeIfPresent(String.self, forKey: .action) ?? ""
        domain = try c.decodeIfPresent(String.self, forKey: .domain)
        id = try c.decodeIfPresent(String.self, forKey: .id)
    }
}

struct CleanupItem: Codable, Identifiable, Hashable {
    let domain: String
    let id: String
    let name: String
    let path: String
    let operation: String
    let sizeBytes: Int64
    let description: String

    enum CodingKeys: String, CodingKey {
        case domain, id, name, path, operation
        case sizeBytes = "size_bytes"
        case description
    }

    init(
        domain: String,
        id: String,
        name: String,
        path: String,
        operation: String,
        sizeBytes: Int64 = 0,
        description: String = ""
    ) {
        self.domain = domain
        self.id = id
        self.name = name
        self.path = path
        self.operation = operation
        self.sizeBytes = sizeBytes
        self.description = description
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        domain = try c.decodeIfPresent(String.self, forKey: .domain) ?? ""
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? UUID().uuidString
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        path = try c.decodeIfPresent(String.self, forKey: .path) ?? ""
        operation = try c.decodeIfPresent(String.self, forKey: .operation) ?? ""
        sizeBytes = try c.decodeIfPresent(Int64.self, forKey: .sizeBytes) ?? 0
        description = try c.decodeIfPresent(String.self, forKey: .description) ?? ""
    }
}

struct CleanupPlan: Codable, Hashable {
    let action: String
    let items: [CleanupItem]
    let reclaimBytes: Int64
    let canRestore: Bool
    let notes: [String]

    enum CodingKeys: String, CodingKey {
        case action, items
        case reclaimBytes = "reclaim_bytes"
        case canRestore = "can_restore"
        case notes
    }

    init(
        action: String,
        items: [CleanupItem] = [],
        reclaimBytes: Int64 = 0,
        canRestore: Bool = false,
        notes: [String] = []
    ) {
        self.action = action
        self.items = items
        self.reclaimBytes = reclaimBytes
        self.canRestore = canRestore
        self.notes = notes
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        action = try c.decodeIfPresent(String.self, forKey: .action) ?? ""
        items = try c.decodeIfPresent([CleanupItem].self, forKey: .items) ?? []
        reclaimBytes = try c.decodeIfPresent(Int64.self, forKey: .reclaimBytes) ?? 0
        canRestore = try c.decodeIfPresent(Bool.self, forKey: .canRestore) ?? false
        notes = try c.decodeIfPresent([String].self, forKey: .notes) ?? []
    }
}

struct CleanupResult: Codable, Hashable {
    let success: Bool
    let action: String
    let backupId: String?
    let backupPath: String?
    let reclaimedBytes: Int64
    let cleanedCount: Int
    let message: String
    let completedAt: Date

    enum CodingKeys: String, CodingKey {
        case success, action
        case backupId = "backup_id"
        case backupPath = "backup_path"
        case reclaimedBytes = "reclaimed_bytes"
        case cleanedCount = "cleaned_count"
        case message
        case completedAt = "completed_at"
    }

    init(
        success: Bool,
        action: String,
        backupId: String? = nil,
        backupPath: String? = nil,
        reclaimedBytes: Int64 = 0,
        cleanedCount: Int = 0,
        message: String = "",
        completedAt: Date = Date()
    ) {
        self.success = success
        self.action = action
        self.backupId = backupId
        self.backupPath = backupPath
        self.reclaimedBytes = reclaimedBytes
        self.cleanedCount = cleanedCount
        self.message = message
        self.completedAt = completedAt
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        success = try c.decodeIfPresent(Bool.self, forKey: .success) ?? false
        action = try c.decodeIfPresent(String.self, forKey: .action) ?? ""
        backupId = try c.decodeIfPresent(String.self, forKey: .backupId)
        backupPath = try c.decodeIfPresent(String.self, forKey: .backupPath)
        reclaimedBytes = try c.decodeIfPresent(Int64.self, forKey: .reclaimedBytes) ?? 0
        cleanedCount = try c.decodeIfPresent(Int.self, forKey: .cleanedCount) ?? 0
        message = try c.decodeIfPresent(String.self, forKey: .message) ?? ""
        completedAt = try c.decodeIfPresent(Date.self, forKey: .completedAt) ?? Date()
    }
}

struct BackupMeta: Codable, Identifiable, Hashable {
    let id: String
    let createdAt: Date
    let action: String
    let summary: String
    let itemCount: Int
    let sizeBytes: Int64
    let restored: Bool

    enum CodingKeys: String, CodingKey {
        case id
        case createdAt = "created_at"
        case action, summary
        case itemCount = "item_count"
        case sizeBytes = "size_bytes"
        case restored
    }

    init(
        id: String,
        createdAt: Date = Date(),
        action: String,
        summary: String,
        itemCount: Int = 0,
        sizeBytes: Int64 = 0,
        restored: Bool = false
    ) {
        self.id = id
        self.createdAt = createdAt
        self.action = action
        self.summary = summary
        self.itemCount = itemCount
        self.sizeBytes = sizeBytes
        self.restored = restored
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? UUID().uuidString
        createdAt = try c.decodeIfPresent(Date.self, forKey: .createdAt) ?? Date()
        action = try c.decodeIfPresent(String.self, forKey: .action) ?? ""
        summary = try c.decodeIfPresent(String.self, forKey: .summary) ?? ""
        itemCount = try c.decodeIfPresent(Int.self, forKey: .itemCount) ?? 0
        sizeBytes = try c.decodeIfPresent(Int64.self, forKey: .sizeBytes) ?? 0
        restored = try c.decodeIfPresent(Bool.self, forKey: .restored) ?? false
    }
}

struct ShimStatus: Codable, Hashable {
    let enabled: Bool
    let shimDir: String
    let shellRcPath: String
    let managedTools: [String]
    let activeTools: [String]
    let binaryPath: String
    let interceptMode: String

    enum CodingKeys: String, CodingKey {
        case enabled
        case shimDir = "shim_dir"
        case shellRcPath = "shell_rc_path"
        case managedTools = "managed_tools"
        case activeTools = "active_tools"
        case binaryPath = "binary_path"
        case interceptMode = "intercept_mode"
    }

    init(
        enabled: Bool = false,
        shimDir: String = "",
        shellRcPath: String = "",
        managedTools: [String] = [],
        activeTools: [String] = [],
        binaryPath: String = "",
        interceptMode: String = "A"
    ) {
        self.enabled = enabled
        self.shimDir = shimDir
        self.shellRcPath = shellRcPath
        self.managedTools = managedTools
        self.activeTools = activeTools
        self.binaryPath = binaryPath
        self.interceptMode = interceptMode
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        shimDir = try c.decodeIfPresent(String.self, forKey: .shimDir) ?? ""
        shellRcPath = try c.decodeIfPresent(String.self, forKey: .shellRcPath) ?? ""
        managedTools = try c.decodeIfPresent([String].self, forKey: .managedTools) ?? []
        activeTools = try c.decodeIfPresent([String].self, forKey: .activeTools) ?? []
        binaryPath = try c.decodeIfPresent(String.self, forKey: .binaryPath) ?? ""
        interceptMode = try c.decodeIfPresent(String.self, forKey: .interceptMode) ?? "A"
    }
}

struct InstallEvent: Codable, Identifiable, Hashable {
    let id: String
    let timestamp: Date
    let tool: String
    let args: [String]
    let commandLine: String
    let workingDir: String?
    let packages: [String]
    let isGlobal: Bool
    let callerType: String
    let aiAgent: String?
    let processChain: String?
    let riskLevel: RiskLevel
    let reasons: [String]
    let decision: String
    let exitCode: Int
    let rolledBack: Bool

    enum CodingKeys: String, CodingKey {
        case id, timestamp, tool, args
        case commandLine = "command_line"
        case workingDir = "working_dir"
        case packages
        case isGlobal = "is_global"
        case callerType = "caller_type"
        case aiAgent = "ai_agent"
        case processChain = "process_chain"
        case riskLevel = "risk_level"
        case reasons, decision
        case exitCode = "exit_code"
        case rolledBack = "rolled_back"
    }

    init(
        id: String,
        timestamp: Date = Date(),
        tool: String,
        args: [String] = [],
        commandLine: String,
        workingDir: String? = nil,
        packages: [String] = [],
        isGlobal: Bool = false,
        callerType: String = "human",
        aiAgent: String? = nil,
        processChain: String? = nil,
        riskLevel: RiskLevel = .info,
        reasons: [String] = [],
        decision: String = "allowed",
        exitCode: Int = 0,
        rolledBack: Bool = false
    ) {
        self.id = id
        self.timestamp = timestamp
        self.tool = tool
        self.args = args
        self.commandLine = commandLine
        self.workingDir = workingDir
        self.packages = packages
        self.isGlobal = isGlobal
        self.callerType = callerType
        self.aiAgent = aiAgent
        self.processChain = processChain
        self.riskLevel = riskLevel
        self.reasons = reasons
        self.decision = decision
        self.exitCode = exitCode
        self.rolledBack = rolledBack
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? UUID().uuidString
        timestamp = try c.decodeIfPresent(Date.self, forKey: .timestamp) ?? Date()
        tool = try c.decodeIfPresent(String.self, forKey: .tool) ?? ""
        args = try c.decodeIfPresent([String].self, forKey: .args) ?? []
        commandLine = try c.decodeIfPresent(String.self, forKey: .commandLine) ?? ""
        workingDir = try c.decodeIfPresent(String.self, forKey: .workingDir)
        packages = try c.decodeIfPresent([String].self, forKey: .packages) ?? []
        isGlobal = try c.decodeIfPresent(Bool.self, forKey: .isGlobal) ?? false
        callerType = try c.decodeIfPresent(String.self, forKey: .callerType) ?? "human"
        aiAgent = try c.decodeIfPresent(String.self, forKey: .aiAgent)
        processChain = try c.decodeIfPresent(String.self, forKey: .processChain)
        riskLevel = try c.decodeIfPresent(RiskLevel.self, forKey: .riskLevel) ?? .info
        reasons = try c.decodeIfPresent([String].self, forKey: .reasons) ?? []
        decision = try c.decodeIfPresent(String.self, forKey: .decision) ?? "allowed"
        exitCode = try c.decodeIfPresent(Int.self, forKey: .exitCode) ?? 0
        rolledBack = try c.decodeIfPresent(Bool.self, forKey: .rolledBack) ?? false
    }
}

struct InterceptEval: Codable, Hashable {
    let tool: String
    let commandLine: String
    let isInstallOp: Bool
    let packages: [String]
    let isGlobal: Bool
    let callerType: String
    let aiAgent: String?
    let riskLevel: RiskLevel
    let reasons: [String]
    let wouldPrompt: Bool
    let wouldRecord: Bool
    let mode: String
    let summary: String

    enum CodingKeys: String, CodingKey {
        case tool
        case commandLine = "command_line"
        case isInstallOp = "is_install_op"
        case packages
        case isGlobal = "is_global"
        case callerType = "caller_type"
        case aiAgent = "ai_agent"
        case riskLevel = "risk_level"
        case reasons
        case wouldPrompt = "would_prompt"
        case wouldRecord = "would_record"
        case mode, summary
    }

    init(
        tool: String,
        commandLine: String,
        isInstallOp: Bool = false,
        packages: [String] = [],
        isGlobal: Bool = false,
        callerType: String = "human",
        aiAgent: String? = nil,
        riskLevel: RiskLevel = .info,
        reasons: [String] = [],
        wouldPrompt: Bool = false,
        wouldRecord: Bool = false,
        mode: String = "A",
        summary: String = ""
    ) {
        self.tool = tool
        self.commandLine = commandLine
        self.isInstallOp = isInstallOp
        self.packages = packages
        self.isGlobal = isGlobal
        self.callerType = callerType
        self.aiAgent = aiAgent
        self.riskLevel = riskLevel
        self.reasons = reasons
        self.wouldPrompt = wouldPrompt
        self.wouldRecord = wouldRecord
        self.mode = mode
        self.summary = summary
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        tool = try c.decodeIfPresent(String.self, forKey: .tool) ?? ""
        commandLine = try c.decodeIfPresent(String.self, forKey: .commandLine) ?? ""
        isInstallOp = try c.decodeIfPresent(Bool.self, forKey: .isInstallOp) ?? false
        packages = try c.decodeIfPresent([String].self, forKey: .packages) ?? []
        isGlobal = try c.decodeIfPresent(Bool.self, forKey: .isGlobal) ?? false
        callerType = try c.decodeIfPresent(String.self, forKey: .callerType) ?? "human"
        aiAgent = try c.decodeIfPresent(String.self, forKey: .aiAgent)
        riskLevel = try c.decodeIfPresent(RiskLevel.self, forKey: .riskLevel) ?? .info
        reasons = try c.decodeIfPresent([String].self, forKey: .reasons) ?? []
        wouldPrompt = try c.decodeIfPresent(Bool.self, forKey: .wouldPrompt) ?? false
        wouldRecord = try c.decodeIfPresent(Bool.self, forKey: .wouldRecord) ?? false
        mode = try c.decodeIfPresent(String.self, forKey: .mode) ?? "A"
        summary = try c.decodeIfPresent(String.self, forKey: .summary) ?? ""
    }
}

enum InspectorSelection: Identifiable, Hashable {
    case finding(Finding)
    case persistence(PersistenceItem)
    case software(SoftwareAsset)
    case aiAsset(AIAsset)
    case credential(CredentialCheck)
    case warning(ScanWarning)
    case diffEntry(DiffEntry)
    case ledgerEvent(InstallEvent)
    case sentinelAlert(SentinelAlert)

    var id: String {
        switch self {
        case .finding(let item): return "finding:\(item.id)"
        case .persistence(let item): return "persistence:\(item.id)"
        case .software(let item): return "software:\(item.id)"
        case .aiAsset(let item): return "ai:\(item.id)"
        case .credential(let item): return "cred:\(item.id)"
        case .warning(let item): return "warn:\(item.id)"
        case .diffEntry(let item): return "diff:\(item.domain):\(item.id):\(item.changeType)"
        case .ledgerEvent(let item): return "ledger:\(item.id)"
        case .sentinelAlert(let item): return "sentinel:\(item.id)"
        }
    }
}

// MARK: - Phase 3: Seatbelt Kernel Sandbox & Background Sentinel

struct SandboxProfileSpec: Codable, Hashable {
    var preset: String
    var workDir: String?
    var networkMode: String
    var extraReadPaths: [String]
    var extraWritePaths: [String]
    var extraDeniedPaths: [String]

    enum CodingKeys: String, CodingKey {
        case preset
        case workDir = "work_dir"
        case networkMode = "network_mode"
        case extraReadPaths = "extra_read_paths"
        case extraWritePaths = "extra_write_paths"
        case extraDeniedPaths = "extra_denied_paths"
    }

    init(
        preset: String = "standard",
        workDir: String? = nil,
        networkMode: String = "outbound",
        extraReadPaths: [String] = [],
        extraWritePaths: [String] = [],
        extraDeniedPaths: [String] = []
    ) {
        self.preset = preset
        self.workDir = workDir
        self.networkMode = networkMode
        self.extraReadPaths = extraReadPaths
        self.extraWritePaths = extraWritePaths
        self.extraDeniedPaths = extraDeniedPaths
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        preset = try c.decodeIfPresent(String.self, forKey: .preset) ?? "standard"
        workDir = try c.decodeIfPresent(String.self, forKey: .workDir)
        networkMode = try c.decodeIfPresent(String.self, forKey: .networkMode) ?? "outbound"
        extraReadPaths = try c.decodeIfPresent([String].self, forKey: .extraReadPaths) ?? []
        extraWritePaths = try c.decodeIfPresent([String].self, forKey: .extraWritePaths) ?? []
        extraDeniedPaths = try c.decodeIfPresent([String].self, forKey: .extraDeniedPaths) ?? []
    }
}

struct SandboxProfileResult: Codable, Hashable {
    let preset: String
    let networkMode: String
    let workDir: String?
    let deniedPaths: [String]
    let writableDirs: [String]
    let sbpl: String
    let summary: String

    enum CodingKeys: String, CodingKey {
        case preset
        case networkMode = "network_mode"
        case workDir = "work_dir"
        case deniedPaths = "denied_paths"
        case writableDirs = "writable_dirs"
        case sbpl, summary
    }

    init(
        preset: String = "standard",
        networkMode: String = "outbound",
        workDir: String? = nil,
        deniedPaths: [String] = [],
        writableDirs: [String] = [],
        sbpl: String = "",
        summary: String = ""
    ) {
        self.preset = preset
        self.networkMode = networkMode
        self.workDir = workDir
        self.deniedPaths = deniedPaths
        self.writableDirs = writableDirs
        self.sbpl = sbpl
        self.summary = summary
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        preset = try c.decodeIfPresent(String.self, forKey: .preset) ?? "standard"
        networkMode = try c.decodeIfPresent(String.self, forKey: .networkMode) ?? "outbound"
        workDir = try c.decodeIfPresent(String.self, forKey: .workDir)
        deniedPaths = try c.decodeIfPresent([String].self, forKey: .deniedPaths) ?? []
        writableDirs = try c.decodeIfPresent([String].self, forKey: .writableDirs) ?? []
        sbpl = try c.decodeIfPresent(String.self, forKey: .sbpl) ?? ""
        summary = try c.decodeIfPresent(String.self, forKey: .summary) ?? ""
    }
}

struct SandboxAccessEval: Codable, Hashable {
    let operation: String
    let target: String
    let allowed: Bool
    let matchedRule: String
    let reason: String
    let preset: String

    enum CodingKeys: String, CodingKey {
        case operation, target, allowed
        case matchedRule = "matched_rule"
        case reason, preset
    }

    init(
        operation: String = "file-read",
        target: String = "",
        allowed: Bool = false,
        matchedRule: String = "",
        reason: String = "",
        preset: String = "standard"
    ) {
        self.operation = operation
        self.target = target
        self.allowed = allowed
        self.matchedRule = matchedRule
        self.reason = reason
        self.preset = preset
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        operation = try c.decodeIfPresent(String.self, forKey: .operation) ?? ""
        target = try c.decodeIfPresent(String.self, forKey: .target) ?? ""
        allowed = try c.decodeIfPresent(Bool.self, forKey: .allowed) ?? false
        matchedRule = try c.decodeIfPresent(String.self, forKey: .matchedRule) ?? ""
        reason = try c.decodeIfPresent(String.self, forKey: .reason) ?? ""
        preset = try c.decodeIfPresent(String.self, forKey: .preset) ?? "standard"
    }
}

struct MCPWrapStatus: Codable, Identifiable, Hashable {
    var id: String { assetId }
    let assetId: String
    let client: String
    let name: String
    let configPath: String
    let transport: String
    let currentCommand: String
    let currentArgs: [String]
    let isWrapped: Bool
    let preset: String?
    let workDir: String?
    let originalCommand: String?
    let originalArgs: [String]
    let eligible: Bool
    let reason: String?

    enum CodingKeys: String, CodingKey {
        case assetId = "asset_id"
        case client, name
        case configPath = "config_path"
        case transport
        case currentCommand = "current_command"
        case currentArgs = "current_args"
        case isWrapped = "is_wrapped"
        case preset
        case workDir = "work_dir"
        case originalCommand = "original_command"
        case originalArgs = "original_args"
        case eligible, reason
    }

    init(
        assetId: String,
        client: String = "",
        name: String = "",
        configPath: String = "",
        transport: String = "stdio",
        currentCommand: String = "",
        currentArgs: [String] = [],
        isWrapped: Bool = false,
        preset: String? = nil,
        workDir: String? = nil,
        originalCommand: String? = nil,
        originalArgs: [String] = [],
        eligible: Bool = true,
        reason: String? = nil
    ) {
        self.assetId = assetId
        self.client = client
        self.name = name
        self.configPath = configPath
        self.transport = transport
        self.currentCommand = currentCommand
        self.currentArgs = currentArgs
        self.isWrapped = isWrapped
        self.preset = preset
        self.workDir = workDir
        self.originalCommand = originalCommand
        self.originalArgs = originalArgs
        self.eligible = eligible
        self.reason = reason
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        assetId = try c.decodeIfPresent(String.self, forKey: .assetId) ?? UUID().uuidString
        client = try c.decodeIfPresent(String.self, forKey: .client) ?? ""
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        configPath = try c.decodeIfPresent(String.self, forKey: .configPath) ?? ""
        transport = try c.decodeIfPresent(String.self, forKey: .transport) ?? ""
        currentCommand = try c.decodeIfPresent(String.self, forKey: .currentCommand) ?? ""
        currentArgs = try c.decodeIfPresent([String].self, forKey: .currentArgs) ?? []
        isWrapped = try c.decodeIfPresent(Bool.self, forKey: .isWrapped) ?? false
        preset = try c.decodeIfPresent(String.self, forKey: .preset)
        workDir = try c.decodeIfPresent(String.self, forKey: .workDir)
        originalCommand = try c.decodeIfPresent(String.self, forKey: .originalCommand)
        originalArgs = try c.decodeIfPresent([String].self, forKey: .originalArgs) ?? []
        eligible = try c.decodeIfPresent(Bool.self, forKey: .eligible) ?? false
        reason = try c.decodeIfPresent(String.self, forKey: .reason)
    }
}

struct MCPWrapResult: Codable, Hashable {
    let success: Bool
    let assetId: String
    let name: String
    let configPath: String
    let isWrapped: Bool
    let preset: String?
    let backupId: String?
    let message: String
    let updatedAt: Date

    enum CodingKeys: String, CodingKey {
        case success
        case assetId = "asset_id"
        case name
        case configPath = "config_path"
        case isWrapped = "is_wrapped"
        case preset
        case backupId = "backup_id"
        case message
        case updatedAt = "updated_at"
    }

    init(
        success: Bool = false,
        assetId: String = "",
        name: String = "",
        configPath: String = "",
        isWrapped: Bool = false,
        preset: String? = nil,
        backupId: String? = nil,
        message: String = "",
        updatedAt: Date = Date()
    ) {
        self.success = success
        self.assetId = assetId
        self.name = name
        self.configPath = configPath
        self.isWrapped = isWrapped
        self.preset = preset
        self.backupId = backupId
        self.message = message
        self.updatedAt = updatedAt
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        success = try c.decodeIfPresent(Bool.self, forKey: .success) ?? false
        assetId = try c.decodeIfPresent(String.self, forKey: .assetId) ?? ""
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        configPath = try c.decodeIfPresent(String.self, forKey: .configPath) ?? ""
        isWrapped = try c.decodeIfPresent(Bool.self, forKey: .isWrapped) ?? false
        preset = try c.decodeIfPresent(String.self, forKey: .preset)
        backupId = try c.decodeIfPresent(String.self, forKey: .backupId)
        message = try c.decodeIfPresent(String.self, forKey: .message) ?? ""
        updatedAt = try c.decodeIfPresent(Date.self, forKey: .updatedAt) ?? Date()
    }
}

struct SentinelWatchedTarget: Codable, Hashable, Identifiable {
    var id: String { path }
    let path: String
    let category: String
    let sha256: String?
}

struct SentinelStatus: Codable, Hashable {
    let enabled: Bool
    let running: Bool
    let pid: Int?
    let launchAgentPath: String
    let intervalSeconds: Int
    let canaryEnabled: Bool
    let canaryPath: String?
    let watchedCount: Int
    let watchedTargets: [SentinelWatchedTarget]
    let alertCount: Int
    let lastCheckAt: Date?

    func withBundledAgentState(enabled: Bool, running overrideRunning: Bool? = nil, launchAgentPath overridePath: String? = nil) -> SentinelStatus {
        SentinelStatus(
            enabled: enabled,
            running: overrideRunning ?? running,
            pid: (overrideRunning == false) ? nil : pid,
            launchAgentPath: overridePath ?? launchAgentPath,
            intervalSeconds: intervalSeconds,
            canaryEnabled: canaryEnabled,
            canaryPath: canaryPath,
            watchedCount: watchedCount,
            watchedTargets: watchedTargets,
            alertCount: alertCount,
            lastCheckAt: lastCheckAt
        )
    }

    enum CodingKeys: String, CodingKey {
        case enabled, running, pid
        case launchAgentPath = "launch_agent_path"
        case intervalSeconds = "interval_seconds"
        case canaryEnabled = "canary_enabled"
        case canaryPath = "canary_path"
        case watchedCount = "watched_count"
        case watchedTargets = "watched_targets"
        case alertCount = "alert_count"
        case lastCheckAt = "last_check_at"
    }

    init(
        enabled: Bool = false,
        running: Bool = false,
        pid: Int? = nil,
        launchAgentPath: String = "",
        intervalSeconds: Int = 5,
        canaryEnabled: Bool = false,
        canaryPath: String? = nil,
        watchedCount: Int = 0,
        watchedTargets: [SentinelWatchedTarget] = [],
        alertCount: Int = 0,
        lastCheckAt: Date? = nil
    ) {
        self.enabled = enabled
        self.running = running
        self.pid = pid
        self.launchAgentPath = launchAgentPath
        self.intervalSeconds = intervalSeconds
        self.canaryEnabled = canaryEnabled
        self.canaryPath = canaryPath
        self.watchedCount = watchedCount
        self.watchedTargets = watchedTargets
        self.alertCount = alertCount
        self.lastCheckAt = lastCheckAt
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        running = try c.decodeIfPresent(Bool.self, forKey: .running) ?? false
        pid = try c.decodeIfPresent(Int.self, forKey: .pid)
        launchAgentPath = try c.decodeIfPresent(String.self, forKey: .launchAgentPath) ?? ""
        intervalSeconds = try c.decodeIfPresent(Int.self, forKey: .intervalSeconds) ?? 5
        canaryEnabled = try c.decodeIfPresent(Bool.self, forKey: .canaryEnabled) ?? false
        canaryPath = try c.decodeIfPresent(String.self, forKey: .canaryPath)
        watchedCount = try c.decodeIfPresent(Int.self, forKey: .watchedCount) ?? 0
        watchedTargets = try c.decodeIfPresent([SentinelWatchedTarget].self, forKey: .watchedTargets) ?? []
        alertCount = try c.decodeIfPresent(Int.self, forKey: .alertCount) ?? 0
        if let decodedDate = try c.decodeIfPresent(Date.self, forKey: .lastCheckAt),
           decodedDate.timeIntervalSince1970 > 0 {
            lastCheckAt = decodedDate
        } else {
            lastCheckAt = nil
        }
    }
}

struct SentinelAlert: Codable, Identifiable, Hashable {
    let id: String
    let timestamp: Date
    let changeType: String
    let category: String
    let riskLevel: RiskLevel
    let title: String
    let detail: String
    let path: String
    let oldHash: String?
    let newHash: String?
    let remediation: String?

    enum CodingKeys: String, CodingKey {
        case id, timestamp
        case changeType = "change_type"
        case category
        case riskLevel = "risk_level"
        case title, detail, path
        case oldHash = "old_hash"
        case newHash = "new_hash"
        case remediation
    }

    init(
        id: String,
        timestamp: Date = Date(),
        changeType: String = "modified",
        category: String = "",
        riskLevel: RiskLevel = .high,
        title: String = "",
        detail: String = "",
        path: String = "",
        oldHash: String? = nil,
        newHash: String? = nil,
        remediation: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.changeType = changeType
        self.category = category
        self.riskLevel = riskLevel
        self.title = title
        self.detail = detail
        self.path = path
        self.oldHash = oldHash
        self.newHash = newHash
        self.remediation = remediation
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? UUID().uuidString
        timestamp = try c.decodeIfPresent(Date.self, forKey: .timestamp) ?? Date()
        changeType = try c.decodeIfPresent(String.self, forKey: .changeType) ?? ""
        category = try c.decodeIfPresent(String.self, forKey: .category) ?? ""
        riskLevel = try c.decodeIfPresent(RiskLevel.self, forKey: .riskLevel) ?? .info
        title = try c.decodeIfPresent(String.self, forKey: .title) ?? ""
        detail = try c.decodeIfPresent(String.self, forKey: .detail) ?? ""
        path = try c.decodeIfPresent(String.self, forKey: .path) ?? ""
        oldHash = try c.decodeIfPresent(String.self, forKey: .oldHash)
        newHash = try c.decodeIfPresent(String.self, forKey: .newHash)
        remediation = try c.decodeIfPresent(String.self, forKey: .remediation)
    }
}

extension JSONDecoder {
    static var riskControlDecoder: JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            let str = try container.decode(String.self)
            if let date = RiskControlDateParser.parse(str) {
                return date
            }
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Invalid ISO8601 date string: \(str)"
            )
        }
        return decoder
    }
}

extension JSONEncoder {
    static var riskControlEncoder: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return encoder
    }
}

enum RiskControlDateParser {
    private static let fractionalFormatter: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()

    private static let standardFormatter: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f
    }()

    static func parse(_ string: String) -> Date? {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return nil }
        if let d = fractionalFormatter.date(from: trimmed) {
            return d
        }
        if let d = standardFormatter.date(from: trimmed) {
            return d
        }
        return nil
    }
}
