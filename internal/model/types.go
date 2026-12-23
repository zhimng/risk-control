package model

import (
	"context"
	"time"
)

type RiskLevel string

const (
	RiskCritical RiskLevel = "critical"
	RiskHigh     RiskLevel = "high"
	RiskMedium   RiskLevel = "medium"
	RiskLow      RiskLevel = "low"
	RiskInfo     RiskLevel = "info"
)

type ScanOptions struct {
	HomeDir  string // defaults to os.UserHomeDir() if empty
	RootDir  string // defaults to "/" if empty (allows test fixture root override)
	Language string // e.g. "zh-Hans" or "en"
}

type Scanner interface {
	Name() string
	Scan(ctx context.Context, opts ScanOptions) (ScanFragment, error)
}

type Finding struct {
	ID          string    `json:"id"`
	Scanner     string    `json:"scanner"`
	Category    string    `json:"category"`
	RiskLevel   RiskLevel `json:"risk_level"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Path        string    `json:"path,omitempty"`
	Evidence    string    `json:"evidence,omitempty"`
	Remediation string    `json:"remediation,omitempty"`
}

type PersistenceItem struct {
	ID          string    `json:"id"`
	Category    string    `json:"category"` // "user_launch_agent", "system_launch_agent", "launch_daemon", "cron", "shell_rc", "listening_port", "network_process"
	Name        string    `json:"name"`
	Path        string    `json:"path"`
	Command     string    `json:"command,omitempty"`
	Hash        string    `json:"hash,omitempty"`
	Signed      bool      `json:"signed"`
	Signer      string    `json:"signer,omitempty"`
	RunAtLoad   bool      `json:"run_at_load,omitempty"`
	PID         int       `json:"pid,omitempty"`
	Address     string    `json:"address,omitempty"`
	RiskLevel   RiskLevel `json:"risk_level"`
	Reason      string    `json:"reason,omitempty"`
	TrustStatus string    `json:"trust_status,omitempty"` // "", "trusted", "changed"
}

type SoftwareAsset struct {
	ID             string    `json:"id"`
	Ecosystem      string    `json:"ecosystem"` // "macos_app", "homebrew_formula", "homebrew_cask", "npm_global", "npx_cache", "uv_tool", "pipx", "local_bin"
	Name           string    `json:"name"`
	Version        string    `json:"version,omitempty"`
	Path           string    `json:"path"`
	SizeBytes      int64     `json:"size_bytes,omitempty"`
	LastModified   time.Time `json:"last_modified,omitempty"`
	HasInstallHook bool      `json:"has_install_hook,omitempty"`
	Signed         *bool     `json:"signed,omitempty"`
	Stale          bool      `json:"stale,omitempty"`
	RiskLevel      RiskLevel `json:"risk_level"`
	Notes          string    `json:"notes,omitempty"`
}

type AIAsset struct {
	ID         string    `json:"id"`
	Client     string    `json:"client"`     // "antigravity", "claude", "cursor", "codex", "windsurf", "agents_shared"
	AssetType  string    `json:"asset_type"` // "mcp_server", "skill", "plugin", "hook", "sidecar"
	Name       string    `json:"name"`
	ConfigPath string    `json:"config_path"`
	Command    string    `json:"command,omitempty"`
	Args       []string  `json:"args,omitempty"`
	Transport  string    `json:"transport,omitempty"` // "stdio", "sse", "http"
	Unpinned   bool      `json:"unpinned,omitempty"`
	EnvKeys    []string  `json:"env_keys,omitempty"` // ONLY variable names, NEVER secret values!
	RiskLevel  RiskLevel `json:"risk_level"`
	Notes      string    `json:"notes,omitempty"`
}

type CredentialCheck struct {
	ID          string    `json:"id"`
	Category    string    `json:"category"` // "1password", "mcp_secret", "shell_secret", "ssh_key", "env_file"
	Title       string    `json:"title"`
	Status      string    `json:"status"` // "pass", "warn", "fail", "manual_verify"
	RiskLevel   RiskLevel `json:"risk_level"`
	Path        string    `json:"path,omitempty"`
	Detail      string    `json:"detail"` // strictly masked!
	Remediation string    `json:"remediation,omitempty"`
}

type ScanWarning struct {
	Scanner string `json:"scanner"`
	Path    string `json:"path,omitempty"`
	Message string `json:"message"`
}

type ScanFragment struct {
	Findings         []Finding         `json:"findings,omitempty"`
	PersistenceItems []PersistenceItem `json:"persistence_items,omitempty"`
	SoftwareAssets   []SoftwareAsset   `json:"software_assets,omitempty"`
	AIAssets         []AIAsset         `json:"ai_assets,omitempty"`
	CredentialChecks []CredentialCheck `json:"credential_checks,omitempty"`
	Warnings         []ScanWarning     `json:"warnings,omitempty"`
}

type DiffEntry struct {
	ChangeType string `json:"change_type"` // "added", "modified", "removed"
	Domain     string `json:"domain"`      // "persistence", "software", "ai_asset", "finding"
	ID         string `json:"id"`
	Name       string `json:"name"`
	Path       string `json:"path,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

type BaselineDiff struct {
	BaselineID    string      `json:"baseline_id"`
	BaselineTime  time.Time   `json:"baseline_time"`
	HasBaseline   bool        `json:"has_baseline"`
	AddedCount    int         `json:"added_count"`
	ModifiedCount int         `json:"modified_count"`
	RemovedCount  int         `json:"removed_count"`
	Entries       []DiffEntry `json:"entries,omitempty"`
}

type RiskSummary struct {
	SecurityScore    int            `json:"security_score"`
	CriticalCount    int            `json:"critical_count"`
	HighCount        int            `json:"high_count"`
	MediumCount      int            `json:"medium_count"`
	LowCount         int            `json:"low_count"`
	PersistenceCount int            `json:"persistence_count"`
	SoftwareCount    int            `json:"software_count"`
	AIAssetCount     int            `json:"ai_asset_count"`
	CredIssueCount   int            `json:"cred_issue_count"`
	ByDimension      map[string]int `json:"by_dimension"` // keys: "latent_risk", "software_sprawl", "ai_supply_chain", "ai_shadow_assets", "credential_safety"
}

type ScanReport struct {
	ReportID         string            `json:"report_id"`
	GeneratedAt      time.Time         `json:"generated_at"`
	DurationMs       int64             `json:"duration_ms"`
	Language         string            `json:"language,omitempty"`
	Hostname         string            `json:"hostname"`
	OSVersion        string            `json:"os_version"`
	Arch             string            `json:"arch"`
	Summary          RiskSummary       `json:"summary"`
	Findings         []Finding         `json:"findings"`
	PersistenceItems []PersistenceItem `json:"persistence_items"`
	SoftwareAssets   []SoftwareAsset   `json:"software_assets"`
	AIAssets         []AIAsset         `json:"ai_assets"`
	CredentialChecks []CredentialCheck `json:"credential_checks"`
	Warnings         []ScanWarning     `json:"warnings"`
	BaselineDiff     BaselineDiff      `json:"baseline_diff"`
}

type BaselineMeta struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	Score     int       `json:"score"`
	ItemCount int       `json:"item_count"`
}

type TrustedBinary struct {
	Path      string    `json:"path"`
	Hash      string    `json:"hash"`
	Name      string    `json:"name,omitempty"`
	TrustedAt time.Time `json:"trusted_at"`
}

type PolicyConfig struct {
	InterceptMode   string          `json:"intercept_mode"` // "A" (record_all_prompt_high_risk) or "B" (prompt_all_ai_installs)
	RecordAllAI     bool            `json:"record_all_ai"`
	PromptHighRisk  bool            `json:"prompt_high_risk"`
	ProtectedPaths  []string        `json:"protected_paths"`
	TrustedBinaries []TrustedBinary `json:"trusted_binaries,omitempty"`
	Language        string          `json:"language"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

type CleanupRequest struct {
	Action string `json:"action"`           // "remove_asset" or "purge_npx_cache"
	Domain string `json:"domain,omitempty"` // "software" or "ai_asset"
	ID     string `json:"id,omitempty"`
}

type CleanupItem struct {
	Domain      string `json:"domain"`
	ID          string `json:"id"`
	Name        string `json:"name"`
	Path        string `json:"path"`
	Operation   string `json:"operation"` // "quarantine_move", "edit_config", "uninstall_cmd"
	SizeBytes   int64  `json:"size_bytes,omitempty"`
	Description string `json:"description"`
}

type CleanupPlan struct {
	Action       string        `json:"action"`
	Items        []CleanupItem `json:"items"`
	ReclaimBytes int64         `json:"reclaim_bytes"`
	CanRestore   bool          `json:"can_restore"`
	Notes        []string      `json:"notes,omitempty"`
}

type CleanupResult struct {
	Success        bool      `json:"success"`
	Action         string    `json:"action"`
	BackupID       string    `json:"backup_id,omitempty"`
	BackupPath     string    `json:"backup_path,omitempty"`
	ReclaimedBytes int64     `json:"reclaimed_bytes"`
	CleanedCount   int       `json:"cleaned_count"`
	Message        string    `json:"message"`
	CompletedAt    time.Time `json:"completed_at"`
}

type BackupMeta struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	Action    string    `json:"action"`
	Summary   string    `json:"summary"`
	ItemCount int       `json:"item_count"`
	SizeBytes int64     `json:"size_bytes"`
	Restored  bool      `json:"restored"`
}

type ShimStatus struct {
	Enabled        bool     `json:"enabled"`
	ShimDir        string   `json:"shim_dir"`
	ShellRCPath    string   `json:"shell_rc_path"`
	ShellRCPaths   []string `json:"shell_rc_paths"`
	MissingRCPaths []string `json:"missing_rc_paths"` // startup files without the managed PATH block
	ManagedTools   []string `json:"managed_tools"`
	ActiveTools    []string `json:"active_tools"`
	BinaryPath     string   `json:"binary_path"`
	InterceptMode  string   `json:"intercept_mode"`
}

// ShimShellCheck is the result of resolving the managed tools in one real shell.
type ShimShellCheck struct {
	Shell    string   `json:"shell"` // for example "zsh -l"
	OK       bool     `json:"ok"`
	Bypassed []string `json:"bypassed"` // "tool: path" for tools that do not resolve to a shim
	Error    string   `json:"error,omitempty"`
}

type InstallEvent struct {
	ID           string    `json:"id"`
	Timestamp    time.Time `json:"timestamp"`
	Tool         string    `json:"tool"`
	Args         []string  `json:"args"`
	CommandLine  string    `json:"command_line"`
	WorkingDir   string    `json:"working_dir,omitempty"`
	Packages     []string  `json:"packages,omitempty"`
	IsGlobal     bool      `json:"is_global"`
	CallerType   string    `json:"caller_type"` // "ai" or "human"
	AIAgent      string    `json:"ai_agent,omitempty"`
	ProcessChain string    `json:"process_chain,omitempty"`
	RiskLevel    RiskLevel `json:"risk_level"`
	Reasons      []string  `json:"reasons,omitempty"`
	Decision     string    `json:"decision"` // "allowed", "approved_by_user", "denied_by_user", "blocked_timeout", "blocked_policy"
	ExitCode     int       `json:"exit_code"`
	RolledBack   bool      `json:"rolled_back"`
}

type InterceptEval struct {
	Tool        string    `json:"tool"`
	CommandLine string    `json:"command_line"`
	IsInstallOp bool      `json:"is_install_op"`
	Packages    []string  `json:"packages,omitempty"`
	IsGlobal    bool      `json:"is_global"`
	CallerType  string    `json:"caller_type"`
	AIAgent     string    `json:"ai_agent,omitempty"`
	RiskLevel   RiskLevel `json:"risk_level"`
	Reasons     []string  `json:"reasons,omitempty"`
	WouldPrompt bool      `json:"would_prompt"`
	WouldRecord bool      `json:"would_record"`
	Mode        string    `json:"mode"`
	Summary     string    `json:"summary"`
}

type SandboxProfileSpec struct {
	Preset           string   `json:"preset"`             // "standard" or "strict"
	WorkDir          string   `json:"work_dir,omitempty"` // allowed read/write workspace dir
	NetworkMode      string   `json:"network_mode"`       // "outbound", "loopback", or "none"
	ExtraReadPaths   []string `json:"extra_read_paths,omitempty"`
	ExtraWritePaths  []string `json:"extra_write_paths,omitempty"`
	ExtraDeniedPaths []string `json:"extra_denied_paths,omitempty"`
}

type SandboxProfileResult struct {
	Preset       string   `json:"preset"`
	NetworkMode  string   `json:"network_mode"`
	WorkDir      string   `json:"work_dir,omitempty"`
	DeniedPaths  []string `json:"denied_paths"`
	WritableDirs []string `json:"writable_dirs"`
	SBPL         string   `json:"sbpl"`
	Summary      string   `json:"summary"`
}

type SandboxAccessEval struct {
	Operation   string `json:"operation"` // "file-read", "file-write", "network"
	Target      string `json:"target"`
	Allowed     bool   `json:"allowed"`
	MatchedRule string `json:"matched_rule"`
	Reason      string `json:"reason"`
	Preset      string `json:"preset"`
}

type MCPWrapStatus struct {
	AssetID         string   `json:"asset_id"`
	Client          string   `json:"client"`
	Name            string   `json:"name"`
	ConfigPath      string   `json:"config_path"`
	Transport       string   `json:"transport"`
	CurrentCommand  string   `json:"current_command"`
	CurrentArgs     []string `json:"current_args,omitempty"`
	IsWrapped       bool     `json:"is_wrapped"`
	Preset          string   `json:"preset,omitempty"`
	WorkDir         string   `json:"work_dir,omitempty"`
	OriginalCommand string   `json:"original_command,omitempty"`
	OriginalArgs    []string `json:"original_args,omitempty"`
	Eligible        bool     `json:"eligible"`
	Reason          string   `json:"reason,omitempty"`
}

type MCPWrapResult struct {
	Success    bool      `json:"success"`
	AssetID    string    `json:"asset_id"`
	Name       string    `json:"name"`
	ConfigPath string    `json:"config_path"`
	IsWrapped  bool      `json:"is_wrapped"`
	Preset     string    `json:"preset,omitempty"`
	WorkDir    string    `json:"work_dir,omitempty"`
	BackupID   string    `json:"backup_id,omitempty"`
	Message    string    `json:"message"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type SentinelWatchedTarget struct {
	Path     string `json:"path"`
	Category string `json:"category"` // "launch_agent", "launch_daemon", "shell_rc", "mcp_config", "ssh_config", "canary"
	SHA256   string `json:"sha256,omitempty"`
}

type SentinelStatus struct {
	Enabled         bool                    `json:"enabled"`
	Running         bool                    `json:"running"`
	PID             int                     `json:"pid,omitempty"`
	LaunchAgentPath string                  `json:"launch_agent_path"`
	IntervalSeconds int                     `json:"interval_seconds"`
	CanaryEnabled   bool                    `json:"canary_enabled"`
	CanaryPath      string                  `json:"canary_path,omitempty"`
	WatchedCount    int                     `json:"watched_count"`
	WatchedTargets  []SentinelWatchedTarget `json:"watched_targets,omitempty"`
	AlertCount      int                     `json:"alert_count"`
	LastCheckAt     time.Time               `json:"last_check_at,omitempty"`
}

type SentinelAlert struct {
	ID          string    `json:"id"`
	Timestamp   time.Time `json:"timestamp"`
	ChangeType  string    `json:"change_type"` // "added", "modified", "removed", "canary_triggered"
	Category    string    `json:"category"`    // "launch_agent", "launch_daemon", "shell_rc", "mcp_config", "ssh_config", "canary"
	RiskLevel   RiskLevel `json:"risk_level"`
	Title       string    `json:"title"`
	Detail      string    `json:"detail"`
	Path        string    `json:"path"`
	OldHash     string    `json:"old_hash,omitempty"`
	NewHash     string    `json:"new_hash,omitempty"`
	Remediation string    `json:"remediation,omitempty"`
}
