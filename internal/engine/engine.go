package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"riskcontrol/internal/baseline"
	"riskcontrol/internal/cleanup"
	"riskcontrol/internal/config"
	"riskcontrol/internal/i18n"
	"riskcontrol/internal/ledger"
	"riskcontrol/internal/model"
	"riskcontrol/internal/sandbox"
	"riskcontrol/internal/sentinel"
)

const (
	defaultScanTimeout = 30 * time.Second
	latestReportFile   = "latest_report.json"
)

// Options configures the RiskControl scan and state engine.
type Options struct {
	StateDir    string
	ScanOptions model.ScanOptions
	ScanTimeout time.Duration
	Scanners    []model.Scanner
	// BinaryPath overrides the riskctl executable referenced by Shim Guard wrappers (defaults to os.Executable()).
	BinaryPath string
}

// Engine orchestrates concurrent scanners, risk scoring, baselines, and policy config.
type Engine struct {
	configStore   *config.Store
	baselineStore *baseline.Store
	scanOpts      model.ScanOptions
	scanTimeout   time.Duration
	scanners      []model.Scanner

	// Phase 2: safe cleanup, audit ledger, and Shim Guard.
	cleanupMgr  *cleanup.Manager
	ledgerStore *ledger.Store
	homeDir     string
	binaryPath  string

	// Phase 3: Seatbelt sandbox MCP wrapper and background sentinel.
	mcpSandboxMgr *sandbox.MCPManager
	sentinelMgr   *sentinel.Manager

	mu     sync.RWMutex
	latest *model.ScanReport
}

// New initializes an Engine with config/baseline stores and registered scanners.
func New(opts Options) (*Engine, error) {
	cfgStore, err := config.NewStore(opts.StateDir)
	if err != nil {
		return nil, fmt.Errorf("init config store: %w", err)
	}
	baseStore, err := baseline.NewStore(cfgStore.StateDir())
	if err != nil {
		return nil, fmt.Errorf("init baseline store: %w", err)
	}

	timeout := opts.ScanTimeout
	if timeout <= 0 {
		timeout = defaultScanTimeout
	}

	scanners := make([]model.Scanner, 0, len(opts.Scanners))
	for _, s := range opts.Scanners {
		if s != nil {
			scanners = append(scanners, s)
		}
	}

	e := &Engine{
		configStore:   cfgStore,
		baselineStore: baseStore,
		scanOpts:      opts.ScanOptions,
		scanTimeout:   timeout,
		scanners:      scanners,
		binaryPath:    strings.TrimSpace(opts.BinaryPath),
	}
	e.homeDir = e.resolveHomeDir()

	mgr, store, err := newPhase2Deps(cfgStore.StateDir(), opts.ScanOptions, e.homeDir)
	if err != nil {
		return nil, err
	}
	e.cleanupMgr = mgr
	e.ledgerStore = store

	mcpMgr, sentinelMgr, err := newPhase3Deps(cfgStore.StateDir(), opts.ScanOptions, e.homeDir, e.binaryPath)
	if err != nil {
		return nil, err
	}
	e.mcpSandboxMgr = mcpMgr
	e.sentinelMgr = sentinelMgr
	return e, nil
}

// StateDir returns the directory used for config, baselines, and cached reports.
func (e *Engine) StateDir() string {
	return e.configStore.StateDir()
}

// LatestReport returns the cached report from memory or disk using the default resolved language, running an initial scan if none exists.
func (e *Engine) LatestReport(ctx context.Context) (*model.ScanReport, error) {
	return e.LatestReportWithLang(ctx, "")
}

// LatestReportWithLang returns the cached report matching the resolved language, or runs a fresh scan if none exists or language differs.
func (e *Engine) LatestReportWithLang(ctx context.Context, lang string) (*model.ScanReport, error) {
	resolvedLang := e.resolveLanguage(lang)

	e.mu.RLock()
	if e.latest != nil && e.latest.Language == resolvedLang {
		cloned := cloneReport(e.latest)
		e.mu.RUnlock()
		e.attachLatestDiff(cloned, resolvedLang)
		return cloned, nil
	}
	e.mu.RUnlock()

	diskReport, err := e.loadLatestFromDisk()
	if err == nil && diskReport != nil && diskReport.Language == resolvedLang {
		e.mu.Lock()
		if e.latest == nil || e.latest.Language != resolvedLang {
			e.latest = diskReport
		}
		cloned := cloneReport(e.latest)
		e.mu.Unlock()
		e.attachLatestDiff(cloned, resolvedLang)
		return cloned, nil
	}

	return e.RunScanWithLang(ctx, resolvedLang)
}

func (e *Engine) resolveLanguage(lang string) string {
	if strings.TrimSpace(lang) != "" {
		return i18n.Normalize(lang)
	}
	if strings.TrimSpace(e.scanOpts.Language) != "" {
		return i18n.Normalize(e.scanOpts.Language)
	}
	if pol, err := e.configStore.GetPolicy(); err == nil && strings.TrimSpace(pol.Language) != "" {
		return i18n.Normalize(pol.Language)
	}
	return i18n.LangZhHans
}

func (e *Engine) attachLatestDiff(report *model.ScanReport, lang string) {
	if report == nil {
		return
	}
	latestBase, err := e.baselineStore.LoadLatest()
	if err != nil {
		return
	}
	report.BaselineDiff = baseline.ComputeDiffWithLang(latestBase, report, lang)
}

// RunScan executes all scanners concurrently using the default resolved language.
func (e *Engine) RunScan(ctx context.Context) (*model.ScanReport, error) {
	return e.RunScanWithLang(ctx, "")
}

// RunScanWithLang executes all scanners concurrently in the resolved language, aggregates findings, computes scores & baseline diff, and caches the report.
func (e *Engine) RunScanWithLang(ctx context.Context, lang string) (*model.ScanReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	resolvedLang := e.resolveLanguage(lang)
	scanOpts := e.scanOpts
	scanOpts.Language = resolvedLang

	start := time.Now()
	scanCtx, cancel := context.WithTimeout(ctx, e.scanTimeout)
	defer cancel()

	type scannerResult struct {
		name     string
		fragment model.ScanFragment
		err      error
	}

	results := make([]scannerResult, len(e.scanners))
	var wg sync.WaitGroup
	for i, s := range e.scanners {
		wg.Add(1)
		go func(idx int, sc model.Scanner) {
			defer wg.Done()
			name := sc.Name()
			defer func() {
				if r := recover(); r != nil {
					results[idx] = scannerResult{
						name: name,
						err:  fmt.Errorf("scanner panic: %v", r),
					}
				}
			}()

			frag, err := sc.Scan(scanCtx, scanOpts)
			results[idx] = scannerResult{
				name:     name,
				fragment: frag,
				err:      err,
			}
		}(i, s)
	}
	wg.Wait()

	report := &model.ScanReport{
		ReportID:         newReportID(),
		GeneratedAt:      time.Now().UTC(),
		DurationMs:       time.Since(start).Milliseconds(),
		Language:         resolvedLang,
		Hostname:         resolveHostname(),
		OSVersion:        resolveOSVersion(),
		Arch:             runtime.GOARCH,
		Findings:         []model.Finding{},
		PersistenceItems: []model.PersistenceItem{},
		SoftwareAssets:   []model.SoftwareAsset{},
		AIAssets:         []model.AIAsset{},
		CredentialChecks: []model.CredentialCheck{},
		Warnings:         []model.ScanWarning{},
	}

	for _, res := range results {
		if res.err != nil {
			report.Warnings = append(report.Warnings, model.ScanWarning{
				Scanner: res.name,
				Message: res.err.Error(),
			})
		}
		report.Findings = append(report.Findings, res.fragment.Findings...)
		report.PersistenceItems = append(report.PersistenceItems, res.fragment.PersistenceItems...)
		report.SoftwareAssets = append(report.SoftwareAssets, res.fragment.SoftwareAssets...)
		report.AIAssets = append(report.AIAssets, res.fragment.AIAssets...)
		report.CredentialChecks = append(report.CredentialChecks, res.fragment.CredentialChecks...)
		report.Warnings = append(report.Warnings, res.fragment.Warnings...)
	}

	e.reconcileReportTrust(report, resolvedLang)
	sortReportSlices(report)
	report.Summary = computeSummary(report)

	latestBase, err := e.baselineStore.LoadLatest()
	if err != nil {
		report.Warnings = append(report.Warnings, model.ScanWarning{
			Scanner: "baseline",
			Message: i18n.Pick(resolvedLang, fmt.Sprintf("加载最新安全快照失败: %v", err), fmt.Sprintf("load latest security snapshot: %v", err)),
		})
	} else {
		report.BaselineDiff = baseline.ComputeDiffWithLang(latestBase, report, resolvedLang)
	}

	if err := e.saveLatestToDisk(report); err != nil {
		report.Warnings = append(report.Warnings, model.ScanWarning{
			Scanner: "engine",
			Message: i18n.Pick(resolvedLang, fmt.Sprintf("缓存最新报告失败: %v", err), fmt.Sprintf("cache latest report: %v", err)),
		})
	}

	e.mu.Lock()
	e.latest = cloneReport(report)
	e.mu.Unlock()

	return cloneReport(report), nil
}

// ListBaselines lists all saved baselines newest-first.
func (e *Engine) ListBaselines() ([]model.BaselineMeta, error) {
	return e.baselineStore.List()
}

// SaveBaseline persists the provided report (or the latest cached report if nil) as a baseline snapshot.
func (e *Engine) SaveBaseline(report *model.ScanReport) (*model.BaselineMeta, error) {
	if report == nil {
		var err error
		report, err = e.LatestReport(context.Background())
		if err != nil {
			return nil, fmt.Errorf("load report for baseline: %w", err)
		}
	}
	return e.baselineStore.Save(report)
}

// GetPolicy returns the active interception and protection policy.
func (e *Engine) GetPolicy() (model.PolicyConfig, error) {
	return e.configStore.GetPolicy()
}

// UpdatePolicy validates and persists a new PolicyConfig. The trusted binaries stay as they
// are: callers send the policy they loaded earlier, and trust is only granted by TrustBinary,
// which computes the fingerprint itself.
func (e *Engine) UpdatePolicy(p model.PolicyConfig) (model.PolicyConfig, error) {
	p.TrustedBinaries = nil
	return e.configStore.UpdatePolicy(p)
}

// ModifyPolicy changes individual policy fields without losing concurrent updates.
func (e *Engine) ModifyPolicy(change func(*model.PolicyConfig)) (model.PolicyConfig, error) {
	return e.configStore.ModifyPolicy(change)
}

func (e *Engine) latestReportPath() string {
	return filepath.Join(e.configStore.StateDir(), latestReportFile)
}

func (e *Engine) loadLatestFromDisk() (*model.ScanReport, error) {
	data, err := os.ReadFile(e.latestReportPath())
	if err != nil {
		return nil, err
	}
	var report model.ScanReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("decode cached report: %w", err)
	}
	normalizeReportSlices(&report)
	return &report, nil
}

func (e *Engine) saveLatestToDisk(report *model.ScanReport) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("encode report: %w", err)
	}
	data = append(data, '\n')

	dir := e.configStore.StateDir()
	tmp, err := os.CreateTemp(dir, "latest_report-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp report: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, e.latestReportPath()); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func computeSummary(r *model.ScanReport) model.RiskSummary {
	summary := model.RiskSummary{
		PersistenceCount: len(r.PersistenceItems),
		SoftwareCount:    len(r.SoftwareAssets),
		AIAssetCount:     len(r.AIAssets),
		ByDimension: map[string]int{
			"latent_risk":       100,
			"software_sprawl":   100,
			"ai_supply_chain":   100,
			"ai_shadow_assets":  100,
			"credential_safety": 100,
		},
	}

	var latentPenalty, sprawlPenalty, aiSupplyPenalty, aiShadowPenalty, credPenalty int
	var hasLatentFinding, hasSprawlFinding, hasAISupplyFinding, hasAIShadowFinding, hasCredFinding bool

	for _, f := range r.Findings {
		switch f.RiskLevel {
		case model.RiskCritical:
			summary.CriticalCount++
		case model.RiskHigh:
			summary.HighCount++
		case model.RiskMedium:
			summary.MediumCount++
		case model.RiskLow:
			summary.LowCount++
		}

		p := riskPenalty(f.RiskLevel)
		switch classifyFindingDimension(f) {
		case "latent_risk":
			hasLatentFinding = true
			latentPenalty += p
		case "credential_safety":
			hasCredFinding = true
			credPenalty += p
		case "ai_supply_chain":
			hasAISupplyFinding = true
			aiSupplyPenalty += p
		case "ai_shadow_assets":
			hasAIShadowFinding = true
			aiShadowPenalty += p
		default:
			hasSprawlFinding = true
			sprawlPenalty += p
		}
	}

	// Incorporate domain item signals when not already represented by findings,
	// and compute credential issue counts cleanly.
	for _, item := range r.PersistenceItems {
		if !hasLatentFinding && (item.RiskLevel == model.RiskCritical || item.RiskLevel == model.RiskHigh) {
			latentPenalty += riskPenalty(item.RiskLevel)
		}
	}

	var npxCacheCount int
	for _, asset := range r.SoftwareAssets {
		if asset.Ecosystem == "npx_cache" {
			npxCacheCount++
		}
		if !hasSprawlFinding {
			if asset.HasInstallHook {
				sprawlPenalty += 10
			} else if asset.Stale {
				sprawlPenalty += 2
			}
		}
	}

	if !hasAIShadowFinding && npxCacheCount > 0 {
		aiShadowPenalty += minInt(30, npxCacheCount*4)
	}
	for _, ai := range r.AIAssets {
		if !hasAISupplyFinding && ai.Unpinned {
			aiSupplyPenalty += 12
		}
		if !hasAIShadowFinding && (ai.AssetType == "sidecar" || ai.AssetType == "hook") &&
			(ai.RiskLevel == model.RiskHigh || ai.RiskLevel == model.RiskCritical) {
			aiShadowPenalty += riskPenalty(ai.RiskLevel)
		}
	}

	var credCheckIssues int
	for _, cc := range r.CredentialChecks {
		if cc.Status == "fail" || cc.Status == "warn" {
			credCheckIssues++
			if !hasCredFinding {
				credPenalty += riskPenalty(cc.RiskLevel)
			}
		}
	}
	if len(r.CredentialChecks) > 0 {
		summary.CredIssueCount = credCheckIssues
	} else {
		for _, f := range r.Findings {
			if classifyFindingDimension(f) == "credential_safety" && f.RiskLevel != model.RiskInfo {
				summary.CredIssueCount++
			}
		}
	}

	summary.ByDimension["latent_risk"] = clampScore(100 - latentPenalty)
	summary.ByDimension["software_sprawl"] = clampScore(100 - sprawlPenalty)
	summary.ByDimension["ai_supply_chain"] = clampScore(100 - aiSupplyPenalty)
	summary.ByDimension["ai_shadow_assets"] = clampScore(100 - aiShadowPenalty)
	summary.ByDimension["credential_safety"] = clampScore(100 - credPenalty)

	weighted := (summary.ByDimension["latent_risk"]*25 +
		summary.ByDimension["credential_safety"]*25 +
		summary.ByDimension["ai_supply_chain"]*20 +
		summary.ByDimension["ai_shadow_assets"]*15 +
		summary.ByDimension["software_sprawl"]*15) / 100
	summary.SecurityScore = clampScore(weighted)

	return summary
}

func classifyFindingDimension(f model.Finding) string {
	scanner := strings.ToLower(f.Scanner)
	cat := strings.ToLower(f.Category)

	switch scanner {
	case "persistence", "trust":
		return "latent_risk"
	case "credentials":
		return "credential_safety"
	}

	if strings.Contains(cat, "1password") || strings.Contains(cat, "secret") ||
		strings.Contains(cat, "cred") || strings.Contains(cat, "ssh") || strings.Contains(cat, "env") {
		return "credential_safety"
	}
	if strings.Contains(cat, "launch") || strings.Contains(cat, "cron") ||
		strings.Contains(cat, "shell") || strings.Contains(cat, "port") ||
		strings.Contains(cat, "persist") || strings.Contains(cat, "network") {
		return "latent_risk"
	}
	if strings.Contains(cat, "shadow") || strings.Contains(cat, "npx") ||
		strings.Contains(cat, "sidecar") || strings.Contains(cat, "local_bin") {
		return "ai_shadow_assets"
	}
	if strings.Contains(cat, "ai") || strings.Contains(cat, "mcp") ||
		strings.Contains(cat, "skill") || strings.Contains(cat, "plugin") ||
		strings.Contains(cat, "supply") {
		return "ai_supply_chain"
	}
	return "software_sprawl"
}

func riskPenalty(level model.RiskLevel) int {
	switch level {
	case model.RiskCritical:
		return 30
	case model.RiskHigh:
		return 15
	case model.RiskMedium:
		return 7
	case model.RiskLow:
		return 2
	default:
		return 0
	}
}

func clampScore(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func riskRank(level model.RiskLevel) int {
	switch level {
	case model.RiskCritical:
		return 0
	case model.RiskHigh:
		return 1
	case model.RiskMedium:
		return 2
	case model.RiskLow:
		return 3
	default:
		return 4
	}
}

func sortReportSlices(r *model.ScanReport) {
	sort.Slice(r.Findings, func(i, j int) bool {
		ri, rj := riskRank(r.Findings[i].RiskLevel), riskRank(r.Findings[j].RiskLevel)
		if ri != rj {
			return ri < rj
		}
		return r.Findings[i].ID < r.Findings[j].ID
	})
	sort.Slice(r.PersistenceItems, func(i, j int) bool {
		ri, rj := riskRank(r.PersistenceItems[i].RiskLevel), riskRank(r.PersistenceItems[j].RiskLevel)
		if ri != rj {
			return ri < rj
		}
		return r.PersistenceItems[i].ID < r.PersistenceItems[j].ID
	})
	sort.Slice(r.SoftwareAssets, func(i, j int) bool {
		if r.SoftwareAssets[i].Ecosystem != r.SoftwareAssets[j].Ecosystem {
			return r.SoftwareAssets[i].Ecosystem < r.SoftwareAssets[j].Ecosystem
		}
		return r.SoftwareAssets[i].ID < r.SoftwareAssets[j].ID
	})
	sort.Slice(r.AIAssets, func(i, j int) bool {
		if r.AIAssets[i].Client != r.AIAssets[j].Client {
			return r.AIAssets[i].Client < r.AIAssets[j].Client
		}
		return r.AIAssets[i].ID < r.AIAssets[j].ID
	})
	sort.Slice(r.CredentialChecks, func(i, j int) bool {
		ri, rj := riskRank(r.CredentialChecks[i].RiskLevel), riskRank(r.CredentialChecks[j].RiskLevel)
		if ri != rj {
			return ri < rj
		}
		return r.CredentialChecks[i].ID < r.CredentialChecks[j].ID
	})
}

func normalizeReportSlices(r *model.ScanReport) {
	if r.Findings == nil {
		r.Findings = []model.Finding{}
	}
	if r.PersistenceItems == nil {
		r.PersistenceItems = []model.PersistenceItem{}
	}
	if r.SoftwareAssets == nil {
		r.SoftwareAssets = []model.SoftwareAsset{}
	}
	if r.AIAssets == nil {
		r.AIAssets = []model.AIAsset{}
	}
	if r.CredentialChecks == nil {
		r.CredentialChecks = []model.CredentialCheck{}
	}
	if r.Warnings == nil {
		r.Warnings = []model.ScanWarning{}
	}
	if r.Summary.ByDimension == nil {
		r.Summary.ByDimension = map[string]int{}
	}
}

func cloneReport(r *model.ScanReport) *model.ScanReport {
	if r == nil {
		return nil
	}
	cp := *r
	cp.Findings = append([]model.Finding{}, r.Findings...)
	cp.PersistenceItems = append([]model.PersistenceItem{}, r.PersistenceItems...)
	cp.SoftwareAssets = append([]model.SoftwareAsset{}, r.SoftwareAssets...)
	cp.AIAssets = append([]model.AIAsset{}, r.AIAssets...)
	cp.CredentialChecks = append([]model.CredentialCheck{}, r.CredentialChecks...)
	cp.Warnings = append([]model.ScanWarning{}, r.Warnings...)
	cp.BaselineDiff.Entries = append([]model.DiffEntry(nil), r.BaselineDiff.Entries...)
	if r.Summary.ByDimension != nil {
		cp.Summary.ByDimension = make(map[string]int, len(r.Summary.ByDimension))
		for k, v := range r.Summary.ByDimension {
			cp.Summary.ByDimension[k] = v
		}
	}
	return &cp
}

func newReportID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("rep-%s-%s", time.Now().UTC().Format("20060102T150405"), hex.EncodeToString(b[:]))
}

func resolveHostname() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "unknown"
	}
	return h
}

func resolveOSVersion() string {
	if runtime.GOOS == "darwin" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "sw_vers", "-productVersion").Output()
		if err == nil {
			ver := strings.TrimSpace(string(out))
			if ver != "" {
				return "macOS " + ver
			}
		}
	}
	return runtime.GOOS
}
