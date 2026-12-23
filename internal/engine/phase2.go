package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"riskcontrol/internal/cleanup"
	"riskcontrol/internal/gateway"
	"riskcontrol/internal/i18n"
	"riskcontrol/internal/ledger"
	"riskcontrol/internal/model"
)

// defaultLedgerLimit caps ledger listings when callers pass a non-positive limit.
const defaultLedgerLimit = 200

// resolveHomeDir returns the scan home directory override, falling back to the current user's home.
func (e *Engine) resolveHomeDir() string {
	if h := strings.TrimSpace(e.scanOpts.HomeDir); h != "" {
		return filepath.Clean(h)
	}
	if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
		return filepath.Clean(h)
	}
	return filepath.Clean(os.Getenv("HOME"))
}

func (e *Engine) shimOptions() gateway.ShimOptions {
	return gateway.ShimOptions{
		StateDir:   e.StateDir(),
		HomeDir:    e.homeDir,
		BinaryPath: e.binaryPath,
	}
}

func (e *Engine) currentPolicy() model.PolicyConfig {
	pol, err := e.configStore.GetPolicy()
	if err != nil {
		return model.PolicyConfig{InterceptMode: "A", RecordAllAI: true, PromptHighRisk: true}
	}
	return pol
}

// InvalidateReport drops the in-memory and on-disk cached report so the next read triggers a fresh scan.
func (e *Engine) InvalidateReport() {
	e.mu.Lock()
	e.latest = nil
	e.mu.Unlock()
	// Best effort: a missing cache file is already invalidated.
	_ = os.Remove(e.latestReportPath())
}

// PreviewCleanup computes a non-destructive dry-run cleanup plan against the latest report.
func (e *Engine) PreviewCleanup(ctx context.Context, req model.CleanupRequest, lang string) (*model.CleanupPlan, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	resolvedLang := e.resolveLanguage(lang)
	report, err := e.LatestReportWithLang(ctx, resolvedLang)
	if err != nil {
		return nil, fmt.Errorf("load report for cleanup preview: %w", err)
	}
	return e.cleanupMgr.Preview(ctx, report, req, resolvedLang)
}

// ExecuteCleanup performs the cleanup (backing up first) and invalidates the cached report.
func (e *Engine) ExecuteCleanup(ctx context.Context, req model.CleanupRequest, lang string) (*model.CleanupResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	resolvedLang := e.resolveLanguage(lang)
	report, err := e.LatestReportWithLang(ctx, resolvedLang)
	if err != nil {
		return nil, fmt.Errorf("load report for cleanup: %w", err)
	}
	res, err := e.cleanupMgr.Execute(ctx, report, req, resolvedLang)
	if res != nil || err == nil {
		// Disk state may have changed (even on partial failure); force a fresh scan next time.
		e.InvalidateReport()
	}
	return res, err
}

// ListCleanupBackups lists quarantine backups newest-first.
func (e *Engine) ListCleanupBackups() ([]model.BackupMeta, error) {
	metas, err := e.cleanupMgr.ListBackups()
	if err != nil {
		return nil, err
	}
	if metas == nil {
		metas = []model.BackupMeta{}
	}
	return metas, nil
}

// RestoreCleanupBackup restores a quarantine backup byte-for-byte and invalidates the cached report.
func (e *Engine) RestoreCleanupBackup(backupID string, lang string) (*model.CleanupResult, error) {
	id := strings.TrimSpace(backupID)
	if id == "" {
		return nil, errors.New(i18n.Pick(e.resolveLanguage(lang), "备份编号不能为空", "backup id must not be empty"))
	}
	res, err := e.cleanupMgr.Restore(id, e.resolveLanguage(lang))
	if res != nil || err == nil {
		e.InvalidateReport()
	}
	return res, err
}

// ShimStatus reports the current Shim Guard installation state.
func (e *Engine) ShimStatus() (model.ShimStatus, error) {
	st, err := gateway.GetShimStatus(e.shimOptions(), e.currentPolicy().InterceptMode)
	return normalizeShimStatus(st), err
}

// SetShimEnabled installs or removes Shim Guard wrappers and the managed PATH block in shell startup files.
func (e *Engine) SetShimEnabled(enabled bool) (model.ShimStatus, error) {
	mode := e.currentPolicy().InterceptMode
	var (
		st  model.ShimStatus
		err error
	)
	if enabled {
		st, err = gateway.EnableShims(e.shimOptions(), mode)
	} else {
		st, err = gateway.DisableShims(e.shimOptions(), mode)
	}
	return normalizeShimStatus(st), err
}

// VerifyShims resolves the managed tools in real shells. See gateway.VerifyShims for why only
// the command line may call it.
func (e *Engine) VerifyShims() ([]model.ShimShellCheck, error) {
	return gateway.VerifyShims(e.shimOptions())
}

func normalizeShimStatus(st model.ShimStatus) model.ShimStatus {
	if st.ManagedTools == nil {
		st.ManagedTools = []string{}
	}
	if st.ShellRCPaths == nil {
		st.ShellRCPaths = []string{}
	}
	if st.MissingRCPaths == nil {
		st.MissingRCPaths = []string{}
	}
	if st.ActiveTools == nil {
		st.ActiveTools = []string{}
	}
	return st
}

// EvaluateIntercept dry-runs the gateway policy for a tool invocation without executing it.
func (e *Engine) EvaluateIntercept(tool string, args []string, forceAI bool, lang string) (model.InterceptEval, error) {
	return e.EvaluateInterceptWithAgent(tool, args, forceAI, "", lang)
}

// EvaluateInterceptWithAgent is EvaluateIntercept with an optional forced AI agent name.
func (e *Engine) EvaluateInterceptWithAgent(tool string, args []string, forceAI bool, aiAgent string, lang string) (model.InterceptEval, error) {
	resolvedLang := e.resolveLanguage(lang)
	if strings.TrimSpace(tool) == "" {
		return model.InterceptEval{}, errors.New(i18n.Pick(resolvedLang, "缺少待评估的工具名称", "missing tool name to evaluate"))
	}
	wd, _ := os.Getwd()
	eval := gateway.EvaluateCommand(gateway.EvalOptions{
		Tool:          tool,
		Args:          append([]string(nil), args...),
		WorkingDir:    wd,
		ForceAICaller: forceAI || strings.TrimSpace(aiAgent) != "",
		ForceAIAgent:  aiAgent,
		Policy:        e.currentPolicy(),
		Lang:          resolvedLang,
	})
	return eval, nil
}

// InterceptIO wires standard streams for a live interception.
type InterceptIO struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// RunIntercept evaluates, optionally prompts, executes the real tool, and records the audit ledger.
// It returns the child exit code (or 77 when denied/blocked).
func (e *Engine) RunIntercept(ctx context.Context, tool string, args []string, lang string, streams InterceptIO) (int, error) {
	pol := e.currentPolicy()
	return gateway.RunIntercept(ctx, gateway.InterceptOptions{
		StateDir: e.StateDir(),
		HomeDir:  e.homeDir,
		Tool:     tool,
		Args:     append([]string(nil), args...),
		Policy:   pol,
		Ledger:   e.ledgerStore,
		Lang:     e.resolveLanguage(lang),
		Stdin:    streams.Stdin,
		Stdout:   streams.Stdout,
		Stderr:   streams.Stderr,
	})
}

// ListLedger returns recorded AI install events newest-first.
func (e *Engine) ListLedger(limit int) ([]model.InstallEvent, error) {
	if limit <= 0 {
		limit = defaultLedgerLimit
	}
	events, err := e.ledgerStore.List(limit)
	if err != nil {
		return nil, err
	}
	if events == nil {
		events = []model.InstallEvent{}
	}
	return events, nil
}

// ClearLedger erases all recorded audit events.
func (e *Engine) ClearLedger() error {
	return e.ledgerStore.Clear()
}

func newPhase2Deps(stateDir string, scanOpts model.ScanOptions, homeDir string) (*cleanup.Manager, *ledger.Store, error) {
	mgr, err := cleanup.NewManager(cleanup.Options{
		StateDir: stateDir,
		HomeDir:  homeDir,
		RootDir:  scanOpts.RootDir,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("init cleanup manager: %w", err)
	}
	store, err := ledger.NewStore(stateDir)
	if err != nil {
		return nil, nil, fmt.Errorf("init ledger store: %w", err)
	}
	return mgr, store, nil
}
