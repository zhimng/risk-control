package engine

import (
	"context"
	"fmt"
	"strings"
	"time"

	"riskcontrol/internal/model"
	"riskcontrol/internal/sandbox"
	"riskcontrol/internal/sentinel"
)

func newPhase3Deps(stateDir string, scanOpts model.ScanOptions, homeDir, binaryPath string) (*sandbox.MCPManager, *sentinel.Manager, error) {
	mcpMgr, err := sandbox.NewMCPManager(sandbox.MCPOptions{
		StateDir:   stateDir,
		HomeDir:    homeDir,
		BinaryPath: binaryPath,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("init sandbox mcp manager: %w", err)
	}
	sentinelMgr, err := sentinel.NewManager(sentinel.Options{
		StateDir:   stateDir,
		HomeDir:    homeDir,
		RootDir:    scanOpts.RootDir,
		BinaryPath: binaryPath,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("init sentinel manager: %w", err)
	}
	return mcpMgr, sentinelMgr, nil
}

// GenerateSandboxProfile builds and validates an Apple Seatbelt SBPL profile using policy protected paths.
func (e *Engine) GenerateSandboxProfile(spec model.SandboxProfileSpec, lang string) (model.SandboxProfileResult, error) {
	resolvedLang := e.resolveLanguage(lang)
	res, err := sandbox.GenerateProfile(spec, e.currentPolicy().ProtectedPaths, e.homeDir, resolvedLang)
	if err != nil {
		return model.SandboxProfileResult{}, err
	}
	if res.DeniedPaths == nil {
		res.DeniedPaths = []string{}
	}
	if res.WritableDirs == nil {
		res.WritableDirs = []string{}
	}
	return res, nil
}

// CheckSandboxAccess deterministically evaluates a file-read, file-write, or network operation against the sandbox spec.
func (e *Engine) CheckSandboxAccess(spec model.SandboxProfileSpec, op string, target string, lang string) (model.SandboxAccessEval, error) {
	resolvedLang := e.resolveLanguage(lang)
	return sandbox.EvaluateAccess(spec, e.currentPolicy().ProtectedPaths, e.homeDir, op, target, resolvedLang)
}

// RunSandboxExec executes a command inside the Seatbelt sandbox configured by spec and returns its exit code.
func (e *Engine) RunSandboxExec(ctx context.Context, spec model.SandboxProfileSpec, cmdName string, cmdArgs []string, ioStreams sandbox.Streams) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return sandbox.RunSandboxed(ctx, spec, e.currentPolicy().ProtectedPaths, e.homeDir, cmdName, cmdArgs, ioStreams)
}

// ListMCPSandboxStatus lists all discovered MCP server assets and their Seatbelt sandbox wrapping state.
func (e *Engine) ListMCPSandboxStatus(ctx context.Context, lang string) ([]model.MCPWrapStatus, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	resolvedLang := e.resolveLanguage(lang)
	report, err := e.LatestReportWithLang(ctx, resolvedLang)
	if err != nil {
		return nil, fmt.Errorf("load report for mcp sandbox status: %w", err)
	}
	statuses, err := e.mcpSandboxMgr.ListStatus(report, resolvedLang)
	if err != nil {
		return nil, err
	}
	if statuses == nil {
		statuses = []model.MCPWrapStatus{}
	}
	return statuses, nil
}

// WrapMCPSandbox wraps an eligible stdio MCP server inside RiskControl's Seatbelt sandbox and invalidates cached reports.
func (e *Engine) WrapMCPSandbox(ctx context.Context, assetID string, preset string, workDir string, lang string) (*model.MCPWrapResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	resolvedLang := e.resolveLanguage(lang)
	report, err := e.LatestReportWithLang(ctx, resolvedLang)
	if err != nil {
		return nil, fmt.Errorf("load report for mcp wrap: %w", err)
	}
	res, err := e.mcpSandboxMgr.Wrap(report, assetID, preset, workDir, resolvedLang)
	if err == nil && res != nil {
		e.InvalidateReport()
	}
	return res, err
}

// UnwrapMCPSandbox restores the original command and args for a wrapped MCP server and invalidates cached reports.
func (e *Engine) UnwrapMCPSandbox(assetID string, lang string) (*model.MCPWrapResult, error) {
	resolvedLang := e.resolveLanguage(lang)
	res, err := e.mcpSandboxMgr.Unwrap(strings.TrimSpace(assetID), resolvedLang)
	if err == nil && res != nil {
		e.InvalidateReport()
	}
	return res, err
}

// SentinelStatus returns the current background sentinel, LaunchAgent, canary, and alert status.
func (e *Engine) SentinelStatus(lang string) (model.SentinelStatus, error) {
	return e.sentinelMgr.Status(e.resolveLanguage(lang))
}

// SetSentinelEnabled installs or removes the background sentinel LaunchAgent plist.
func (e *Engine) SetSentinelEnabled(enabled bool, intervalSec int, lang string) (model.SentinelStatus, error) {
	resolvedLang := e.resolveLanguage(lang)
	if enabled {
		var interval time.Duration
		if intervalSec > 0 {
			interval = time.Duration(intervalSec) * time.Second
		}
		return e.sentinelMgr.Enable(interval, resolvedLang)
	}
	return e.sentinelMgr.Disable(resolvedLang)
}

// SetSentinelCanary enables or disables the canary honeyfile tripwire.
func (e *Engine) SetSentinelCanary(enabled bool, lang string) (model.SentinelStatus, error) {
	return e.sentinelMgr.SetCanaryEnabled(enabled, e.resolveLanguage(lang))
}

// RunSentinelCheck executes one immediate sentinel sweep and returns any newly triggered alerts.
func (e *Engine) RunSentinelCheck(ctx context.Context, lang string) ([]model.SentinelAlert, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	alerts, err := e.sentinelMgr.CheckOnce(ctx, e.resolveLanguage(lang))
	if err != nil {
		return nil, err
	}
	if alerts == nil {
		alerts = []model.SentinelAlert{}
	}
	return alerts, nil
}

// RunSentinelDaemon runs the continuous background sentinel polling loop until ctx is cancelled.
func (e *Engine) RunSentinelDaemon(ctx context.Context, interval time.Duration, lang string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	return e.sentinelMgr.RunDaemon(ctx, interval, e.resolveLanguage(lang))
}

// ListSentinelAlerts returns recorded sentinel alerts ordered newest-first.
func (e *Engine) ListSentinelAlerts(limit int) ([]model.SentinelAlert, error) {
	if limit <= 0 {
		limit = defaultLedgerLimit
	}
	alerts, err := e.sentinelMgr.ListAlerts(limit)
	if err != nil {
		return nil, err
	}
	if alerts == nil {
		alerts = []model.SentinelAlert{}
	}
	return alerts, nil
}

// ClearSentinelAlerts removes all persisted sentinel alerts.
func (e *Engine) ClearSentinelAlerts() error {
	return e.sentinelMgr.ClearAlerts()
}
