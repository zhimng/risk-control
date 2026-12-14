package engine

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"riskcontrol/internal/inventory"
	"riskcontrol/internal/model"
)

func writePhase2Fixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func newPhase2TestEngine(t *testing.T) (*Engine, string, string) {
	t.Helper()
	home := t.TempDir()
	root := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	eng, err := New(Options{
		StateDir:    stateDir,
		ScanOptions: model.ScanOptions{HomeDir: home, RootDir: root, Language: "en"},
		Scanners:    []model.Scanner{inventory.NewScanner()},
		BinaryPath:  filepath.Join(t.TempDir(), "riskctl"),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return eng, home, stateDir
}

const claudeFixture = `{
  "theme": "dark",
  "mcpServers": {
    "safe_srv": {
      "command": "node",
      "args": ["/opt/safe/server.js"]
    },
    "unpinned_srv": {
      "command": "npx",
      "args": ["-y", "rogue-mcp"]
    }
  }
}
`

func TestPhase2CleanupExecuteInvalidatesCacheAndRestoresByteExact(t *testing.T) {
	eng, home, stateDir := newPhase2TestEngine(t)
	claudePath := filepath.Join(home, ".claude.json")
	writePhase2Fixture(t, claudePath, claudeFixture)
	writePhase2Fixture(t, filepath.Join(home, ".npm", "_npx", "abcd", "package.json"), "{\"name\":\"npx-wrapper\"}\n")

	ctx := context.Background()
	report, err := eng.LatestReportWithLang(ctx, "en")
	if err != nil {
		t.Fatalf("LatestReport: %v", err)
	}
	var target model.AIAsset
	for _, a := range report.AIAssets {
		if a.Name == "unpinned_srv" {
			target = a
		}
	}
	if target.ID == "" {
		t.Fatalf("unpinned_srv not found in AI assets: %+v", report.AIAssets)
	}

	req := model.CleanupRequest{Action: "remove_asset", Domain: "ai_asset", ID: target.ID}
	plan, err := eng.PreviewCleanup(ctx, req, "en")
	if err != nil {
		t.Fatalf("PreviewCleanup: %v", err)
	}
	if len(plan.Items) != 1 || !plan.CanRestore {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	if data, _ := os.ReadFile(claudePath); string(data) != claudeFixture {
		t.Fatalf("preview must not mutate disk")
	}
	if _, err := os.Stat(filepath.Join(stateDir, latestReportFile)); err != nil {
		t.Fatalf("expected cached report before cleanup: %v", err)
	}

	res, err := eng.ExecuteCleanup(ctx, req, "en")
	if err != nil {
		t.Fatalf("ExecuteCleanup: %v", err)
	}
	if !res.Success || res.BackupID == "" {
		t.Fatalf("unexpected cleanup result: %+v", res)
	}
	after, _ := os.ReadFile(claudePath)
	if strings.Contains(string(after), "unpinned_srv") || !strings.Contains(string(after), "safe_srv") {
		t.Fatalf("surgical removal failed:\n%s", after)
	}
	if _, err := os.Stat(filepath.Join(stateDir, latestReportFile)); !os.IsNotExist(err) {
		t.Fatalf("expected cached report invalidated after cleanup, stat err=%v", err)
	}
	eng.mu.RLock()
	cached := eng.latest
	eng.mu.RUnlock()
	if cached != nil {
		t.Fatalf("expected in-memory report invalidated")
	}

	fresh, err := eng.LatestReportWithLang(ctx, "en")
	if err != nil {
		t.Fatalf("LatestReport after cleanup: %v", err)
	}
	for _, a := range fresh.AIAssets {
		if a.Name == "unpinned_srv" {
			t.Fatalf("fresh report still lists removed asset")
		}
	}

	backups, err := eng.ListCleanupBackups()
	if err != nil || len(backups) != 1 || backups[0].ID != res.BackupID {
		t.Fatalf("ListCleanupBackups = %+v, %v", backups, err)
	}

	restored, err := eng.RestoreCleanupBackup(res.BackupID, "en")
	if err != nil || !restored.Success {
		t.Fatalf("RestoreCleanupBackup = %+v, %v", restored, err)
	}
	if data, _ := os.ReadFile(claudePath); string(data) != claudeFixture {
		t.Fatalf("restore not byte-exact:\n%s", data)
	}
	if _, err := eng.RestoreCleanupBackup("  ", "zh-Hans"); err == nil {
		t.Fatalf("expected error for empty backup id")
	}

	// purge_npx_cache preview covers the npx cache under the isolated home.
	npxPlan, err := eng.PreviewCleanup(ctx, model.CleanupRequest{Action: "purge_npx_cache"}, "en")
	if err != nil {
		t.Fatalf("Preview purge_npx_cache: %v", err)
	}
	if len(npxPlan.Items) == 0 {
		t.Fatalf("expected npx cache items, got %+v", npxPlan)
	}
	for _, it := range npxPlan.Items {
		if !strings.HasPrefix(it.Path, home) {
			t.Fatalf("cleanup item escaped isolated home: %s", it.Path)
		}
	}
}

func TestPhase2ShimLifecycleUsesIsolatedHome(t *testing.T) {
	eng, home, stateDir := newPhase2TestEngine(t)

	st, err := eng.ShimStatus()
	if err != nil || st.Enabled {
		t.Fatalf("initial ShimStatus = %+v, %v", st, err)
	}
	if st.ShellRCPath != filepath.Join(home, ".zshenv") {
		t.Fatalf("shell rc must live in isolated home, got %s", st.ShellRCPath)
	}

	st, err = eng.SetShimEnabled(true)
	if err != nil || !st.Enabled || st.InterceptMode != "A" {
		t.Fatalf("enable = %+v, %v", st, err)
	}
	info, err := os.Stat(filepath.Join(stateDir, "shims", "npx"))
	if err != nil || info.Mode()&0o111 == 0 {
		t.Fatalf("expected executable npx shim: %v", err)
	}
	rc, _ := os.ReadFile(filepath.Join(home, ".zshenv"))
	if !strings.Contains(string(rc), "RiskControl Shim Guard") {
		t.Fatalf("expected managed block in .zshenv:\n%s", rc)
	}

	st, err = eng.SetShimEnabled(false)
	if err != nil || st.Enabled || len(st.ActiveTools) != 0 {
		t.Fatalf("disable = %+v, %v", st, err)
	}
	rc, _ = os.ReadFile(filepath.Join(home, ".zshenv"))
	if strings.Contains(string(rc), "RiskControl Shim Guard") {
		t.Fatalf("managed block not removed:\n%s", rc)
	}
}

func TestPhase2EvaluateInterceptAndLedger(t *testing.T) {
	eng, _, _ := newPhase2TestEngine(t)

	eval, err := eng.EvaluateIntercept("npx", []string{"-y", "reqeusts"}, true, "en")
	if err != nil {
		t.Fatalf("EvaluateIntercept: %v", err)
	}
	if !eval.IsInstallOp || eval.CallerType != "ai" || !eval.WouldPrompt ||
		(eval.RiskLevel != model.RiskHigh && eval.RiskLevel != model.RiskCritical) {
		t.Fatalf("unexpected eval: %+v", eval)
	}
	if _, err := eng.EvaluateIntercept("  ", nil, false, "en"); err == nil {
		t.Fatalf("expected error for empty tool")
	}
	withAgent, err := eng.EvaluateInterceptWithAgent("npm", []string{"--version"}, false, "claude", "zh-Hans")
	if err != nil || withAgent.IsInstallOp || withAgent.AIAgent != "claude" || withAgent.CallerType != "ai" {
		t.Fatalf("unexpected eval with agent: %+v, %v", withAgent, err)
	}

	events, err := eng.ListLedger(0)
	if err != nil || len(events) != 0 {
		t.Fatalf("expected empty ledger, got %+v, %v", events, err)
	}

	t.Setenv("RISKCTL_NONINTERACTIVE", "1")
	t.Setenv("CLAUDECODE", "1")
	var stderr bytes.Buffer
	code, err := eng.RunIntercept(context.Background(), "npx", []string{"-y", "reqeusts"}, "en", InterceptIO{
		Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &stderr,
	})
	if err != nil || code != 77 {
		t.Fatalf("RunIntercept = %d, %v (stderr=%s)", code, err, stderr.String())
	}
	events, err = eng.ListLedger(10)
	if err != nil || len(events) != 1 || events[0].Decision != "blocked_policy" {
		t.Fatalf("expected one blocked_policy event, got %+v, %v", events, err)
	}
	if err := eng.ClearLedger(); err != nil {
		t.Fatalf("ClearLedger: %v", err)
	}
	if events, _ = eng.ListLedger(10); len(events) != 0 {
		t.Fatalf("ledger not cleared: %+v", events)
	}
}
