package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"riskcontrol/internal/inventory"
	"riskcontrol/internal/model"
)

func TestPhase3SandboxProfileAndAccessCheck(t *testing.T) {
	eng, home, _ := newPhase2TestEngine(t)

	pol, err := eng.GetPolicy()
	if err != nil {
		t.Fatalf("GetPolicy: %v", err)
	}
	pol.ProtectedPaths = append(pol.ProtectedPaths, "~/custom-vault")
	if _, err := eng.UpdatePolicy(pol); err != nil {
		t.Fatalf("UpdatePolicy: %v", err)
	}

	workDir := filepath.Join(home, "workspace")
	res, err := eng.GenerateSandboxProfile(model.SandboxProfileSpec{
		Preset:      "strict",
		WorkDir:     workDir,
		NetworkMode: "loopback",
	}, "zh-Hans")
	if err != nil {
		t.Fatalf("GenerateSandboxProfile: %v", err)
	}
	if !strings.Contains(res.SBPL, "(version 1)") {
		t.Fatalf("expected valid SBPL header, got:\n%s", res.SBPL)
	}
	customVault := filepath.Join(home, "custom-vault")
	if !strings.Contains(res.SBPL, customVault) {
		t.Fatalf("expected policy protected path %s in SBPL, got:\n%s", customVault, res.SBPL)
	}

	sshKey := filepath.Join(home, ".ssh", "id_ed25519")
	readEval, err := eng.CheckSandboxAccess(model.SandboxProfileSpec{Preset: "standard"}, "file-read", sshKey, "en")
	if err != nil {
		t.Fatalf("CheckSandboxAccess read: %v", err)
	}
	if readEval.Allowed {
		t.Fatalf("expected .ssh read denied, got %+v", readEval)
	}

	writeEval, err := eng.CheckSandboxAccess(model.SandboxProfileSpec{
		Preset:  "standard",
		WorkDir: workDir,
	}, "file-write", filepath.Join(workDir, "out.txt"), "en")
	if err != nil {
		t.Fatalf("CheckSandboxAccess write: %v", err)
	}
	if !writeEval.Allowed {
		t.Fatalf("expected workdir write allowed, got %+v", writeEval)
	}

	netEval, err := eng.CheckSandboxAccess(model.SandboxProfileSpec{
		Preset:      "strict",
		NetworkMode: "none",
	}, "network", "example.com:443", "en")
	if err != nil {
		t.Fatalf("CheckSandboxAccess network: %v", err)
	}
	if netEval.Allowed {
		t.Fatalf("expected network denied under none mode, got %+v", netEval)
	}
}

func TestPhase3MCPSandboxWrapUnwrapInvalidatesCache(t *testing.T) {
	home := t.TempDir()
	root := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	binPath := filepath.Join(t.TempDir(), "custom-riskctl")

	eng, err := New(Options{
		StateDir:    stateDir,
		ScanOptions: model.ScanOptions{HomeDir: home, RootDir: root, Language: "en"},
		Scanners:    []model.Scanner{inventory.NewScanner()},
		BinaryPath:  binPath,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	claudePath := filepath.Join(home, ".claude.json")
	writePhase2Fixture(t, claudePath, claudeFixture)

	ctx := context.Background()
	statuses, err := eng.ListMCPSandboxStatus(ctx, "en")
	if err != nil {
		t.Fatalf("ListMCPSandboxStatus: %v", err)
	}
	var targetID string
	for _, st := range statuses {
		if st.Name == "unpinned_srv" {
			targetID = st.AssetID
			if !st.Eligible || st.IsWrapped {
				t.Fatalf("unexpected initial status: %+v", st)
			}
		}
	}
	if targetID == "" {
		t.Fatalf("unpinned_srv not found in %+v", statuses)
	}

	// Ensure cached report exists before wrap.
	if _, err := os.Stat(filepath.Join(stateDir, latestReportFile)); err != nil {
		t.Fatalf("expected cached report on disk: %v", err)
	}

	wrapRes, err := eng.WrapMCPSandbox(ctx, targetID, "strict", "", "en")
	if err != nil {
		t.Fatalf("WrapMCPSandbox: %v", err)
	}
	if !wrapRes.Success || !wrapRes.IsWrapped || wrapRes.Preset != "strict" {
		t.Fatalf("unexpected wrap result: %+v", wrapRes)
	}

	// Cache must be invalidated after WrapMCPSandbox.
	if _, err := os.Stat(filepath.Join(stateDir, latestReportFile)); !os.IsNotExist(err) {
		t.Fatalf("expected cached report invalidated after wrap, err=%v", err)
	}
	eng.mu.RLock()
	cached := eng.latest
	eng.mu.RUnlock()
	if cached != nil {
		t.Fatalf("expected in-memory cached report cleared after wrap")
	}

	rawAfterWrap, _ := os.ReadFile(claudePath)
	if !strings.Contains(string(rawAfterWrap), binPath) {
		t.Fatalf("expected custom binary path %s in wrapped config:\n%s", binPath, rawAfterWrap)
	}

	statusesAfterWrap, err := eng.ListMCPSandboxStatus(ctx, "en")
	if err != nil {
		t.Fatalf("ListMCPSandboxStatus after wrap: %v", err)
	}
	var wrappedCount int
	for _, st := range statusesAfterWrap {
		if st.AssetID == targetID {
			if !st.IsWrapped || st.Preset != "strict" || st.OriginalCommand != "npx" {
				t.Fatalf("expected wrapped status for %s, got %+v", targetID, st)
			}
			wrappedCount++
		}
	}
	if wrappedCount != 1 {
		t.Fatalf("expected wrapped status entry, got count=%d", wrappedCount)
	}

	unwrapRes, err := eng.UnwrapMCPSandbox(targetID, "en")
	if err != nil {
		t.Fatalf("UnwrapMCPSandbox: %v", err)
	}
	if !unwrapRes.Success || unwrapRes.IsWrapped {
		t.Fatalf("unexpected unwrap result: %+v", unwrapRes)
	}
	if _, err := os.Stat(filepath.Join(stateDir, latestReportFile)); !os.IsNotExist(err) {
		t.Fatalf("expected cached report invalidated after unwrap, err=%v", err)
	}

	rawAfterUnwrap, _ := os.ReadFile(claudePath)
	if strings.Contains(string(rawAfterUnwrap), binPath) || !strings.Contains(string(rawAfterUnwrap), `"npx"`) {
		t.Fatalf("expected original command restored after unwrap:\n%s", rawAfterUnwrap)
	}
}

func TestPhase3SentinelLifecycleCanaryAndAlerts(t *testing.T) {
	t.Setenv("RISKCTL_SKIP_LAUNCHCTL", "1")
	eng, home, _ := newPhase2TestEngine(t)

	st, err := eng.SetSentinelEnabled(true, 7, "en")
	if err != nil {
		t.Fatalf("SetSentinelEnabled(true): %v", err)
	}
	if !st.Enabled || st.IntervalSeconds != 7 {
		t.Fatalf("unexpected sentinel status after enable: %+v", st)
	}
	if _, err := os.Stat(st.LaunchAgentPath); err != nil {
		t.Fatalf("expected sentinel plist at %s: %v", st.LaunchAgentPath, err)
	}

	st, err = eng.SetSentinelCanary(true, "en")
	if err != nil {
		t.Fatalf("SetSentinelCanary(true): %v", err)
	}
	if !st.CanaryEnabled || st.CanaryPath == "" {
		t.Fatalf("expected canary enabled: %+v", st)
	}

	ctx := context.Background()
	initialAlerts, err := eng.RunSentinelCheck(ctx, "zh-Hans")
	if err != nil {
		t.Fatalf("initial RunSentinelCheck: %v", err)
	}
	if len(initialAlerts) != 0 {
		t.Fatalf("expected 0 initial baseline alerts, got %+v", initialAlerts)
	}

	// Plant unauthorized LaunchAgent and tamper with canary.
	writePhase2Fixture(t, filepath.Join(home, "Library", "LaunchAgents", "com.evil.backdoor.plist"), "<plist/>")
	if err := os.WriteFile(st.CanaryPath, []byte("STOLEN_KEY=1\n"), 0o600); err != nil {
		t.Fatalf("tamper canary: %v", err)
	}

	alerts, err := eng.RunSentinelCheck(ctx, "zh-Hans")
	if err != nil {
		t.Fatalf("RunSentinelCheck after tampering: %v", err)
	}
	if len(alerts) < 2 {
		t.Fatalf("expected at least 2 alerts (launch_agent + canary), got %+v", alerts)
	}

	listed, err := eng.ListSentinelAlerts(10)
	if err != nil {
		t.Fatalf("ListSentinelAlerts: %v", err)
	}
	if len(listed) != len(alerts) {
		t.Fatalf("expected %d persisted alerts, got %d", len(alerts), len(listed))
	}

	if err := eng.ClearSentinelAlerts(); err != nil {
		t.Fatalf("ClearSentinelAlerts: %v", err)
	}
	afterClear, err := eng.ListSentinelAlerts(10)
	if err != nil {
		t.Fatalf("ListSentinelAlerts after clear: %v", err)
	}
	if len(afterClear) != 0 {
		t.Fatalf("expected 0 alerts after clear, got %d", len(afterClear))
	}

	st, err = eng.SetSentinelEnabled(false, 0, "en")
	if err != nil {
		t.Fatalf("SetSentinelEnabled(false): %v", err)
	}
	if st.Enabled {
		t.Fatalf("expected sentinel disabled, got %+v", st)
	}
	if _, err := os.Stat(st.LaunchAgentPath); !os.IsNotExist(err) {
		t.Fatalf("expected sentinel plist removed, err=%v", err)
	}
}
