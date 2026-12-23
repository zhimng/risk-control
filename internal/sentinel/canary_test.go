package sentinel

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

// skipWithoutAtime skips on volumes that never record reads (noatime).
func skipWithoutAtime(t *testing.T) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "probe")
	mustWriteFile(t, p, "x", 0o600)
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(p, old, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(p); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if sec, _, _ := statTimes(info); sec == old.Unix() {
		t.Skip("this volume does not record access times")
	}
}

func newCanaryManager(t *testing.T) (*Manager, string, func() []model.SentinelAlert) {
	t.Helper()
	env := newTestEnv(t)
	mgr, err := NewManager(Options{StateDir: env.stateDir, HomeDir: env.homeDir, RootDir: env.rootDir, BinaryPath: env.binaryPath})
	if err != nil {
		t.Fatal(err)
	}
	check := func() []model.SentinelAlert {
		t.Helper()
		alerts, err := mgr.CheckOnce(context.Background(), i18n.LangEN)
		if err != nil {
			t.Fatal(err)
		}
		return alerts
	}
	check()
	st, err := mgr.SetCanaryEnabled(true, i18n.LangEN)
	if err != nil {
		t.Fatal(err)
	}
	return mgr, st.CanaryPath, check
}

// TestCanaryDetectsEveryRead uses real reads. Setting timestamps by hand hides that the file
// system by default records only the first read after a modification.
func TestCanaryDetectsEveryRead(t *testing.T) {
	skipWithoutAtime(t)
	_, path, check := newCanaryManager(t)
	for i := 1; i <= 3; i++ {
		for j := 0; j < 3; j++ {
			if alerts := check(); len(alerts) != 0 {
				t.Fatalf("before read %d: the sentinel's own check raised %+v", i, alerts)
			}
		}
		if _, err := os.ReadFile(path); err != nil {
			t.Fatal(err)
		}
		if alerts := check(); len(alerts) != 1 || alerts[0].ChangeType != "canary_triggered" {
			t.Fatalf("read %d: want one canary alert, got %+v", i, alerts)
		}
	}
}

// TestCanaryFromOlderVersionIsArmed covers decoys deployed before reads were re-armed.
func TestCanaryFromOlderVersionIsArmed(t *testing.T) {
	skipWithoutAtime(t)
	mgr, path, check := newCanaryManager(t)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	accessed := info.ModTime().Add(time.Second)
	if err := os.Chtimes(path, accessed, info.ModTime()); err != nil {
		t.Fatal(err)
	}
	state, _, err := mgr.loadState()
	if err != nil {
		t.Fatal(err)
	}
	state.Canary.AtimeSec, state.Canary.AtimeNsec = accessed.Unix(), int64(accessed.Nanosecond())
	if err := mgr.saveState(state); err != nil {
		t.Fatal(err)
	}

	if alerts := check(); len(alerts) != 0 {
		t.Fatalf("upgrading must not raise an alert: %+v", alerts)
	}
	if _, err := os.ReadFile(path); err != nil {
		t.Fatal(err)
	}
	if alerts := check(); len(alerts) != 1 {
		t.Fatalf("read after upgrade: want one alert, got %+v", alerts)
	}
}
