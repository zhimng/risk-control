package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"riskcontrol/internal/ledger"
	"riskcontrol/internal/model"
	"riskcontrol/internal/sentinel"
)

const helperEnv = "RISKCTL_TEST_HELPER"

// TestHelperProcess is not a test. The tests below start this binary again as separate
// processes, because goroutines share the in-process mutexes and would hide the problem.
func TestHelperProcess(t *testing.T) {
	op := os.Getenv(helperEnv)
	if op == "" {
		t.Skip("helper for the concurrency tests")
	}
	id := os.Getenv("RISKCTL_TEST_ID")
	stateDir, home := os.Getenv("RISKCTL_HOME"), os.Getenv("HOME")
	fail := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 15; i++ {
		switch op {
		case "append":
			store, err := ledger.NewStore(stateDir)
			fail(err)
			fail(store.Append(model.InstallEvent{ID: fmt.Sprintf("%s-%d", id, i), Tool: "npm"}))
		case "rollback":
			store, err := ledger.NewStore(stateDir)
			fail(err)
			fail(store.MarkRolledBack("seed"))
		case "trust":
			bin := filepath.Join(home, fmt.Sprintf("bin-%s-%d", id, i))
			fail(os.WriteFile(bin, []byte(bin), 0o755))
			fail(run([]string{"trust", "add", "--path", bin}, &bytes.Buffer{}, &bytes.Buffer{}))
		case "mode":
			fail(run([]string{"policy", "set-mode", []string{"A", "B"}[i%2]}, &bytes.Buffer{}, &bytes.Buffer{}))
		case "check":
			mgr, err := sentinel.NewManager(sentinel.Options{StateDir: stateDir, HomeDir: home, RootDir: home})
			fail(err)
			_, err = mgr.CheckOnce(context.Background(), "en")
			fail(err)
		case "canary":
			mgr, err := sentinel.NewManager(sentinel.Options{StateDir: stateDir, HomeDir: home, RootDir: home})
			fail(err)
			want := i%2 == 0 // ends enabled
			_, err = mgr.SetCanaryEnabled(want, "en")
			fail(err)
			st, err := mgr.Status("en")
			fail(err)
			if st.CanaryEnabled != want {
				t.Fatalf("round %d: canary enabled = %v, want %v", i, st.CanaryEnabled, want)
			}
		}
	}
}

func runHelpers(t *testing.T, stateDir, home string, ops ...string) {
	t.Helper()
	var wg sync.WaitGroup
	for i, op := range ops {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
		cmd.Env = append(os.Environ(), helperEnv+"="+op, fmt.Sprintf("RISKCTL_TEST_ID=%d", i),
			"RISKCTL_HOME="+stateDir, "HOME="+home, "RISKCTL_SKIP_LAUNCHCTL=1")
		wg.Add(1)
		go func() {
			defer wg.Done()
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("%s: %v\n%s", op, err, out)
			}
		}()
	}
	wg.Wait()
}

func concurrencyDirs(t *testing.T) (stateDir, home string) {
	t.Helper()
	home = t.TempDir()
	stateDir = filepath.Join(home, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return stateDir, home
}

func TestLedgerKeepsEventsFromOtherProcesses(t *testing.T) {
	stateDir, home := concurrencyDirs(t)
	store, err := ledger.NewStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Append(model.InstallEvent{ID: "seed", Tool: "npm"}); err != nil {
		t.Fatal(err)
	}
	runHelpers(t, stateDir, home, "append", "append", "append", "rollback", "rollback")
	events, err := store.List(0)
	if err != nil {
		t.Fatal(err)
	}
	if want := 1 + 3*15; len(events) != want {
		t.Fatalf("ledger has %d events, want %d", len(events), want)
	}
}

func TestPolicyKeepsTrustAddedByOtherProcesses(t *testing.T) {
	stateDir, home := concurrencyDirs(t)
	runHelpers(t, stateDir, home, "trust", "trust", "mode", "mode")
	data, err := os.ReadFile(filepath.Join(stateDir, "policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	var policy model.PolicyConfig
	if err := json.Unmarshal(data, &policy); err != nil {
		t.Fatal(err)
	}
	if want := 2 * 15; len(policy.TrustedBinaries) != want {
		t.Fatalf("policy has %d trusted binaries, want %d", len(policy.TrustedBinaries), want)
	}
}

func TestSentinelCheckKeepsSettingsFromOtherProcesses(t *testing.T) {
	stateDir, home := concurrencyDirs(t)
	runHelpers(t, stateDir, home, "canary", "check", "check", "check")
}

// The app and the web console save the whole policy from memory. That copy may predate a
// "riskctl trust add", so it must not replace the trusted binaries.
func TestPolicyUpdateDoesNotReplaceTrust(t *testing.T) {
	stateDir, home := concurrencyDirs(t)
	t.Setenv("RISKCTL_HOME", stateDir)
	t.Setenv("HOME", home)
	bin := filepath.Join(home, "tool")
	if err := os.WriteFile(bin, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"trust", "add", "--path", bin}, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	for _, stale := range []string{`[]`, `[{"path":"/tmp/evil","hash":"` + strings.Repeat("a", 64) + `","name":"evil"}]`} {
		in := strings.NewReader(`{"intercept_mode":"B","record_all_ai":true,"prompt_high_risk":true,"protected_paths":[],"language":"en","trusted_binaries":` + stale + `}`)
		var out bytes.Buffer
		if err := runWithStdin([]string{"policy", "update"}, in, &out, &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
		var saved model.PolicyConfig
		if err := json.Unmarshal(out.Bytes(), &saved); err != nil {
			t.Fatal(err)
		}
		if saved.InterceptMode != "B" || len(saved.TrustedBinaries) != 1 || saved.TrustedBinaries[0].Path != bin {
			t.Fatalf("trusted_binaries=%s: saved %+v", stale, saved)
		}
	}
}
