package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"riskcontrol/internal/config"
	"riskcontrol/internal/engine"
	"riskcontrol/internal/inventory"
	"riskcontrol/internal/model"
)

var mixedBracketRe = regexp.MustCompile(`\p{Han}\s*[（(]\s*[A-Za-z]{3,}`)

type phase2Env struct {
	home     string
	stateDir string
}

// setupPhase2Env isolates HOME, RISKCTL_HOME, and the engine factory so tests never touch real host files.
func setupPhase2Env(t *testing.T) phase2Env {
	t.Helper()
	home := t.TempDir()
	root := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	binPath := filepath.Join(t.TempDir(), "riskctl")
	t.Setenv("HOME", home)
	t.Setenv(config.EnvHome, stateDir)

	orig := newEngineFunc
	newEngineFunc = func() (*engine.Engine, error) {
		return engine.New(engine.Options{
			StateDir:    stateDir,
			ScanOptions: model.ScanOptions{HomeDir: home, RootDir: root},
			Scanners:    []model.Scanner{inventory.NewScanner()},
			BinaryPath:  binPath,
		})
	}
	t.Cleanup(func() { newEngineFunc = orig })
	return phase2Env{home: home, stateDir: stateDir}
}

func writeFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func runCLI(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var out, errBuf bytes.Buffer
	err := runWithStdin(args, strings.NewReader(""), &out, &errBuf)
	return out.String(), errBuf.String(), err
}

func mustRunJSON(t *testing.T, v any, args ...string) {
	t.Helper()
	out, stderr, err := runCLI(t, args...)
	if err != nil {
		t.Fatalf("riskctl %v failed: %v (stderr=%s)", args, err, stderr)
	}
	if err := json.Unmarshal([]byte(out), v); err != nil {
		t.Fatalf("decode riskctl %v output: %v\n%s", args, err, out)
	}
}

func assertPureLang(t *testing.T, lang, text string) {
	t.Helper()
	if lang == "en" {
		if containsCJK(text) {
			t.Fatalf("en output contains CJK characters:\n%s", text)
		}
		return
	}
	if !containsCJK(text) {
		t.Fatalf("zh-Hans output contains no Chinese text:\n%s", text)
	}
	if m := mixedBracketRe.FindString(text); m != "" {
		t.Fatalf("zh-Hans output contains mixed bracket translation %q:\n%s", m, text)
	}
}

const cliClaudeFixture = `{
  "theme": "dark",
  "mcpServers": {
    "safe_srv": {"command": "node", "args": ["/opt/safe/server.js"]},
    "unpinned_srv": {"command": "npx", "args": ["-y", "rogue-mcp"]}
  }
}
`

func TestCLIPhase2CleanupPreviewApplyBackupsRestore(t *testing.T) {
	env := setupPhase2Env(t)
	claudePath := filepath.Join(env.home, ".claude.json")
	writeFixture(t, claudePath, cliClaudeFixture)
	writeFixture(t, filepath.Join(env.home, ".npm", "_npx", "abcd", "package.json"), "{\"name\":\"npx-wrapper\"}\n")

	eng, err := newEngineFunc()
	if err != nil {
		t.Fatal(err)
	}
	report, err := eng.RunScanWithLang(t.Context(), "en")
	if err != nil {
		t.Fatal(err)
	}
	var assetID string
	for _, a := range report.AIAssets {
		if a.Name == "unpinned_srv" {
			assetID = a.ID
		}
	}
	if assetID == "" {
		t.Fatalf("unpinned_srv not discovered: %+v", report.AIAssets)
	}

	// Validation errors are localized and pure.
	for _, lang := range []string{"en", "zh-Hans"} {
		_, _, err := runCLI(t, "cleanup", "preview", "--json", "--lang", lang, "--action", "remove_asset")
		if err == nil {
			t.Fatalf("expected validation error for missing domain (%s)", lang)
		}
		assertPureLang(t, lang, err.Error())
		_, _, err = runCLI(t, "cleanup", "apply", "--json", "--lang", lang, "--action", "nuke")
		if err == nil {
			t.Fatalf("expected validation error for invalid action (%s)", lang)
		}
	}

	var npxPlan model.CleanupPlan
	mustRunJSON(t, &npxPlan, "cleanup", "preview", "--json", "--lang", "en", "--action", "purge_npx_cache")
	if npxPlan.Action != "purge_npx_cache" || len(npxPlan.Items) == 0 {
		t.Fatalf("unexpected npx plan: %+v", npxPlan)
	}

	var plan model.CleanupPlan
	mustRunJSON(t, &plan, "cleanup", "preview", "--json", "--lang", "en", "--action", "remove_asset", "--domain", "ai_asset", "--id", assetID)
	if len(plan.Items) != 1 || !plan.CanRestore {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	for _, lang := range []string{"en", "zh-Hans"} {
		out, _, err := runCLI(t, "cleanup", "preview", "--lang", lang, "--action", "remove_asset", "--domain", "ai_asset", "--id", assetID)
		if err != nil {
			t.Fatalf("human preview (%s): %v", lang, err)
		}
		assertPureLang(t, lang, out)
	}
	if data, _ := os.ReadFile(claudePath); string(data) != cliClaudeFixture {
		t.Fatalf("preview mutated disk")
	}

	var res model.CleanupResult
	mustRunJSON(t, &res, "cleanup", "apply", "--json", "--lang", "en", "--action", "remove_asset", "--domain", "ai_asset", "--id", assetID)
	if !res.Success || res.BackupID == "" {
		t.Fatalf("unexpected apply result: %+v", res)
	}
	after, _ := os.ReadFile(claudePath)
	if strings.Contains(string(after), "unpinned_srv") || !strings.Contains(string(after), "safe_srv") {
		t.Fatalf("surgical removal failed:\n%s", after)
	}
	if _, err := os.Stat(filepath.Join(env.stateDir, "latest_report.json")); !os.IsNotExist(err) {
		t.Fatalf("expected cached report invalidated after apply, err=%v", err)
	}

	var backups []model.BackupMeta
	mustRunJSON(t, &backups, "cleanup", "backups", "--json")
	if len(backups) != 1 || backups[0].ID != res.BackupID || backups[0].Restored {
		t.Fatalf("unexpected backups: %+v", backups)
	}
	for _, lang := range []string{"en", "zh-Hans"} {
		out, _, err := runCLI(t, "cleanup", "backups", "--lang", lang)
		if err != nil {
			t.Fatal(err)
		}
		assertPureLang(t, lang, out)
	}

	// Positional backup id may precede flags.
	var restored model.CleanupResult
	mustRunJSON(t, &restored, "cleanup", "restore", res.BackupID, "--json", "--lang", "en")
	if !restored.Success {
		t.Fatalf("restore failed: %+v", restored)
	}
	if data, _ := os.ReadFile(claudePath); string(data) != cliClaudeFixture {
		t.Fatalf("restore not byte-exact:\n%s", data)
	}
	mustRunJSON(t, &backups, "cleanup", "backups", "--json")
	if len(backups) != 1 || !backups[0].Restored {
		t.Fatalf("expected restored backup flag: %+v", backups)
	}

	if _, _, err := runCLI(t, "cleanup", "restore", "--json"); err == nil {
		t.Fatalf("expected usage error without backup id")
	}
	if _, _, err := runCLI(t, "cleanup", "bogus"); err == nil {
		t.Fatalf("expected unknown subcommand error")
	}
}

func TestCLIPhase2ShimLifecycle(t *testing.T) {
	env := setupPhase2Env(t)
	rcPath := filepath.Join(env.home, ".zshenv")
	writeFixture(t, rcPath, "export EDITOR=vim\n")

	var st model.ShimStatus
	mustRunJSON(t, &st, "shim", "status", "--json")
	if st.Enabled || st.ShellRCPath != rcPath {
		t.Fatalf("unexpected initial status: %+v", st)
	}

	mustRunJSON(t, &st, "shim", "enable", "--json")
	if !st.Enabled || len(st.ActiveTools) != len(st.ManagedTools) {
		t.Fatalf("unexpected enabled status: %+v", st)
	}
	info, err := os.Stat(filepath.Join(env.stateDir, "shims", "npx"))
	if err != nil || info.Mode()&0o111 == 0 {
		t.Fatalf("npx shim missing or not executable: %v", err)
	}
	rc, _ := os.ReadFile(rcPath)
	if !strings.Contains(string(rc), "RiskControl Shim Guard") || !strings.Contains(string(rc), "export EDITOR=vim") {
		t.Fatalf("unexpected .zshenv after enable:\n%s", rc)
	}

	for _, lang := range []string{"en", "zh-Hans"} {
		out, _, err := runCLI(t, "shim", "status", "--lang", lang)
		if err != nil {
			t.Fatal(err)
		}
		assertPureLang(t, lang, out)
	}

	mustRunJSON(t, &st, "shim", "disable", "--json")
	if st.Enabled {
		t.Fatalf("expected disabled: %+v", st)
	}
	rc, _ = os.ReadFile(rcPath)
	if strings.Contains(string(rc), "RiskControl Shim Guard") || !strings.Contains(string(rc), "export EDITOR=vim") {
		t.Fatalf("unexpected .zshenv after disable:\n%s", rc)
	}
	if _, _, err := runCLI(t, "shim", "explode"); err == nil {
		t.Fatalf("expected unknown shim subcommand error")
	}
}

func TestCLIPhase2InterceptEvaluate(t *testing.T) {
	setupPhase2Env(t)

	for _, lang := range []string{"en", "zh-Hans"} {
		var eval model.InterceptEval
		mustRunJSON(t, &eval, "intercept", "evaluate", "--json", "--lang", lang, "--caller-ai", "--", "npx", "-y", "reqeusts")
		if !eval.IsInstallOp || !eval.WouldPrompt || eval.CallerType != "ai" ||
			(eval.RiskLevel != model.RiskHigh && eval.RiskLevel != model.RiskCritical) {
			t.Fatalf("unexpected eval (%s): %+v", lang, eval)
		}
		assertPureLang(t, lang, strings.Join(eval.Reasons, "\n")+"\n"+eval.Summary)

		out, _, err := runCLI(t, "intercept", "evaluate", "--lang", lang, "--ai-agent", "claude", "--", "npx", "-y", "reqeusts")
		if err != nil {
			t.Fatal(err)
		}
		assertPureLang(t, lang, out)
		if !strings.Contains(out, "claude") {
			t.Fatalf("expected ai agent in output:\n%s", out)
		}
	}

	var benign model.InterceptEval
	mustRunJSON(t, &benign, "intercept", "evaluate", "--json", "--lang", "en", "--", "npm", "--version")
	if benign.IsInstallOp || benign.WouldPrompt {
		t.Fatalf("npm --version must not be an install op: %+v", benign)
	}
	if _, _, err := runCLI(t, "intercept", "evaluate", "--json"); err == nil {
		t.Fatalf("expected usage error without tool")
	}
}

func TestCLIPhase2InterceptLiveAndLedger(t *testing.T) {
	setupPhase2Env(t)
	realBin := t.TempDir()
	writeFixture(t, filepath.Join(realBin, "npm"), "#!/bin/sh\necho fake-npm \"$@\"\nexit 3\n")
	if err := os.Chmod(filepath.Join(realBin, "npm"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", realBin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("RISKCTL_NONINTERACTIVE", "1")
	t.Setenv("CLAUDECODE", "1")

	// Non-install command passes through and propagates the child exit code.
	out, _, err := runCLI(t, "intercept", "npm", "--", "--version")
	code, printErr := exitCodeFor(err)
	if err == nil || code != 3 || printErr {
		t.Fatalf("expected child exit code 3 without error print, got err=%v code=%d", err, code)
	}
	if !strings.Contains(out, "fake-npm --version") {
		t.Fatalf("expected child stdout passthrough, got %q", out)
	}

	// High-risk AI install is blocked fail-closed with exit code 77.
	_, stderr, err := runCLI(t, "intercept", "npx", "--", "-y", "reqeusts")
	code, _ = exitCodeFor(err)
	if code != 77 {
		t.Fatalf("expected exit code 77, got %d (err=%v stderr=%s)", code, err, stderr)
	}

	var events []model.InstallEvent
	mustRunJSON(t, &events, "ledger", "list", "--json", "--limit", "200")
	found := false
	for _, ev := range events {
		if ev.Tool == "npx" && ev.Decision == "blocked_policy" && ev.ExitCode == 77 {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected blocked_policy ledger event, got %+v", events)
	}
	for _, lang := range []string{"en", "zh-Hans"} {
		out, _, err := runCLI(t, "ledger", "list", "--lang", lang)
		if err != nil {
			t.Fatal(err)
		}
		if lang == "en" {
			// Ledger rows echo raw command lines; only check headers/labels are CJK-free.
			if containsCJK(out) {
				t.Fatalf("en ledger output contains CJK:\n%s", out)
			}
		} else if !containsCJK(out) {
			t.Fatalf("zh-Hans ledger output missing Chinese:\n%s", out)
		}
	}

	var cleared map[string]any
	mustRunJSON(t, &cleared, "ledger", "clear", "--json")
	if cleared["success"] != true {
		t.Fatalf("unexpected clear output: %+v", cleared)
	}
	mustRunJSON(t, &events, "ledger", "list", "--json")
	if len(events) != 0 {
		t.Fatalf("ledger not cleared: %+v", events)
	}
}

func TestParseInterspersedAndExitCodes(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	j := fs.Bool("json", false, "")
	l := fs.String("lang", "", "")
	pos, err := parseInterspersed(fs, []string{"bk-1", "--json", "--lang", "en", "extra", "--", "--not-a-flag"})
	if err != nil {
		t.Fatal(err)
	}
	if !*j || *l != "en" || strings.Join(pos, "|") != "bk-1|extra|--not-a-flag" {
		t.Fatalf("unexpected parse: json=%v lang=%q pos=%v", *j, *l, pos)
	}

	if code, p := exitCodeFor(&exitCodeError{code: 77}); code != 77 || p {
		t.Fatalf("exitCodeFor(77) = %d, %v", code, p)
	}
	if code, p := exitCodeFor(errors.New("boom")); code != 1 || !p {
		t.Fatalf("exitCodeFor(generic) = %d, %v", code, p)
	}
	if code, p := exitCodeFor(&exitCodeError{code: 127, err: errors.New("not found")}); code != 127 || !p {
		t.Fatalf("exitCodeFor(127) = %d, %v", code, p)
	}
}

func TestUsageListsPhase2CommandsBilingual(t *testing.T) {
	var zh, en bytes.Buffer
	printUsage(&zh, "zh-Hans")
	printUsage(&en, "en")
	for _, cmd := range []string{"cleanup preview", "cleanup restore", "shim status", "intercept evaluate", "ledger list"} {
		if !strings.Contains(zh.String(), cmd) || !strings.Contains(en.String(), cmd) {
			t.Fatalf("usage missing %q", cmd)
		}
	}
	assertPureLang(t, "en", en.String())
	assertPureLang(t, "zh-Hans", zh.String())
}
