package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"riskcontrol/internal/config"
	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

func containsCJK(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func TestCLIScanBaselinePolicy(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	t.Setenv(config.EnvHome, stateDir)

	// 1. policy show defaults to Mode A and zh-Hans
	var out, errBuf bytes.Buffer
	if err := run([]string{"policy", "show"}, &out, &errBuf); err != nil {
		t.Fatalf("policy show failed: %v (stderr=%s)", err, errBuf.String())
	}
	var pol model.PolicyConfig
	if err := json.Unmarshal(out.Bytes(), &pol); err != nil {
		t.Fatalf("decode policy show output: %v\noutput=%s", err, out.String())
	}
	if pol.InterceptMode != "A" {
		t.Fatalf("expected default intercept_mode A, got %q", pol.InterceptMode)
	}
	if pol.Language != i18n.LangZhHans {
		t.Fatalf("expected default language %q, got %q", i18n.LangZhHans, pol.Language)
	}

	// 2. policy set-mode B
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"policy", "set-mode", "B"}, &out, &errBuf); err != nil {
		t.Fatalf("policy set-mode B failed: %v", err)
	}
	if !strings.Contains(out.String(), `"intercept_mode": "B"`) {
		t.Fatalf("expected intercept_mode B in output: %s", out.String())
	}

	// 3. policy set-lang en
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"policy", "set-lang", "en"}, &out, &errBuf); err != nil {
		t.Fatalf("policy set-lang en failed: %v", err)
	}
	var langPol model.PolicyConfig
	if err := json.Unmarshal(out.Bytes(), &langPol); err != nil {
		t.Fatalf("decode policy set-lang output: %v", err)
	}
	if langPol.Language != i18n.LangEN {
		t.Fatalf("expected language en, got %q", langPol.Language)
	}

	// 4. policy update via stdin
	out.Reset()
	errBuf.Reset()
	stdinJSON := `{"intercept_mode":"A","record_all_ai":true,"prompt_high_risk":true,"protected_paths":["~/.ssh"],"language":"zh-CN"}`
	if err := runWithStdin([]string{"policy", "update"}, strings.NewReader(stdinJSON), &out, &errBuf); err != nil {
		t.Fatalf("policy update failed: %v", err)
	}
	var updatedPol model.PolicyConfig
	if err := json.Unmarshal(out.Bytes(), &updatedPol); err != nil {
		t.Fatalf("decode policy update output: %v", err)
	}
	if updatedPol.InterceptMode != "A" || updatedPol.Language != i18n.LangZhHans || len(updatedPol.ProtectedPaths) != 1 {
		t.Fatalf("unexpected updated policy: %+v", updatedPol)
	}

	// 5. scan --json --save-baseline --lang en
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"scan", "--json", "--save-baseline", "--lang", "en"}, &out, &errBuf); err != nil {
		t.Fatalf("scan --json --save-baseline failed: %v (stderr=%s)", err, errBuf.String())
	}
	var rep model.ScanReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode scan --json output: %v", err)
	}
	if rep.ReportID == "" || rep.Language != i18n.LangEN {
		t.Fatalf("unexpected report header: id=%q lang=%q", rep.ReportID, rep.Language)
	}

	// 6. report --json --lang zh-Hans
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"report", "--json", "--lang", "zh-Hans"}, &out, &errBuf); err != nil {
		t.Fatalf("report --json --lang zh-Hans failed: %v", err)
	}
	var zhRep model.ScanReport
	if err := json.Unmarshal(out.Bytes(), &zhRep); err != nil {
		t.Fatalf("decode report --json output: %v", err)
	}
	if zhRep.Language != i18n.LangZhHans {
		t.Fatalf("expected zh-Hans report language, got %q", zhRep.Language)
	}

	// 7. baseline list & save
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"baseline", "list", "--json"}, &out, &errBuf); err != nil {
		t.Fatalf("baseline list failed: %v", err)
	}
	var metas []model.BaselineMeta
	if err := json.Unmarshal(out.Bytes(), &metas); err != nil {
		t.Fatalf("decode baseline list output: %v", err)
	}
	if len(metas) != 1 {
		t.Fatalf("expected 1 baseline, got %d", len(metas))
	}

	out.Reset()
	errBuf.Reset()
	if err := run([]string{"baseline", "save", "--json", "--lang", "en"}, &out, &errBuf); err != nil {
		t.Fatalf("baseline save --json --lang en failed: %v", err)
	}
	var savedMeta model.BaselineMeta
	if err := json.Unmarshal(out.Bytes(), &savedMeta); err != nil {
		t.Fatalf("decode baseline save output: %v", err)
	}
	if savedMeta.ID == "" {
		t.Fatal("expected non-empty saved baseline ID")
	}
}

func TestCLIBilingualTerminalOutputs(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	t.Setenv(config.EnvHome, stateDir)

	// English usage must have zero CJK characters
	var out, errBuf bytes.Buffer
	if err := run([]string{"help", "--lang", "en"}, &out, &errBuf); err != nil {
		t.Fatalf("help --lang en failed: %v", err)
	}
	if containsCJK(out.String()) {
		t.Fatalf("English usage contains CJK characters:\n%s", out.String())
	}

	// Chinese usage must contain Chinese prose and no English usage header
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"help", "--lang", "zh-Hans"}, &out, &errBuf); err != nil {
		t.Fatalf("help --lang zh-Hans failed: %v", err)
	}
	if !strings.Contains(out.String(), "用法:") {
		t.Fatalf("Chinese usage missing expected header:\n%s", out.String())
	}

	// English baseline list empty message must have zero CJK
	out.Reset()
	errBuf.Reset()
	if err := run([]string{"baseline", "list", "--lang", "en"}, &out, &errBuf); err != nil {
		t.Fatalf("baseline list --lang en failed: %v", err)
	}
	if containsCJK(out.String()) {
		t.Fatalf("English baseline list contains CJK:\n%s", out.String())
	}

	// English report summary must have zero CJK
	out.Reset()
	errBuf.Reset()
	rep := &model.ScanReport{
		ReportID:  "rep-test",
		Hostname:  "macbook",
		OSVersion: "macOS 15.0",
		Arch:      "arm64",
		Summary: model.RiskSummary{
			SecurityScore: 95,
			ByDimension: map[string]int{
				"latent_risk":       95,
				"software_sprawl":   100,
				"ai_supply_chain":   90,
				"ai_shadow_assets":  100,
				"credential_safety": 95,
			},
		},
		Findings: []model.Finding{
			{RiskLevel: model.RiskHigh, Scanner: "persistence", Title: "Unsigned LaunchAgent", Path: "/tmp/a.plist"},
		},
		BaselineDiff: model.BaselineDiff{
			HasBaseline: true,
			BaselineID:  "base-1",
			AddedCount:  1,
			Entries: []model.DiffEntry{
				{ChangeType: "added", Domain: "persistence", Name: "a.plist", Detail: "new user_launch_agent item", Path: "/tmp/a.plist"},
			},
		},
	}
	printReportSummary(&out, rep, i18n.LangEN)
	if containsCJK(out.String()) {
		t.Fatalf("English report summary contains CJK:\n%s", out.String())
	}

	out.Reset()
	printReportSummary(&out, rep, i18n.LangZhHans)
	if !strings.Contains(out.String(), "综合安全评分") || !strings.Contains(out.String(), "基线对比") {
		t.Fatalf("Chinese report summary missing expected sections:\n%s", out.String())
	}
}

func TestCLIRejectsNonLoopbackUIAddr(t *testing.T) {
	t.Setenv(config.EnvHome, t.TempDir())
	var out, errBuf bytes.Buffer
	err := run([]string{"ui", "--addr", "0.0.0.0:8787", "--no-open"}, &out, &errBuf)
	if err == nil {
		t.Fatal("expected error for non-loopback 0.0.0.0 address")
	}
}
