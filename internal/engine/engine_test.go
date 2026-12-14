package engine

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

type stubScanner struct {
	name    string
	delay   time.Duration
	frag    model.ScanFragment
	err     error
	panicIt bool
	calls   atomic.Int32
	mu      sync.Mutex
	langs   []string
}

func (s *stubScanner) Name() string { return s.name }

func (s *stubScanner) Scan(ctx context.Context, opts model.ScanOptions) (model.ScanFragment, error) {
	s.calls.Add(1)
	s.mu.Lock()
	s.langs = append(s.langs, opts.Language)
	s.mu.Unlock()
	if s.panicIt {
		panic("boom")
	}
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-ctx.Done():
			return s.frag, ctx.Err()
		}
	}
	return s.frag, s.err
}

func (s *stubScanner) recordedLangs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.langs...)
}

func TestEngineConcurrentScanPanicRecoveryAndScoring(t *testing.T) {
	stateDir := t.TempDir()

	s1 := &stubScanner{
		name: "persistence",
		frag: model.ScanFragment{
			PersistenceItems: []model.PersistenceItem{
				{ID: "p-1", Category: "user_launch_agent", Name: "bad.plist", Path: "/tmp/bad", Hash: "h1", RiskLevel: model.RiskHigh},
			},
			Findings: []model.Finding{
				{ID: "f-p1", Scanner: "persistence", Category: "user_launch_agent", RiskLevel: model.RiskHigh, Title: "Unsigned RunAtLoad"},
			},
		},
	}
	s2 := &stubScanner{
		name: "inventory",
		frag: model.ScanFragment{
			SoftwareAssets: []model.SoftwareAsset{
				{ID: "sw-1", Ecosystem: "npx_cache", Name: "evil-pkg", Path: "~/.npm/_npx/1", HasInstallHook: true, RiskLevel: model.RiskMedium},
			},
			AIAssets: []model.AIAsset{
				{ID: "ai-1", Client: "claude", AssetType: "mcp_server", Name: "unpinned-srv", ConfigPath: "~/.claude.json", Command: "npx", Args: []string{"-y", "foo"}, Unpinned: true, RiskLevel: model.RiskHigh},
			},
			Findings: []model.Finding{
				{ID: "f-ai1", Scanner: "inventory", Category: "mcp_supply_chain", RiskLevel: model.RiskHigh, Title: "Unpinned npx -y MCP server"},
				{ID: "f-sw1", Scanner: "inventory", Category: "npm_install_hook", RiskLevel: model.RiskMedium, Title: "postinstall hook"},
			},
		},
	}
	s3 := &stubScanner{
		name: "credentials",
		frag: model.ScanFragment{
			CredentialChecks: []model.CredentialCheck{
				{ID: "c-1", Category: "1password", Title: "OP token", Status: "fail", RiskLevel: model.RiskCritical, Detail: "[REDACTED]"},
				{ID: "c-2", Category: "ssh_key", Title: "SSH key mode", Status: "pass", RiskLevel: model.RiskInfo, Detail: "0600"},
			},
			Findings: []model.Finding{
				{ID: "f-c1", Scanner: "credentials", Category: "1password", RiskLevel: model.RiskCritical, Title: "OP_SERVICE_ACCOUNT_TOKEN exposed"},
			},
		},
	}
	panicker := &stubScanner{name: "panicker", panicIt: true}
	failer := &stubScanner{name: "failer", err: errors.New("permission denied")}

	eng, err := New(Options{
		StateDir:    stateDir,
		ScanTimeout: 5 * time.Second,
		Scanners:    []model.Scanner{s1, s2, s3, panicker, failer},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	report, err := eng.RunScan(context.Background())
	if err != nil {
		t.Fatalf("RunScan() error = %v", err)
	}

	if report.Summary.CriticalCount != 1 || report.Summary.HighCount != 2 || report.Summary.MediumCount != 1 {
		t.Fatalf("unexpected severity counts: %+v", report.Summary)
	}
	if report.Summary.PersistenceCount != 1 || report.Summary.SoftwareCount != 1 || report.Summary.AIAssetCount != 1 || report.Summary.CredIssueCount != 1 {
		t.Fatalf("unexpected asset counts: %+v", report.Summary)
	}
	if len(report.Warnings) != 2 {
		t.Fatalf("expected 2 warnings (panic + err), got %+v", report.Warnings)
	}
	for _, key := range []string{"latent_risk", "software_sprawl", "ai_supply_chain", "ai_shadow_assets", "credential_safety"} {
		if _, ok := report.Summary.ByDimension[key]; !ok {
			t.Errorf("ByDimension missing key %q", key)
		}
	}
	if report.Summary.SecurityScore < 0 || report.Summary.SecurityScore >= 100 {
		t.Fatalf("expected reduced score in [0,100), got %d", report.Summary.SecurityScore)
	}

	// LatestReport should hit cache without re-running scanners
	cached, err := eng.LatestReport(context.Background())
	if err != nil {
		t.Fatalf("LatestReport() error = %v", err)
	}
	if cached.ReportID != report.ReportID {
		t.Fatalf("cached ReportID = %s, want %s", cached.ReportID, report.ReportID)
	}
	if s1.calls.Load() != 1 {
		t.Fatalf("expected s1 to be called once, got %d", s1.calls.Load())
	}

	// New engine instance on same StateDir should load latest_report.json from disk
	eng2, err := New(Options{
		StateDir: stateDir,
		Scanners: []model.Scanner{s1},
	})
	if err != nil {
		t.Fatalf("New() #2 error = %v", err)
	}
	diskLoaded, err := eng2.LatestReport(context.Background())
	if err != nil {
		t.Fatalf("eng2.LatestReport() error = %v", err)
	}
	if diskLoaded.ReportID != report.ReportID {
		t.Fatalf("diskLoaded ReportID = %s, want %s", diskLoaded.ReportID, report.ReportID)
	}
	if s1.calls.Load() != 1 {
		t.Fatalf("expected disk cache hit without calling s1 again, calls=%d", s1.calls.Load())
	}

	// Save baseline & verify diff updates
	meta, err := eng.SaveBaseline(nil)
	if err != nil {
		t.Fatalf("SaveBaseline(nil) error = %v", err)
	}
	metas, err := eng.ListBaselines()
	if err != nil || len(metas) != 1 || metas[0].ID != meta.ID {
		t.Fatalf("unexpected ListBaselines: metas=%+v err=%v", metas, err)
	}

	afterBase, err := eng.LatestReport(context.Background())
	if err != nil {
		t.Fatalf("LatestReport() after SaveBaseline error = %v", err)
	}
	if !afterBase.BaselineDiff.HasBaseline || afterBase.BaselineDiff.BaselineID != meta.ID {
		t.Fatalf("expected BaselineDiff populated after SaveBaseline, got %+v", afterBase.BaselineDiff)
	}

	// Policy round-trip via Engine
	pol, err := eng.GetPolicy()
	if err != nil || pol.InterceptMode != "A" {
		t.Fatalf("unexpected GetPolicy: %+v err=%v", pol, err)
	}
	updatedPol, err := eng.UpdatePolicy(model.PolicyConfig{InterceptMode: "B", RecordAllAI: true, PromptHighRisk: true})
	if err != nil || updatedPol.InterceptMode != "B" {
		t.Fatalf("unexpected UpdatePolicy: %+v err=%v", updatedPol, err)
	}
}

func TestEngineScanTimeout(t *testing.T) {
	slow := &stubScanner{name: "slow", delay: 500 * time.Millisecond}
	eng, err := New(Options{
		StateDir:    t.TempDir(),
		ScanTimeout: 30 * time.Millisecond,
		Scanners:    []model.Scanner{slow},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	rep, err := eng.RunScan(context.Background())
	if err != nil {
		t.Fatalf("RunScan() error = %v", err)
	}
	if len(rep.Warnings) == 0 {
		t.Fatal("expected timeout warning from slow scanner")
	}
}

func TestEngineLanguageResolutionAndCacheInvalidation(t *testing.T) {
	stateDir := t.TempDir()
	sc := &stubScanner{
		name: "stub",
		frag: model.ScanFragment{
			PersistenceItems: []model.PersistenceItem{
				{ID: "p-1", Category: "user_launch_agent", Name: "agent1", Path: "/a.plist", Hash: "h1", RiskLevel: model.RiskLow},
			},
		},
	}

	eng, err := New(Options{
		StateDir: stateDir,
		Scanners: []model.Scanner{sc},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	// Default policy language is zh-Hans
	repZh, err := eng.LatestReportWithLang(context.Background(), "")
	if err != nil {
		t.Fatalf("LatestReportWithLang() error = %v", err)
	}
	if repZh.Language != i18n.LangZhHans {
		t.Fatalf("repZh.Language = %q, want %q", repZh.Language, i18n.LangZhHans)
	}
	if sc.calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", sc.calls.Load())
	}

	// Save baseline with h1
	if _, err := eng.SaveBaseline(repZh); err != nil {
		t.Fatalf("SaveBaseline() error = %v", err)
	}

	// Same language hits cache
	cachedZh, err := eng.LatestReportWithLang(context.Background(), "zh-CN")
	if err != nil {
		t.Fatalf("LatestReportWithLang(zh-CN) error = %v", err)
	}
	if cachedZh.ReportID != repZh.ReportID || sc.calls.Load() != 1 {
		t.Fatalf("expected cache hit for zh-Hans, calls=%d", sc.calls.Load())
	}

	// Switching to en triggers fresh scan in en and localized BaselineDiff
	sc.frag.PersistenceItems[0].Hash = "h2"
	repEn, err := eng.LatestReportWithLang(context.Background(), "en")
	if err != nil {
		t.Fatalf("LatestReportWithLang(en) error = %v", err)
	}
	if repEn.Language != i18n.LangEN {
		t.Fatalf("repEn.Language = %q, want %q", repEn.Language, i18n.LangEN)
	}
	if sc.calls.Load() != 2 {
		t.Fatalf("expected re-scan on language mismatch, calls=%d", sc.calls.Load())
	}
	if len(repEn.BaselineDiff.Entries) != 1 || repEn.BaselineDiff.Entries[0].Detail == "" {
		t.Fatalf("expected BaselineDiff entry in en, got %+v", repEn.BaselineDiff)
	}
	if langs := sc.recordedLangs(); len(langs) != 2 || langs[0] != i18n.LangZhHans || langs[1] != i18n.LangEN {
		t.Fatalf("recorded scanner langs = %v", langs)
	}
}
