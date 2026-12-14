package baseline

import (
	"strings"
	"testing"
	"time"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

func TestSaveListLoadAndComputeDiff(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}

	// Empty state
	list, err := store.List()
	if err != nil {
		t.Fatalf("List() empty error = %v", err)
	}
	if len(list) != 0 {
		t.Fatalf("expected 0 baselines, got %d", len(list))
	}
	latest, err := store.LoadLatest()
	if err != nil {
		t.Fatalf("LoadLatest() empty error = %v", err)
	}
	if latest != nil {
		t.Fatalf("expected nil latest baseline, got %+v", latest)
	}

	baseReport := &model.ScanReport{
		ReportID:    "rep-1",
		GeneratedAt: time.Now().UTC(),
		Summary:     model.RiskSummary{SecurityScore: 92},
		PersistenceItems: []model.PersistenceItem{
			{ID: "p-1", Category: "user_launch_agent", Name: "agent1", Path: "/a.plist", Hash: "hash-aaa", RiskLevel: model.RiskLow},
			{ID: "p-2", Category: "cron", Name: "cron1", Path: "/etc/crontab", Hash: "hash-bbb", RiskLevel: model.RiskMedium},
		},
		SoftwareAssets: []model.SoftwareAsset{
			{ID: "s-1", Ecosystem: "homebrew_formula", Name: "ripgrep", Version: "14.0.0", Path: "/opt/homebrew/Cellar/ripgrep/14.0.0", RiskLevel: model.RiskInfo},
		},
		AIAssets: []model.AIAsset{
			{ID: "ai-1", Client: "claude", AssetType: "mcp_server", Name: "fs", ConfigPath: "~/.claude.json", Command: "npx", Args: []string{"-y", "fs@1.0.0"}, RiskLevel: model.RiskLow},
		},
		Findings: []model.Finding{
			{ID: "f-1", Scanner: "persistence", Category: "launch_agent", RiskLevel: model.RiskLow, Title: "Old finding"},
		},
	}

	meta1, err := store.Save(baseReport)
	if err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	if meta1.ItemCount != 5 || meta1.Score != 92 {
		t.Fatalf("unexpected meta1: %+v", meta1)
	}

	// Save a second baseline slightly later to verify newest-first ordering
	baseReport2 := *baseReport
	baseReport2.Summary.SecurityScore = 95
	meta2, err := store.Save(&baseReport2)
	if err != nil {
		t.Fatalf("Save() #2 error = %v", err)
	}

	metas, err := store.List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(metas) != 2 {
		t.Fatalf("expected 2 baselines, got %d", len(metas))
	}
	if metas[0].ID != meta2.ID || metas[1].ID != meta1.ID {
		t.Fatalf("expected newest-first order [%s, %s], got [%s, %s]", meta2.ID, meta1.ID, metas[0].ID, metas[1].ID)
	}

	loadedLatest, err := store.LoadLatest()
	if err != nil {
		t.Fatalf("LoadLatest() error = %v", err)
	}
	if loadedLatest == nil || loadedLatest.Meta.ID != meta2.ID {
		t.Fatalf("expected latest ID %s, got %+v", meta2.ID, loadedLatest)
	}

	// Verify Load rejects traversal
	if _, err := store.Load("../evil"); err == nil {
		t.Fatal("expected error for path traversal ID")
	}

	// Compute diff against modified current report
	current := &model.ScanReport{
		PersistenceItems: []model.PersistenceItem{
			{ID: "p-1", Category: "user_launch_agent", Name: "agent1", Path: "/a.plist", Hash: "hash-changed", RiskLevel: model.RiskHigh}, // modified
			{ID: "p-3", Category: "shell_rc", Name: "zshrc", Path: "~/.zshrc", Hash: "hash-ccc", RiskLevel: model.RiskHigh},                     // added
			// p-2 removed
		},
		SoftwareAssets: []model.SoftwareAsset{
			{ID: "s-1", Ecosystem: "homebrew_formula", Name: "ripgrep", Version: "14.1.0", Path: "/opt/homebrew/Cellar/ripgrep/14.1.0", RiskLevel: model.RiskInfo}, // modified
		},
		AIAssets: []model.AIAsset{
			{ID: "ai-1", Client: "claude", AssetType: "mcp_server", Name: "fs", ConfigPath: "~/.claude.json", Command: "uvx", Args: []string{"mcp-fs"}, RiskLevel: model.RiskMedium}, // modified
		},
		Findings: []model.Finding{
			{ID: "f-1", Scanner: "persistence", Category: "launch_agent", RiskLevel: model.RiskLow, Title: "Old finding"}, // unchanged
			{ID: "f-2", Scanner: "inventory", Category: "mcp", RiskLevel: model.RiskHigh, Title: "New unpinned MCP"},      // added
		},
	}

	diff := ComputeDiff(loadedLatest, current)
	if !diff.HasBaseline || diff.BaselineID != meta2.ID {
		t.Fatalf("unexpected diff header: %+v", diff)
	}
	if diff.AddedCount != 2 || diff.ModifiedCount != 3 || diff.RemovedCount != 1 {
		t.Fatalf("unexpected diff counts: added=%d modified=%d removed=%d entries=%+v",
			diff.AddedCount, diff.ModifiedCount, diff.RemovedCount, diff.Entries)
	}

	noBaseDiff := ComputeDiff(nil, current)
	if noBaseDiff.HasBaseline {
		t.Fatal("expected HasBaseline=false when baseline is nil")
	}

	zhDiff := ComputeDiffWithLang(loadedLatest, current, i18n.LangZhHans)
	if zhDiff.AddedCount != 2 || zhDiff.ModifiedCount != 3 || zhDiff.RemovedCount != 1 {
		t.Fatalf("unexpected zhDiff counts: %+v", zhDiff)
	}
	var sawHashZh, sawVerZh, sawCmdZh, sawAddedZh, sawRemovedZh bool
	for _, e := range zhDiff.Entries {
		if strings.Contains(e.Detail, "哈希已变更") {
			sawHashZh = true
		}
		if strings.Contains(e.Detail, "版本已变更") {
			sawVerZh = true
		}
		if strings.Contains(e.Detail, "启动命令已变更") {
			sawCmdZh = true
		}
		if strings.Contains(e.Detail, "快照后新增") {
			sawAddedZh = true
		}
		if strings.Contains(e.Detail, "自快照后已移除") {
			sawRemovedZh = true
		}
	}
	if !sawHashZh || !sawVerZh || !sawCmdZh || !sawAddedZh || !sawRemovedZh {
		t.Fatalf("missing expected zh-Hans diff details: %+v", zhDiff.Entries)
	}
}
