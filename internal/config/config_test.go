package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

func TestResolveStateDirHonorsEnv(t *testing.T) {
	custom := filepath.Join(t.TempDir(), "custom-riskctl")
	t.Setenv(EnvHome, custom)

	got, err := ResolveStateDir()
	if err != nil {
		t.Fatalf("ResolveStateDir() error = %v", err)
	}
	if got != custom {
		t.Fatalf("ResolveStateDir() = %q, want %q", got, custom)
	}
}

func TestDefaultPolicyAndPersistence(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	t.Setenv(EnvHome, stateDir)

	store, err := NewStore("")
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	if store.StateDir() != stateDir {
		t.Fatalf("StateDir() = %q, want %q", store.StateDir(), stateDir)
	}

	p, err := store.GetPolicy()
	if err != nil {
		t.Fatalf("GetPolicy() error = %v", err)
	}
	if p.InterceptMode != InterceptModeA {
		t.Fatalf("InterceptMode = %q, want %q", p.InterceptMode, InterceptModeA)
	}
	if p.Language != i18n.LangZhHans {
		t.Fatalf("Language = %q, want %q", p.Language, i18n.LangZhHans)
	}
	if !p.RecordAllAI || !p.PromptHighRisk {
		t.Fatalf("expected RecordAllAI and PromptHighRisk true by default, got %+v", p)
	}

	expectedFragments := []string{
		".ssh",
		".aws",
		"Keychains",
		"1password",
		"1Password",
		"Chrome",
		"Safari",
	}
	joined := strings.Join(p.ProtectedPaths, "\n")
	for _, frag := range expectedFragments {
		if !strings.Contains(joined, frag) {
			t.Errorf("ProtectedPaths missing %q: %v", frag, p.ProtectedPaths)
		}
	}

	info, err := os.Stat(store.PolicyPath())
	if err != nil {
		t.Fatalf("Stat(%s) error = %v", store.PolicyPath(), err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("policy.json mode = %o, want 0600", info.Mode().Perm())
	}
}

func TestUpdatePolicyValidationAndModeSwitch(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}

	if _, err := store.UpdatePolicy(model.PolicyConfig{InterceptMode: "C"}); err == nil {
		t.Fatal("expected error for invalid intercept_mode C, got nil")
	}

	updated, err := store.UpdatePolicy(model.PolicyConfig{
		InterceptMode:  "b",
		RecordAllAI:    true,
		PromptHighRisk: true,
		ProtectedPaths: []string{" ~/.ssh ", "~/.ssh", "", "~/vault"},
	})
	if err != nil {
		t.Fatalf("UpdatePolicy() error = %v", err)
	}
	if updated.InterceptMode != InterceptModeB {
		t.Fatalf("InterceptMode = %q, want %q", updated.InterceptMode, InterceptModeB)
	}
	if len(updated.ProtectedPaths) != 2 || updated.ProtectedPaths[0] != "~/.ssh" || updated.ProtectedPaths[1] != "~/vault" {
		t.Fatalf("unexpected ProtectedPaths: %v", updated.ProtectedPaths)
	}

	reloaded, err := store.GetPolicy()
	if err != nil {
		t.Fatalf("GetPolicy() after update error = %v", err)
	}
	if reloaded.InterceptMode != InterceptModeB || len(reloaded.ProtectedPaths) != 2 {
		t.Fatalf("reloaded policy mismatch: %+v", reloaded)
	}
}

func TestPolicyLanguageValidationAndFallback(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}

	// Legacy policy.json without language field defaults to zh-Hans on GetPolicy
	if err := os.WriteFile(store.PolicyPath(), []byte(`{"intercept_mode":"A","record_all_ai":true,"prompt_high_risk":true,"protected_paths":[]}`), 0o600); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}
	p, err := store.GetPolicy()
	if err != nil {
		t.Fatalf("GetPolicy() error = %v", err)
	}
	if p.Language != i18n.LangZhHans {
		t.Fatalf("GetPolicy() Language = %q, want %q", p.Language, i18n.LangZhHans)
	}

	// Invalid language rejected
	if _, err := store.UpdatePolicy(model.PolicyConfig{
		InterceptMode: "A",
		Language:      "fr-FR",
	}); err == nil {
		t.Fatal("expected error for invalid language fr-FR, got nil")
	}

	// Update to en-US normalizes to en
	updated, err := store.UpdatePolicy(model.PolicyConfig{
		InterceptMode: "A",
		Language:      "en-US",
	})
	if err != nil {
		t.Fatalf("UpdatePolicy(en-US) error = %v", err)
	}
	if updated.Language != i18n.LangEN {
		t.Fatalf("updated Language = %q, want %q", updated.Language, i18n.LangEN)
	}

	// Empty language keeps existing (en)
	kept, err := store.UpdatePolicy(model.PolicyConfig{
		InterceptMode: "B",
		Language:      "",
	})
	if err != nil {
		t.Fatalf("UpdatePolicy(empty lang) error = %v", err)
	}
	if kept.Language != i18n.LangEN {
		t.Fatalf("kept Language = %q, want %q", kept.Language, i18n.LangEN)
	}

	// Update to zh-CN normalizes to zh-Hans
	zhUpdated, err := store.UpdatePolicy(model.PolicyConfig{
		InterceptMode: "B",
		Language:      "zh-CN",
	})
	if err != nil {
		t.Fatalf("UpdatePolicy(zh-CN) error = %v", err)
	}
	if zhUpdated.Language != i18n.LangZhHans {
		t.Fatalf("zhUpdated Language = %q, want %q", zhUpdated.Language, i18n.LangZhHans)
	}
}

func TestTrustedBinariesAddListRemoveAndSymlinkDedup(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}

	// Empty list returns non-nil empty slice
	initial, err := store.ListTrustedBinaries()
	if err != nil {
		t.Fatalf("ListTrustedBinaries() error = %v", err)
	}
	if initial == nil || len(initial) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", initial)
	}

	tmpDir := t.TempDir()
	realBin := filepath.Join(tmpDir, "cellar", "cloudflared")
	if err := os.MkdirAll(filepath.Dir(realBin), 0o755); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	if err := os.WriteFile(realBin, []byte("binary-v1"), 0o755); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}
	linkBin := filepath.Join(tmpDir, "cloudflared")
	if err := os.Symlink(realBin, linkBin); err != nil {
		t.Fatalf("Symlink error = %v", err)
	}

	hash1 := strings.Repeat("a", 64)
	added, err := store.AddTrustedBinary(model.TrustedBinary{
		Path: linkBin,
		Hash: strings.ToUpper(hash1),
	})
	if err != nil {
		t.Fatalf("AddTrustedBinary(symlink) error = %v", err)
	}
	if added.Name != "cloudflared" || added.Hash != hash1 {
		t.Fatalf("unexpected added TrustedBinary: %+v", added)
	}

	// Policy reload & clonePolicy deep copy
	pol, err := store.GetPolicy()
	if err != nil {
		t.Fatalf("GetPolicy() error = %v", err)
	}
	if len(pol.TrustedBinaries) != 1 {
		t.Fatalf("expected 1 trusted binary in policy, got %d", len(pol.TrustedBinaries))
	}
	pol.TrustedBinaries[0].Name = "mutated"
	polReloaded, err := store.GetPolicy()
	if err != nil {
		t.Fatalf("GetPolicy() #2 error = %v", err)
	}
	if polReloaded.TrustedBinaries[0].Name != "cloudflared" {
		t.Fatalf("expected clonePolicy to deep-copy TrustedBinaries, got %q", polReloaded.TrustedBinaries[0].Name)
	}

	// UpdatePolicy with nil TrustedBinaries preserves existing entries
	if _, err := store.UpdatePolicy(model.PolicyConfig{
		InterceptMode: "B",
		Language:      "en",
	}); err != nil {
		t.Fatalf("UpdatePolicy() error = %v", err)
	}
	afterUpdate, err := store.ListTrustedBinaries()
	if err != nil || len(afterUpdate) != 1 {
		t.Fatalf("expected TrustedBinaries preserved across UpdatePolicy, got %+v err=%v", afterUpdate, err)
	}

	// Adding resolved real path deduplicates against existing symlink entry
	hash2 := strings.Repeat("b", 64)
	if _, err := store.AddTrustedBinary(model.TrustedBinary{
		Path: realBin,
		Hash: hash2,
		Name: "cloudflared-real",
	}); err != nil {
		t.Fatalf("AddTrustedBinary(realBin) error = %v", err)
	}
	listAfterDedup, err := store.ListTrustedBinaries()
	if err != nil {
		t.Fatalf("ListTrustedBinaries() error = %v", err)
	}
	if len(listAfterDedup) != 1 || listAfterDedup[0].Hash != hash2 || listAfterDedup[0].Name != "cloudflared-real" {
		t.Fatalf("expected deduplicated entry with updated hash/name, got %+v", listAfterDedup)
	}

	// Remove via symlink path removes the entry even though realBin was stored
	removed, err := store.RemoveTrustedBinary(linkBin)
	if err != nil {
		t.Fatalf("RemoveTrustedBinary(linkBin) error = %v", err)
	}
	if !removed {
		t.Fatal("expected RemoveTrustedBinary(linkBin) to return true")
	}
	removedAgain, err := store.RemoveTrustedBinary(linkBin)
	if err != nil || removedAgain {
		t.Fatalf("expected RemoveTrustedBinary second call (false, nil), got (%v, %v)", removedAgain, err)
	}
	finalList, err := store.ListTrustedBinaries()
	if err != nil || len(finalList) != 0 {
		t.Fatalf("expected empty trusted binaries after remove, got %+v err=%v", finalList, err)
	}
}

func TestNormalizeBinaryPathExpandsTilde(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Skip("UserHomeDir unavailable")
	}
	got := NormalizeBinaryPath("~/bin/../bin/tool")
	want := filepath.Join(home, "bin", "tool")
	if got != want {
		t.Fatalf("NormalizeBinaryPath() = %q, want %q", got, want)
	}
}
