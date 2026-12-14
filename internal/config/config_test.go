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
