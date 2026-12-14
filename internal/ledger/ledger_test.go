package ledger

import (
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"riskcontrol/internal/model"
)

func TestStoreLifecycleAndOrdering(t *testing.T) {
	stateDir := t.TempDir()
	store, err := NewStore(stateDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Empty list before any appends.
	events, err := store.List(0)
	if err != nil {
		t.Fatalf("List empty: %v", err)
	}
	if len(events) != 0 {
		t.Fatalf("expected 0 events, got %d", len(events))
	}

	t1 := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(1 * time.Minute)
	t3 := t2.Add(1 * time.Minute)

	if err := store.Append(model.InstallEvent{
		ID:         "evt-1",
		Timestamp:  t1,
		Tool:       "npm",
		Args:       []string{"install", "zod@3.23.8"},
		CallerType: "ai",
		AIAgent:    "claude",
		RiskLevel:  model.RiskLow,
		Decision:   "allowed",
	}); err != nil {
		t.Fatalf("Append evt-1: %v", err)
	}

	if err := store.Append(model.InstallEvent{
		Timestamp:  t2,
		Tool:       "npx",
		Args:       []string{"-y", "reqeusts"},
		CallerType: "ai",
		AIAgent:    "cursor",
		RiskLevel:  model.RiskCritical,
		Decision:   "denied_by_user",
		ExitCode:   77,
	}); err != nil {
		t.Fatalf("Append evt-2: %v", err)
	}

	if err := store.Append(model.InstallEvent{
		ID:         "evt-3",
		Timestamp:  t3,
		Tool:       "uvx",
		Args:       []string{"ruff"},
		CallerType: "ai",
		AIAgent:    "antigravity",
		RiskLevel:  model.RiskHigh,
		Decision:   "approved_by_user",
	}); err != nil {
		t.Fatalf("Append evt-3: %v", err)
	}

	info, err := os.Stat(store.Path())
	if err != nil {
		t.Fatalf("Stat ledger: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("ledger file perm = %o, want 0600", perm)
	}

	// Verify newest-first ordering.
	all, err := store.List(0)
	if err != nil {
		t.Fatalf("List all: %v", err)
	}
	if len(all) != 3 {
		t.Fatalf("expected 3 events, got %d", len(all))
	}
	if all[0].ID != "evt-3" || all[1].Tool != "npx" || all[2].ID != "evt-1" {
		t.Fatalf("unexpected newest-first order: %+v", []string{all[0].ID, all[1].Tool, all[2].ID})
	}
	if all[1].ID == "" {
		t.Fatalf("expected auto-generated ID for evt-2")
	}

	// Verify limit.
	limited, err := store.List(2)
	if err != nil {
		t.Fatalf("List(2): %v", err)
	}
	if len(limited) != 2 || limited[0].ID != "evt-3" {
		t.Fatalf("unexpected limited list: %+v", limited)
	}

	// MarkRolledBack.
	if err := store.MarkRolledBack("evt-1"); err != nil {
		t.Fatalf("MarkRolledBack: %v", err)
	}
	if err := store.MarkRolledBack("missing-id"); err == nil {
		t.Fatalf("expected error for missing ID")
	}

	allAfter, err := store.List(0)
	if err != nil {
		t.Fatalf("List after rollback: %v", err)
	}
	if !allAfter[2].RolledBack || allAfter[0].RolledBack {
		t.Fatalf("unexpected RolledBack flags: %+v", allAfter)
	}

	// Clear.
	if err := store.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	afterClear, err := store.List(0)
	if err != nil {
		t.Fatalf("List after clear: %v", err)
	}
	if len(afterClear) != 0 {
		t.Fatalf("expected 0 events after clear, got %d", len(afterClear))
	}
	info, err = os.Stat(store.Path())
	if err != nil {
		t.Fatalf("Stat ledger after clear: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("ledger file perm after clear = %o, want 0600", perm)
	}
}

func TestStoreConcurrency(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	const workers = 12
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		i := i
		go func() {
			defer wg.Done()
			if err := store.Append(model.InstallEvent{
				ID:         fmt.Sprintf("concurrent-%d", i),
				Tool:       "npm",
				Args:       []string{"install", "zod@3.23.8"},
				CallerType: "ai",
				RiskLevel:  model.RiskLow,
				Decision:   "allowed",
			}); err != nil {
				t.Errorf("concurrent Append %d: %v", i, err)
			}
			if _, err := store.List(5); err != nil {
				t.Errorf("concurrent List %d: %v", i, err)
			}
		}()
	}
	wg.Wait()

	all, err := store.List(0)
	if err != nil {
		t.Fatalf("final List: %v", err)
	}
	if len(all) != workers {
		t.Fatalf("expected %d events, got %d", workers, len(all))
	}
}
