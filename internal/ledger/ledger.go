package ledger

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"riskcontrol/internal/config"
	"riskcontrol/internal/filelock"
	"riskcontrol/internal/model"
)

const ledgerFileName = "ledger.jsonl"

// Store persists AI install audit events in an append-only JSONL ledger at <StateDir>/ledger.jsonl.
type Store struct {
	mu       sync.Mutex
	stateDir string
	path     string
}

// NewStore creates a ledger Store rooted at stateDir (or config.ResolveStateDir if empty).
func NewStore(stateDir string) (*Store, error) {
	if strings.TrimSpace(stateDir) == "" {
		resolved, err := config.ResolveStateDir()
		if err != nil {
			return nil, err
		}
		stateDir = resolved
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create ledger state dir %s: %w", stateDir, err)
	}
	return &Store{
		stateDir: stateDir,
		path:     filepath.Join(stateDir, ledgerFileName),
	}, nil
}

// Path returns the full path to ledger.jsonl.
func (s *Store) Path() string {
	return s.path
}

// lockFile excludes other processes while the ledger is appended to or rewritten.
func (s *Store) lockFile() (func(), error) {
	return filelock.Acquire(s.stateDir, "ledger", filelock.DefaultTimeout)
}

// Append writes a single InstallEvent to ledger.jsonl with 0600 permissions.
func (s *Store) Append(ev model.InstallEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		return fmt.Errorf("ensure state dir: %w", err)
	}

	ev = cloneEvent(ev)
	if strings.TrimSpace(ev.ID) == "" {
		ev.ID = newEventID()
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	} else {
		ev.Timestamp = ev.Timestamp.UTC()
	}
	if ev.Args == nil {
		ev.Args = []string{}
	}

	line, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshal install event: %w", err)
	}
	line = append(line, '\n')

	// Without the lock a concurrent rewrite might drop this event. Append it all the same if
	// the lock is unavailable, since giving up would lose it for certain.
	if release, err := s.lockFile(); err == nil {
		defer release()
	}

	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open ledger file: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod ledger file: %w", err)
	}
	if _, err := f.Write(line); err != nil {
		_ = f.Close()
		return fmt.Errorf("append ledger event: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync ledger file: %w", err)
	}
	return f.Close()
}

// List returns recorded install events ordered newest-first, capped at limit if limit > 0.
func (s *Store) List(limit int) ([]model.InstallEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	events, err := s.readAllLocked()
	if err != nil {
		return nil, err
	}

	// Reverse so later appends appear before earlier ones when timestamps tie.
	for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
		events[i], events[j] = events[j], events[i]
	}
	sort.SliceStable(events, func(i, j int) bool {
		return events[i].Timestamp.After(events[j].Timestamp)
	})

	if limit > 0 && len(events) > limit {
		events = events[:limit]
	}
	return events, nil
}

// MarkRolledBack marks the event with the given ID as rolled back and atomically rewrites the ledger.
func (s *Store) MarkRolledBack(id string) error {
	targetID := strings.TrimSpace(id)
	if targetID == "" {
		return errors.New("event id must not be empty")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	release, err := s.lockFile()
	if err != nil {
		return err
	}
	defer release()

	events, err := s.readAllLocked()
	if err != nil {
		return err
	}

	found := false
	for i := range events {
		if events[i].ID == targetID {
			events[i].RolledBack = true
			found = true
		}
	}
	if !found {
		return fmt.Errorf("install event %q not found", targetID)
	}

	return s.writeAllAtomicLocked(events)
}

// Clear removes all recorded events from the ledger atomically while preserving 0600 permissions.
func (s *Store) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		return fmt.Errorf("ensure state dir: %w", err)
	}
	release, err := s.lockFile()
	if err != nil {
		return err
	}
	defer release()
	return s.writeAllAtomicLocked(nil)
}

func (s *Store) readAllLocked() ([]model.InstallEvent, error) {
	f, err := os.Open(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []model.InstallEvent{}, nil
		}
		return nil, fmt.Errorf("open ledger file: %w", err)
	}
	defer f.Close()

	events := []model.InstallEvent{}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		raw := strings.TrimSpace(scanner.Text())
		if raw == "" {
			continue
		}
		var ev model.InstallEvent
		if err := json.Unmarshal([]byte(raw), &ev); err != nil {
			return nil, fmt.Errorf("decode ledger line %d: %w", lineNo, err)
		}
		events = append(events, cloneEvent(ev))
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan ledger file: %w", err)
	}
	return events, nil
}

func (s *Store) writeAllAtomicLocked(events []model.InstallEvent) error {
	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		return fmt.Errorf("ensure state dir: %w", err)
	}

	var buf []byte
	for _, ev := range events {
		line, err := json.Marshal(ev)
		if err != nil {
			return fmt.Errorf("marshal install event: %w", err)
		}
		buf = append(buf, line...)
		buf = append(buf, '\n')
	}

	tmp, err := os.CreateTemp(s.stateDir, "ledger-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp ledger file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp ledger file: %w", err)
	}
	if len(buf) > 0 {
		if _, err := tmp.Write(buf); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("write temp ledger file: %w", err)
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp ledger file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp ledger file: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("rename temp ledger file: %w", err)
	}
	cleanup = false
	return nil
}

func cloneEvent(ev model.InstallEvent) model.InstallEvent {
	out := ev
	if ev.Args != nil {
		out.Args = append([]string(nil), ev.Args...)
	}
	if ev.Packages != nil {
		out.Packages = append([]string(nil), ev.Packages...)
	}
	if ev.Reasons != nil {
		out.Reasons = append([]string(nil), ev.Reasons...)
	}
	return out
}

func newEventID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("evt-%d", time.Now().UTC().UnixNano())
	}
	return fmt.Sprintf("evt-%s-%s", time.Now().UTC().Format("20060102T150405"), hex.EncodeToString(b[:]))
}
