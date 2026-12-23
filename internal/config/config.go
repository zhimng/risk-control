package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"riskcontrol/internal/filelock"
	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

const (
	// EnvHome overrides the default ~/.riskcontrol state directory.
	EnvHome = "RISKCTL_HOME"

	// InterceptModeA records all AI installs and prompts on high-risk actions.
	InterceptModeA = "A"
	// InterceptModeB prompts on all AI installs.
	InterceptModeB = "B"

	policyFileName = "policy.json"
)

// DefaultProtectedPaths returns the default sensitive macOS paths protected by policy.
func DefaultProtectedPaths() []string {
	return []string{
		"~/.ssh",
		"~/.aws",
		"~/Library/Keychains",
		"~/Library/Group Containers/2BUA8C4S2C.com.1password",
		"~/Library/Application Support/1Password",
		"~/Library/Application Support/Google/Chrome/Default/Login Data",
		"~/Library/Application Support/Google/Chrome/Default/Cookies",
		"~/Library/Cookies/Cookies.binarycookies",
		"~/Library/Safari",
	}
}

// DefaultPolicy returns the default Phase 2 interception policy (Mode A).
func DefaultPolicy() model.PolicyConfig {
	return model.PolicyConfig{
		InterceptMode:  InterceptModeA,
		RecordAllAI:    true,
		PromptHighRisk: true,
		ProtectedPaths: DefaultProtectedPaths(),
		Language:       i18n.LangZhHans,
		UpdatedAt:      time.Now().UTC(),
	}
}

// ResolveStateDir determines the RiskControl state directory, honoring RISKCTL_HOME.
func ResolveStateDir() (string, error) {
	if custom := strings.TrimSpace(os.Getenv(EnvHome)); custom != "" {
		return filepath.Clean(custom), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve user home dir: %w", err)
	}
	return filepath.Join(home, ".riskcontrol"), nil
}

// Store manages RiskControl state directory and policy persistence.
type Store struct {
	mu       sync.Mutex
	stateDir string
}

// NewStore creates a config Store rooted at stateDir (or ResolveStateDir if empty).
func NewStore(stateDir string) (*Store, error) {
	if strings.TrimSpace(stateDir) == "" {
		resolved, err := ResolveStateDir()
		if err != nil {
			return nil, err
		}
		stateDir = resolved
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create state dir %s: %w", stateDir, err)
	}
	return &Store{stateDir: stateDir}, nil
}

// StateDir returns the resolved state directory path.
func (s *Store) StateDir() string {
	return s.stateDir
}

// PolicyPath returns the path to policy.json inside the state directory.
func (s *Store) PolicyPath() string {
	return filepath.Join(s.stateDir, policyFileName)
}

// GetPolicy loads policy.json, creating and persisting the default Mode A policy if missing.
func (s *Store) GetPolicy() (model.PolicyConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.readPolicyLocked()
}

// lockFile excludes other processes for a read-modify-write of policy.json. Plain reads need
// no lock because writes replace the file atomically.
func (s *Store) lockFile() (func(), error) {
	return filelock.Acquire(s.stateDir, "policy", filelock.DefaultTimeout)
}

// readPolicyLocked reads the policy, taking the file lock only to create a missing one.
func (s *Store) readPolicyLocked() (model.PolicyConfig, error) {
	if _, err := os.Stat(s.PolicyPath()); errors.Is(err, os.ErrNotExist) {
		release, err := s.lockFile()
		if err != nil {
			return model.PolicyConfig{}, err
		}
		defer release()
	}
	return s.getPolicyLocked()
}

// ModifyPolicy applies change to the current policy without losing concurrent updates.
func (s *Store) ModifyPolicy(change func(*model.PolicyConfig)) (model.PolicyConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.lockFile()
	if err != nil {
		return model.PolicyConfig{}, err
	}
	defer release()

	p, err := s.getPolicyLocked()
	if err != nil {
		return model.PolicyConfig{}, err
	}
	change(&p)
	return s.updatePolicyLocked(p)
}

func (s *Store) getPolicyLocked() (model.PolicyConfig, error) {
	data, err := os.ReadFile(s.PolicyPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			def := DefaultPolicy()
			if writeErr := s.writePolicyLocked(def); writeErr != nil {
				return model.PolicyConfig{}, writeErr
			}
			return clonePolicy(def), nil
		}
		return model.PolicyConfig{}, fmt.Errorf("read policy: %w", err)
	}

	var p model.PolicyConfig
	if err := json.Unmarshal(data, &p); err != nil {
		return model.PolicyConfig{}, fmt.Errorf("decode policy: %w", err)
	}
	if p.ProtectedPaths == nil {
		p.ProtectedPaths = []string{}
	}
	if len(p.TrustedBinaries) > 0 {
		p.TrustedBinaries = normalizeTrustedBinaries(p.TrustedBinaries)
	}
	if strings.TrimSpace(p.Language) == "" {
		p.Language = i18n.LangZhHans
	} else {
		p.Language = i18n.Normalize(p.Language)
	}
	return clonePolicy(p), nil
}

// UpdatePolicy validates and atomically persists a PolicyConfig.
func (s *Store) UpdatePolicy(p model.PolicyConfig) (model.PolicyConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.lockFile()
	if err != nil {
		return model.PolicyConfig{}, err
	}
	defer release()

	return s.updatePolicyLocked(p)
}

func (s *Store) updatePolicyLocked(p model.PolicyConfig) (model.PolicyConfig, error) {
	mode := strings.ToUpper(strings.TrimSpace(p.InterceptMode))
	if mode != InterceptModeA && mode != InterceptModeB {
		return model.PolicyConfig{}, fmt.Errorf("invalid intercept_mode %q: must be %q or %q", p.InterceptMode, InterceptModeA, InterceptModeB)
	}

	rawLang := strings.TrimSpace(p.Language)
	var lang string
	if rawLang != "" {
		lower := strings.ToLower(rawLang)
		switch {
		case strings.HasPrefix(lower, "zh"):
			lang = i18n.LangZhHans
		case strings.HasPrefix(lower, "en"):
			lang = i18n.LangEN
		default:
			return model.PolicyConfig{}, fmt.Errorf("invalid language %q: must be %q or %q", p.Language, i18n.LangZhHans, i18n.LangEN)
		}
	}

	if lang == "" {
		lang = s.existingLanguageLocked()
	}

	trusted := p.TrustedBinaries
	if trusted == nil {
		trusted = s.existingTrustedBinariesLocked()
	}

	cleaned := model.PolicyConfig{
		InterceptMode:   mode,
		RecordAllAI:     p.RecordAllAI,
		PromptHighRisk:  p.PromptHighRisk,
		ProtectedPaths:  normalizePaths(p.ProtectedPaths),
		TrustedBinaries: normalizeTrustedBinaries(trusted),
		Language:        lang,
		UpdatedAt:       time.Now().UTC(),
	}

	if err := s.writePolicyLocked(cleaned); err != nil {
		return model.PolicyConfig{}, err
	}
	return clonePolicy(cleaned), nil
}

func (s *Store) existingLanguageLocked() string {
	data, err := os.ReadFile(s.PolicyPath())
	if err != nil {
		return i18n.LangZhHans
	}
	var existing model.PolicyConfig
	if err := json.Unmarshal(data, &existing); err != nil {
		return i18n.LangZhHans
	}
	if strings.TrimSpace(existing.Language) == "" {
		return i18n.LangZhHans
	}
	return i18n.Normalize(existing.Language)
}

func (s *Store) existingTrustedBinariesLocked() []model.TrustedBinary {
	data, err := os.ReadFile(s.PolicyPath())
	if err != nil {
		return nil
	}
	var existing model.PolicyConfig
	if err := json.Unmarshal(data, &existing); err != nil {
		return nil
	}
	return existing.TrustedBinaries
}

// ListTrustedBinaries returns all hash-pinned trusted binaries from policy.json.
func (s *Store) ListTrustedBinaries() ([]model.TrustedBinary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	p, err := s.readPolicyLocked()
	if err != nil {
		return nil, err
	}
	out := make([]model.TrustedBinary, len(p.TrustedBinaries))
	copy(out, p.TrustedBinaries)
	return out, nil
}

// AddTrustedBinary adds or updates a hash-pinned trusted binary entry in policy.json.
func (s *Store) AddTrustedBinary(tb model.TrustedBinary) (model.TrustedBinary, error) {
	normPath := NormalizeBinaryPath(tb.Path)
	if normPath == "" {
		return model.TrustedBinary{}, errors.New("trusted binary path must not be empty")
	}
	hash := strings.ToLower(strings.TrimSpace(tb.Hash))
	if hash == "" {
		return model.TrustedBinary{}, errors.New("trusted binary hash must not be empty")
	}
	name := strings.TrimSpace(tb.Name)
	if name == "" {
		name = filepath.Base(normPath)
	}
	trustedAt := tb.TrustedAt
	if trustedAt.IsZero() {
		trustedAt = time.Now().UTC()
	}

	entry := model.TrustedBinary{
		Path:      normPath,
		Hash:      hash,
		Name:      name,
		TrustedAt: trustedAt.UTC(),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.lockFile()
	if err != nil {
		return model.TrustedBinary{}, err
	}
	defer release()

	p, err := s.getPolicyLocked()
	if err != nil {
		return model.TrustedBinary{}, err
	}

	updated := make([]model.TrustedBinary, 0, len(p.TrustedBinaries)+1)
	replaced := false
	for _, existing := range p.TrustedBinaries {
		if PathsMatch(existing.Path, entry.Path) {
			if !replaced {
				updated = append(updated, entry)
				replaced = true
			}
			continue
		}
		updated = append(updated, existing)
	}
	if !replaced {
		updated = append(updated, entry)
	}

	p.TrustedBinaries = normalizeTrustedBinaries(updated)
	p.UpdatedAt = time.Now().UTC()
	if err := s.writePolicyLocked(p); err != nil {
		return model.TrustedBinary{}, err
	}
	return entry, nil
}

// RemoveTrustedBinary removes any trusted binary entry matching path (cleaned or symlink-resolved).
func (s *Store) RemoveTrustedBinary(path string) (bool, error) {
	normPath := NormalizeBinaryPath(path)
	if normPath == "" {
		return false, errors.New("trusted binary path must not be empty")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.lockFile()
	if err != nil {
		return false, err
	}
	defer release()

	p, err := s.getPolicyLocked()
	if err != nil {
		return false, err
	}

	filtered := make([]model.TrustedBinary, 0, len(p.TrustedBinaries))
	removed := false
	for _, existing := range p.TrustedBinaries {
		if PathsMatch(existing.Path, normPath) {
			removed = true
			continue
		}
		filtered = append(filtered, existing)
	}
	if !removed {
		return false, nil
	}

	p.TrustedBinaries = normalizeTrustedBinaries(filtered)
	p.UpdatedAt = time.Now().UTC()
	if err := s.writePolicyLocked(p); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) writePolicyLocked(p model.PolicyConfig) error {
	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		return fmt.Errorf("ensure state dir: %w", err)
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return fmt.Errorf("encode policy: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(s.stateDir, "policy-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp policy file: %w", err)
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
		return fmt.Errorf("chmod temp policy file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp policy file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp policy file: %w", err)
	}
	if err := os.Rename(tmpName, s.PolicyPath()); err != nil {
		return fmt.Errorf("rename policy file: %w", err)
	}
	cleanup = false
	return nil
}

func normalizePaths(paths []string) []string {
	out := make([]string, 0, len(paths))
	seen := make(map[string]struct{}, len(paths))
	for _, raw := range paths {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

// NormalizeBinaryPath expands a leading ~ via os.UserHomeDir and cleans the path.
func NormalizeBinaryPath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if p == "~" {
				p = home
			} else {
				p = filepath.Join(home, p[2:])
			}
		}
	}
	return filepath.Clean(p)
}

// ResolveBinaryPath resolves symlinks best-effort, falling back to resolving the parent directory if the leaf does not exist.
func ResolveBinaryPath(raw string) string {
	norm := NormalizeBinaryPath(raw)
	if norm == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(norm); err == nil {
		return filepath.Clean(resolved)
	}
	dir := filepath.Dir(norm)
	if dir != "" && dir != norm {
		if resolvedDir, err := filepath.EvalSymlinks(dir); err == nil {
			return filepath.Clean(filepath.Join(resolvedDir, filepath.Base(norm)))
		}
	}
	return norm
}

// PathsMatch compares two paths after normalization and symlink resolution.
func PathsMatch(a, b string) bool {
	na := NormalizeBinaryPath(a)
	nb := NormalizeBinaryPath(b)
	if na == "" || nb == "" {
		return false
	}
	if na == nb {
		return true
	}
	ra := ResolveBinaryPath(na)
	rb := ResolveBinaryPath(nb)
	return ra == rb || ra == nb || na == rb
}

func normalizeTrustedBinaries(items []model.TrustedBinary) []model.TrustedBinary {
	if len(items) == 0 {
		return nil
	}
	out := make([]model.TrustedBinary, 0, len(items))
	for _, raw := range items {
		norm := NormalizeBinaryPath(raw.Path)
		hash := strings.ToLower(strings.TrimSpace(raw.Hash))
		if norm == "" || hash == "" {
			continue
		}
		name := strings.TrimSpace(raw.Name)
		if name == "" {
			name = filepath.Base(norm)
		}
		entry := model.TrustedBinary{
			Path:      norm,
			Hash:      hash,
			Name:      name,
			TrustedAt: raw.TrustedAt.UTC(),
		}
		replaced := false
		for i := range out {
			if PathsMatch(out[i].Path, entry.Path) {
				out[i] = entry
				replaced = true
				break
			}
		}
		if !replaced {
			out = append(out, entry)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].TrustedAt.Before(out[j].TrustedAt)
	})
	return out
}

func clonePolicy(p model.PolicyConfig) model.PolicyConfig {
	out := p
	if p.ProtectedPaths != nil {
		out.ProtectedPaths = append([]string(nil), p.ProtectedPaths...)
	} else {
		out.ProtectedPaths = []string{}
	}
	if p.TrustedBinaries != nil {
		out.TrustedBinaries = append([]model.TrustedBinary(nil), p.TrustedBinaries...)
	}
	return out
}
