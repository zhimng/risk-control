package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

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

	return s.getPolicyLocked()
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
	if strings.TrimSpace(p.Language) == "" {
		p.Language = i18n.LangZhHans
	} else {
		p.Language = i18n.Normalize(p.Language)
	}
	return clonePolicy(p), nil
}

// UpdatePolicy validates and atomically persists a PolicyConfig.
func (s *Store) UpdatePolicy(p model.PolicyConfig) (model.PolicyConfig, error) {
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

	s.mu.Lock()
	defer s.mu.Unlock()

	if lang == "" {
		lang = s.existingLanguageLocked()
	}

	cleaned := model.PolicyConfig{
		InterceptMode:  mode,
		RecordAllAI:    p.RecordAllAI,
		PromptHighRisk: p.PromptHighRisk,
		ProtectedPaths: normalizePaths(p.ProtectedPaths),
		Language:       lang,
		UpdatedAt:      time.Now().UTC(),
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

func clonePolicy(p model.PolicyConfig) model.PolicyConfig {
	out := p
	if p.ProtectedPaths != nil {
		out.ProtectedPaths = append([]string(nil), p.ProtectedPaths...)
	} else {
		out.ProtectedPaths = []string{}
	}
	return out
}
