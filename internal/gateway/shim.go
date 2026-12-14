package gateway

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"riskcontrol/internal/config"
	"riskcontrol/internal/model"
)

const (
	shimGuardStart = "# >>> RiskControl Shim Guard >>>"
	shimGuardEnd   = "# <<< RiskControl Shim Guard <<<"
	shimsSubdir    = "shims"
)

var managedToolsList = []string{
	"brew",
	"npm",
	"npx",
	"pnpm",
	"yarn",
	"bun",
	"pip",
	"pip3",
	"uv",
	"uvx",
	"pipx",
}

// ShimOptions configures paths for Shim Guard management.
type ShimOptions struct {
	StateDir   string
	HomeDir    string // defaults to os.UserHomeDir()
	BinaryPath string // defaults to os.Executable()
}

// ManagedTools returns a copy of the package/tool names wrapped by Shim Guard.
func ManagedTools() []string {
	out := make([]string, len(managedToolsList))
	copy(out, managedToolsList)
	return out
}

// GetShimStatus inspects the current Shim Guard installation state without modifying files.
func GetShimStatus(opts ShimOptions, interceptMode string) (model.ShimStatus, error) {
	resolved, err := resolveShimOptions(opts, false)
	if err != nil {
		return model.ShimStatus{}, err
	}

	managed := ManagedTools()
	active := listActiveShims(resolved.shimDir, managed)

	rcContent, err := os.ReadFile(resolved.shellRCPath)
	hasBlock := false
	if err == nil {
		hasBlock = hasManagedBlock(string(rcContent))
	} else if !errors.Is(err, os.ErrNotExist) {
		return model.ShimStatus{}, fmt.Errorf("read %s: %w", resolved.shellRCPath, err)
	}

	mode := normalizeInterceptMode(interceptMode)
	return model.ShimStatus{
		Enabled:       hasBlock && len(active) == len(managed),
		ShimDir:       resolved.shimDir,
		ShellRCPath:   resolved.shellRCPath,
		ManagedTools:  managed,
		ActiveTools:   active,
		BinaryPath:    resolved.binaryPath,
		InterceptMode: mode,
	}, nil
}

// EnableShims creates executable shim wrappers in <StateDir>/shims and idempotently adds the PATH guard block to <HomeDir>/.zshenv.
func EnableShims(opts ShimOptions, interceptMode string) (model.ShimStatus, error) {
	resolved, err := resolveShimOptions(opts, true)
	if err != nil {
		return model.ShimStatus{}, err
	}

	if err := os.MkdirAll(resolved.stateDir, 0o700); err != nil {
		return model.ShimStatus{}, fmt.Errorf("create state dir %s: %w", resolved.stateDir, err)
	}
	if err := os.MkdirAll(resolved.shimDir, 0o755); err != nil {
		return model.ShimStatus{}, fmt.Errorf("create shim dir %s: %w", resolved.shimDir, err)
	}

	managed := ManagedTools()
	for _, tool := range managed {
		script := renderShimScript(resolved.binaryPath, tool)
		shimPath := filepath.Join(resolved.shimDir, tool)
		if err := writeFileWithMode(resolved.shimDir, shimPath, []byte(script), 0o755); err != nil {
			return model.ShimStatus{}, fmt.Errorf("write shim %s: %w", tool, err)
		}
	}

	if err := upsertManagedShellBlock(resolved.homeDir, resolved.shellRCPath, resolved.shimDir); err != nil {
		return model.ShimStatus{}, err
	}

	return GetShimStatus(ShimOptions{
		StateDir:   resolved.stateDir,
		HomeDir:    resolved.homeDir,
		BinaryPath: resolved.binaryPath,
	}, interceptMode)
}

// DisableShims removes the managed PATH guard block from <HomeDir>/.zshenv and deletes managed shim wrappers.
func DisableShims(opts ShimOptions, interceptMode string) (model.ShimStatus, error) {
	resolved, err := resolveShimOptions(opts, false)
	if err != nil {
		return model.ShimStatus{}, err
	}

	if err := removeManagedShellBlock(resolved.shellRCPath); err != nil {
		return model.ShimStatus{}, err
	}

	for _, tool := range ManagedTools() {
		shimPath := filepath.Join(resolved.shimDir, tool)
		if err := os.Remove(shimPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return model.ShimStatus{}, fmt.Errorf("remove shim %s: %w", shimPath, err)
		}
	}
	// Remove shimDir only if empty; ignore non-empty or non-existent errors.
	_ = os.Remove(resolved.shimDir)

	return GetShimStatus(ShimOptions{
		StateDir:   resolved.stateDir,
		HomeDir:    resolved.homeDir,
		BinaryPath: resolved.binaryPath,
	}, interceptMode)
}

// ResolveRealBinary locates the real executable for tool along envPATH while skipping shimDir to prevent recursion.
func ResolveRealBinary(tool, shimDir, envPATH string) (string, error) {
	cleanTool := strings.TrimSpace(tool)
	if cleanTool == "" {
		return "", errors.New("tool name must not be empty")
	}
	if strings.ContainsRune(cleanTool, os.PathSeparator) {
		info, err := os.Stat(cleanTool)
		if err != nil {
			return "", fmt.Errorf("stat binary %s: %w", cleanTool, err)
		}
		if info.IsDir() || info.Mode()&0o111 == 0 {
			return "", fmt.Errorf("%s is not executable", cleanTool)
		}
		return cleanTool, nil
	}

	stripped := StripShimDirFromPATH(shimDir, envPATH)
	for _, dir := range filepath.SplitList(stripped) {
		if dir == "" {
			continue
		}
		candidate := filepath.Join(dir, cleanTool)
		info, err := os.Stat(candidate)
		if err != nil {
			continue
		}
		if info.IsDir() || info.Mode()&0o111 == 0 {
			continue
		}
		return candidate, nil
	}
	return "", fmt.Errorf("real binary %q not found in PATH: %w", cleanTool, exec.ErrNotFound)
}

// StripShimDirFromPATH returns envPATH with any entries matching shimDir removed.
func StripShimDirFromPATH(shimDir, envPATH string) string {
	cleanShim := normalizeDirForCompare(shimDir)
	parts := filepath.SplitList(envPATH)
	kept := make([]string, 0, len(parts))
	for _, p := range parts {
		if strings.TrimSpace(p) == "" {
			continue
		}
		if cleanShim != "" && normalizeDirForCompare(p) == cleanShim {
			continue
		}
		kept = append(kept, p)
	}
	return strings.Join(kept, string(os.PathListSeparator))
}

type resolvedShimOpts struct {
	stateDir    string
	homeDir     string
	binaryPath  string
	shimDir     string
	shellRCPath string
}

func resolveShimOptions(opts ShimOptions, requireBinary bool) (resolvedShimOpts, error) {
	stateDir := strings.TrimSpace(opts.StateDir)
	if stateDir == "" {
		resolved, err := config.ResolveStateDir()
		if err != nil {
			return resolvedShimOpts{}, err
		}
		stateDir = resolved
	}
	stateDir = filepath.Clean(stateDir)

	homeDir := strings.TrimSpace(opts.HomeDir)
	if homeDir == "" {
		resolvedHome, err := os.UserHomeDir()
		if err != nil {
			return resolvedShimOpts{}, fmt.Errorf("resolve home dir: %w", err)
		}
		homeDir = resolvedHome
	}
	homeDir = filepath.Clean(homeDir)

	binPath := strings.TrimSpace(opts.BinaryPath)
	if binPath == "" {
		exe, err := os.Executable()
		if err != nil {
			if requireBinary {
				return resolvedShimOpts{}, fmt.Errorf("resolve executable path: %w", err)
			}
		} else {
			binPath = exe
		}
	}
	if binPath != "" {
		binPath = filepath.Clean(binPath)
	}

	return resolvedShimOpts{
		stateDir:    stateDir,
		homeDir:     homeDir,
		binaryPath:  binPath,
		shimDir:     filepath.Join(stateDir, shimsSubdir),
		shellRCPath: filepath.Join(homeDir, ".zshenv"),
	}, nil
}

func normalizeDirForCompare(dir string) string {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return ""
	}
	cleaned := filepath.Clean(trimmed)
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		return filepath.Clean(resolved)
	}
	return cleaned
}

func listActiveShims(shimDir string, managed []string) []string {
	active := make([]string, 0, len(managed))
	for _, tool := range managed {
		info, err := os.Stat(filepath.Join(shimDir, tool))
		if err != nil {
			continue
		}
		if !info.IsDir() && info.Mode()&0o111 != 0 {
			active = append(active, tool)
		}
	}
	return active
}

func renderShimScript(binaryPath, tool string) string {
	escapedBin := escapeDoubleQuotedPOSIX(binaryPath)
	return fmt.Sprintf("#!/bin/sh\nexec \"%s\" intercept %s -- \"$@\"\n", escapedBin, tool)
}

func escapeDoubleQuotedPOSIX(s string) string {
	r := strings.NewReplacer(
		`\`, `\\`,
		`"`, `\"`,
		`$`, `\$`,
		"`", "\\`",
	)
	return r.Replace(s)
}

func renderManagedBlock(shimDir string) string {
	escapedDir := escapeDoubleQuotedPOSIX(shimDir)
	return strings.Join([]string{
		shimGuardStart,
		fmt.Sprintf(`export PATH="%s:$PATH"`, escapedDir),
		shimGuardEnd,
	}, "\n")
}

func hasManagedBlock(content string) bool {
	startIdx := strings.Index(content, shimGuardStart)
	if startIdx < 0 {
		return false
	}
	endIdx := strings.Index(content[startIdx:], shimGuardEnd)
	return endIdx > 0
}

func upsertManagedShellBlock(homeDir, rcPath, shimDir string) error {
	if err := os.MkdirAll(homeDir, 0o755); err != nil {
		return fmt.Errorf("ensure home dir %s: %w", homeDir, err)
	}

	block := renderManagedBlock(shimDir)
	existingBytes, err := os.ReadFile(rcPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read %s: %w", rcPath, err)
		}
		content := block + "\n"
		return writeFileWithMode(filepath.Dir(rcPath), rcPath, []byte(content), 0o644)
	}

	mode := os.FileMode(0o644)
	if info, statErr := os.Stat(rcPath); statErr == nil {
		mode = info.Mode().Perm()
	}

	existing := string(existingBytes)
	updated, replaced := replaceOrAppendBlock(existing, block)
	if updated == existing {
		return nil
	}

	// Back up original .zshenv before first RiskControl modification.
	backupPath := rcPath + ".riskcontrol.bak"
	if !replaced {
		if _, bakErr := os.Stat(backupPath); errors.Is(bakErr, os.ErrNotExist) {
			if err := writeFileWithMode(filepath.Dir(rcPath), backupPath, existingBytes, mode); err != nil {
				return fmt.Errorf("backup %s: %w", rcPath, err)
			}
		}
	}

	return writeFileWithMode(filepath.Dir(rcPath), rcPath, []byte(updated), mode)
}

func removeManagedShellBlock(rcPath string) error {
	existingBytes, err := os.ReadFile(rcPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read %s: %w", rcPath, err)
	}

	mode := os.FileMode(0o644)
	if info, statErr := os.Stat(rcPath); statErr == nil {
		mode = info.Mode().Perm()
	}

	existing := string(existingBytes)
	cleaned, changed := stripManagedBlock(existing)
	if !changed {
		return nil
	}
	return writeFileWithMode(filepath.Dir(rcPath), rcPath, []byte(cleaned), mode)
}

func replaceOrAppendBlock(content, block string) (string, bool) {
	if start, end, ok := findManagedBlockSpan(content); ok {
		updated := content[:start] + block + content[end:]
		if !strings.HasSuffix(updated, "\n") {
			updated += "\n"
		}
		return updated, true
	}

	trimmed := strings.TrimRight(content, "\n")
	if trimmed == "" {
		return block + "\n", false
	}
	return trimmed + "\n\n" + block + "\n", false
}

func stripManagedBlock(content string) (string, bool) {
	updated := content
	changed := false
	for {
		start, end, ok := findManagedBlockSpan(updated)
		if !ok {
			break
		}
		changed = true
		before := strings.TrimRight(updated[:start], "\n")
		after := strings.TrimLeft(updated[end:], "\n")
		switch {
		case before == "" && after == "":
			updated = ""
		case before == "":
			updated = after
		case after == "":
			updated = before + "\n"
		default:
			updated = before + "\n\n" + after
		}
	}
	return updated, changed
}

func findManagedBlockSpan(content string) (int, int, bool) {
	start := strings.Index(content, shimGuardStart)
	if start < 0 {
		return 0, 0, false
	}
	relEnd := strings.Index(content[start:], shimGuardEnd)
	if relEnd < 0 {
		return 0, 0, false
	}
	end := start + relEnd + len(shimGuardEnd)
	return start, end, true
}

func writeFileWithMode(dir, target string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(dir, ".riskctl-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("rename temp file to %s: %w", target, err)
	}
	cleanup = false
	return nil
}

func normalizeInterceptMode(mode string) string {
	m := strings.ToUpper(strings.TrimSpace(mode))
	if m == config.InterceptModeB {
		return config.InterceptModeB
	}
	return config.InterceptModeA
}
