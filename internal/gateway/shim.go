package gateway

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"riskcontrol/internal/config"
	"riskcontrol/internal/model"
	"riskcontrol/internal/shellrc"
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
	"pnpx",
	"yarn",
	"bun",
	"bunx",
	"pip",
	"pip3",
	"uv",
	"uvx",
	"pipx",
	"python3",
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

	missing, err := missingRCPaths(resolved.shellRCPaths)
	if err != nil {
		return model.ShimStatus{}, err
	}

	mode := normalizeInterceptMode(interceptMode)
	return model.ShimStatus{
		Enabled:        len(missing) == 0 && len(active) == len(managed),
		ShimDir:        resolved.shimDir,
		ShellRCPath:    resolved.shellRCPaths[0],
		ShellRCPaths:   resolved.shellRCPaths,
		MissingRCPaths: missing,
		ManagedTools:   managed,
		ActiveTools:    active,
		BinaryPath:     resolved.binaryPath,
		InterceptMode:  mode,
	}, nil
}

// EnableShims creates executable shim wrappers in <StateDir>/shims and idempotently adds the PATH guard block to the zsh and bash startup files.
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
		script := renderShimScript(resolved.binaryPath, resolved.shimDir, tool)
		shimPath := filepath.Join(resolved.shimDir, tool)
		if err := writeFileWithMode(resolved.shimDir, shimPath, []byte(script), 0o755); err != nil {
			return model.ShimStatus{}, fmt.Errorf("write shim %s: %w", tool, err)
		}
	}

	// Cover as many shells as possible even if one file is not writable; the status stays
	// "not enabled" until every file has the block.
	var rcErrs []error
	for _, rcPath := range resolved.shellRCPaths {
		rcErrs = append(rcErrs, upsertManagedShellBlock(rcPath, resolved.shimDir))
	}
	for _, rcPath := range unusedRCPaths(resolved.homeDir, resolved.shellRCPaths) {
		rcErrs = append(rcErrs, removeManagedShellBlock(rcPath))
	}
	if err := errors.Join(rcErrs...); err != nil {
		return model.ShimStatus{}, err
	}

	return GetShimStatus(ShimOptions{
		StateDir:   resolved.stateDir,
		HomeDir:    resolved.homeDir,
		BinaryPath: resolved.binaryPath,
	}, interceptMode)
}

// DisableShims removes the managed PATH guard block from the shell startup files and deletes managed shim wrappers.
func DisableShims(opts ShimOptions, interceptMode string) (model.ShimStatus, error) {
	resolved, err := resolveShimOptions(opts, false)
	if err != nil {
		return model.ShimStatus{}, err
	}

	// The files the shells read may have changed since enabling, so clean the others as well.
	rcPaths := append(slices.Clone(resolved.shellRCPaths), unusedRCPaths(resolved.homeDir, resolved.shellRCPaths)...)
	var rcErrs []error
	for _, rcPath := range rcPaths {
		rcErrs = append(rcErrs, removeManagedShellBlock(rcPath))
	}
	if err := errors.Join(rcErrs...); err != nil {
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
	stateDir     string
	homeDir      string
	binaryPath   string
	shimDir      string
	shellRCPaths []string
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
		stateDir:     stateDir,
		homeDir:      homeDir,
		binaryPath:   binPath,
		shimDir:      filepath.Join(stateDir, shimsSubdir),
		shellRCPaths: managedRCPaths(homeDir),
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

func renderShimScript(binaryPath, shimDir, tool string) string {
	escapedBin := escapeDoubleQuotedPOSIX(binaryPath)
	if tool == "python3" {
		return fmt.Sprintf(pythonShimTemplate, escapedBin, tool, escapeDoubleQuotedPOSIX(shimDir))
	}
	return fmt.Sprintf("#!/bin/sh\nexec \"%s\" intercept %s -- \"$@\"\n", escapedBin, tool)
}

// pythonShimTemplate sends only "-m pip", "-m pipx" and "-m uv" to RiskControl. python3 runs
// far too often to start another program each time, so the shell finds the real one itself.
const pythonShimTemplate = `#!/bin/sh
check() { exec "%[1]s" intercept %[2]s -- "$@"; }
want=
for arg in "$@"; do
  case "$want" in
    module)
      case "$arg" in pip|pip.*|pipx|pipx.*|uv|uv.*) check "$@" ;; esac
      break ;;
    value) want=; continue ;;
  esac
  case "$arg" in
    -|--) break ;;
    --check-hash-based-pycs) want=value ;;
    --*) ;;
    -c*|-[!-WXm]*c*) break ;;
    -W|-X) want=value ;;
    -W*|-X*) ;;
    -m|-[!-]*m) want=module ;;
    -mpip|-mpip.*|-mpipx|-mpipx.*|-muv|-muv.*) check "$@" ;;
    -m*) break ;;
    -*) ;;
    *) break ;;
  esac
done
set -f
IFS=:
for dir in $PATH; do
  [ -n "$dir" ] && [ "$dir" != "%[3]s" ] || continue
  bin="$dir/%[2]s"
  [ -f "$bin" ] && [ -x "$bin" ] && ! [ "$bin" -ef "$0" ] || continue
  exec "$bin" "$@"
done
echo "%[2]s: command not found" >&2
exit 127
`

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

// managedRCPaths returns the startup files that must carry the PATH block, .zshenv first.
//
// .zshenv alone is not enough: macOS runs path_helper from /etc/zprofile afterwards, and
// "brew shellenv" or version managers prepend their own directories in later files.
func managedRCPaths(homeDir string) []string {
	return append(shellrc.ZshFiles(homeDir), bashLoginRCPath(homeDir), filepath.Join(homeDir, ".bashrc"))
}

// unusedRCPaths returns files that may still carry a block although their shell does not read
// them: ~/.zprofile and ~/.zshrc when ZDOTDIR points elsewhere, and other bash login files.
func unusedRCPaths(homeDir string, used []string) []string {
	var unused []string
	for _, name := range append([]string{".zprofile", ".zshrc"}, bashLoginFiles...) {
		if p := filepath.Join(homeDir, name); !slices.Contains(used, p) {
			unused = append(unused, p)
		}
	}
	return unused
}

var bashLoginFiles = []string{".bash_profile", ".bash_login", ".profile"}

// bashLoginRCPath picks the only file a bash login shell will read. Creating .bash_profile
// next to an existing .bash_login or .profile would silently disable the user's file.
func bashLoginRCPath(homeDir string) string {
	for _, name := range bashLoginFiles {
		p := filepath.Join(homeDir, name)
		if _, err := os.Lstat(p); err == nil {
			return p
		}
	}
	return filepath.Join(homeDir, bashLoginFiles[0])
}

func missingRCPaths(rcPaths []string) ([]string, error) {
	missing := []string{}
	for _, p := range rcPaths {
		content, err := os.ReadFile(p)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read %s: %w", p, err)
		}
		if !hasManagedBlock(string(content)) {
			missing = append(missing, p)
		}
	}
	return missing, nil
}

// resolveRCTarget follows symlinks so that atomic writes update a dotfiles repository's file
// instead of replacing the link with a regular file.
func resolveRCTarget(rcPath string) (string, error) {
	info, err := os.Lstat(rcPath)
	if errors.Is(err, os.ErrNotExist) {
		return rcPath, nil
	}
	if err != nil {
		return "", fmt.Errorf("inspect %s: %w", rcPath, err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return rcPath, nil
	}
	target, err := filepath.EvalSymlinks(rcPath)
	if err != nil {
		return "", fmt.Errorf("resolve symlink %s: %w", rcPath, err)
	}
	return target, nil
}

func rcBackupPath(rcPath string) string {
	return rcPath + ".riskcontrol.bak"
}

// upsertManagedShellBlock puts the block at the end of rcPath, moving it there if the user
// or an installer has appended other PATH changes after it.
func upsertManagedShellBlock(rcPath, shimDir string) error {
	if err := os.MkdirAll(filepath.Dir(rcPath), 0o755); err != nil {
		return fmt.Errorf("ensure directory of %s: %w", rcPath, err)
	}
	target, err := resolveRCTarget(rcPath)
	if err != nil {
		return err
	}

	block := renderManagedBlock(shimDir)
	existingBytes, err := os.ReadFile(target)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read %s: %w", rcPath, err)
		}
		return writeFileWithMode(filepath.Dir(target), target, []byte(block+"\n"), 0o644)
	}

	mode := os.FileMode(0o644)
	if info, statErr := os.Stat(target); statErr == nil {
		mode = info.Mode().Perm()
	}

	existing := string(existingBytes)
	userContent, hadBlock := stripManagedBlock(existing)
	updated := appendManagedBlock(userContent, block)
	if updated == existing {
		return nil
	}

	// Back up the original file before the first RiskControl modification.
	backupPath := rcBackupPath(rcPath)
	if !hadBlock {
		if _, bakErr := os.Stat(backupPath); errors.Is(bakErr, os.ErrNotExist) {
			if err := writeFileWithMode(filepath.Dir(rcPath), backupPath, existingBytes, mode); err != nil {
				return fmt.Errorf("backup %s: %w", rcPath, err)
			}
		}
	}

	return writeFileWithMode(filepath.Dir(target), target, []byte(updated), mode)
}

func removeManagedShellBlock(rcPath string) error {
	target, err := resolveRCTarget(rcPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil // dangling symlink: there is no content to clean
		}
		return err
	}
	existingBytes, err := os.ReadFile(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read %s: %w", rcPath, err)
	}

	cleaned, changed := stripManagedBlock(string(existingBytes))
	if !changed {
		return nil
	}

	// No backup means RiskControl created this file. Remove it rather than leave an empty
	// .bash_profile behind that would hide a .profile added later.
	if cleaned == "" && target == rcPath {
		if _, bakErr := os.Stat(rcBackupPath(rcPath)); errors.Is(bakErr, os.ErrNotExist) {
			if err := os.Remove(rcPath); err != nil {
				return fmt.Errorf("remove %s: %w", rcPath, err)
			}
			return nil
		}
	}

	mode := os.FileMode(0o644)
	if info, statErr := os.Stat(target); statErr == nil {
		mode = info.Mode().Perm()
	}
	return writeFileWithMode(filepath.Dir(target), target, []byte(cleaned), mode)
}

func appendManagedBlock(content, block string) string {
	trimmed := strings.TrimRight(content, "\n")
	if trimmed == "" {
		return block + "\n"
	}
	return trimmed + "\n\n" + block + "\n"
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
