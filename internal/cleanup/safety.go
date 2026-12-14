package cleanup

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"riskcontrol/internal/i18n"
)

var systemDenylistPrefixes = []string{
	"/System",
	"/usr",
	"/bin",
	"/sbin",
	"/Library",
	"/private",
	"/Applications/Safari.app",
	"/Applications/Xcode.app",
}

// ValidatePath enforces the hard safety denylist and ensures targetPath stays
// strictly within allowed cleanup roots without escaping via symlink traversal.
func (m *Manager) ValidatePath(targetPath, lang string) error {
	lang = i18n.Normalize(lang)
	raw := strings.TrimSpace(targetPath)
	if raw == "" {
		return fmt.Errorf("%s", i18n.Pick(lang, "拒绝清理空路径", "refusing empty cleanup path"))
	}
	if !filepath.IsAbs(raw) {
		return fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("拒绝清理非绝对路径：%s", raw),
			fmt.Sprintf("refusing non-absolute cleanup path: %s", raw)))
	}

	clean := filepath.Clean(raw)
	if clean == "/" {
		return fmt.Errorf("%s", i18n.Pick(lang, "拒绝清理根目录 /", "refusing root path /"))
	}

	if containsProtectedAppName(clean) {
		return fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("路径受保护，禁止清理：%s", clean),
			fmt.Sprintf("refusing protected application path: %s", clean)))
	}

	if m.matchesDenylistPrefix(clean) {
		return fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("路径命中系统安全黑名单，禁止清理：%s", clean),
			fmt.Sprintf("path is on hard safety denylist: %s", clean)))
	}

	if m.isProtectedRootOrState(clean) {
		return fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("禁止清理根目录或 RiskControl 状态目录：%s", clean),
			fmt.Sprintf("refusing root or RiskControl state directory: %s", clean)))
	}

	allowedRoots := m.allowedRoots()
	if !isStrictlyWithinAny(clean, allowedRoots) {
		return fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("路径超出允许清理的根目录范围：%s", clean),
			fmt.Sprintf("path is outside allowed cleanup roots: %s", clean)))
	}

	resolvedRoots := m.resolvedAllowedRoots(allowedRoots)

	// Verify parent directory symlink resolution does not escape allowed roots.
	parent := filepath.Dir(clean)
	if resolvedParent, err := filepath.EvalSymlinks(parent); err == nil {
		if containsProtectedAppName(resolvedParent) || m.matchesResolvedDenylist(resolvedParent, resolvedRoots) {
			return fmt.Errorf("%s", i18n.Pick(lang,
				fmt.Sprintf("父目录符号链接指向受保护系统路径：%s", clean),
				fmt.Sprintf("parent symlink resolves to protected system path: %s", clean)))
		}
		if !isWithinOrEqualAny(resolvedParent, resolvedRoots) {
			return fmt.Errorf("%s", i18n.Pick(lang,
				fmt.Sprintf("检测到父目录符号链接越权逃逸：%s", clean),
				fmt.Sprintf("parent symlink escapes allowed roots: %s", clean)))
		}
	}

	// Verify target itself (including symlink target if target is a symlink).
	info, err := os.Lstat(clean)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			linkTarget, readErr := os.Readlink(clean)
			if readErr != nil {
				return fmt.Errorf("%s", i18n.Pick(lang,
					fmt.Sprintf("无法读取符号链接目标：%s", clean),
					fmt.Sprintf("cannot inspect symlink target %s: %v", clean, readErr)))
			}
			absTarget := linkTarget
			if !filepath.IsAbs(absTarget) {
				absTarget = filepath.Join(filepath.Dir(clean), absTarget)
			}
			absTarget = filepath.Clean(absTarget)

			if containsProtectedAppName(absTarget) || m.matchesDenylistPrefix(absTarget) {
				return fmt.Errorf("%s", i18n.Pick(lang,
					fmt.Sprintf("符号链接目标命中系统安全黑名单：%s -> %s", clean, absTarget),
					fmt.Sprintf("symlink target hits hard safety denylist: %s -> %s", clean, absTarget)))
			}
			if !isWithinOrEqualAny(absTarget, allowedRoots) && !isWithinOrEqualAny(absTarget, resolvedRoots) {
				return fmt.Errorf("%s", i18n.Pick(lang,
					fmt.Sprintf("符号链接目标越权逃逸允许范围：%s -> %s", clean, absTarget),
					fmt.Sprintf("symlink target escapes allowed roots: %s -> %s", clean, absTarget)))
			}
			if resolvedTarget, evalErr := filepath.EvalSymlinks(clean); evalErr == nil {
				if containsProtectedAppName(resolvedTarget) || m.matchesResolvedDenylist(resolvedTarget, resolvedRoots) {
					return fmt.Errorf("%s", i18n.Pick(lang,
						fmt.Sprintf("符号链接解析目标命中安全黑名单：%s", clean),
						fmt.Sprintf("resolved symlink target hits hard safety denylist: %s", clean)))
				}
				if !isWithinOrEqualAny(resolvedTarget, resolvedRoots) {
					return fmt.Errorf("%s", i18n.Pick(lang,
						fmt.Sprintf("符号链接解析目标越权逃逸允许范围：%s", clean),
						fmt.Sprintf("resolved symlink target escapes allowed roots: %s", clean)))
				}
			}
		} else if resolved, evalErr := filepath.EvalSymlinks(clean); evalErr == nil {
			if containsProtectedAppName(resolved) || m.matchesResolvedDenylist(resolved, resolvedRoots) {
				return fmt.Errorf("%s", i18n.Pick(lang,
					fmt.Sprintf("目标真实路径命中安全黑名单：%s", clean),
					fmt.Sprintf("resolved path hits hard safety denylist: %s", clean)))
			}
			if !isWithinOrEqualAny(resolved, resolvedRoots) {
				return fmt.Errorf("%s", i18n.Pick(lang,
					fmt.Sprintf("目标真实路径越权逃逸允许范围：%s", clean),
					fmt.Sprintf("resolved path escapes allowed roots: %s", clean)))
			}
		}
	}

	return nil
}

func containsProtectedAppName(p string) bool {
	return strings.Contains(strings.ToLower(p), "riskcontrol.app")
}

func (m *Manager) matchesDenylistPrefix(clean string) bool {
	for _, prefix := range systemDenylistPrefixes {
		if isSameOrSubpath(clean, prefix) {
			return true
		}
		if m.rootDir != "" && m.rootDir != "/" {
			scoped := filepath.Join(m.rootDir, strings.TrimPrefix(prefix, "/"))
			if isSameOrSubpath(clean, scoped) {
				return true
			}
		}
	}
	return false
}

// matchesResolvedDenylist checks denylist prefixes after EvalSymlinks.
// On macOS, /var resolves to /private/var (so temp test dirs under /var/folders
// resolve under /private/var/folders). Paths already verified to sit inside a
// canonical allowedRoot are permitted even when allowedRoot itself lives under /private/var.
func (m *Manager) matchesResolvedDenylist(resolved string, resolvedRoots []string) bool {
	for _, prefix := range systemDenylistPrefixes {
		if prefix == "/private" && isWithinOrEqualAny(resolved, resolvedRoots) {
			continue
		}
		if isSameOrSubpath(resolved, prefix) {
			return true
		}
		if m.rootDir != "" && m.rootDir != "/" {
			scoped := filepath.Join(m.rootDir, strings.TrimPrefix(prefix, "/"))
			if isSameOrSubpath(resolved, scoped) {
				return true
			}
		}
	}
	return false
}

func (m *Manager) isProtectedRootOrState(clean string) bool {
	protected := []string{
		"/",
		m.stateDir,
		m.homeDir,
		m.rootDir,
	}
	if m.homeDir != "" {
		protected = append(protected, filepath.Join(m.homeDir, "Applications"))
	}
	if m.rootDir != "" {
		protected = append(protected,
			filepath.Join(m.rootDir, "Applications"),
			filepath.Join(m.rootDir, "opt", "homebrew"),
		)
	}
	for _, p := range protected {
		if p != "" && clean == filepath.Clean(p) {
			return true
		}
	}
	if m.stateDir != "" && isSameOrSubpath(clean, m.stateDir) {
		return true
	}
	return false
}

func (m *Manager) allowedRoots() []string {
	var roots []string
	if m.homeDir != "" {
		roots = append(roots, filepath.Clean(m.homeDir))
	}
	root := m.rootDir
	if root == "" {
		root = "/"
	}
	roots = append(roots,
		filepath.Clean(filepath.Join(root, "Applications")),
		filepath.Clean(filepath.Join(root, "opt", "homebrew")),
	)
	return roots
}

func (m *Manager) resolvedAllowedRoots(roots []string) []string {
	out := make([]string, 0, len(roots)*2)
	seen := make(map[string]struct{}, len(roots)*2)
	add := func(p string) {
		p = filepath.Clean(p)
		if p == "" {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	for _, r := range roots {
		add(r)
		if resolved, err := filepath.EvalSymlinks(r); err == nil && resolved != "" {
			add(resolved)
		}
	}
	return out
}

func isStrictlyWithinAny(p string, roots []string) bool {
	for _, r := range roots {
		if r != "" && p != r && isSameOrSubpath(p, r) {
			return true
		}
	}
	return false
}

func isWithinOrEqualAny(p string, roots []string) bool {
	for _, r := range roots {
		if r != "" && isSameOrSubpath(p, r) {
			return true
		}
	}
	return false
}

func isSameOrSubpath(p, root string) bool {
	p = filepath.Clean(p)
	root = filepath.Clean(root)
	if p == root {
		return true
	}
	if root == "/" {
		return strings.HasPrefix(p, "/")
	}
	return strings.HasPrefix(p, root+string(filepath.Separator))
}
