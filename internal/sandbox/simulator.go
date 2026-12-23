package sandbox

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

const (
	OpFileRead  = "file-read"
	OpFileWrite = "file-write"
	OpNetwork   = "network"
)

// EvaluateAccess deterministically evaluates whether op on target is permitted
// under the normalized sandbox profile spec and protectedPaths.
func EvaluateAccess(spec model.SandboxProfileSpec, protectedPaths []string, homeDir string, op string, target string, lang string) (model.SandboxAccessEval, error) {
	lang = i18n.Normalize(lang)
	home := resolveHomeDir(homeDir)
	norm := NormalizeSpec(spec, home)

	if err := validateSpec(norm, lang); err != nil {
		return model.SandboxAccessEval{}, err
	}

	opNorm := strings.ToLower(strings.TrimSpace(op))
	targetClean := stripControlChars(strings.TrimSpace(target))
	if targetClean == "" {
		return model.SandboxAccessEval{}, fmt.Errorf("%s", i18n.Pick(lang,
			"访问评估目标不能为空",
			"evaluation target cannot be empty"))
	}

	switch opNorm {
	case OpFileRead:
		return evaluateFileRead(norm, protectedPaths, home, targetClean, lang), nil
	case OpFileWrite:
		return evaluateFileWrite(norm, protectedPaths, home, targetClean, lang), nil
	case OpNetwork:
		return evaluateNetwork(norm, targetClean, lang), nil
	default:
		return model.SandboxAccessEval{}, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("不支持的沙箱评估操作：%s（仅支持 file-read、file-write 或 network）", op),
			fmt.Sprintf("unsupported sandbox operation %q (must be file-read, file-write, or network)", op)))
	}
}

func evaluateFileRead(norm model.SandboxProfileSpec, protectedPaths []string, home, rawTarget, lang string) model.SandboxAccessEval {
	cleanTarget := normalizeExpandedPath(rawTarget, home)
	if isEnvFile(cleanTarget) || isEnvFile(resolveExistingPathPrefix(cleanTarget)) {
		return envFileDenial(OpFileRead, cleanTarget, norm.Preset, lang)
	}
	deniedPaths := collectDeniedPaths(protectedPaths, norm.ExtraDeniedPaths, home)

	if matched, ok := findMatchingSubpath(cleanTarget, deniedPaths); ok {
		return model.SandboxAccessEval{
			Operation:   OpFileRead,
			Target:      cleanTarget,
			Allowed:     false,
			MatchedRule: fmt.Sprintf("(deny file-read* file-write* (subpath %s))", quoteSBPLString(matched)),
			Reason: i18n.Pick(lang,
				fmt.Sprintf("目标路径位于受保护凭据或密钥隔离区内：%s", matched),
				fmt.Sprintf("Target path falls inside protected credential or secret vault: %s", matched)),
			Preset: norm.Preset,
		}
	}

	if resolvedTarget := resolveExistingPathPrefix(cleanTarget); resolvedTarget != "" && resolvedTarget != cleanTarget {
		resolvedDenied := resolveSubpaths(deniedPaths)
		if matched, ok := findMatchingSubpath(resolvedTarget, resolvedDenied); ok {
			return model.SandboxAccessEval{
				Operation:   OpFileRead,
				Target:      cleanTarget,
				Allowed:     false,
				MatchedRule: fmt.Sprintf("(deny file-read* file-write* (subpath %s))", quoteSBPLString(matched)),
				Reason: i18n.Pick(lang,
					fmt.Sprintf("目标符号链接解析后指向受保护凭据隔离区：%s", matched),
					fmt.Sprintf("Resolved symlink target points inside protected credential vault: %s", matched)),
				Preset: norm.Preset,
			}
		}
	}

	if norm.Preset == PresetStandard {
		return model.SandboxAccessEval{
			Operation:   OpFileRead,
			Target:      cleanTarget,
			Allowed:     true,
			MatchedRule: "(allow file-read*)",
			Reason: i18n.Pick(lang,
				"标准预设允许读取非受保护凭据路径的系统与工作区文件",
				"Standard preset permits reading system and workspace files outside protected credential paths"),
			Preset: norm.Preset,
		}
	}

	// Strict preset: only system/runtime paths, WorkDir, ExtraReadPaths, and writableDirs are readable.
	writeDeniedPaths := collectWriteDeniedPaths(home)
	writableDirs := collectWritableDirs(norm, deniedPaths, writeDeniedPaths, home)
	readRoots := collectStrictReadRoots(norm, writableDirs)
	if matched, ok := findMatchingSubpath(cleanTarget, readRoots); ok {
		return model.SandboxAccessEval{
			Operation:   OpFileRead,
			Target:      cleanTarget,
			Allowed:     true,
			MatchedRule: fmt.Sprintf("(allow file-read* (subpath %s))", quoteSBPLString(matched)),
			Reason: i18n.Pick(lang,
				fmt.Sprintf("严格预设允许读取系统运行时或已授权工作路径：%s", matched),
				fmt.Sprintf("Strict preset permits reading authorized runtime or workspace path: %s", matched)),
			Preset: norm.Preset,
		}
	}

	return model.SandboxAccessEval{
		Operation:   OpFileRead,
		Target:      cleanTarget,
		Allowed:     false,
		MatchedRule: "(deny default)",
		Reason: i18n.Pick(lang,
			"严格预设默认拒绝读取工作区与系统运行时之外的路径",
			"Strict preset denies read access outside authorized workspace and system runtime paths"),
		Preset: norm.Preset,
	}
}

func evaluateFileWrite(norm model.SandboxProfileSpec, protectedPaths []string, home, rawTarget, lang string) model.SandboxAccessEval {
	cleanTarget := normalizeExpandedPath(rawTarget, home)
	if isEnvFile(cleanTarget) || isEnvFile(resolveExistingPathPrefix(cleanTarget)) {
		return envFileDenial(OpFileWrite, cleanTarget, norm.Preset, lang)
	}
	deniedPaths := collectDeniedPaths(protectedPaths, norm.ExtraDeniedPaths, home)
	writeDeniedPaths := collectWriteDeniedPaths(home)

	if matched, ok := findMatchingSubpath(cleanTarget, deniedPaths); ok {
		return model.SandboxAccessEval{
			Operation:   OpFileWrite,
			Target:      cleanTarget,
			Allowed:     false,
			MatchedRule: fmt.Sprintf("(deny file-read* file-write* (subpath %s))", quoteSBPLString(matched)),
			Reason: i18n.Pick(lang,
				fmt.Sprintf("禁止写入受保护凭据或密钥隔离路径：%s", matched),
				fmt.Sprintf("Write blocked by protected credential or secret vault rule: %s", matched)),
			Preset: norm.Preset,
		}
	}

	if matched, ok := findMatchingSubpath(cleanTarget, writeDeniedPaths); ok {
		return model.SandboxAccessEval{
			Operation:   OpFileWrite,
			Target:      cleanTarget,
			Allowed:     false,
			MatchedRule: fmt.Sprintf("(deny file-write* (subpath %s))", quoteSBPLString(matched)),
			Reason: i18n.Pick(lang,
				fmt.Sprintf("禁止写入持久化启动项或 Shell 启动配置路径：%s", matched),
				fmt.Sprintf("Write blocked by persistence and shell startup protection rule: %s", matched)),
			Preset: norm.Preset,
		}
	}

	if resolvedTarget := resolveExistingPathPrefix(cleanTarget); resolvedTarget != "" && resolvedTarget != cleanTarget {
		if matched, ok := findMatchingSubpath(resolvedTarget, resolveSubpaths(deniedPaths)); ok {
			return model.SandboxAccessEval{
				Operation:   OpFileWrite,
				Target:      cleanTarget,
				Allowed:     false,
				MatchedRule: fmt.Sprintf("(deny file-read* file-write* (subpath %s))", quoteSBPLString(matched)),
				Reason: i18n.Pick(lang,
					fmt.Sprintf("目标符号链接解析后指向受保护凭据隔离区：%s", matched),
					fmt.Sprintf("Resolved symlink target points inside protected credential vault: %s", matched)),
				Preset: norm.Preset,
			}
		}
		if matched, ok := findMatchingSubpath(resolvedTarget, resolveSubpaths(writeDeniedPaths)); ok {
			return model.SandboxAccessEval{
				Operation:   OpFileWrite,
				Target:      cleanTarget,
				Allowed:     false,
				MatchedRule: fmt.Sprintf("(deny file-write* (subpath %s))", quoteSBPLString(matched)),
				Reason: i18n.Pick(lang,
					fmt.Sprintf("目标符号链接解析后指向受保护持久化路径：%s", matched),
					fmt.Sprintf("Resolved symlink target points inside protected persistence path: %s", matched)),
				Preset: norm.Preset,
			}
		}
	}

	writableDirs := collectWritableDirs(norm, deniedPaths, writeDeniedPaths, home)
	if matched, ok := findMatchingSubpath(cleanTarget, writableDirs); ok {
		filterKind := "subpath"
		if matched == "/dev/null" || matched == "/dev/tty" {
			filterKind = "literal"
		}
		return model.SandboxAccessEval{
			Operation:   OpFileWrite,
			Target:      cleanTarget,
			Allowed:     true,
			MatchedRule: fmt.Sprintf("(allow file-write* (%s %s))", filterKind, quoteSBPLString(matched)),
			Reason: i18n.Pick(lang,
				fmt.Sprintf("目标路径位于允许写入的工作区或临时目录内：%s", matched),
				fmt.Sprintf("Target path is within allowed writable workspace or temporary directory: %s", matched)),
			Preset: norm.Preset,
		}
	}

	if isUVToolScratch(cleanTarget, home) {
		return model.SandboxAccessEval{
			Operation:   OpFileWrite,
			Target:      cleanTarget,
			Allowed:     true,
			MatchedRule: fmt.Sprintf(`(allow file-write* (regex #"%s"))`, uvToolScratchPattern(home)),
			Reason: i18n.Pick(lang,
				"允许写入包运行器所需的锁文件与临时文件",
				"Lock and temporary files needed by the package runner are writable"),
			Preset: norm.Preset,
		}
	}

	return model.SandboxAccessEval{
		Operation:   OpFileWrite,
		Target:      cleanTarget,
		Allowed:     false,
		MatchedRule: "(deny default)",
		Reason: i18n.Pick(lang,
			"沙箱仅允许写入指定工作目录、包管理器缓存与系统临时目录，其他路径默认拒绝写入",
			"Sandbox restricts writes to the configured workspace, package caches, and temporary directories; all other paths are denied"),
		Preset: norm.Preset,
	}
}

func envFileDenial(op, target, preset, lang string) model.SandboxAccessEval {
	return model.SandboxAccessEval{
		Operation:   op,
		Target:      target,
		Allowed:     false,
		MatchedRule: envFileRule(),
		Reason: i18n.Pick(lang,
			"环境变量文件通常包含密钥，沙箱内禁止访问",
			"Dotenv files usually hold secrets and are blocked inside the sandbox"),
		Preset: preset,
	}
}

func evaluateNetwork(norm model.SandboxProfileSpec, rawTarget, lang string) model.SandboxAccessEval {
	switch norm.NetworkMode {
	case NetworkOutbound:
		return model.SandboxAccessEval{
			Operation:   OpNetwork,
			Target:      rawTarget,
			Allowed:     true,
			MatchedRule: "(allow network*)",
			Reason: i18n.Pick(lang,
				"当前网络策略允许出站网络连接",
				"Outbound network access is permitted by policy"),
			Preset: norm.Preset,
		}
	case NetworkLoopback:
		host := extractNetworkHost(rawTarget)
		if isLoopbackHost(host) {
			return model.SandboxAccessEval{
				Operation:   OpNetwork,
				Target:      rawTarget,
				Allowed:     true,
				MatchedRule: `(allow network* (local ip "localhost:*") (remote ip "localhost:*"))`,
				Reason: i18n.Pick(lang,
					fmt.Sprintf("回环网络策略允许访问本地地址：%s", host),
					fmt.Sprintf("Loopback network mode permits local target: %s", host)),
				Preset: norm.Preset,
			}
		}
		return model.SandboxAccessEval{
			Operation:   OpNetwork,
			Target:      rawTarget,
			Allowed:     false,
			MatchedRule: "(deny network*)",
			Reason: i18n.Pick(lang,
				fmt.Sprintf("回环网络策略拒绝非本地网络目标：%s", rawTarget),
				fmt.Sprintf("Loopback network mode blocks non-loopback target: %s", rawTarget)),
			Preset: norm.Preset,
		}
	default: // NetworkNone
		return model.SandboxAccessEval{
			Operation:   OpNetwork,
			Target:      rawTarget,
			Allowed:     false,
			MatchedRule: "(deny network*)",
			Reason: i18n.Pick(lang,
				"当前策略已完全禁用沙箱内网络访问",
				"All network access is disabled inside the sandbox"),
			Preset: norm.Preset,
		}
	}
}

func findMatchingSubpath(target string, bases []string) (string, bool) {
	best := ""
	for _, b := range bases {
		if isSubpath(target, b) {
			if len(b) > len(best) {
				best = b
			}
		}
	}
	return best, best != ""
}

func resolveExistingPathPrefix(cleanTarget string) string {
	return resolveWithDepth(cleanTarget, 0)
}

func resolveWithDepth(cleanTarget string, depth int) string {
	if depth > 16 {
		return ""
	}
	cur := filepath.Clean(cleanTarget)
	var tail []string
	for {
		if info, err := os.Lstat(cur); err == nil {
			if resolved, evalErr := filepath.EvalSymlinks(cur); evalErr == nil {
				parts := append([]string{resolved}, tail...)
				return filepath.Clean(filepath.Join(parts...))
			}
			if info.Mode()&os.ModeSymlink != 0 {
				if linkTarget, readErr := os.Readlink(cur); readErr == nil {
					if !filepath.IsAbs(linkTarget) {
						parent := filepath.Dir(cur)
						if rp, pErr := filepath.EvalSymlinks(parent); pErr == nil {
							parent = rp
						}
						linkTarget = filepath.Join(parent, linkTarget)
					}
					parts := append([]string{filepath.Clean(linkTarget)}, tail...)
					return resolveWithDepth(filepath.Join(parts...), depth+1)
				}
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
	}
}

func resolveSubpaths(paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if r := resolveExistingPathPrefix(p); r != "" {
			out = append(out, r)
		} else {
			out = append(out, p)
		}
	}
	return out
}

func extractNetworkHost(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			s = u.Host
		}
	} else if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}

	if host, _, err := net.SplitHostPort(s); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(s, "[]")
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}
