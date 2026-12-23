package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
	"riskcontrol/internal/shellrc"
)

const (
	PresetStandard = "standard"
	PresetStrict   = "strict"

	NetworkOutbound = "outbound"
	NetworkLoopback = "loopback"
	NetworkNone     = "none"
)

// MandatoryCredentialSubpaths lists high-value credential and secret locations
// that are unconditionally denied for both read and write inside the sandbox.
var MandatoryCredentialSubpaths = []string{
	"~/.ssh",
	"~/.aws",
	"~/.gnupg",
	"~/.kube",
	"~/.config/op",
	"~/.1password",
	"~/Library/Group Containers/2BUA8C4S2C.com.1password",
	"~/Library/Application Support/1Password",
	"~/Library/Keychains",
	// Whole browser data directories, so every profile is covered and not only "Default".
	"~/Library/Application Support/Google/Chrome",
	"~/Library/Application Support/Chromium",
	"~/Library/Application Support/Arc",
	"~/Library/Application Support/BraveSoftware",
	"~/Library/Application Support/Microsoft Edge",
	"~/Library/Application Support/Vivaldi",
	"~/Library/Application Support/Firefox",
	"~/Library/Cookies",
	"~/Library/Safari",
	"~/Library/Containers/com.apple.Safari",
	"~/.config/gh",
	"~/.config/gcloud",
	"~/.config/git/credentials",
	"~/.git-credentials",
	"~/.azure",
	"~/.docker/config.json",
	"~/.cargo/credentials.toml",
	"~/.npmrc",
	"~/.pypirc",
	"~/.netrc",
	"~/.env",
}

// PersistenceWriteDenySubpaths lists persistence and shell startup locations
// that must never be writable from inside the sandbox.
var PersistenceWriteDenySubpaths = []string{
	"~/Library/LaunchAgents",
	"/Library/LaunchAgents",
	"/Library/LaunchDaemons",
	"~/.zshrc",
	"~/.zshenv",
	"~/.zprofile",
	"~/.bashrc",
	"~/.bash_profile",
	"~/.bash_login",
	"~/.profile",
	// RiskControl's own policy, and the client configs that hold the sandbox wrapper itself.
	"~/.riskcontrol",
	"~/.claude.json",
	"~/.claude/settings.json",
	"~/Library/Application Support/Claude/claude_desktop_config.json",
	"~/.gemini/antigravity/mcp_config.json",
	"~/.gemini/config/mcp.json",
	"~/.cursor/mcp.json",
	"~/.codex/config.toml",
	"~/.codex/config.json",
	"~/.codeium/windsurf/mcp_config.json",
}

// packageCacheSubpaths are writable so that MCP servers started through npx, uvx, pnpm dlx
// or bunx can run without a workspace directory.
var packageCacheSubpaths = []string{
	"~/.npm",
	"~/.cache/npm",
	"~/.cache/uv",
	"~/Library/Caches/pnpm",
	"~/Library/pnpm/store",
	"~/.bun/install/cache",
}

// packageCacheEnv maps the variables that relocate those caches to the directory used below them.
var packageCacheEnv = []struct{ name, sub string }{
	{"npm_config_cache", ""},
	{"NPM_CONFIG_CACHE", ""},
	{"UV_CACHE_DIR", ""},
	{"BUN_INSTALL_CACHE_DIR", ""},
	{"XDG_CACHE_HOME", "uv"},
	{"XDG_CACHE_HOME", "pnpm"},
}

func packageCachePaths(homeDir string) []string {
	paths := append([]string(nil), packageCacheSubpaths...)
	for _, env := range packageCacheEnv {
		dir := os.Getenv(env.name)
		if !filepath.IsAbs(dir) {
			continue
		}
		dir = filepath.Join(dir, env.sub)
		if !coversHome(dir, homeDir) {
			paths = append(paths, dir)
		}
	}
	return normalizeExpandedPaths(paths, homeDir)
}

// coversHome reports whether dir is the home directory or a parent of it. Making such a
// directory writable would leave the sandbox without a purpose.
func coversHome(dir, homeDir string) bool {
	return isSubpath(homeDir, dir) || isSubpath(resolveExistingPathPrefix(homeDir), resolveExistingPathPrefix(dir))
}

// Dotenv files are denied wherever they are; templates without real values stay readable.
const (
	envFilePattern         = `/\.env(rc|\.[^/]+)?$`
	envFileTemplatePattern = `/\.env\.(example|sample|template|dist)$`
)

var (
	reEnvFile         = regexp.MustCompile(envFilePattern)
	reEnvFileTemplate = regexp.MustCompile(envFileTemplatePattern)
)

func isEnvFile(p string) bool {
	return reEnvFile.MatchString(p) && !reEnvFileTemplate.MatchString(p)
}

func envFileRule() string {
	return fmt.Sprintf(`(deny file-read* file-write* (require-all (regex #"%s") (require-not (regex #"%s"))))`,
		envFilePattern, envFileTemplatePattern)
}

// uvToolScratchPattern matches what uvx writes next to installed uv tools: the directories
// themselves, the lock and temporary files. The installed tools stay read-only.
func uvToolScratchPattern(homeDir string) string {
	if homeDir == "" || strings.Contains(homeDir, `"`) {
		return ""
	}
	return "^" + regexp.QuoteMeta(filepath.Join(homeDir, ".local", "share", "uv")) +
		`(/tools(/\.(lock|gitignore|tmp[^/]*)(/.*)?)?)?$`
}

func isUVToolScratch(p, homeDir string) bool {
	pattern := uvToolScratchPattern(homeDir)
	return pattern != "" && regexp.MustCompile(pattern).MatchString(p)
}

var strictSystemReadSubpaths = []string{
	"/System",
	"/usr",
	"/bin",
	"/sbin",
	"/Library",
	"/Applications",
	"/opt/homebrew",
	"/etc",
	"/private/etc",
	"/dev",
	"/AppleInternal",
}

var baseWritableDirs = []string{
	"/tmp",
	"/private/tmp",
	"/var/folders",
	"/private/var/folders",
	"/dev/null",
	"/dev/tty",
}

// NormalizeSpec normalizes preset defaults, network mode, and expands ~ paths.
func NormalizeSpec(spec model.SandboxProfileSpec, homeDir string) model.SandboxProfileSpec {
	home := resolveHomeDir(homeDir)

	preset := strings.ToLower(strings.TrimSpace(spec.Preset))
	if preset == "" {
		preset = PresetStandard
	}

	netMode := strings.ToLower(strings.TrimSpace(spec.NetworkMode))
	if netMode == "" {
		if preset == PresetStrict {
			netMode = NetworkNone
		} else {
			netMode = NetworkOutbound
		}
	}

	return model.SandboxProfileSpec{
		Preset:           preset,
		WorkDir:          normalizeExpandedPath(spec.WorkDir, home),
		NetworkMode:      netMode,
		ExtraReadPaths:   normalizeExpandedPaths(spec.ExtraReadPaths, home),
		ExtraWritePaths:  normalizeExpandedPaths(spec.ExtraWritePaths, home),
		ExtraDeniedPaths: normalizeExpandedPaths(spec.ExtraDeniedPaths, home),
	}
}

// GenerateProfile builds and validates an Apple Seatbelt SBPL profile from spec.
func GenerateProfile(spec model.SandboxProfileSpec, protectedPaths []string, homeDir string, lang string) (model.SandboxProfileResult, error) {
	lang = i18n.Normalize(lang)
	home := resolveHomeDir(homeDir)
	norm := NormalizeSpec(spec, home)

	if err := validateSpec(norm, lang); err != nil {
		return model.SandboxProfileResult{}, err
	}

	deniedPaths := collectDeniedPaths(protectedPaths, norm.ExtraDeniedPaths, home)
	writeDeniedPaths := collectWriteDeniedPaths(home)
	writableDirs := collectWritableDirs(norm, deniedPaths, writeDeniedPaths, home)

	sbpl := renderSBPL(norm, deniedPaths, writeDeniedPaths, writableDirs, home)
	if err := ValidateSBPL(sbpl); err != nil {
		return model.SandboxProfileResult{}, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("生成的 SBPL 配置校验失败：%v", err),
			fmt.Sprintf("generated SBPL validation failed: %v", err)))
	}

	summary := formatProfileSummary(norm, len(deniedPaths), len(writableDirs), lang)
	return model.SandboxProfileResult{
		Preset:       norm.Preset,
		NetworkMode:  norm.NetworkMode,
		WorkDir:      norm.WorkDir,
		DeniedPaths:  deniedPaths,
		WritableDirs: writableDirs,
		SBPL:         sbpl,
		Summary:      summary,
	}, nil
}

// ValidateSBPL verifies the SBPL header, balanced parentheses, closed string
// literals, and absence of disallowed ASCII control characters.
func ValidateSBPL(sbpl string) error {
	trimmed := strings.TrimSpace(sbpl)
	if trimmed == "" {
		return fmt.Errorf("empty SBPL profile")
	}
	if !strings.HasPrefix(trimmed, "(version 1)") {
		return fmt.Errorf("SBPL profile must start with (version 1)")
	}

	depth := 0
	inString := false
	escaped := false
	inComment := false

	for i := 0; i < len(sbpl); i++ {
		b := sbpl[i]
		if inComment {
			if b == '\n' {
				inComment = false
			} else if (b < 0x20 && b != '\r' && b != '\t') || b == 0x7f {
				return fmt.Errorf("disallowed control character in SBPL comment at offset %d", i)
			}
			continue
		}

		if inString {
			if b < 0x20 || b == 0x7f {
				return fmt.Errorf("disallowed control character in SBPL string at offset %d", i)
			}
			if escaped {
				escaped = false
				continue
			}
			if b == '\\' {
				escaped = true
				continue
			}
			if b == '"' {
				inString = false
			}
			continue
		}

		if (b < 0x20 && b != '\n' && b != '\r' && b != '\t') || b == 0x7f {
			return fmt.Errorf("disallowed control character in SBPL at offset %d", i)
		}

		switch b {
		case ';':
			inComment = true
		case '"':
			inString = true
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return fmt.Errorf("unbalanced closing parenthesis in SBPL at offset %d", i)
			}
		}
	}

	if inString {
		return fmt.Errorf("unclosed string literal in SBPL")
	}
	if depth != 0 {
		return fmt.Errorf("unbalanced parentheses in SBPL (depth=%d)", depth)
	}
	return nil
}

func validateSpec(norm model.SandboxProfileSpec, lang string) error {
	if norm.Preset != PresetStandard && norm.Preset != PresetStrict {
		return fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("不支持的沙箱预设：%s（仅支持 standard 或 strict）", norm.Preset),
			fmt.Sprintf("unsupported sandbox preset %q (must be standard or strict)", norm.Preset)))
	}
	switch norm.NetworkMode {
	case NetworkOutbound, NetworkLoopback, NetworkNone:
	default:
		return fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("不支持的网络模式：%s（仅支持 outbound、loopback 或 none）", norm.NetworkMode),
			fmt.Sprintf("unsupported network mode %q (must be outbound, loopback, or none)", norm.NetworkMode)))
	}
	return nil
}

func resolveHomeDir(homeDir string) string {
	trimmed := stripControlChars(strings.TrimSpace(homeDir))
	if trimmed != "" {
		return filepath.Clean(trimmed)
	}
	if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
		return filepath.Clean(stripControlChars(h))
	}
	return ""
}

func expandHomePath(raw, homeDir string) string {
	p := stripControlChars(strings.TrimSpace(raw))
	if p == "" {
		return ""
	}
	if p == "~" {
		if homeDir != "" {
			return filepath.Clean(homeDir)
		}
		return p
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "~\\") {
		if homeDir != "" {
			return filepath.Clean(filepath.Join(homeDir, p[2:]))
		}
	}
	return filepath.Clean(p)
}

func normalizeExpandedPath(raw, homeDir string) string {
	p := expandHomePath(raw, homeDir)
	if p == "" {
		return ""
	}
	if !filepath.IsAbs(p) && !strings.HasPrefix(p, "~") {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
	}
	return filepath.Clean(p)
}

func normalizeExpandedPaths(paths []string, homeDir string) []string {
	out := make([]string, 0, len(paths))
	seen := make(map[string]struct{}, len(paths))
	for _, raw := range paths {
		p := normalizeExpandedPath(raw, homeDir)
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

func collectDeniedPaths(protectedPaths, extraDenied []string, homeDir string) []string {
	combined := make([]string, 0, len(MandatoryCredentialSubpaths)+len(protectedPaths)+len(extraDenied))
	combined = append(combined, MandatoryCredentialSubpaths...)
	combined = append(combined, protectedPaths...)
	combined = append(combined, extraDenied...)
	return withResolvedPaths(normalizeExpandedPaths(combined, homeDir))
}

func collectWriteDeniedPaths(homeDir string) []string {
	paths := append(slices.Clone(PersistenceWriteDenySubpaths), shellrc.ZshFiles(homeDir)...)
	return withResolvedPaths(normalizeExpandedPaths(paths, homeDir))
}

// withResolvedPaths adds the symlink targets of paths. Seatbelt matches the real path, so a
// rule for ~/.aws alone does nothing when ~/.aws links into a dotfiles directory.
func withResolvedPaths(paths []string) []string {
	out := append([]string(nil), paths...)
	seen := make(map[string]struct{}, len(paths))
	for _, p := range paths {
		seen[p] = struct{}{}
	}
	for _, r := range resolveSubpaths(paths) {
		if _, ok := seen[r]; !ok {
			seen[r] = struct{}{}
			out = append(out, r)
		}
	}
	return out
}

func collectWritableDirs(norm model.SandboxProfileSpec, deniedPaths, writeDeniedPaths []string, homeDir string) []string {
	candidates := make([]string, 0, 1+len(baseWritableDirs)+len(norm.ExtraWritePaths))
	if norm.WorkDir != "" {
		candidates = append(candidates, norm.WorkDir)
	}
	candidates = append(candidates, baseWritableDirs...)
	candidates = append(candidates, packageCachePaths(homeDir)...)
	candidates = append(candidates, norm.ExtraWritePaths...)
	candidates = withResolvedPaths(candidates)

	out := make([]string, 0, len(candidates))
	seen := make(map[string]struct{}, len(candidates))
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		// Never add an explicitly denied credential or persistence path to writableDirs.
		if matchesAnySubpath(p, deniedPaths) || matchesAnySubpath(p, writeDeniedPaths) {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

func renderSBPL(norm model.SandboxProfileSpec, deniedPaths, writeDeniedPaths, writableDirs []string, homeDir string) string {
	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(deny default)\n\n")

	b.WriteString("; Process execution & runtime primitives\n")
	b.WriteString("(allow process-exec)\n")
	b.WriteString("(allow process-fork)\n")
	b.WriteString("(allow process-info* (target self))\n")
	b.WriteString("(allow signal (target self))\n")
	b.WriteString("(allow mach-lookup)\n")
	b.WriteString("(allow sysctl-read)\n")
	b.WriteString("(allow ipc-posix-shm*)\n\n")

	b.WriteString("; Network policy\n")
	switch norm.NetworkMode {
	case NetworkOutbound:
		b.WriteString("(allow network*)\n\n")
	case NetworkLoopback:
		b.WriteString("(deny network*)\n")
		b.WriteString("(allow network* (local ip \"localhost:*\") (remote ip \"localhost:*\"))\n\n")
	case NetworkNone:
		b.WriteString("(deny network*)\n\n")
	}

	b.WriteString("; Read access policy\n")
	b.WriteString("(allow file-read-metadata)\n")
	if norm.Preset == PresetStandard {
		b.WriteString("(allow file-read*)\n")
	} else {
		readRoots := collectStrictReadRoots(norm, writableDirs)
		b.WriteString("(allow file-read*\n")
		for _, r := range readRoots {
			writeSBPLPathFilter(&b, r)
		}
		b.WriteString(")\n")
	}
	b.WriteString("\n")

	b.WriteString("; Restricted write locations\n")
	b.WriteString("(allow file-write*\n")
	for _, w := range writableDirs {
		writeSBPLPathFilter(&b, w)
	}
	if pattern := uvToolScratchPattern(homeDir); pattern != "" {
		fmt.Fprintf(&b, "  (regex #\"%s\")\n", pattern)
	}
	b.WriteString(")\n\n")

	b.WriteString("; Explicit persistence and shell startup write denials\n")
	for _, p := range writeDeniedPaths {
		fmt.Fprintf(&b, "(deny file-write* (subpath %s))\n", quoteSBPLString(p))
	}
	b.WriteString("\n")

	b.WriteString("; Explicit credential and secret vault denials\n")
	for _, p := range deniedPaths {
		fmt.Fprintf(&b, "(deny file-read* file-write* (subpath %s))\n", quoteSBPLString(p))
	}
	b.WriteString(envFileRule() + "\n")

	return b.String()
}

func collectStrictReadRoots(norm model.SandboxProfileSpec, writableDirs []string) []string {
	var raw []string
	raw = append(raw, strictSystemReadSubpaths...)
	if norm.WorkDir != "" {
		raw = append(raw, norm.WorkDir)
	}
	raw = append(raw, norm.ExtraReadPaths...)
	raw = append(raw, writableDirs...)

	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, p := range raw {
		p = filepath.Clean(stripControlChars(p))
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

func writeSBPLPathFilter(b *strings.Builder, p string) {
	clean := stripControlChars(p)
	if clean == "" {
		return
	}
	if clean == "/dev/null" || clean == "/dev/tty" {
		fmt.Fprintf(b, "  (literal %s)\n", quoteSBPLString(clean))
		return
	}
	fmt.Fprintf(b, "  (subpath %s)\n", quoteSBPLString(clean))
}

func quoteSBPLString(s string) string {
	cleaned := stripControlChars(s)
	var b strings.Builder
	b.Grow(len(cleaned) + 2)
	b.WriteByte('"')
	for _, r := range cleaned {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func stripControlChars(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func formatProfileSummary(norm model.SandboxProfileSpec, deniedCount, writableCount int, lang string) string {
	if i18n.IsZh(lang) {
		netLabel := "允许出站"
		switch norm.NetworkMode {
		case NetworkLoopback:
			netLabel = "仅限回环"
		case NetworkNone:
			netLabel = "完全禁用网络"
		}
		presetLabel := "标准模式"
		if norm.Preset == PresetStrict {
			presetLabel = "严格模式"
		}
		return fmt.Sprintf("Seatbelt SBPL 配置已生成（%s，%s）：隔离 %d 个敏感凭据路径，限定 %d 个可写目录。",
			presetLabel, netLabel, deniedCount, writableCount)
	}

	netLabel := "outbound allowed"
	switch norm.NetworkMode {
	case NetworkLoopback:
		netLabel = "loopback only"
	case NetworkNone:
		netLabel = "network disabled"
	}
	return fmt.Sprintf("Generated Seatbelt SBPL profile (%s preset, %s): %d protected credential paths denied, %d writable directories allowed.",
		norm.Preset, netLabel, deniedCount, writableCount)
}

func isSubpath(target, base string) bool {
	if target == "" || base == "" {
		return false
	}
	cleanTarget := filepath.Clean(target)
	cleanBase := filepath.Clean(base)
	if cleanBase == "/" {
		return strings.HasPrefix(cleanTarget, "/")
	}
	return cleanTarget == cleanBase || strings.HasPrefix(cleanTarget, cleanBase+"/")
}

func matchesAnySubpath(target string, bases []string) bool {
	for _, b := range bases {
		if isSubpath(target, b) {
			return true
		}
	}
	return false
}
