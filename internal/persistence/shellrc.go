package persistence

import (
	"context"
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

var (
	reCurlPipeShell = regexp.MustCompile(`(?i)\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?((/usr)?/bin/)?(sh|bash|zsh)\b|\b(eval|source|sh|bash|zsh)\b[^\n]*<\(\s*(curl|wget)\b|\beval\s+["']?\$\(\s*(curl|wget)\b`)
	reBase64Eval    = regexp.MustCompile(`(?i)\bbase64\b[^\n]*(-d|-D|--decode)\b`)
	reEvalOrShell   = regexp.MustCompile(`(?i)(\beval\b|\|\s*(sudo\s+)?((/usr)?/bin/)?(sh|bash|zsh)\b|\$\([^\n]*base64)`)
	reNohupDisown   = regexp.MustCompile(`(?:^|[\s;&|])(nohup|disown)(?:$|[\s;&|])`)
	rePathAssign           = regexp.MustCompile(`(?:^|[\s;])(?:export\s+)?PATH\s*=\s*(.+)$`)
	reAliasHijack          = regexp.MustCompile(`(?:^|[\s;])alias\s+['"]?(sudo|ssh|op|brew|npm)['"]?\s*=`)
	reSuspiciousLineTokens = regexp.MustCompile(`(?i)(&&|\|\||[;|&` + "`" + `]|\$\(|\b(curl|wget|eval|base64)\b|/tmp\b|/private/tmp\b|/var/tmp\b)`)
	reCleanPathExportLine  = regexp.MustCompile(`^(?:export\s+)?PATH\s*=\s*(.+)$`)
	reHomeShimPath         = regexp.MustCompile(`^(?:\$HOME|\$\{HOME\}|~|/(?:Users|home)/([^/\s]+))/\.riskcontrol/shims/?$`)
)

var standardDevHiddenDirs = map[string]bool{
	".local":       true,
	".cargo":       true,
	".nvm":         true,
	".pyenv":       true,
	".rbenv":       true,
	".asdf":        true,
	".bun":         true,
	".volta":       true,
	".rustup":      true,
	".go":          true,
	".npm":         true,
	".npm-global":  true,
	".yarn":        true,
	".pnpm":        true,
	".deno":        true,
	".sdkman":      true,
	".jenv":        true,
	".poetry":      true,
	".rye":         true,
	".uv":          true,
	".fzf":         true,
	".oh-my-zsh":   true,
	".antigravity": true,
	".codeium":     true,
	".lmstudio":    true,
	".opencode":    true,
	".docker":      true,
	".rd":          true,
	".colima":      true,
	".krew":        true,
	".pub-cache":   true,
	".composer":    true,
	".gem":         true,
	".nix-profile": true,
}

type rcPatternMatch struct {
	RuleID      string
	Title       string
	Risk        model.RiskLevel
	LineNumber  int
	Line        string
	Description string
	Remediation string
}

func (s *Scanner) scanShellRC(ctx context.Context, homeDir, rootDir, lang string, frag *model.ScanFragment) {
	var paths []string
	if homeDir != "" {
		paths = append(paths,
			filepath.Join(homeDir, ".zshrc"),
			filepath.Join(homeDir, ".zprofile"),
			filepath.Join(homeDir, ".zshenv"),
			filepath.Join(homeDir, ".bashrc"),
			filepath.Join(homeDir, ".bash_profile"),
		)
		for _, p := range shellrc.ZshFiles(homeDir) {
			if !slices.Contains(paths, p) {
				paths = append(paths, p)
			}
		}
	}
	paths = append(paths,
		filepath.Join(rootDir, "etc", "zshrc"),
		filepath.Join(rootDir, "etc", "profile"),
	)

	for _, p := range paths {
		if ctx.Err() != nil {
			return
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			if isPermissionError(err) {
				appendWarning(frag, p, i18n.Pick(lang,
					fmt.Sprintf("读取 %s 时权限不足：%v", p, err),
					fmt.Sprintf("permission denied reading %s: %v", p, err),
				))
				continue
			}
			appendWarning(frag, p, i18n.Pick(lang,
				fmt.Sprintf("读取 %s 失败：%v", p, err),
				fmt.Sprintf("failed to read %s: %v", p, err),
			))
			continue
		}

		hash := bytesSHA256(raw)
		matches := inspectShellRCContent(lang, string(raw))

		highestRisk := model.RiskInfo
		var reasons []string
		var snippets []string
		for _, m := range matches {
			highestRisk = maxRisk(highestRisk, m.Risk)
			reasons = append(reasons, i18n.Pick(lang,
				fmt.Sprintf("第 %d 行：%s", m.LineNumber, m.Title),
				fmt.Sprintf("line %d: %s", m.LineNumber, m.Title),
			))
			if len(snippets) < 3 {
				snippets = append(snippets, truncateSnippet(m.Line, 120))
			}

			frag.Findings = append(frag.Findings, model.Finding{
				ID:          stableID("find-shellrc-"+m.RuleID, fmt.Sprintf("%s:%d:%s", p, m.LineNumber, m.Line)),
				Scanner:     scannerName,
				Category:    "shell_rc",
				RiskLevel:   m.Risk,
				Title:       m.Title,
				Description: m.Description,
				Path:        p,
				Evidence: i18n.Pick(lang,
					fmt.Sprintf("第 %d 行：%s", m.LineNumber, truncateSnippet(m.Line, 200)),
					fmt.Sprintf("line %d: %s", m.LineNumber, truncateSnippet(m.Line, 200)),
				),
				Remediation: m.Remediation,
			})
		}

		frag.PersistenceItems = append(frag.PersistenceItems, model.PersistenceItem{
			ID:        stableID("pers-shellrc", p),
			Category:  "shell_rc",
			Name:      filepath.Base(p),
			Path:      p,
			Command:   strings.Join(snippets, " | "),
			Hash:      hash,
			RunAtLoad: true,
			RiskLevel: highestRisk,
			Reason:    i18n.JoinReasons(lang, reasons),
		})
	}
}

func inspectShellRCContent(lang, content string) []rcPatternMatch {
	var matches []rcPatternMatch
	lines := strings.Split(content, "\n")

	for idx, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lineNum := idx + 1

		if reCurlPipeShell.MatchString(line) {
			matches = append(matches, rcPatternMatch{
				RuleID:     "curl-pipe-shell",
				Title:      i18n.Pick(lang, "Shell 启动文件中存在远程脚本管道执行", "Remote script piped to shell in startup file"),
				Risk:       model.RiskCritical,
				LineNumber: lineNum,
				Line:       line,
				Description: i18n.Pick(lang,
					"Shell 启动文件通过 curl 或 wget 直接下载并执行远程代码。",
					"Shell startup file downloads and executes remote code directly via curl/wget.",
				),
				Remediation: i18n.Pick(lang,
					"请从 Shell 启动文件中移除远程下载执行命令，并检查系统环境是否已被入侵。",
					"Remove remote download execution from shell startup file and inspect your environment for compromise.",
				),
			})
		}

		if reBase64Eval.MatchString(line) && reEvalOrShell.MatchString(line) {
			matches = append(matches, rcPatternMatch{
				RuleID:     "base64-eval",
				Title:      i18n.Pick(lang, "Shell 启动文件中存在 Base64 编码载荷执行", "Base64-encoded payload execution in startup file"),
				Risk:       model.RiskCritical,
				LineNumber: lineNum,
				Line:       line,
				Description: i18n.Pick(lang,
					"Shell 启动文件对 Base64 编码载荷进行解码并直接执行。",
					"Shell startup file decodes and evaluates/executes a base64 payload.",
				),
				Remediation: i18n.Pick(lang,
					"请解码并审查该 Base64 载荷，立即移除未经授权的混淆命令。",
					"Decode and inspect the base64 payload; remove unauthorized obfuscated commands immediately.",
				),
			})
		}

		if reNohupDisown.MatchString(line) {
			matches = append(matches, rcPatternMatch{
				RuleID:     "bg-persistence",
				Title:      i18n.Pick(lang, "Shell 启动文件中存在后台持久化命令 nohup 或 disown", "Background persistence command (nohup/disown) in startup file"),
				Risk:       model.RiskHigh,
				LineNumber: lineNum,
				Line:       line,
				Description: i18n.Pick(lang,
					"Shell 启动文件使用 nohup 或 disown 启动脱离终端的后台进程。",
					"Shell startup file launches a detached background process using nohup or disown.",
				),
				Remediation: i18n.Pick(lang,
					"请核实该后台任务是否合法，如非授权请从 Shell 启动文件中移除。",
					"Verify whether this background job is legitimate or remove it from your shell startup file.",
				),
			})
		}

		if reason, hijacked := detectPathHijack(lang, line); hijacked {
			matches = append(matches, rcPatternMatch{
				RuleID:      "path-hijack",
				Title:       i18n.Pick(lang, "Shell 启动文件中存在可疑的 PATH 劫持", "Suspicious PATH hijack in startup file"),
				Risk:        model.RiskHigh,
				LineNumber:  lineNum,
				Line:        line,
				Description: reason,
				Remediation: i18n.Pick(lang,
					"请从 Shell 启动文件的 PATH 配置中移除不受信任的临时目录或隐藏目录。",
					"Remove untrusted temporary or hidden directories from PATH in your shell startup file.",
				),
			})
		}

		if m := reAliasHijack.FindStringSubmatch(line); len(m) >= 2 {
			cmdName := m[1]
			matches = append(matches, rcPatternMatch{
				RuleID:     "alias-hijack-" + cmdName,
				Title:      i18n.Pick(lang, fmt.Sprintf("Shell 启动文件中存在敏感命令 %s 别名劫持", cmdName), fmt.Sprintf("Sensitive command alias hijack (%s) in startup file", cmdName)),
				Risk:       model.RiskHigh,
				LineNumber: lineNum,
				Line:       line,
				Description: i18n.Pick(lang,
					fmt.Sprintf("Shell 启动文件使用 alias 别名覆盖了敏感命令 %q。", cmdName),
					fmt.Sprintf("Shell startup file overrides sensitive command %q with an alias.", cmdName),
				),
				Remediation: i18n.Pick(lang,
					fmt.Sprintf("除非确认属于主动配置并已核实，否则请移除对 %q 的别名覆盖。", cmdName),
					fmt.Sprintf("Remove the alias override for %q unless intentionally configured and verified.", cmdName),
				),
			})
		}
	}

	return matches
}

func detectPathHijack(lang, line string) (string, bool) {
	if isCleanRiskControlShimPathLine(line) {
		return "", false
	}
	m := rePathAssign.FindStringSubmatch(line)
	if len(m) < 2 {
		return "", false
	}
	rhs := strings.TrimSpace(m[1])
	// Strip trailing command separator if chained on same line (e.g. export PATH=...; foo)
	if semi := strings.IndexByte(rhs, ';'); semi >= 0 {
		rhs = strings.TrimSpace(rhs[:semi])
	}
	rhs = strings.Trim(rhs, `"'`)

	segments := strings.Split(rhs, ":")
	seenExistingPath := false
	for _, seg := range segments {
		seg = strings.TrimSpace(strings.Trim(seg, `"'`))
		if seg == "$PATH" || seg == "${PATH}" || seg == "$path" {
			seenExistingPath = true
			continue
		}

		// Risky temp/shared directories anywhere in PATH
		if seg == "/tmp" || strings.HasPrefix(seg, "/tmp/") ||
			seg == "/private/tmp" || strings.HasPrefix(seg, "/private/tmp/") ||
			seg == "/var/tmp" || strings.HasPrefix(seg, "/var/tmp/") ||
			seg == "/Users/Shared" || strings.HasPrefix(seg, "/Users/Shared/") {
			return i18n.Pick(lang,
				fmt.Sprintf("PATH 包含临时或共享目录 %q", seg),
				fmt.Sprintf("PATH includes temporary/shared directory %q", seg),
			), true
		}

		// Prepending current directory or hidden non-standard directory before $PATH
		if !seenExistingPath {
			if seg == "." || seg == "" {
				return i18n.Pick(lang,
					"PATH 前置了当前工作目录 '.' 或空路径段",
					"PATH prepends current working directory ('.' or empty segment)",
				), true
			}
			if hiddenSeg, ok := nonStandardHiddenSegment(seg); ok {
				return i18n.Pick(lang,
					fmt.Sprintf("PATH 在 $PATH 之前前置了非标准隐藏目录 %s", hiddenSeg),
					fmt.Sprintf("PATH prepends hidden non-standard directory (%s) before $PATH", hiddenSeg),
				), true
			}
		}
	}
	return "", false
}

func isCleanRiskControlShimPathLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || reSuspiciousLineTokens.MatchString(trimmed) {
		return false
	}
	m := reCleanPathExportLine.FindStringSubmatch(trimmed)
	if len(m) < 2 {
		return false
	}
	rhs := strings.Trim(strings.TrimSpace(m[1]), `"'`)
	if rhs == "" {
		return false
	}

	hasShim := false
	for _, rawSeg := range strings.Split(rhs, ":") {
		seg := strings.Trim(rawSeg, `"'`)
		if seg == "$PATH" || seg == "${PATH}" || seg == "$path" {
			continue
		}
		if isRiskControlShimSegment(seg) {
			hasShim = true
			continue
		}
		return false
	}
	return hasShim
}

func isRiskControlShimSegment(seg string) bool {
	m := reHomeShimPath.FindStringSubmatch(seg)
	if m == nil {
		return false
	}
	if user := m[1]; user != "" {
		if user == "Shared" || strings.HasPrefix(user, ".") {
			return false
		}
	}
	return true
}

func nonStandardHiddenSegment(pathSeg string) (string, bool) {
	norm := filepath.ToSlash(pathSeg)
	parts := strings.Split(norm, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			continue
		}
		if strings.HasPrefix(part, ".") && !standardDevHiddenDirs[part] {
			return part, true
		}
	}
	return "", false
}

func truncateSnippet(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return s[:maxLen]
	}
	return s[:maxLen-3] + "..."
}
