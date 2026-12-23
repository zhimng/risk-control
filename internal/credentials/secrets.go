package credentials

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"unicode"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
	"riskcontrol/internal/shellrc"
)

func (s *scanner) scanSecrets(ctx context.Context, homeDir, lang string, frag *model.ScanFragment) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.scanMCPConfigs(ctx, homeDir, lang, frag); err != nil {
		return err
	}
	if err := s.scanShellRCFiles(ctx, homeDir, lang, frag); err != nil {
		return err
	}
	if err := s.scanDotfiles(ctx, homeDir, lang, frag); err != nil {
		return err
	}
	return nil
}

func (s *scanner) scanMCPConfigs(ctx context.Context, homeDir, lang string, frag *model.ScanFragment) error {
	relPaths := []string{
		".claude.json",
		"claude_desktop_config.json",
		filepath.Join("Library", "Application Support", "Claude", "claude_desktop_config.json"),
		filepath.Join(".gemini", "antigravity", "mcp_config.json"),
		filepath.Join(".gemini", "config", "mcp.json"),
		filepath.Join(".cursor", "mcp.json"),
		filepath.Join(".codeium", "windsurf", "mcp_config.json"),
	}

	for _, rel := range relPaths {
		if err := ctx.Err(); err != nil {
			return err
		}
		fullPath := filepath.Join(homeDir, rel)
		data, err := os.ReadFile(fullPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				appendPathWarning(frag, lang, fullPath, err)
			}
			continue
		}

		var doc any
		if err := json.Unmarshal(data, &doc); err != nil {
			frag.Warnings = append(frag.Warnings, model.ScanWarning{
				Scanner: scannerName,
				Path:    fullPath,
				Message: i18n.Pick(lang,
					"无法解析 MCP JSON 配置文件（JSON 语法无效）",
					"Failed to parse MCP JSON config (invalid JSON syntax)",
				),
			})
			continue
		}

		hits := make([]mcpSecretHit, 0)
		collectMCPSecrets(doc, "", lang, &hits)

		if len(hits) == 0 {
			frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
				ID:       stableID("mcp_secret", "clean", rel),
				Category: "mcp_secret",
				Title: i18n.Pick(lang,
					fmt.Sprintf("MCP 配置安全：%s", rel),
					fmt.Sprintf("MCP config clean: %s", rel),
				),
				Status:    "pass",
				RiskLevel: model.RiskInfo,
				Path:      fullPath,
				Detail: i18n.Pick(lang,
					"在 MCP 的环境变量和请求头配置中未发现硬编码明文密钥。",
					"No hardcoded plaintext secrets found in MCP env/headers maps.",
				),
			})
			continue
		}

		for _, h := range hits {
			masked := MaskSecret(h.val)
			loc := h.scope
			if loc == "" {
				loc = "env"
			}
			rem := i18n.Pick(lang,
				"请将 MCP 配置中的明文密钥替换为 1Password `op://` 引用并通过 `op run -- <命令>` 启动 MCP 服务，或引用运行时注入的环境变量 `${ENV_VAR}`。",
				"Replace plaintext secret in MCP config with a 1Password `op://` reference and start the MCP server via `op run -- <command>`, or reference `${ENV_VAR}` injected at runtime.",
			)
			detail := i18n.Pick(lang,
				fmt.Sprintf("%s.%s=%s（%s）", loc, h.key, masked, h.reason),
				fmt.Sprintf("%s.%s=%s (%s)", loc, h.key, masked, h.reason),
			)

			frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
				ID:       stableID("mcp_secret", rel, loc, h.key),
				Category: "mcp_secret",
				Title: i18n.Pick(lang,
					fmt.Sprintf("MCP 配置中存在明文密钥（%s：%s）", rel, h.key),
					fmt.Sprintf("Plaintext secret in MCP config (%s: %s)", rel, h.key),
				),
				Status:      "fail",
				RiskLevel:   h.risk,
				Path:        fullPath,
				Detail:      detail,
				Remediation: rem,
			})
			frag.Findings = append(frag.Findings, model.Finding{
				ID:        stableID("finding", "mcp_secret", rel, loc, h.key),
				Scanner:   scannerName,
				Category:  "mcp_secret",
				RiskLevel: h.risk,
				Title: i18n.Pick(lang,
					fmt.Sprintf("AI MCP 配置中存在明文凭据（%s）", h.key),
					fmt.Sprintf("Plaintext credential in AI MCP config (%s)", h.key),
				),
				Description: i18n.Pick(lang,
					fmt.Sprintf("MCP 配置文件 %s 在 %s.%s 下存储了硬编码凭据，而未使用 op:// 或运行时环境变量引用。", rel, loc, h.key),
					fmt.Sprintf("MCP configuration file %s stores a hardcoded credential under %s.%s instead of an op:// or runtime variable reference.", rel, loc, h.key),
				),
				Path:        fullPath,
				Evidence:    fmt.Sprintf("%s.%s=%s", loc, h.key, masked),
				Remediation: rem,
			})
		}
	}
	return nil
}

type mcpSecretHit struct {
	scope  string
	key    string
	val    string
	risk   model.RiskLevel
	reason string
}

func collectMCPSecrets(node any, scope, lang string, hits *[]mcpSecretHit) {
	switch v := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := v[k]
			nextScope := k
			if scope != "" {
				nextScope = scope + "." + k
			}
			if strings.EqualFold(k, "env") || strings.EqualFold(k, "headers") {
				if envMap, ok := child.(map[string]any); ok {
					inspectMCPEnvMap(nextScope, lang, envMap, hits)
					continue
				}
			}
			collectMCPSecrets(child, nextScope, lang, hits)
		}
	case []any:
		for i, item := range v {
			collectMCPSecrets(item, fmt.Sprintf("%s[%d]", scope, i), lang, hits)
		}
	}
}

func inspectMCPEnvMap(scope, lang string, envMap map[string]any, hits *[]mcpSecretHit) {
	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		valStr, ok := envMap[k].(string)
		if !ok {
			continue
		}
		if isSec, risk, reason := looksLikeSecretWithLang(k, valStr, lang); isSec {
			*hits = append(*hits, mcpSecretHit{
				scope:  scope,
				key:    k,
				val:    valStr,
				risk:   risk,
				reason: reason,
			})
		}
	}
}

func (s *scanner) scanShellRCFiles(ctx context.Context, homeDir, lang string, frag *model.ScanFragment) error {
	var rcFiles []string
	for _, rel := range []string{".zshrc", ".zshenv", ".bashrc", ".bash_profile"} {
		rcFiles = append(rcFiles, filepath.Join(homeDir, rel))
	}
	for _, p := range shellrc.ZshFiles(homeDir) {
		if !slices.Contains(rcFiles, p) {
			rcFiles = append(rcFiles, p)
		}
	}

	for _, fullPath := range rcFiles {
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(homeDir, fullPath)
		if err != nil {
			rel = fullPath
		}
		f, err := os.Open(fullPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				appendPathWarning(frag, lang, fullPath, err)
			}
			continue
		}

		foundSecret := false
		sc := bufio.NewScanner(f)
		// Increase line buffer for long shell lines while keeping bounded memory.
		sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
		lineNum := 0
		for sc.Scan() {
			lineNum++
			line := sc.Text()
			key, val, ok := parseEnvAssignment(line)
			if !ok {
				continue
			}
			isSec, risk, reason := looksLikeSecretWithLang(key, val, lang)
			if !isSec {
				continue
			}
			foundSecret = true
			masked := MaskSecret(val)
			rem := i18n.Pick(lang,
				fmt.Sprintf("请从 %s 中移除明文 %s；将其存入 1Password 并通过 `op run --env-file=...` 或 `$(op read \"op://Vault/Item/field\")` 注入。", rel, key),
				fmt.Sprintf("Remove plaintext %s from %s; store it in 1Password and inject via `op run --env-file=...` or `$(op read \"op://Vault/Item/field\")`.", key, rel),
			)
			detail := i18n.Pick(lang,
				fmt.Sprintf("第 %d 行：%s=%s（%s）", lineNum, key, masked, reason),
				fmt.Sprintf("Line %d: %s=%s (%s)", lineNum, key, masked, reason),
			)

			frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
				ID:       stableID("shell_secret", rel, fmt.Sprintf("L%d", lineNum), key),
				Category: "shell_secret",
				Title: i18n.Pick(lang,
					fmt.Sprintf("%s 中存在明文密钥（%s）", rel, key),
					fmt.Sprintf("Plaintext secret in %s (%s)", rel, key),
				),
				Status:      "fail",
				RiskLevel:   risk,
				Path:        fullPath,
				Detail:      detail,
				Remediation: rem,
			})
			frag.Findings = append(frag.Findings, model.Finding{
				ID:        stableID("finding", "shell_secret", rel, fmt.Sprintf("L%d", lineNum), key),
				Scanner:   scannerName,
				Category:  "shell_secret",
				RiskLevel: risk,
				Title: i18n.Pick(lang,
					fmt.Sprintf("%s 中导出了明文密钥（%s）", rel, key),
					fmt.Sprintf("Plaintext secret exported in %s (%s)", rel, key),
				),
				Description: i18n.Pick(lang,
					fmt.Sprintf("Shell 启动文件 %s 为 %s 赋予了硬编码凭据，会将其暴露给所有 Shell 会话和子进程。", rel, key),
					fmt.Sprintf("Shell startup file %s assigns a hardcoded credential to %s, exposing it to every shell session and child process.", rel, key),
				),
				Path: fullPath,
				Evidence: i18n.Pick(lang,
					fmt.Sprintf("第 %d 行：%s=%s", lineNum, key, masked),
					fmt.Sprintf("line %d: %s=%s", lineNum, key, masked),
				),
				Remediation: rem,
			})
		}
		scanErr := sc.Err()
		_ = f.Close()
		if scanErr != nil {
			appendPathWarning(frag, lang, fullPath, scanErr)
			continue
		}

		if !foundSecret {
			frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
				ID:       stableID("shell_secret", "clean", rel),
				Category: "shell_secret",
				Title: i18n.Pick(lang,
					fmt.Sprintf("Shell 配置文件安全：%s", rel),
					fmt.Sprintf("Shell file clean: %s", rel),
				),
				Status:    "pass",
				RiskLevel: model.RiskInfo,
				Path:      fullPath,
				Detail: i18n.Pick(lang,
					"在 Shell 变量赋值中未检测到硬编码密钥。",
					"No hardcoded secrets detected in shell assignments.",
				),
			})
		}
	}
	return nil
}

func (s *scanner) scanDotfiles(ctx context.Context, homeDir, lang string, frag *model.ScanFragment) error {
	targets := []struct {
		rel  string
		kind string
	}{
		{rel: ".env", kind: "env"},
		{rel: ".npmrc", kind: "npmrc"},
		{rel: ".pypirc", kind: "pypirc"},
		{rel: filepath.Join(".aws", "credentials"), kind: "aws"},
	}

	for _, t := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		fullPath := filepath.Join(homeDir, t.rel)
		f, err := os.Open(fullPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				appendPathWarning(frag, lang, fullPath, err)
			}
			continue
		}

		foundSecret := false
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
		lineNum := 0
		for sc.Scan() {
			lineNum++
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "[") {
				continue
			}

			var key, val string
			var ok bool
			var isSec bool
			var risk model.RiskLevel
			var reason string

			switch t.kind {
			case "env":
				key, val, ok = parseEnvAssignment(line)
				if ok {
					isSec, risk, reason = looksLikeSecretWithLang(key, val, lang)
				}
			case "npmrc":
				key, val, ok = parseKeyValueSep(line, "=")
				if ok {
					lowerK := strings.ToLower(key)
					if strings.Contains(lowerK, "_authtoken") || strings.Contains(lowerK, "_auth") || strings.Contains(lowerK, "_password") {
						isSec, risk, reason = looksLikeSecretWithLang("NPM_AUTH_TOKEN", val, lang)
					} else {
						isSec, risk, reason = looksLikeSecretWithLang(key, val, lang)
					}
				}
			case "pypirc":
				if strings.Contains(line, "=") {
					key, val, ok = parseKeyValueSep(line, "=")
				} else if strings.Contains(line, ":") {
					key, val, ok = parseKeyValueSep(line, ":")
				}
				if ok && strings.EqualFold(key, "password") {
					isSec, risk, reason = looksLikeSecretWithLang("PYPI_PASSWORD", val, lang)
				} else if ok {
					isSec, risk, reason = looksLikeSecretWithLang(key, val, lang)
				}
			case "aws":
				key, val, ok = parseKeyValueSep(line, "=")
				if ok {
					lowerK := strings.ToLower(key)
					switch lowerK {
					case "aws_access_key_id", "aws_secret_access_key", "aws_session_token":
						isSec, risk, reason = looksLikeSecretWithLang(strings.ToUpper(lowerK), val, lang)
						if isSec && lowerK == "aws_secret_access_key" {
							risk = model.RiskCritical
						}
					default:
						isSec, risk, reason = looksLikeSecretWithLang(key, val, lang)
					}
				}
			}

			if !ok || !isSec {
				continue
			}

			foundSecret = true
			masked := MaskSecret(val)
			rem := i18n.Pick(lang,
				"请将明文凭据替换为 1Password `op://` 密钥引用和 `op run`，或改用短期有效的 SSO/OIDC 认证（如 `aws sso login`、`npm login --auth-type=web`）。",
				"Replace plaintext credentials with 1Password `op://` secret references and `op run`, or use short-lived SSO/OIDC authentication (e.g. `aws sso login`, `npm login --auth-type=web`).",
			)
			detail := i18n.Pick(lang,
				fmt.Sprintf("第 %d 行：%s=%s（%s）", lineNum, key, masked, reason),
				fmt.Sprintf("Line %d: %s=%s (%s)", lineNum, key, masked, reason),
			)

			frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
				ID:       stableID("env_file", t.rel, fmt.Sprintf("L%d", lineNum), key),
				Category: "env_file",
				Title: i18n.Pick(lang,
					fmt.Sprintf("%s 中存在明文凭据（%s）", t.rel, key),
					fmt.Sprintf("Plaintext credential in %s (%s)", t.rel, key),
				),
				Status:      "fail",
				RiskLevel:   risk,
				Path:        fullPath,
				Detail:      detail,
				Remediation: rem,
			})
			frag.Findings = append(frag.Findings, model.Finding{
				ID:        stableID("finding", "env_file", t.rel, fmt.Sprintf("L%d", lineNum), key),
				Scanner:   scannerName,
				Category:  "env_file",
				RiskLevel: risk,
				Title: i18n.Pick(lang,
					fmt.Sprintf("~/%s 中存储了明文凭据（%s）", t.rel, key),
					fmt.Sprintf("Plaintext credential stored in ~/%s (%s)", t.rel, key),
				),
				Description: i18n.Pick(lang,
					fmt.Sprintf("凭据文件 ~/%s 包含 %s 的未加密明文密钥。", t.rel, key),
					fmt.Sprintf("Credential file ~/%s contains an unencrypted plaintext secret for %s.", t.rel, key),
				),
				Path: fullPath,
				Evidence: i18n.Pick(lang,
					fmt.Sprintf("第 %d 行：%s=%s", lineNum, key, masked),
					fmt.Sprintf("line %d: %s=%s", lineNum, key, masked),
				),
				Remediation: rem,
			})
		}
		scanErr := sc.Err()
		_ = f.Close()
		if scanErr != nil {
			appendPathWarning(frag, lang, fullPath, scanErr)
			continue
		}

		if !foundSecret {
			frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
				ID:       stableID("env_file", "clean", t.rel),
				Category: "env_file",
				Title: i18n.Pick(lang,
					fmt.Sprintf("配置文件安全：%s", t.rel),
					fmt.Sprintf("Dotfile clean: %s", t.rel),
				),
				Status:    "pass",
				RiskLevel: model.RiskInfo,
				Path:      fullPath,
				Detail: i18n.Pick(lang,
					"未检测到硬编码明文密钥。",
					"No plaintext hardcoded secrets detected.",
				),
			})
		}
	}
	return nil
}

func parseKeyValueSep(line, sep string) (string, string, bool) {
	k, v, ok := strings.Cut(line, sep)
	if !ok {
		return "", "", false
	}
	k = strings.TrimSpace(k)
	v = stripQuotes(strings.TrimSpace(v))
	if k == "" {
		return "", "", false
	}
	return k, v, true
}

func parseEnvAssignment(line string) (string, string, bool) {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") {
		return "", "", false
	}
	for _, prefix := range []string{"export ", "typeset -x ", "declare -x "} {
		if strings.HasPrefix(s, prefix) {
			s = strings.TrimSpace(s[len(prefix):])
			break
		}
	}
	eq := strings.IndexByte(s, '=')
	if eq <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(s[:eq])
	if !isValidShellIdent(key) {
		return "", "", false
	}
	rawVal := strings.TrimSpace(s[eq+1:])
	val := extractQuotedOrUnquotedValue(rawVal)
	return key, val, true
}

func isValidShellIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if i == 0 && !unicode.IsLetter(r) && r != '_' {
			return false
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' {
			return false
		}
	}
	return true
}

func extractQuotedOrUnquotedValue(raw string) string {
	if raw == "" {
		return ""
	}
	if raw[0] == '"' || raw[0] == '\'' {
		quote := raw[0]
		escaped := false
		for i := 1; i < len(raw); i++ {
			if quote == '"' && raw[i] == '\\' && !escaped {
				escaped = true
				continue
			}
			if raw[i] == quote && !escaped {
				return raw[1:i]
			}
			escaped = false
		}
		return raw[1:]
	}
	// Unquoted value: stop at inline comment preceded by whitespace.
	for i := 0; i < len(raw); i++ {
		if raw[i] == '#' && (i == 0 || unicode.IsSpace(rune(raw[i-1]))) {
			return strings.TrimSpace(raw[:i])
		}
	}
	return strings.TrimSpace(raw)
}

func stripQuotes(s string) string {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}
