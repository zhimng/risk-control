package credentials

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

func (s *scanner) scanOnePassword(ctx context.Context, homeDir, rootDir, lang string, frag *model.ScanFragment) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	// 1. Check ambient 1Password environment tokens.
	s.checkOnePasswordEnv(lang, frag)

	if err := ctx.Err(); err != nil {
		return err
	}

	// 2. Check op CLI presence under RootDir.
	s.checkOnePasswordCLI(rootDir, lang, frag)

	// 3. Check <HomeDir>/.config/op permissions (must be 0700 if present).
	s.checkOnePasswordConfigDir(homeDir, lang, frag)

	// 4. Check 1Password SSH Agent socket and SSH_AUTH_SOCK / ~/.ssh/config usage.
	s.checkOnePasswordSSHAgent(homeDir, lang, frag)

	// 5. Presence check of browser password stores (metadata stat only, never reading DB contents).
	s.checkBrowserPasswordStores(homeDir, lang, frag)

	// 6. Manual security posture checklist items for 1Password app & CLI settings.
	s.appendOnePasswordManualChecklist(lang, frag)

	return nil
}

func (s *scanner) checkOnePasswordEnv(lang string, frag *model.ScanFragment) {
	envEntries := s.environ()
	sort.Strings(envEntries)

	found := false
	for _, entry := range envEntries {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if k == "OP_SERVICE_ACCOUNT_TOKEN" || k == "OP_CONNECT_TOKEN" || strings.HasPrefix(k, "OP_SESSION_") {
			if strings.TrimSpace(v) == "" {
				continue
			}
			found = true
			masked := MaskSecret(v)
			detail := i18n.Pick(lang,
				fmt.Sprintf("当前进程环境变量中设置了 %s（%s）", k, masked),
				fmt.Sprintf("Environment variable %s is set in ambient process environment (%s)", k, masked),
			)
			rem := i18n.Pick(lang,
				"请从 Shell 配置文件和进程环境中取消设置 1Password 环境变量令牌；改用 1Password 桌面端在每次 CLI 调用时进行生物识别解锁。",
				"Unset ambient 1Password tokens from shell profiles and process environment; rely on 1Password desktop app biometric unlock per CLI invocation.",
			)
			frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
				ID:       stableID("1password", "env", k),
				Category: "1password",
				Title: i18n.Pick(lang,
					fmt.Sprintf("环境中暴露了 1Password 令牌：%s", k),
					fmt.Sprintf("Ambient 1Password token exposed: %s", k),
				),
				Status:      "fail",
				RiskLevel:   model.RiskCritical,
				Detail:      detail,
				Remediation: rem,
			})
			frag.Findings = append(frag.Findings, model.Finding{
				ID:        stableID("finding", "1password", "env", k),
				Scanner:   scannerName,
				Category:  "1password",
				RiskLevel: model.RiskCritical,
				Title: i18n.Pick(lang,
					fmt.Sprintf("环境变量中暴露了 1Password 令牌（%s）", k),
					fmt.Sprintf("Ambient 1Password token exposed in environment (%s)", k),
				),
				Description: i18n.Pick(lang,
					"当前环境导出了长期有效的 1Password 服务令牌、Connect 令牌或会话令牌，任何子进程或 AI 智能体工具无需交互式生物识别审批即可访问保险库密钥。",
					"A long-lived 1Password service, Connect, or session token is exported in the ambient environment, allowing any child process or AI agent tool to access vault secrets without interactive biometric approval.",
				),
				Evidence:    fmt.Sprintf("%s=%s", k, masked),
				Remediation: rem,
			})
		}
	}

	if !found {
		frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
			ID:       stableID("1password", "env", "clean"),
			Category: "1password",
			Title: i18n.Pick(lang,
				"环境中未发现残留的 1Password 令牌",
				"No ambient 1Password tokens in environment",
			),
			Status:    "pass",
			RiskLevel: model.RiskInfo,
			Detail: i18n.Pick(lang,
				"当前环境中未设置 OP_SERVICE_ACCOUNT_TOKEN、OP_CONNECT_TOKEN 和 OP_SESSION_*。",
				"OP_SERVICE_ACCOUNT_TOKEN, OP_CONNECT_TOKEN, and OP_SESSION_* are not set in the ambient environment.",
			),
		})
	}
}

func (s *scanner) checkOnePasswordCLI(rootDir, lang string, frag *model.ScanFragment) {
	candidates := []string{
		filepath.Join(rootDir, "opt", "homebrew", "bin", "op"),
		filepath.Join(rootDir, "usr", "local", "bin", "op"),
	}
	for _, p := range candidates {
		info, err := os.Stat(p)
		if err == nil && !info.IsDir() {
			frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
				ID:       stableID("1password", "cli", "present"),
				Category: "1password",
				Title: i18n.Pick(lang,
					"已安装 1Password CLI 工具 op",
					"1Password CLI (op) installed",
				),
				Status:    "pass",
				RiskLevel: model.RiskInfo,
				Path:      p,
				Detail: i18n.Pick(lang,
					fmt.Sprintf("在 %s 检测到 1Password CLI 可执行文件。", p),
					fmt.Sprintf("1Password CLI binary detected at %s", p),
				),
			})
			return
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			appendPathWarning(frag, lang, p, err)
		}
	}

	frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
		ID:       stableID("1password", "cli", "missing"),
		Category: "1password",
		Title: i18n.Pick(lang,
			"未检测到 1Password CLI 工具 op",
			"1Password CLI (op) not detected",
		),
		Status:    "info",
		RiskLevel: model.RiskInfo,
		Detail: i18n.Pick(lang,
			"在 /opt/homebrew/bin/op 或 /usr/local/bin/op 未找到 1Password CLI 可执行文件。",
			"1Password CLI binary not found at /opt/homebrew/bin/op or /usr/local/bin/op.",
		),
		Remediation: i18n.Pick(lang,
			"安装 1Password CLI（`brew install --cask 1password-cli`），以便工具和 MCP 服务通过 `op run` 和 `op://` 引用密钥，避免明文配置文件。",
			"Install 1Password CLI (`brew install --cask 1password-cli`) so tools and MCP servers can use `op run` and `op://` secret references instead of plaintext dotfiles.",
		),
	})
}

func (s *scanner) checkOnePasswordConfigDir(homeDir, lang string, frag *model.ScanFragment) {
	opDir := filepath.Join(homeDir, ".config", "op")
	info, err := os.Stat(opDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		appendPathWarning(frag, lang, opDir, err)
		return
	}
	if !info.IsDir() {
		return
	}

	perm := info.Mode().Perm()
	if perm != 0o700 {
		detail := i18n.Pick(lang,
			fmt.Sprintf("目录权限为 %04o（必须为 0700）", perm),
			fmt.Sprintf("Directory permissions are %04o (must be 0700)", perm),
		)
		rem := i18n.Pick(lang,
			fmt.Sprintf("请运行 `chmod 700 %s` 以限制 1Password CLI 配置目录的访问权限。", opDir),
			fmt.Sprintf("Run `chmod 700 %s` to restrict 1Password CLI config directory access.", opDir),
		)
		frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
			ID:       stableID("1password", "config_op_perm"),
			Category: "1password",
			Title: i18n.Pick(lang,
				"1Password CLI 配置目录权限过于宽松",
				"1Password CLI config directory permissions too permissive",
			),
			Status:      "fail",
			RiskLevel:   model.RiskHigh,
			Path:        opDir,
			Detail:      detail,
			Remediation: rem,
		})
		frag.Findings = append(frag.Findings, model.Finding{
			ID:        stableID("finding", "1password", "config_op_perm"),
			Scanner:   scannerName,
			Category:  "1password",
			RiskLevel: model.RiskHigh,
			Title: i18n.Pick(lang,
				"~/.config/op 目录权限不是 0700",
				"~/.config/op permissions are not 0700",
			),
			Description: i18n.Pick(lang,
				"1Password CLI 配置目录的文件系统权限过于宽松。",
				"The 1Password CLI configuration directory has overly permissive filesystem permissions.",
			),
			Path:        opDir,
			Evidence:    detail,
			Remediation: rem,
		})
		return
	}

	frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
		ID:       stableID("1password", "config_op_perm"),
		Category: "1password",
		Title: i18n.Pick(lang,
			"1Password CLI 配置目录权限正常",
			"1Password CLI config directory permissions",
		),
		Status:    "pass",
		RiskLevel: model.RiskInfo,
		Path:      opDir,
		Detail: i18n.Pick(lang,
			"目录权限为 0700。",
			"Directory permissions are 0700.",
		),
	})
}

func (s *scanner) checkOnePasswordSSHAgent(homeDir, lang string, frag *model.ScanFragment) {
	socketCandidates := []string{
		filepath.Join(homeDir, "Library", "Group Containers", "2BUA8C4S2C.com.1password", "t", "agent.sock"),
		filepath.Join(homeDir, ".1password", "agent.sock"),
	}

	var foundSocket string
	for _, sock := range socketCandidates {
		_, err := os.Stat(sock)
		if err == nil {
			foundSocket = sock
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			appendPathWarning(frag, lang, sock, err)
		}
	}

	sshAuthSock := strings.TrimSpace(s.getenv("SSH_AUTH_SOCK"))
	envUses1P := isOnePasswordAgentRef(sshAuthSock)

	sshConfigPath := filepath.Join(homeDir, ".ssh", "config")
	configUses1P := false
	if data, err := os.ReadFile(sshConfigPath); err == nil {
		configUses1P = sshConfigUsesOnePasswordAgent(string(data))
	} else if !errors.Is(err, os.ErrNotExist) {
		appendPathWarning(frag, lang, sshConfigPath, err)
	}

	if foundSocket != "" && (envUses1P || configUses1P) {
		var sources []string
		if envUses1P {
			sources = append(sources, "SSH_AUTH_SOCK")
		}
		if configUses1P {
			sources = append(sources, "~/.ssh/config IdentityAgent")
		}
		frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
			ID:       stableID("1password", "ssh_agent"),
			Category: "1password",
			Title: i18n.Pick(lang,
				"1Password SSH Agent 已启用",
				"1Password SSH Agent active",
			),
			Status:    "pass",
			RiskLevel: model.RiskInfo,
			Path:      foundSocket,
			Detail: i18n.Pick(lang,
				fmt.Sprintf("检测到 1Password SSH Agent 套接字，并已通过 %s 配置。", strings.Join(sources, " 和 ")),
				fmt.Sprintf("1Password SSH Agent socket present and configured via %s.", strings.Join(sources, " and ")),
			),
		})
		return
	}

	if foundSocket != "" {
		frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
			ID:       stableID("1password", "ssh_agent"),
			Category: "1password",
			Title: i18n.Pick(lang,
				"检测到 1Password SSH Agent 套接字但未启用",
				"1Password SSH Agent socket present but unused",
			),
			Status:    "warn",
			RiskLevel: model.RiskLow,
			Path:      foundSocket,
			Detail: i18n.Pick(lang,
				"存在 1Password SSH Agent 套接字，但 SSH_AUTH_SOCK 和 ~/.ssh/config 中的 IdentityAgent 均未指向它。",
				"1Password SSH Agent socket exists, but neither SSH_AUTH_SOCK nor ~/.ssh/config IdentityAgent points to it.",
			),
			Remediation: i18n.Pick(lang,
				"请在 ~/.ssh/config 中配置 `IdentityAgent \"~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock\"` 或导出 SSH_AUTH_SOCK 环境变量。",
				"Configure `IdentityAgent \"~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock\"` in ~/.ssh/config or export SSH_AUTH_SOCK.",
			),
		})
		return
	}

	frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
		ID:       stableID("1password", "ssh_agent"),
		Category: "1password",
		Title: i18n.Pick(lang,
			"未检测到 1Password SSH Agent",
			"1Password SSH Agent not detected",
		),
		Status:    "info",
		RiskLevel: model.RiskInfo,
		Detail: i18n.Pick(lang,
			"在标准 macOS 路径下未找到 1Password SSH Agent 套接字。",
			"1Password SSH Agent socket was not found at standard macOS locations.",
		),
		Remediation: i18n.Pick(lang,
			"建议启用 1Password SSH Agent（1Password -> 设置 -> 开发者）或使用 Secretive，使 SSH 私钥受生物识别或安全隔区保护，而非明文存储在磁盘上。",
			"Enable the 1Password SSH Agent (1Password -> Settings -> Developer) or Secretive so SSH private keys are protected by biometrics/Secure Enclave rather than stored on disk.",
		),
	})
}

func isOnePasswordAgentRef(val string) bool {
	if val == "" {
		return false
	}
	norm := filepath.ToSlash(val)
	return strings.Contains(norm, "2BUA8C4S2C.com.1password/t/agent.sock") ||
		strings.Contains(norm, ".1password/agent.sock")
}

func sshConfigUsesOnePasswordAgent(content string) bool {
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if strings.EqualFold(fields[0], "IdentityAgent") {
			rest := strings.TrimSpace(line[len(fields[0]):])
			rest = strings.Trim(rest, `"'`)
			if isOnePasswordAgentRef(rest) {
				return true
			}
		}
	}
	return false
}

func (s *scanner) checkBrowserPasswordStores(homeDir, lang string, frag *model.ScanFragment) {
	type browserPattern struct {
		name    string
		pattern string
	}
	patterns := []browserPattern{
		{name: "Chrome", pattern: filepath.Join(homeDir, "Library", "Application Support", "Google", "Chrome", "Default", "Login Data")},
		{name: "Chrome Profile", pattern: filepath.Join(homeDir, "Library", "Application Support", "Google", "Chrome", "Profile *", "Login Data")},
		{name: "Arc", pattern: filepath.Join(homeDir, "Library", "Application Support", "Arc", "User Data", "Default", "Login Data")},
		{name: "Arc Profile", pattern: filepath.Join(homeDir, "Library", "Application Support", "Arc", "User Data", "Profile *", "Login Data")},
		{name: "Safari", pattern: filepath.Join(homeDir, "Library", "Safari", "Passwords.plist")},
		{name: "Safari Container", pattern: filepath.Join(homeDir, "Library", "Containers", "com.apple.Safari", "Data", "Library", "Safari", "Passwords.plist")},
	}

	var detectedPaths []string
	var detectedBrowsers []string
	seenBrowsers := make(map[string]struct{})

	for _, bp := range patterns {
		matches, err := filepath.Glob(bp.pattern)
		if err != nil {
			continue
		}
		for _, m := range matches {
			info, statErr := os.Stat(m)
			if statErr != nil {
				if !errors.Is(statErr, os.ErrNotExist) {
					appendPathWarning(frag, lang, m, statErr)
				}
				continue
			}
			if info.IsDir() {
				continue
			}
			detectedPaths = append(detectedPaths, m)
			baseName := strings.Split(bp.name, " ")[0]
			if _, seen := seenBrowsers[baseName]; !seen {
				seenBrowsers[baseName] = struct{}{}
				detectedBrowsers = append(detectedBrowsers, baseName)
			}
		}
	}

	if len(detectedPaths) > 0 {
		sort.Strings(detectedPaths)
		sort.Strings(detectedBrowsers)
		frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
			ID:       stableID("1password", "browser_pw_store"),
			Category: "1password",
			Title: i18n.Pick(lang,
				"检测到浏览器内置密码库",
				"Browser built-in password store detected",
			),
			Status:    "warn",
			RiskLevel: model.RiskMedium,
			Path:      detectedPaths[0],
			Detail: i18n.Pick(lang,
				fmt.Sprintf("检测到 %s 的 %d 个浏览器密码库文件（仅检查文件是否存在，未读取加密数据库内容）。", strings.Join(detectedBrowsers, "、"), len(detectedPaths)),
				fmt.Sprintf("Detected %d browser password store file(s) for %s (presence check only; encrypted DB contents not read).", len(detectedPaths), strings.Join(detectedBrowsers, ", ")),
			),
			Remediation: i18n.Pick(lang,
				"请在 Chrome、Safari 和 Arc 中关闭内置密码保存与自动填充，将剩余凭据迁移至 1Password 并清空浏览器密码库，仅使用 1Password 扩展。",
				"Disable built-in password saving and autofill in Chrome/Safari/Arc, migrate any remaining credentials into 1Password, clear browser password stores, and use the 1Password extension exclusively.",
			),
		})
		return
	}

	frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
		ID:       stableID("1password", "browser_pw_store"),
		Category: "1password",
		Title: i18n.Pick(lang,
			"未检测到浏览器内置密码库文件",
			"Browser built-in password saving disabled",
		),
		Status:    "manual_verify",
		RiskLevel: model.RiskInfo,
		Detail: i18n.Pick(lang,
			"在标准路径下未检测到 Chrome、Arc 或 Safari 密码库文件；请确认浏览器内置密码管理器保持关闭状态。",
			"No Chrome/Arc/Safari password store files detected at standard locations; confirm built-in browser password managers remain disabled.",
		),
		Remediation: i18n.Pick(lang,
			"请确认在 Chrome、Safari 和 Arc 设置中关闭“提示保存密码”和“自动登录”，统一使用 1Password 管理凭据。",
			"Ensure 'Offer to save passwords' and 'Auto Sign-in' are turned off in Chrome, Safari, and Arc settings in favor of 1Password.",
		),
	})
}

func (s *scanner) appendOnePasswordManualChecklist(lang string, frag *model.ScanFragment) {
	items := []model.CredentialCheck{
		{
			ID:       stableID("1password", "manual", "touchid_autolock"),
			Category: "1password",
			Title: i18n.Pick(lang,
				"1Password Touch ID 与 2-5 分钟闲置自动锁定",
				"1Password Touch ID & 2-5 min idle auto-lock",
			),
			Status:    "manual_verify",
			RiskLevel: model.RiskInfo,
			Detail: i18n.Pick(lang,
				"仅凭文件系统元数据无法验证桌面应用内部的安全设置。",
				"Desktop app security settings cannot be verified from filesystem metadata alone.",
			),
			Remediation: i18n.Pick(lang,
				"在 1Password -> 设置 -> 安全性中：启用 Touch ID 解锁，并将无操作自动锁定设为 2-5 分钟（同时开启睡眠与锁屏时锁定）。",
				"In 1Password -> Settings -> Security: enable Touch ID unlock and set auto-lock after 2-5 minutes of inactivity (plus lock on sleep and screen lock).",
			),
		},
		{
			ID:       stableID("1password", "manual", "clipboard_clear"),
			Category: "1password",
			Title: i18n.Pick(lang,
				"1Password 剪贴板 30 秒自动清空",
				"1Password 30-second clipboard auto-clear",
			),
			Status:    "manual_verify",
			RiskLevel: model.RiskInfo,
			Detail: i18n.Pick(lang,
				"需要在 1Password 桌面端安全设置中核验剪贴板超时时间。",
				"Clipboard timeout must be verified in 1Password desktop security settings.",
			),
			Remediation: i18n.Pick(lang,
				"在 1Password -> 设置 -> 安全性中：开启“在以下时间后清除剪贴板”并设为 30 秒。",
				"In 1Password -> Settings -> Security: enable 'Clear clipboard after' and set it to 30 seconds.",
			),
		},
		{
			ID:       stableID("1password", "manual", "cli_biometric_prompt"),
			Category: "1password",
			Title: i18n.Pick(lang,
				"op CLI 每次调用生物识别确认",
				"Per-command biometric prompt for op CLI",
			),
			Status:    "manual_verify",
			RiskLevel: model.RiskInfo,
			Detail: i18n.Pick(lang,
				"请核验 1Password CLI 集成会每次提示 Touch ID 或系统认证，而非无限期缓存解锁会话。",
				"Verify 1Password CLI integration prompts for Touch ID/system authentication rather than caching unlocked sessions indefinitely.",
			),
			Remediation: i18n.Pick(lang,
				"在 1Password -> 设置 -> 开发者中：启用“与 1Password CLI 集成”，并要求每次 CLI 请求都进行生物识别或系统认证授权。",
				"In 1Password -> Settings -> Developer: enable 'Integrate with 1Password CLI' and require biometric/authentication approval for CLI requests.",
			),
		},
	}
	frag.CredentialChecks = append(frag.CredentialChecks, items...)
}
