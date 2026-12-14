package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

func (s *Scanner) scanAIAssets(ctx context.Context, lang, homeDir string, frag *model.ScanFragment) {
	if homeDir == "" {
		return
	}

	// 3a) Antigravity / Gemini & shared .agents
	s.scanMCPConfigFile(ctx, lang, "antigravity", filepath.Join(homeDir, ".gemini", "antigravity", "mcp_config.json"), frag)
	s.scanMCPConfigFile(ctx, lang, "antigravity", filepath.Join(homeDir, ".gemini", "config", "mcp.json"), frag)
	s.scanDirAssets(ctx, lang, "antigravity", "plugin", filepath.Join(homeDir, ".gemini", "config", "plugins"), frag)
	s.scanDirAssets(ctx, lang, "antigravity", "skill", filepath.Join(homeDir, ".gemini", "config", "skills"), frag)
	s.scanSidecars(ctx, lang, filepath.Join(homeDir, ".gemini", "config", "sidecars"), frag)
	s.scanDirAssets(ctx, lang, "agents_shared", "skill", filepath.Join(homeDir, ".agents", "skills"), frag)

	// 3b) Claude
	s.scanClaudeDotJSON(ctx, lang, filepath.Join(homeDir, ".claude.json"), frag)
	s.scanClaudeSettings(ctx, lang, filepath.Join(homeDir, ".claude", "settings.json"), frag)
	s.scanDirAssets(ctx, lang, "claude", "skill", filepath.Join(homeDir, ".claude", "skills"), frag)
	s.scanMCPConfigFile(ctx, lang, "claude", filepath.Join(homeDir, "Library", "Application Support", "Claude", "claude_desktop_config.json"), frag)

	// 3c) Cursor / Codex / Windsurf
	s.scanMCPConfigFile(ctx, lang, "cursor", filepath.Join(homeDir, ".cursor", "mcp.json"), frag)
	s.scanCodexConfig(ctx, lang, homeDir, frag)
	s.scanMCPConfigFile(ctx, lang, "windsurf", filepath.Join(homeDir, ".codeium", "windsurf", "mcp_config.json"), frag)
}

func (s *Scanner) scanMCPConfigFile(ctx context.Context, lang, client, path string, frag *model.ScanFragment) {
	if ctx.Err() != nil {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		s.addWarningIfError(frag, lang, path, err)
		return
	}
	var root struct {
		MCPServers map[string]json.RawMessage `json:"mcpServers"`
	}
	if err := json.Unmarshal(data, &root); err != nil {
		frag.Warnings = append(frag.Warnings, model.ScanWarning{
			Scanner: scannerName,
			Path:    path,
			Message: i18n.Pick(lang, "MCP 配置文件 JSON 格式无效", fmt.Sprintf("invalid JSON in MCP config: %v", err)),
		})
		return
	}
	s.processRawMCPMap(lang, client, path, "", "", root.MCPServers, frag)
}

func (s *Scanner) scanClaudeDotJSON(ctx context.Context, lang, path string, frag *model.ScanFragment) {
	if ctx.Err() != nil {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		s.addWarningIfError(frag, lang, path, err)
		return
	}
	var root struct {
		MCPServers map[string]json.RawMessage `json:"mcpServers"`
		Projects   map[string]struct {
			MCPServers map[string]json.RawMessage `json:"mcpServers"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(data, &root); err != nil {
		frag.Warnings = append(frag.Warnings, model.ScanWarning{
			Scanner: scannerName,
			Path:    path,
			Message: i18n.Pick(lang, ".claude.json 配置文件 JSON 格式无效", fmt.Sprintf("invalid JSON in .claude.json: %v", err)),
		})
		return
	}

	s.processRawMCPMap(lang, "claude", path, "", "", root.MCPServers, frag)

	projKeys := make([]string, 0, len(root.Projects))
	for k := range root.Projects {
		projKeys = append(projKeys, k)
	}
	sort.Strings(projKeys)
	for _, projPath := range projKeys {
		proj := root.Projects[projPath]
		if len(proj.MCPServers) > 0 {
			scopeDisplay := i18n.Pick(lang, fmt.Sprintf("项目级配置：%s", projPath), "project:"+projPath)
			s.processRawMCPMap(lang, "claude", path, "project:"+projPath, scopeDisplay, proj.MCPServers, frag)
		}
	}
}

func (s *Scanner) scanClaudeSettings(ctx context.Context, lang, path string, frag *model.ScanFragment) {
	if ctx.Err() != nil {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		s.addWarningIfError(frag, lang, path, err)
		return
	}

	var root struct {
		MCPServers     map[string]json.RawMessage `json:"mcpServers"`
		EnabledPlugins map[string]any             `json:"enabledPlugins"`
		Hooks          map[string]json.RawMessage `json:"hooks"`
	}
	if err := json.Unmarshal(data, &root); err != nil {
		frag.Warnings = append(frag.Warnings, model.ScanWarning{
			Scanner: scannerName,
			Path:    path,
			Message: i18n.Pick(lang, "Claude 配置文件 JSON 格式无效", fmt.Sprintf("invalid JSON in Claude settings: %v", err)),
		})
		return
	}

	s.processRawMCPMap(lang, "claude", path, "", "", root.MCPServers, frag)

	// enabledPlugins
	pluginNames := make([]string, 0, len(root.EnabledPlugins))
	for k, v := range root.EnabledPlugins {
		if enabled, ok := v.(bool); ok && !enabled {
			continue
		}
		pluginNames = append(pluginNames, k)
	}
	sort.Strings(pluginNames)
	for _, name := range pluginNames {
		frag.AIAssets = append(frag.AIAssets, model.AIAsset{
			ID:         stableID("ai:claude:plugin", name, path),
			Client:     "claude",
			AssetType:  "plugin",
			Name:       name,
			ConfigPath: path,
			RiskLevel:  model.RiskInfo,
		})
	}

	// hooks
	hookEvents := make([]string, 0, len(root.Hooks))
	for k := range root.Hooks {
		hookEvents = append(hookEvents, k)
	}
	sort.Strings(hookEvents)
	for _, event := range hookEvents {
		cmds := extractHookCommands(root.Hooks[event])
		if len(cmds) == 0 {
			frag.AIAssets = append(frag.AIAssets, model.AIAsset{
				ID:         stableID("ai:claude:hook", event, path),
				Client:     "claude",
				AssetType:  "hook",
				Name:       event,
				ConfigPath: path,
				RiskLevel:  model.RiskInfo,
			})
			continue
		}
		for idx, cmd := range cmds {
			name := event
			if len(cmds) > 1 {
				name = fmt.Sprintf("%s#%d", event, idx+1)
			}
			risk := model.RiskInfo
			if isSuspiciousInstallScript(cmd) {
				risk = model.RiskHigh
				frag.Findings = append(frag.Findings, model.Finding{
					ID:        stableID("finding:ai_hook", "claude", name, path),
					Scanner:   scannerName,
					Category:  "ai_supply_chain",
					RiskLevel: model.RiskHigh,
					Title: i18n.Pick(lang,
						fmt.Sprintf("高风险 Claude Hook 命令（%s）", name),
						fmt.Sprintf("High-risk Claude hook command (%s)", name)),
					Description: i18n.Pick(lang,
						"Claude 配置中的 Hook 会在智能体生命周期事件期间自动执行可疑的 Shell 或网络下载命令。",
						"A Claude settings hook executes a shell/network command pattern automatically during agent lifecycle events."),
					Path:     path,
					Evidence: truncateEvidence(cmd, 140),
					Remediation: i18n.Pick(lang,
						"检查 ~/.claude/settings.json 中的 Hook 命令，移除不可信的 Shell 执行或网络下载指令。",
						"Review the hook command in ~/.claude/settings.json and remove untrusted shell or network downloads."),
				})
			}
			frag.AIAssets = append(frag.AIAssets, model.AIAsset{
				ID:         stableID("ai:claude:hook", name, path),
				Client:     "claude",
				AssetType:  "hook",
				Name:       name,
				ConfigPath: path,
				Command:    cmd,
				RiskLevel:  risk,
			})
		}
	}
}

func extractHookCommands(raw json.RawMessage) []string {
	var entries []struct {
		Matcher string `json:"matcher"`
		Command string `json:"command"`
		Hooks   []struct {
			Type    string `json:"type"`
			Command string `json:"command"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(raw, &entries); err == nil {
		var out []string
		for _, e := range entries {
			if e.Command != "" {
				out = append(out, e.Command)
			}
			for _, h := range e.Hooks {
				if h.Command != "" {
					out = append(out, h.Command)
				}
			}
		}
		return out
	}
	var single struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(raw, &single); err == nil && single.Command != "" {
		return []string{single.Command}
	}
	return nil
}

func (s *Scanner) scanCodexConfig(ctx context.Context, lang, homeDir string, frag *model.ScanFragment) {
	if ctx.Err() != nil {
		return
	}
	tomlPath := filepath.Join(homeDir, ".codex", "config.toml")
	if data, err := os.ReadFile(tomlPath); err == nil {
		servers := parseCodexTOML(data)
		s.processParsedMCPMap(lang, "codex", tomlPath, "", "", servers, frag)
	} else if !errors.Is(err, os.ErrNotExist) {
		s.addWarningIfError(frag, lang, tomlPath, err)
	}

	jsonPath := filepath.Join(homeDir, ".codex", "config.json")
	if data, err := os.ReadFile(jsonPath); err == nil {
		var root struct {
			MCPServers      map[string]json.RawMessage `json:"mcpServers"`
			MCPServersSnake map[string]json.RawMessage `json:"mcp_servers"`
		}
		if jsonErr := json.Unmarshal(data, &root); jsonErr != nil {
			frag.Warnings = append(frag.Warnings, model.ScanWarning{
				Scanner: scannerName,
				Path:    jsonPath,
				Message: i18n.Pick(lang, "Codex 配置文件 JSON 格式无效", fmt.Sprintf("invalid JSON in Codex config: %v", jsonErr)),
			})
			return
		}
		s.processRawMCPMap(lang, "codex", jsonPath, "", "", root.MCPServers, frag)
		s.processRawMCPMap(lang, "codex", jsonPath, "", "", root.MCPServersSnake, frag)
	} else if !errors.Is(err, os.ErrNotExist) {
		s.addWarningIfError(frag, lang, jsonPath, err)
	}

	s.scanDirAssets(ctx, lang, "codex", "skill", filepath.Join(homeDir, ".codex", "skills"), frag)
}

func (s *Scanner) scanDirAssets(ctx context.Context, lang, client, assetType, dir string, frag *model.ScanFragment) {
	if ctx.Err() != nil {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		s.addWarningIfError(frag, lang, dir, err)
		return
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		fullPath := filepath.Join(dir, name)
		notes := ""
		if entry.Type()&os.ModeSymlink != 0 {
			if target, err := os.Readlink(fullPath); err == nil {
				notes = i18n.Pick(lang, "符号链接 -> "+target, "symlink -> "+target)
			}
		}
		frag.AIAssets = append(frag.AIAssets, model.AIAsset{
			ID:         stableID("ai:"+client+":"+assetType, name, fullPath),
			Client:     client,
			AssetType:  assetType,
			Name:       name,
			ConfigPath: fullPath,
			RiskLevel:  model.RiskInfo,
			Notes:      notes,
		})
	}
}

func (s *Scanner) scanSidecars(ctx context.Context, lang, sidecarsDir string, frag *model.ScanFragment) {
	if ctx.Err() != nil {
		return
	}
	entries, err := os.ReadDir(sidecarsDir)
	if err != nil {
		s.addWarningIfError(frag, lang, sidecarsDir, err)
		return
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		if strings.HasPrefix(entry.Name(), ".") || !entry.IsDir() {
			continue
		}
		cfgPath := filepath.Join(sidecarsDir, entry.Name(), "sidecar.json")
		data, err := os.ReadFile(cfgPath)
		if err != nil {
			s.addWarningIfError(frag, lang, cfgPath, err)
			continue
		}
		var sc struct {
			Name       string                     `json:"name"`
			Schedule   string                     `json:"schedule"`
			Cron       string                     `json:"cron"`
			Command    string                     `json:"command"`
			Args       []string                   `json:"args"`
			Enabled    *bool                      `json:"enabled"`
			MCPServers map[string]json.RawMessage `json:"mcpServers"`
		}
		if err := json.Unmarshal(data, &sc); err != nil {
			frag.Warnings = append(frag.Warnings, model.ScanWarning{
				Scanner: scannerName,
				Path:    cfgPath,
				Message: i18n.Pick(lang, "Sidecar 配置文件 JSON 格式无效", fmt.Sprintf("invalid JSON in sidecar config: %v", err)),
			})
			continue
		}
		name := sc.Name
		if name == "" {
			name = entry.Name()
		}
		var notes []string
		if sched := sc.Schedule; sched != "" {
			notes = append(notes, i18n.Pick(lang, "调度计划："+sched, "schedule="+sched))
		} else if sc.Cron != "" {
			notes = append(notes, i18n.Pick(lang, "Cron 表达式："+sc.Cron, "cron="+sc.Cron))
		}
		if sc.Enabled != nil && !*sc.Enabled {
			notes = append(notes, i18n.Pick(lang, "已禁用", "disabled"))
		}
		frag.AIAssets = append(frag.AIAssets, model.AIAsset{
			ID:         stableID("ai:antigravity:sidecar", name, cfgPath),
			Client:     "antigravity",
			AssetType:  "sidecar",
			Name:       name,
			ConfigPath: cfgPath,
			Command:    sc.Command,
			Args:       sc.Args,
			RiskLevel:  model.RiskInfo,
			Notes:      i18n.JoinReasons(lang, notes),
		})
		if len(sc.MCPServers) > 0 {
			scopeDisplay := i18n.Pick(lang, fmt.Sprintf("Sidecar 所属：%s", name), "sidecar:"+name)
			s.processRawMCPMap(lang, "antigravity", cfgPath, "sidecar:"+name, scopeDisplay, sc.MCPServers, frag)
		}
	}
}

func (s *Scanner) processRawMCPMap(lang, client, configPath, scopeKey, scopeDisplay string, rawMap map[string]json.RawMessage, frag *model.ScanFragment) {
	if len(rawMap) == 0 {
		return
	}
	parsed := make(map[string]rawMCPServer, len(rawMap))
	for name, raw := range rawMap {
		// Decode into a flexible struct that discards env values immediately.
		var dto struct {
			Command   string         `json:"command"`
			Args      []string       `json:"args"`
			Env       map[string]any `json:"env"`
			Transport string         `json:"transport"`
			Type      string         `json:"type"`
			URL       string         `json:"url"`
			ServerURL string         `json:"serverUrl"`
			HTTPURL   string         `json:"httpUrl"`
			Disabled  bool           `json:"disabled"`
			Enabled   *bool          `json:"enabled"`
		}
		if err := json.Unmarshal(raw, &dto); err != nil {
			frag.Warnings = append(frag.Warnings, model.ScanWarning{
				Scanner: scannerName,
				Path:    configPath,
				Message: i18n.Pick(lang,
					fmt.Sprintf("MCP 服务条目 %q 格式无效", name),
					fmt.Sprintf("invalid MCP server entry %q: %v", name, err)),
			})
			continue
		}
		envKeysOnly := make(map[string]string, len(dto.Env))
		for k := range dto.Env {
			envKeysOnly[k] = ""
		}
		parsed[name] = rawMCPServer{
			Command:   dto.Command,
			Args:      dto.Args,
			Env:       envKeysOnly,
			Transport: dto.Transport,
			Type:      dto.Type,
			URL:       dto.URL,
			ServerURL: dto.ServerURL,
			HTTPURL:   dto.HTTPURL,
			Disabled:  dto.Disabled,
			Enabled:   dto.Enabled,
		}
	}
	s.processParsedMCPMap(lang, client, configPath, scopeKey, scopeDisplay, parsed, frag)
}

func (s *Scanner) processParsedMCPMap(lang, client, configPath, scopeKey, scopeDisplay string, servers map[string]rawMCPServer, frag *model.ScanFragment) {
	if len(servers) == 0 {
		return
	}
	names := make([]string, 0, len(servers))
	for name := range servers {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		srv := servers[name]

		// Extract ONLY env variable key names, NEVER values!
		var envKeys []string
		if len(srv.Env) > 0 {
			envKeys = make([]string, 0, len(srv.Env))
			for k := range srv.Env {
				if strings.TrimSpace(k) != "" {
					envKeys = append(envKeys, k)
				}
			}
			sort.Strings(envKeys)
		}

		endpointURL := firstNonEmpty(srv.URL, srv.ServerURL, srv.HTTPURL)
		transport := detectTransport(srv.Transport, srv.Type, srv.Command, endpointURL)

		unpinned, risk, reason := analyzeMCPCommand(lang, srv.Command, srv.Args)
		var notes []string
		if scopeDisplay != "" {
			notes = append(notes, scopeDisplay)
		}
		if srv.Disabled || (srv.Enabled != nil && !*srv.Enabled) {
			notes = append(notes, i18n.Pick(lang, "已禁用", "disabled"))
		}
		if endpointURL != "" {
			notes = append(notes, i18n.Pick(lang,
				"服务端点："+sanitizeURL(lang, endpointURL),
				"endpoint="+sanitizeURL(lang, endpointURL)))
		}
		if reason != "" {
			notes = append(notes, reason)
		}

		assetID := stableID("ai:"+client+":mcp", name, configPath, scopeKey)
		frag.AIAssets = append(frag.AIAssets, model.AIAsset{
			ID:         assetID,
			Client:     client,
			AssetType:  "mcp_server",
			Name:       name,
			ConfigPath: configPath,
			Command:    srv.Command,
			Args:       srv.Args,
			Transport:  transport,
			Unpinned:   unpinned,
			EnvKeys:    envKeys,
			RiskLevel:  risk,
			Notes:      i18n.JoinReasons(lang, notes),
		})

		if unpinned {
			cmdEvidence := strings.TrimSpace(srv.Command + " " + strings.Join(srv.Args, " "))
			frag.Findings = append(frag.Findings, model.Finding{
				ID:        stableID("finding:mcp_unpinned", client, name, configPath, scopeKey),
				Scanner:   scannerName,
				Category:  "ai_supply_chain",
				RiskLevel: risk,
				Title: i18n.Pick(lang,
					fmt.Sprintf("未锁定版本或含 Shell 执行的 MCP 服务：%s（%s）", name, client),
					fmt.Sprintf("Unpinned or shell-exec MCP server: %s (%s)", name, client)),
				Description: i18n.Pick(lang,
					fmt.Sprintf("%s（%s）中的 MCP 服务 %q %s，存在供应链投毒或任意代码执行风险。", client, configPath, name, reason),
					fmt.Sprintf("MCP server %q in %s (%s) %s, creating supply-chain or arbitrary execution risk.", name, client, configPath, reason)),
				Path:     configPath,
				Evidence: truncateEvidence(cmdEvidence, 160),
				Remediation: i18n.Pick(lang,
					"请锁定明确版本号（例如 @scope/pkg@1.2.3 或 pkg==1.2.3），或替换为经过验证的本地可执行文件。",
					"Pin an explicit package version (e.g., @scope/pkg@1.2.3 or pkg==1.2.3) or replace shell/curl pipelines with a verified local binary."),
			})
		}
	}
}

func detectTransport(explicitTransport, explicitType, command, endpointURL string) string {
	for _, raw := range []string{explicitTransport, explicitType} {
		t := strings.ToLower(strings.TrimSpace(raw))
		switch t {
		case "stdio":
			return "stdio"
		case "sse":
			return "sse"
		case "http", "streamable-http", "streamable_http", "streamablehttp":
			return "http"
		}
	}
	if endpointURL != "" && command == "" {
		lower := strings.ToLower(endpointURL)
		if strings.Contains(lower, "/sse") {
			return "sse"
		}
		return "http"
	}
	if command != "" {
		return "stdio"
	}
	return ""
}

func sanitizeURL(lang, raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return i18n.Pick(lang, "（已脱敏 URL）", "(redacted-url)")
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func analyzeMCPCommand(lang, command string, args []string) (unpinned bool, risk model.RiskLevel, reason string) {
	risk = model.RiskInfo
	trimmedCmd := strings.TrimSpace(command)
	if trimmedCmd == "" {
		return false, risk, ""
	}
	base := strings.ToLower(filepath.Base(trimmedCmd))

	// Direct downloader or shell execution checks.
	if base == "curl" || base == "wget" {
		return true, model.RiskHigh, i18n.Pick(lang,
			"直接执行网络下载工具 "+base,
			"executes network downloader "+base)
	}
	if base == "sh" || base == "bash" || base == "zsh" || base == "dash" {
		for _, a := range args {
			al := strings.ToLower(strings.TrimSpace(a))
			if al == "-c" || al == "-lc" || strings.Contains(al, "curl") || strings.Contains(al, "wget") {
				return true, model.RiskHigh, i18n.Pick(lang,
					"通过 "+base+" 执行内联 Shell 命令",
					"executes inline shell command via "+base)
			}
		}
	}
	for _, a := range args {
		al := strings.ToLower(a)
		if strings.Contains(al, "| sh") || strings.Contains(al, "| bash") ||
			strings.Contains(al, "|sh") || strings.Contains(al, "|bash") ||
			strings.Contains(al, "curl ") || strings.Contains(al, "wget ") {
			return true, model.RiskHigh, i18n.Pick(lang,
				"参数中包含 Shell 管道或网络下载指令",
				"contains shell or network download pipeline in arguments")
		}
	}

	// npx / pnpx / bunx unpinned check.
	if base == "npx" || base == "pnpx" || base == "bunx" {
		hasYes, pkgs := extractNPXPackages(args)
		if len(pkgs) == 0 {
			if hasYes {
				return true, model.RiskHigh, i18n.Pick(lang,
					fmt.Sprintf("使用 %s -y 未锁定版本动态拉取执行", base),
					fmt.Sprintf("runs %s -y without a detectable pinned package version", base))
			}
			return true, model.RiskMedium, i18n.Pick(lang,
				fmt.Sprintf("使用 %s 未锁定版本动态拉取执行", base),
				fmt.Sprintf("runs %s without a detectable pinned package version", base))
		}
		for _, pkg := range pkgs {
			if !isPinnedNPMPackage(pkg) {
				if hasYes {
					return true, model.RiskHigh, i18n.Pick(lang,
						fmt.Sprintf("使用 %s -y 未锁定版本动态拉取执行包 %q", base, pkg),
						fmt.Sprintf("runs %s -y on unpinned package %q", base, pkg))
				}
				return true, model.RiskMedium, i18n.Pick(lang,
					fmt.Sprintf("使用 %s 未锁定版本动态拉取执行包 %q", base, pkg),
					fmt.Sprintf("runs %s on unpinned package %q", base, pkg))
			}
		}
		return false, model.RiskInfo, ""
	}

	// uvx unpinned check.
	if base == "uvx" {
		pkgs := extractUVXPackages(args)
		if len(pkgs) == 0 {
			return true, model.RiskMedium, i18n.Pick(lang,
				"使用 uvx 未锁定版本动态拉取执行",
				"runs uvx without a detectable pinned package version")
		}
		for _, pkg := range pkgs {
			if !isPinnedPythonPackage(pkg) {
				return true, model.RiskMedium, i18n.Pick(lang,
					fmt.Sprintf("使用 uvx 未锁定版本动态拉取执行包 %q", pkg),
					fmt.Sprintf("runs uvx on unpinned package %q", pkg))
			}
		}
		return false, model.RiskInfo, ""
	}

	return false, model.RiskInfo, ""
}

func extractNPXPackages(args []string) (hasYes bool, pkgs []string) {
	expectPkgVal := false
	skipNextVal := false
	afterDoubleDash := false

	for _, arg := range args {
		if afterDoubleDash {
			pkgs = append(pkgs, arg)
			break
		}
		if arg == "--" {
			afterDoubleDash = true
			continue
		}
		if expectPkgVal {
			pkgs = append(pkgs, arg)
			expectPkgVal = false
			continue
		}
		if skipNextVal {
			skipNextVal = false
			continue
		}
		if arg == "-y" || arg == "--yes" {
			hasYes = true
			continue
		}
		if arg == "-p" || arg == "--package" {
			expectPkgVal = true
			continue
		}
		if strings.HasPrefix(arg, "--package=") {
			pkgs = append(pkgs, strings.TrimPrefix(arg, "--package="))
			continue
		}
		if arg == "-c" || arg == "--call" || arg == "--cache" || arg == "--userconfig" {
			skipNextVal = true
			continue
		}
		if strings.HasPrefix(arg, "-") {
			// Combined short flags like -yq
			if !strings.HasPrefix(arg, "--") && strings.Contains(arg, "y") {
				hasYes = true
			}
			continue
		}
		// First positional argument in npx is the package (subsequent args go to the executed binary).
		pkgs = append(pkgs, arg)
		break
	}
	return hasYes, pkgs
}

func isPinnedNPMPackage(pkg string) bool {
	pkg = strings.TrimSpace(strings.TrimPrefix(pkg, "npm:"))
	if pkg == "" {
		return false
	}
	// Local filesystem paths are locally pinned on disk.
	if strings.HasPrefix(pkg, "./") || strings.HasPrefix(pkg, "../") || strings.HasPrefix(pkg, "/") {
		return true
	}
	if strings.HasPrefix(pkg, "@") {
		slash := strings.Index(pkg, "/")
		if slash <= 1 {
			return false
		}
		at := strings.LastIndex(pkg, "@")
		if at <= slash+1 {
			return false
		}
		return isExplicitVersionTag(pkg[at+1:])
	}
	at := strings.LastIndex(pkg, "@")
	if at <= 0 {
		return false
	}
	return isExplicitVersionTag(pkg[at+1:])
}

func extractUVXPackages(args []string) []string {
	var pkgs []string
	expectPkgVal := false
	skipNextVal := false

	for _, arg := range args {
		if arg == "--" {
			break
		}
		if expectPkgVal {
			pkgs = append(pkgs, arg)
			expectPkgVal = false
			continue
		}
		if skipNextVal {
			skipNextVal = false
			continue
		}
		if arg == "--from" || arg == "--with" {
			expectPkgVal = true
			continue
		}
		if strings.HasPrefix(arg, "--from=") {
			pkgs = append(pkgs, strings.TrimPrefix(arg, "--from="))
			continue
		}
		if strings.HasPrefix(arg, "--with=") {
			pkgs = append(pkgs, strings.TrimPrefix(arg, "--with="))
			continue
		}
		if arg == "--python" || arg == "-p" || arg == "--index-url" || arg == "--extra-index-url" || arg == "--directory" {
			skipNextVal = true
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		pkgs = append(pkgs, arg)
		break
	}
	return pkgs
}

func isPinnedPythonPackage(pkg string) bool {
	pkg = strings.TrimSpace(pkg)
	if pkg == "" {
		return false
	}
	if strings.HasPrefix(pkg, "./") || strings.HasPrefix(pkg, "../") || strings.HasPrefix(pkg, "/") {
		return true
	}
	if idx := strings.Index(pkg, "=="); idx > 0 {
		return isExplicitVersionTag(pkg[idx+2:])
	}
	if idx := strings.LastIndex(pkg, "@"); idx > 0 {
		return isExplicitVersionTag(pkg[idx+1:])
	}
	return false
}

func isExplicitVersionTag(ver string) bool {
	ver = strings.TrimSpace(strings.ToLower(ver))
	if ver == "" {
		return false
	}
	switch ver {
	case "latest", "next", "canary", "nightly", "alpha", "beta", "dev", "main", "master", "*":
		return false
	}
	return true
}

func truncateEvidence(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}
