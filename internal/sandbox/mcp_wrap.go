package sandbox

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"riskcontrol/internal/config"
	"riskcontrol/internal/filelock"
	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

const (
	mcpStateFileName = "sandbox_mcp.json"
	backupsDirName   = "backups"
)

// NoWorkDir as the workDir argument of Wrap takes back a workspace granted earlier.
const NoWorkDir = "none"

var errMCPEntryNotFound = errors.New("mcp server entry not found")

// MCPOptions configures MCPManager paths.
type MCPOptions struct {
	StateDir   string
	HomeDir    string
	BinaryPath string
}

// MCPManager inspects, wraps, and unwraps stdio MCP servers using RiskControl's
// Seatbelt sandbox command wrapper while preserving config formatting and backups.
type MCPManager struct {
	mu         sync.Mutex
	stateDir   string
	homeDir    string
	binaryPath string
}

type mcpWrapState struct {
	Records map[string]mcpWrapRecord `json:"records"`
}

type mcpWrapRecord struct {
	AssetID         string    `json:"asset_id"`
	Client          string    `json:"client"`
	Name            string    `json:"name"`
	ConfigPath      string    `json:"config_path"`
	ScopeKey        string    `json:"scope_key,omitempty"`
	Preset          string    `json:"preset"`
	OriginalCommand string    `json:"original_command"`
	OriginalArgs    []string  `json:"original_args,omitempty"`
	BackupID        string    `json:"backup_id,omitempty"`
	WrappedAt       time.Time `json:"wrapped_at"`
}

type jsonMember struct {
	Key      string
	KeyStart int
	ValStart int
	ValEnd   int
}

// NewMCPManager creates an MCPManager rooted at opts.StateDir.
func NewMCPManager(opts MCPOptions) (*MCPManager, error) {
	stateDir := strings.TrimSpace(opts.StateDir)
	if stateDir == "" {
		resolved, err := config.ResolveStateDir()
		if err != nil {
			return nil, fmt.Errorf("resolve state dir: %w", err)
		}
		stateDir = resolved
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create state dir %s: %w", stateDir, err)
	}

	homeDir := strings.TrimSpace(opts.HomeDir)
	if homeDir == "" {
		if h, err := os.UserHomeDir(); err == nil {
			homeDir = h
		}
	}

	binaryPath := strings.TrimSpace(opts.BinaryPath)
	if binaryPath == "" {
		if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
			binaryPath = exe
		} else {
			binaryPath = "riskctl"
		}
	}

	return &MCPManager{
		stateDir:   filepath.Clean(stateDir),
		homeDir:    filepath.Clean(homeDir),
		binaryPath: binaryPath,
	}, nil
}

// ListStatus evaluates all mcp_server assets in report and returns their
// current sandbox wrapping status and eligibility.
func (m *MCPManager) ListStatus(report *model.ScanReport, lang string) ([]model.MCPWrapStatus, error) {
	lang = i18n.Normalize(lang)
	if report == nil {
		return []model.MCPWrapStatus{}, nil
	}

	m.mu.Lock()
	state, err := m.loadStateLocked()
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}

	statuses := make([]model.MCPWrapStatus, 0)
	for _, asset := range report.AIAssets {
		if asset.AssetType != "mcp_server" {
			continue
		}

		curCmd := asset.Command
		curArgs := append([]string(nil), asset.Args...)
		if asset.ConfigPath != "" {
			if data, readErr := os.ReadFile(asset.ConfigPath); readErr == nil {
				if liveCmd, liveArgs, _, findErr := readMCPServerCommand(data, asset); findErr == nil {
					curCmd = liveCmd
					curArgs = liveArgs
				}
			}
		}

		transport := normalizeMCPTransport(asset.Transport, curCmd)
		wrapped, preset, workDir, origCmd, origArgs := parseWrappedCommand(curCmd, curArgs, m.binaryPath)
		rec, hasRec := state.Records[asset.ID]
		if wrapped && hasRec {
			if rec.OriginalCommand != "" {
				origCmd = rec.OriginalCommand
				origArgs = append([]string(nil), rec.OriginalArgs...)
			}
			if rec.Preset != "" && preset == "" {
				preset = rec.Preset
			}
		}

		status := model.MCPWrapStatus{
			AssetID:        asset.ID,
			Client:         asset.Client,
			Name:           asset.Name,
			ConfigPath:     asset.ConfigPath,
			Transport:      transport,
			CurrentCommand: curCmd,
			CurrentArgs:    curArgs,
			IsWrapped:      wrapped,
		}
		if wrapped {
			status.Preset = preset
			status.WorkDir = workDir
			status.OriginalCommand = origCmd
			status.OriginalArgs = origArgs
		}

		switch {
		case transport == "stdio" && strings.TrimSpace(curCmd) != "":
			status.Eligible = true
			if wrapped {
				status.Reason = i18n.Pick(lang,
					"已启用 Seatbelt 内核沙箱包装",
					"Wrapped in Seatbelt kernel sandbox")
			} else {
				status.Reason = i18n.Pick(lang,
					"支持 Seatbelt 沙箱包装的 stdio MCP 服务",
					"Eligible stdio MCP server for Seatbelt sandboxing")
			}
		case transport == "http" || transport == "sse":
			status.Eligible = false
			status.Reason = i18n.Pick(lang,
				fmt.Sprintf("传输协议 %s 为远程服务，无需本地进程沙箱包装", strings.ToUpper(transport)),
				fmt.Sprintf("Remote %s transport does not spawn a local stdio process", strings.ToUpper(transport)))
		default:
			status.Eligible = false
			status.Reason = i18n.Pick(lang,
				"未配置可执行的本地 stdio 启动命令",
				"No local stdio command configured")
		}

		statuses = append(statuses, status)
	}
	return statuses, nil
}

// Wrap backs up the target MCP server's config file, records the original
// command and args, and surgically rewrites only that server's command and args
// to execute via `riskctl sandbox exec --preset <preset> [--workdir <dir>] -- <origCmd> ...`.
// An empty workDir grants no workspace, or keeps the current one when already wrapped;
// NoWorkDir removes it.
func (m *MCPManager) Wrap(report *model.ScanReport, assetID string, preset string, workDir string, lang string) (*model.MCPWrapResult, error) {
	lang = i18n.Normalize(lang)
	assetID = strings.TrimSpace(assetID)
	if assetID == "" {
		return nil, fmt.Errorf("%s", i18n.Pick(lang, "资产 ID 不能为空", "asset_id cannot be empty"))
	}

	normPreset, err := normalizeWrapPreset(preset, lang)
	if err != nil {
		return nil, err
	}

	removeWorkDir := strings.TrimSpace(workDir) == NoWorkDir
	if removeWorkDir {
		workDir = ""
	}
	workDir, err = m.normalizeWrapWorkDir(workDir, lang)
	if err != nil {
		return nil, err
	}

	asset, ok := findMCPAsset(report, assetID)
	if !ok {
		return nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("未找到 ID 为 %s 的 MCP 服务资产", assetID),
			fmt.Sprintf("MCP server asset %q not found in scan report", assetID)))
	}

	if strings.TrimSpace(asset.ConfigPath) == "" {
		return nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("MCP 服务 %s 缺少配置文件路径", asset.Name),
			fmt.Sprintf("MCP server %q has no config path", asset.Name)))
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	release, err := filelock.Acquire(m.stateDir, filelock.ClientConfigs, filelock.DefaultTimeout)
	if err != nil {
		return nil, err
	}
	defer release()

	data, fileMode, err := readConfigFile(asset.ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("读取配置文件 %s 失败：%v", asset.ConfigPath, err),
			fmt.Sprintf("failed to read config file %s: %v", asset.ConfigPath, err)))
	}

	curCmd, curArgs, scopeKey, err := readMCPServerCommand(data, asset)
	if err != nil {
		return nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("定位 MCP 服务配置条目失败：%v", err),
			fmt.Sprintf("failed to locate MCP server entry %q: %v", asset.Name, err)))
	}

	transport := normalizeMCPTransport(asset.Transport, curCmd)
	if transport != "stdio" || strings.TrimSpace(curCmd) == "" {
		return nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("MCP 服务 %s（传输协议 %s）不支持 Seatbelt 沙箱包装", asset.Name, transport),
			fmt.Sprintf("MCP server %q (transport %s) is not eligible for Seatbelt sandboxing", asset.Name, transport)))
	}

	state, err := m.loadStateLocked()
	if err != nil {
		return nil, err
	}
	existingRec, hasRec := state.Records[asset.ID]

	alreadyWrapped, curPreset, curWorkDir, parsedOrigCmd, parsedOrigArgs := parseWrappedCommand(curCmd, curArgs, m.binaryPath)
	if alreadyWrapped {
		origCmd := parsedOrigCmd
		origArgs := parsedOrigArgs
		if hasRec && existingRec.OriginalCommand != "" {
			origCmd = existingRec.OriginalCommand
			origArgs = append([]string(nil), existingRec.OriginalArgs...)
		}

		if workDir == "" && !removeWorkDir {
			workDir = curWorkDir
		}

		// Idempotent return when already wrapped with the same settings.
		if curPreset == normPreset && curWorkDir == workDir {
			if !hasRec || existingRec.OriginalCommand == "" {
				state.Records[asset.ID] = mcpWrapRecord{
					AssetID:         asset.ID,
					Client:          asset.Client,
					Name:            asset.Name,
					ConfigPath:      asset.ConfigPath,
					ScopeKey:        scopeKey,
					Preset:          curPreset,
					OriginalCommand: origCmd,
					OriginalArgs:    origArgs,
					BackupID:        existingRec.BackupID,
					WrappedAt:       time.Now().UTC(),
				}
				if saveErr := m.saveStateLocked(state); saveErr != nil {
					return nil, saveErr
				}
			}
			return &model.MCPWrapResult{
				Success:    true,
				AssetID:    asset.ID,
				Name:       asset.Name,
				ConfigPath: asset.ConfigPath,
				IsWrapped:  true,
				Preset:     curPreset,
				WorkDir:    curWorkDir,
				BackupID:   existingRec.BackupID,
				Message: i18n.Pick(lang,
					fmt.Sprintf("MCP 服务 %s 已处于 %s 沙箱保护中，跳过重复包装", asset.Name, curPreset),
					fmt.Sprintf("MCP server %s is already wrapped with preset %s; skipped duplicate wrap", asset.Name, curPreset)),
				UpdatedAt: time.Now().UTC(),
			}, nil
		}

		// Re-wrap cleanly with the requested preset without ever nesting wrappers.
		curCmd = origCmd
		curArgs = origArgs
	}

	backupID, err := m.createBackupLocked(asset.ConfigPath, data)
	if err != nil {
		return nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("备份配置文件失败：%v", err),
			fmt.Sprintf("failed to backup config file: %v", err)))
	}

	wrappedArgs := make([]string, 0, 8+len(curArgs))
	wrappedArgs = append(wrappedArgs, "sandbox", "exec", "--preset", normPreset)
	if workDir != "" {
		wrappedArgs = append(wrappedArgs, "--workdir", workDir)
	}
	wrappedArgs = append(wrappedArgs, "--", curCmd)
	wrappedArgs = append(wrappedArgs, curArgs...)

	updatedData, err := rewriteMCPServerCommand(data, asset, scopeKey, m.binaryPath, wrappedArgs, lang)
	if err != nil {
		return nil, err
	}

	if err := atomicWriteFile(asset.ConfigPath, updatedData, fileMode); err != nil {
		return nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("写入配置文件失败：%v", err),
			fmt.Sprintf("failed to write config file: %v", err)))
	}

	now := time.Now().UTC()
	state.Records[asset.ID] = mcpWrapRecord{
		AssetID:         asset.ID,
		Client:          asset.Client,
		Name:            asset.Name,
		ConfigPath:      asset.ConfigPath,
		ScopeKey:        scopeKey,
		Preset:          normPreset,
		OriginalCommand: curCmd,
		OriginalArgs:    append([]string(nil), curArgs...),
		BackupID:        backupID,
		WrappedAt:       now,
	}
	if err := m.saveStateLocked(state); err != nil {
		return nil, err
	}

	return &model.MCPWrapResult{
		Success:    true,
		AssetID:    asset.ID,
		Name:       asset.Name,
		ConfigPath: asset.ConfigPath,
		IsWrapped:  true,
		Preset:     normPreset,
		WorkDir:    workDir,
		BackupID:   backupID,
		Message: i18n.Pick(lang,
			fmt.Sprintf("已为 MCP 服务 %s 启用 Seatbelt 内核沙箱包装（预设：%s）", asset.Name, normPreset),
			fmt.Sprintf("Wrapped MCP server %s with Seatbelt kernel sandbox (preset: %s)", asset.Name, normPreset)),
		UpdatedAt: now,
	}, nil
}

// Unwrap restores the original command and args for assetID and removes its
// record from sandbox_mcp.json.
func (m *MCPManager) Unwrap(assetID string, lang string) (*model.MCPWrapResult, error) {
	lang = i18n.Normalize(lang)
	assetID = strings.TrimSpace(assetID)
	if assetID == "" {
		return nil, fmt.Errorf("%s", i18n.Pick(lang, "资产 ID 不能为空", "asset_id cannot be empty"))
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	release, err := filelock.Acquire(m.stateDir, filelock.ClientConfigs, filelock.DefaultTimeout)
	if err != nil {
		return nil, err
	}
	defer release()

	state, err := m.loadStateLocked()
	if err != nil {
		return nil, err
	}

	rec, hasRec := state.Records[assetID]
	if !hasRec {
		discovered, ok := m.discoverWrappedByAssetID(assetID)
		if !ok {
			return nil, fmt.Errorf("%s", i18n.Pick(lang,
				fmt.Sprintf("未找到资产 %s 的沙箱包装记录", assetID),
				fmt.Sprintf("no sandbox wrap record found for asset %q", assetID)))
		}
		rec = discovered
	}

	data, fileMode, err := readConfigFile(rec.ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("读取配置文件 %s 失败：%v", rec.ConfigPath, err),
			fmt.Sprintf("failed to read config file %s: %v", rec.ConfigPath, err)))
	}

	asset := model.AIAsset{
		ID:         rec.AssetID,
		Client:     rec.Client,
		AssetType:  "mcp_server",
		Name:       rec.Name,
		ConfigPath: rec.ConfigPath,
	}

	curCmd, curArgs, scopeKey, err := readMCPServerCommand(data, asset)
	if err != nil {
		return nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("定位 MCP 服务配置条目失败：%v", err),
			fmt.Sprintf("failed to locate MCP server entry %q: %v", rec.Name, err)))
	}
	if rec.ScopeKey != "" {
		scopeKey = rec.ScopeKey
	}

	isWrapped, _, _, parsedOrigCmd, parsedOrigArgs := parseWrappedCommand(curCmd, curArgs, m.binaryPath)
	origCmd := rec.OriginalCommand
	origArgs := append([]string(nil), rec.OriginalArgs...)
	if isWrapped && origCmd == "" {
		origCmd = parsedOrigCmd
		origArgs = parsedOrigArgs
	} else if !isWrapped && origCmd == "" {
		return nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("无法还原 MCP 服务 %s 的原始启动命令", rec.Name),
			fmt.Sprintf("unable to determine original command for MCP server %q", rec.Name)))
	}

	var backupID string
	if isWrapped || curCmd != origCmd || !stringSlicesEqual(curArgs, origArgs) {
		backupID, err = m.createBackupLocked(rec.ConfigPath, data)
		if err != nil {
			return nil, fmt.Errorf("%s", i18n.Pick(lang,
				fmt.Sprintf("备份配置文件失败：%v", err),
				fmt.Sprintf("failed to backup config file: %v", err)))
		}

		updatedData, rewriteErr := rewriteMCPServerCommand(data, asset, scopeKey, origCmd, origArgs, lang)
		if rewriteErr != nil {
			return nil, rewriteErr
		}
		if err := atomicWriteFile(rec.ConfigPath, updatedData, fileMode); err != nil {
			return nil, fmt.Errorf("%s", i18n.Pick(lang,
				fmt.Sprintf("写入配置文件失败：%v", err),
				fmt.Sprintf("failed to write config file: %v", err)))
		}
	}

	delete(state.Records, assetID)
	if err := m.saveStateLocked(state); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	return &model.MCPWrapResult{
		Success:    true,
		AssetID:    assetID,
		Name:       rec.Name,
		ConfigPath: rec.ConfigPath,
		IsWrapped:  false,
		BackupID:   backupID,
		Message: i18n.Pick(lang,
			fmt.Sprintf("已恢复 MCP 服务 %s 的原始启动命令", rec.Name),
			fmt.Sprintf("Restored original command for MCP server %s", rec.Name)),
		UpdatedAt: now,
	}, nil
}

// normalizeWrapWorkDir expands workDir and rejects values that would open up the whole home
// directory or disk, which would leave the sandbox without a purpose.
func (m *MCPManager) normalizeWrapWorkDir(workDir, lang string) (string, error) {
	if strings.TrimSpace(workDir) == "" {
		return "", nil
	}
	dir := normalizeExpandedPath(workDir, m.homeDir)
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("工作目录不存在或不是目录：%s", dir),
			fmt.Sprintf("workspace is not an existing directory: %s", dir)))
	}
	if coversHome(dir, m.homeDir) {
		return "", fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("工作目录范围过大：%s。请指定具体的项目目录，不能是用户主目录或其上级目录", dir),
			fmt.Sprintf("workspace %s is too broad; choose a project directory, not the home directory or a parent of it", dir)))
	}
	return dir, nil
}

func normalizeWrapPreset(preset, lang string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(preset))
	if p == "" {
		return PresetStandard, nil
	}
	if p != PresetStandard && p != PresetStrict {
		return "", fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("不支持的沙箱预设：%s（仅支持 standard 或 strict）", preset),
			fmt.Sprintf("unsupported sandbox preset %q (must be standard or strict)", preset)))
	}
	return p, nil
}

func normalizeMCPTransport(explicit, command string) string {
	t := strings.ToLower(strings.TrimSpace(explicit))
	if t != "" {
		return t
	}
	if strings.TrimSpace(command) != "" {
		return "stdio"
	}
	return ""
}

func findMCPAsset(report *model.ScanReport, assetID string) (model.AIAsset, bool) {
	if report == nil {
		return model.AIAsset{}, false
	}
	for _, a := range report.AIAssets {
		if a.ID == assetID && a.AssetType == "mcp_server" {
			return a, true
		}
	}
	return model.AIAsset{}, false
}

func parseWrappedCommand(command string, args []string, binaryPath string) (isWrapped bool, preset string, workDir string, origCmd string, origArgs []string) {
	cmdTrim := strings.TrimSpace(command)
	if cmdTrim == "" {
		return false, "", "", "", nil
	}

	baseCmd := filepath.Base(cmdTrim)
	isRiskctl := strings.EqualFold(baseCmd, "riskctl") || strings.EqualFold(baseCmd, "riskcontrol-core")
	if !isRiskctl && strings.TrimSpace(binaryPath) != "" {
		isRiskctl = filepath.Clean(cmdTrim) == filepath.Clean(binaryPath)
	}
	if !isRiskctl {
		return false, "", "", "", nil
	}

	if len(args) < 4 || args[0] != "sandbox" || args[1] != "exec" {
		return false, "", "", "", nil
	}

	preset = PresetStandard
	for i := 2; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) && strings.TrimSpace(args[i+1]) != "" {
				return true, preset, workDir, args[i+1], append([]string(nil), args[i+2:]...)
			}
			return false, "", "", "", nil
		}
		switch {
		case arg == "--preset" && i+1 < len(args):
			preset = strings.ToLower(strings.TrimSpace(args[i+1]))
			i++
		case strings.HasPrefix(arg, "--preset="):
			preset = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(arg, "--preset=")))
		case arg == "--workdir" && i+1 < len(args):
			workDir = args[i+1]
			i++
		case strings.HasPrefix(arg, "--workdir="):
			workDir = strings.TrimPrefix(arg, "--workdir=")
		case (arg == "--net" || arg == "--lang") && i+1 < len(args):
			i++
		}
	}
	return false, "", "", "", nil
}

func (m *MCPManager) statePath() string {
	return filepath.Join(m.stateDir, mcpStateFileName)
}

func (m *MCPManager) loadStateLocked() (mcpWrapState, error) {
	state := mcpWrapState{Records: make(map[string]mcpWrapRecord)}
	data, err := os.ReadFile(m.statePath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return state, nil
		}
		return state, fmt.Errorf("read %s: %w", mcpStateFileName, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return state, nil
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return state, fmt.Errorf("decode %s: %w", mcpStateFileName, err)
	}
	if state.Records == nil {
		state.Records = make(map[string]mcpWrapRecord)
	}
	return state, nil
}

func (m *MCPManager) saveStateLocked(state mcpWrapState) error {
	if state.Records == nil {
		state.Records = make(map[string]mcpWrapRecord)
	}
	data, err := marshalJSONIndentNoEscape(state)
	if err != nil {
		return fmt.Errorf("encode %s: %w", mcpStateFileName, err)
	}
	data = append(data, '\n')
	return atomicWriteFile(m.statePath(), data, 0o600)
}

func (m *MCPManager) createBackupLocked(configPath string, data []byte) (string, error) {
	backupsRoot := filepath.Join(m.stateDir, backupsDirName)
	if err := os.MkdirAll(backupsRoot, 0o700); err != nil {
		return "", err
	}
	suffix := randomHex4()
	backupID := fmt.Sprintf("sbx-%s-%s", time.Now().UTC().Format("20060102T150405"), suffix)
	dir := filepath.Join(backupsRoot, backupID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	dst := filepath.Join(dir, filepath.Base(configPath))
	if err := atomicWriteFile(dst, data, 0o600); err != nil {
		return "", err
	}
	return backupID, nil
}

func randomHex4() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("%08x", time.Now().UnixNano()&0xffffffff)
}

func readConfigFile(path string) ([]byte, os.FileMode, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, 0, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	mode := info.Mode().Perm()
	if mode == 0 {
		mode = 0o600
	}
	return data, mode, nil
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".riskctl-tmp-*")
	if err != nil {
		return err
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
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func readMCPServerCommand(data []byte, asset model.AIAsset) (string, []string, string, error) {
	base := strings.ToLower(filepath.Base(asset.ConfigPath))
	if strings.HasSuffix(base, ".toml") {
		cmd, args, ok := readTOMLMCPServer(data, asset.Name)
		if !ok {
			return "", nil, "", errMCPEntryNotFound
		}
		return cmd, args, "", nil
	}

	if !json.Valid(data) {
		return "", nil, "", errors.New("invalid JSON")
	}
	jsonPath, scopeKey, err := resolveJSONMCPPath(data, asset, "")
	if err != nil {
		return "", nil, "", err
	}
	start, _, err := locateJSONObject(data, jsonPath...)
	if err != nil {
		return "", nil, "", err
	}
	_, members, err := parseJSONObjectMembers(data, start)
	if err != nil {
		return "", nil, "", err
	}
	var cmd string
	var args []string
	for _, m := range members {
		switch m.Key {
		case "command":
			_ = json.Unmarshal(data[m.ValStart:m.ValEnd], &cmd)
		case "args":
			_ = json.Unmarshal(data[m.ValStart:m.ValEnd], &args)
		}
	}
	return cmd, args, scopeKey, nil
}

func rewriteMCPServerCommand(data []byte, asset model.AIAsset, scopeKey, newCmd string, newArgs []string, lang string) ([]byte, error) {
	base := strings.ToLower(filepath.Base(asset.ConfigPath))
	if strings.HasSuffix(base, ".toml") {
		updated, err := rewriteTOMLMCPServer(data, asset.Name, newCmd, newArgs)
		if err != nil {
			return nil, fmt.Errorf("%s", i18n.Pick(lang,
				fmt.Sprintf("更新 TOML 配置中的 %s 失败：%v", asset.Name, err),
				fmt.Sprintf("failed to update %s in TOML config: %v", asset.Name, err)))
		}
		return updated, nil
	}

	if !json.Valid(data) {
		return nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("配置文件 JSON 格式无效：%s", asset.ConfigPath),
			fmt.Sprintf("invalid JSON in config file: %s", asset.ConfigPath)))
	}

	jsonPath, _, err := resolveJSONMCPPath(data, asset, scopeKey)
	if err != nil {
		return nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("未在配置中找到 MCP 服务条目：%s", asset.Name),
			fmt.Sprintf("MCP server entry %q not found in config", asset.Name)))
	}

	updated, err := rewriteJSONServerObject(data, jsonPath, newCmd, newArgs)
	if err != nil {
		return nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("更新 JSON 配置中的 %s 失败：%v", asset.Name, err),
			fmt.Sprintf("failed to update %s in JSON config: %v", asset.Name, err)))
	}
	return updated, nil
}

func resolveJSONMCPPath(data []byte, asset model.AIAsset, knownScopeKey string) ([]string, string, error) {
	if strings.HasPrefix(knownScopeKey, "project:") {
		projPath := strings.TrimPrefix(knownScopeKey, "project:")
		p := []string{"projects", projPath, "mcpServers", asset.Name}
		if _, _, err := locateJSONObject(data, p...); err == nil {
			return p, knownScopeKey, nil
		}
	}

	if strings.EqualFold(filepath.Base(asset.ConfigPath), ".claude.json") {
		var root struct {
			MCPServers map[string]json.RawMessage `json:"mcpServers"`
			Projects   map[string]struct {
				MCPServers map[string]json.RawMessage `json:"mcpServers"`
			} `json:"projects"`
		}
		if err := json.Unmarshal(data, &root); err != nil {
			return nil, "", err
		}

		// 1. Exact ID match for top-level mcpServers.
		if asset.ID != "" && asset.ID == stableAIID("ai:claude:mcp", asset.Name, asset.ConfigPath, "") {
			if _, ok := root.MCPServers[asset.Name]; ok {
				return []string{"mcpServers", asset.Name}, "", nil
			}
		}

		// 2. Exact ID match for project-scoped entry.
		for projPath := range root.Projects {
			if asset.ID != "" && asset.ID == stableAIID("ai:claude:mcp", asset.Name, asset.ConfigPath, "project:"+projPath) {
				if _, ok := root.Projects[projPath].MCPServers[asset.Name]; ok {
					return []string{"projects", projPath, "mcpServers", asset.Name}, "project:" + projPath, nil
				}
			}
		}

		// 3. Scope hint in Notes.
		for projPath := range root.Projects {
			if strings.Contains(asset.Notes, "project:"+projPath) || strings.Contains(asset.Notes, "项目级配置："+projPath) {
				if _, ok := root.Projects[projPath].MCPServers[asset.Name]; ok {
					return []string{"projects", projPath, "mcpServers", asset.Name}, "project:" + projPath, nil
				}
			}
		}

		// 4. Fallback: top-level first, then project-scoped.
		if _, ok := root.MCPServers[asset.Name]; ok {
			return []string{"mcpServers", asset.Name}, "", nil
		}
		for projPath, proj := range root.Projects {
			if _, ok := proj.MCPServers[asset.Name]; ok {
				return []string{"projects", projPath, "mcpServers", asset.Name}, "project:" + projPath, nil
			}
		}
		return nil, "", errMCPEntryNotFound
	}

	for _, rootKey := range []string{"mcpServers", "mcp_servers"} {
		p := []string{rootKey, asset.Name}
		if _, _, err := locateJSONObject(data, p...); err == nil {
			return p, knownScopeKey, nil
		}
	}
	return nil, "", errMCPEntryNotFound
}

func (m *MCPManager) discoverWrappedByAssetID(assetID string) (mcpWrapRecord, bool) {
	if m.homeDir == "" {
		return mcpWrapRecord{}, false
	}

	type cfgCandidate struct {
		client string
		path   string
	}
	candidates := []cfgCandidate{
		{"antigravity", filepath.Join(m.homeDir, ".gemini", "antigravity", "mcp_config.json")},
		{"antigravity", filepath.Join(m.homeDir, ".gemini", "config", "mcp.json")},
		{"claude", filepath.Join(m.homeDir, ".claude.json")},
		{"claude", filepath.Join(m.homeDir, ".claude", "settings.json")},
		{"claude", filepath.Join(m.homeDir, "Library", "Application Support", "Claude", "claude_desktop_config.json")},
		{"cursor", filepath.Join(m.homeDir, ".cursor", "mcp.json")},
		{"codex", filepath.Join(m.homeDir, ".codex", "config.toml")},
		{"codex", filepath.Join(m.homeDir, ".codex", "config.json")},
		{"windsurf", filepath.Join(m.homeDir, ".codeium", "windsurf", "mcp_config.json")},
	}

	for _, c := range candidates {
		data, err := os.ReadFile(c.path)
		if err != nil {
			continue
		}
		if strings.HasSuffix(strings.ToLower(c.path), ".toml") {
			servers := parseAllTOMLMCPServers(data)
			for name, srv := range servers {
				if stableAIID("ai:"+c.client+":mcp", name, c.path, "") == assetID {
					if wrapped, preset, _, origCmd, origArgs := parseWrappedCommand(srv.command, srv.args, m.binaryPath); wrapped {
						return mcpWrapRecord{
							AssetID:         assetID,
							Client:          c.client,
							Name:            name,
							ConfigPath:      c.path,
							Preset:          preset,
							OriginalCommand: origCmd,
							OriginalArgs:    origArgs,
						}, true
					}
				}
			}
			continue
		}

		if !json.Valid(data) {
			continue
		}
		if strings.EqualFold(filepath.Base(c.path), ".claude.json") {
			var root struct {
				MCPServers map[string]json.RawMessage `json:"mcpServers"`
				Projects   map[string]struct {
					MCPServers map[string]json.RawMessage `json:"mcpServers"`
				} `json:"projects"`
			}
			if json.Unmarshal(data, &root) == nil {
				if rec, ok := matchJSONServerMap(root.MCPServers, c.client, c.path, "", assetID, m.binaryPath); ok {
					return rec, true
				}
				for projPath, proj := range root.Projects {
					if rec, ok := matchJSONServerMap(proj.MCPServers, c.client, c.path, "project:"+projPath, assetID, m.binaryPath); ok {
						return rec, true
					}
				}
			}
			continue
		}

		var root struct {
			MCPServers      map[string]json.RawMessage `json:"mcpServers"`
			MCPServersSnake map[string]json.RawMessage `json:"mcp_servers"`
		}
		if json.Unmarshal(data, &root) == nil {
			if rec, ok := matchJSONServerMap(root.MCPServers, c.client, c.path, "", assetID, m.binaryPath); ok {
				return rec, true
			}
			if rec, ok := matchJSONServerMap(root.MCPServersSnake, c.client, c.path, "", assetID, m.binaryPath); ok {
				return rec, true
			}
		}
	}
	return mcpWrapRecord{}, false
}

func matchJSONServerMap(m map[string]json.RawMessage, client, cfgPath, scopeKey, targetID, binaryPath string) (mcpWrapRecord, bool) {
	for name, raw := range m {
		if stableAIID("ai:"+client+":mcp", name, cfgPath, scopeKey) != targetID {
			continue
		}
		var dto struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		}
		if json.Unmarshal(raw, &dto) != nil {
			continue
		}
		if wrapped, preset, _, origCmd, origArgs := parseWrappedCommand(dto.Command, dto.Args, binaryPath); wrapped {
			return mcpWrapRecord{
				AssetID:         targetID,
				Client:          client,
				Name:            name,
				ConfigPath:      cfgPath,
				ScopeKey:        scopeKey,
				Preset:          preset,
				OriginalCommand: origCmd,
				OriginalArgs:    origArgs,
			}, true
		}
	}
	return mcpWrapRecord{}, false
}

func stableAIID(prefix string, parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	sum := hex.EncodeToString(h.Sum(nil))[:12]
	return fmt.Sprintf("%s:%s", prefix, sum)
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func marshalJSONNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func marshalJSONIndentNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// --- Surgical JSON Editor ---

func rewriteJSONServerObject(data []byte, path []string, newCmd string, newArgs []string) ([]byte, error) {
	objStart, _, err := locateJSONObject(data, path...)
	if err != nil {
		return nil, err
	}
	_, members, err := parseJSONObjectMembers(data, objStart)
	if err != nil {
		return nil, err
	}

	var cmdMember, argsMember *jsonMember
	for i := range members {
		switch members[i].Key {
		case "command":
			cmdMember = &members[i]
		case "args":
			argsMember = &members[i]
		}
	}
	if cmdMember == nil {
		return nil, errors.New("server entry missing command field")
	}

	cmdJSON, err := marshalJSONNoEscape(newCmd)
	if err != nil {
		return nil, err
	}
	argsSlice := newArgs
	if argsSlice == nil {
		argsSlice = []string{}
	}
	argsJSON, err := marshalJSONNoEscape(argsSlice)
	if err != nil {
		return nil, err
	}

	type patch struct {
		start int
		end   int
		rep   []byte
	}
	var patches []patch
	patches = append(patches, patch{start: cmdMember.ValStart, end: cmdMember.ValEnd, rep: cmdJSON})

	if argsMember != nil {
		patches = append(patches, patch{start: argsMember.ValStart, end: argsMember.ValEnd, rep: argsJSON})
	} else {
		insertText := buildInsertedJSONArgs(data, objStart, cmdMember.KeyStart, argsJSON)
		patches = append(patches, patch{start: cmdMember.ValEnd, end: cmdMember.ValEnd, rep: insertText})
	}

	// Sort patches ascending by start offset (there are at most 2 non-overlapping patches).
	if len(patches) == 2 && patches[0].start > patches[1].start {
		patches[0], patches[1] = patches[1], patches[0]
	}

	var out bytes.Buffer
	out.Grow(len(data) + 64)
	cursor := 0
	for _, p := range patches {
		out.Write(data[cursor:p.start])
		out.Write(p.rep)
		cursor = p.end
	}
	out.Write(data[cursor:])

	res := out.Bytes()
	if !json.Valid(res) {
		return nil, errors.New("surgical JSON edit produced invalid JSON")
	}
	return res, nil
}

func buildInsertedJSONArgs(data []byte, objStart, keyStart int, argsJSON []byte) []byte {
	// Check if server object spans multiple lines before keyStart.
	if idx := bytes.LastIndexByte(data[:keyStart], '\n'); idx >= objStart {
		indent := data[idx+1 : keyStart]
		lineSep := "\n"
		if idx > 0 && data[idx-1] == '\r' {
			lineSep = "\r\n"
		}
		return []byte(fmt.Sprintf(",%s%s\"args\": %s", lineSep, string(indent), string(argsJSON)))
	}
	return []byte(fmt.Sprintf(`, "args": %s`, string(argsJSON)))
}

func locateJSONObject(data []byte, path ...string) (int, int, error) {
	if len(path) == 0 {
		return 0, 0, errMCPEntryNotFound
	}
	cur := skipJSONWS(data, 0)
	if cur >= len(data) || data[cur] != '{' {
		return 0, 0, errors.New("JSON root is not an object")
	}

	for _, key := range path {
		_, members, err := parseJSONObjectMembers(data, cur)
		if err != nil {
			return 0, 0, err
		}
		found := false
		for _, m := range members {
			if m.Key == key {
				if m.ValStart >= len(data) || data[m.ValStart] != '{' {
					return 0, 0, errMCPEntryNotFound
				}
				cur = m.ValStart
				found = true
				break
			}
		}
		if !found {
			return 0, 0, errMCPEntryNotFound
		}
	}

	objEnd, _, err := parseJSONObjectMembers(data, cur)
	if err != nil {
		return 0, 0, err
	}
	return cur, objEnd, nil
}

func skipJSONWS(data []byte, i int) int {
	for i < len(data) {
		switch data[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

func parseJSONString(data []byte, i int) (string, int, error) {
	if i >= len(data) || data[i] != '"' {
		return "", i, errors.New("expected JSON string")
	}
	start := i
	i++
	escaped := false
	for i < len(data) {
		b := data[i]
		if escaped {
			escaped = false
			i++
			continue
		}
		if b == '\\' {
			escaped = true
			i++
			continue
		}
		if b == '"' {
			end := i + 1
			var s string
			if err := json.Unmarshal(data[start:end], &s); err != nil {
				return "", end, err
			}
			return s, end, nil
		}
		i++
	}
	return "", i, errors.New("unterminated JSON string")
}

func skipJSONValue(data []byte, i int) (int, error) {
	if i >= len(data) {
		return i, errors.New("unexpected end of JSON value")
	}
	switch data[i] {
	case '"':
		_, end, err := parseJSONString(data, i)
		return end, err
	case '{', '[':
		depth := 0
		inStr := false
		escaped := false
		for i < len(data) {
			b := data[i]
			if inStr {
				if escaped {
					escaped = false
				} else if b == '\\' {
					escaped = true
				} else if b == '"' {
					inStr = false
				}
				i++
				continue
			}
			switch b {
			case '"':
				inStr = true
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return i + 1, nil
				}
			}
			i++
		}
		return i, errors.New("unterminated JSON container")
	default:
		for i < len(data) {
			switch data[i] {
			case ',', '}', ']', ' ', '\t', '\r', '\n':
				return i, nil
			}
			i++
		}
		return i, nil
	}
}

func parseJSONObjectMembers(data []byte, objStart int) (int, []jsonMember, error) {
	if objStart >= len(data) || data[objStart] != '{' {
		return 0, nil, errors.New("expected JSON object")
	}
	i := skipJSONWS(data, objStart+1)
	if i < len(data) && data[i] == '}' {
		return i + 1, nil, nil
	}

	var members []jsonMember
	for i < len(data) {
		i = skipJSONWS(data, i)
		keyStart := i
		key, afterKey, err := parseJSONString(data, keyStart)
		if err != nil {
			return 0, nil, err
		}
		i = skipJSONWS(data, afterKey)
		if i >= len(data) || data[i] != ':' {
			return 0, nil, errors.New("expected ':' after JSON key")
		}
		valStart := skipJSONWS(data, i+1)
		valEnd, err := skipJSONValue(data, valStart)
		if err != nil {
			return 0, nil, err
		}
		members = append(members, jsonMember{
			Key:      key,
			KeyStart: keyStart,
			ValStart: valStart,
			ValEnd:   valEnd,
		})
		i = skipJSONWS(data, valEnd)
		if i < len(data) && data[i] == ',' {
			i++
			continue
		}
		if i < len(data) && data[i] == '}' {
			return i + 1, members, nil
		}
		return 0, nil, errors.New("expected ',' or '}' in JSON object")
	}
	return 0, nil, errors.New("unterminated JSON object")
}

// --- Surgical Codex TOML Editor ---

type tomlServerInfo struct {
	command string
	args    []string
}

func readTOMLMCPServer(data []byte, serverName string) (string, []string, bool) {
	servers := parseAllTOMLMCPServers(data)
	srv, ok := servers[serverName]
	if !ok {
		return "", nil, false
	}
	return srv.command, srv.args, true
}

func parseAllTOMLMCPServers(data []byte) map[string]tomlServerInfo {
	servers := make(map[string]tomlServerInfo)
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(text, "\n")

	currentServer := ""
	inMCPServersRoot := false
	inTargetFields := false

	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(stripTOMLComment(lines[i]))
		if trimmed == "" {
			continue
		}

		if strings.HasPrefix(trimmed, "[") && !strings.HasPrefix(trimmed, "[[") {
			if endIdx := strings.LastIndex(trimmed, "]"); endIdx > 0 {
				header := strings.TrimSpace(trimmed[1:endIdx])
				parts := splitTOMLDottedKey(header)
				currentServer = ""
				inMCPServersRoot = false
				inTargetFields = false
				if len(parts) == 1 && parts[0] == "mcp_servers" {
					inMCPServersRoot = true
				} else if len(parts) == 2 && parts[0] == "mcp_servers" && parts[1] != "" {
					currentServer = parts[1]
					inTargetFields = true
					if _, exists := servers[currentServer]; !exists {
						servers[currentServer] = tomlServerInfo{}
					}
				}
			}
			continue
		}

		eqIdx := indexTOMLEquals(trimmed)
		if eqIdx <= 0 {
			continue
		}
		key := unquoteTOMLString(strings.TrimSpace(trimmed[:eqIdx]))
		val := strings.TrimSpace(trimmed[eqIdx+1:])
		for needsTOMLContinuation(val) && i+1 < len(lines) {
			i++
			next := strings.TrimSpace(stripTOMLComment(lines[i]))
			if next != "" {
				val += " " + next
			}
		}

		if inMCPServersRoot && strings.HasPrefix(val, "{") && strings.HasSuffix(val, "}") {
			cmd, args := parseTOMLInlineMCPServer(val)
			if key != "" {
				servers[key] = tomlServerInfo{command: cmd, args: args}
			}
			continue
		}

		if !inTargetFields || currentServer == "" {
			continue
		}
		srv := servers[currentServer]
		switch key {
		case "command":
			srv.command = unquoteTOMLString(val)
		case "args":
			srv.args = parseTOMLStringArray(val)
		}
		servers[currentServer] = srv
	}
	return servers
}

func rewriteTOMLMCPServer(data []byte, serverName, newCmd string, newArgs []string) ([]byte, error) {
	if strings.TrimSpace(serverName) == "" {
		return nil, errMCPEntryNotFound
	}
	lineSep := "\n"
	if bytes.Contains(data, []byte("\r\n")) {
		lineSep = "\r\n"
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(text, "\n")

	inTargetSection := false
	inMCPServersRoot := false
	foundSection := false
	cmdLineIdx := -1
	cmdIndent := ""
	argsStartIdx := -1
	argsEndIdx := -1
	argsIndent := ""

	for i := 0; i < len(lines); i++ {
		rawLine := lines[i]
		trimmed := strings.TrimSpace(stripTOMLComment(rawLine))
		if trimmed == "" {
			continue
		}

		if strings.HasPrefix(trimmed, "[") && !strings.HasPrefix(trimmed, "[[") {
			if endIdx := strings.LastIndex(trimmed, "]"); endIdx > 0 {
				header := strings.TrimSpace(trimmed[1:endIdx])
				parts := splitTOMLDottedKey(header)
				if inTargetSection {
					break
				}
				inMCPServersRoot = len(parts) == 1 && parts[0] == "mcp_servers"
				inTargetSection = len(parts) == 2 && parts[0] == "mcp_servers" && parts[1] == serverName
				if inTargetSection {
					foundSection = true
				}
			}
			continue
		}

		if inMCPServersRoot {
			if eq := indexTOMLEquals(trimmed); eq > 0 {
				k := unquoteTOMLString(strings.TrimSpace(trimmed[:eq]))
				if k == serverName {
					startIdx := i
					val := strings.TrimSpace(trimmed[eq+1:])
					for needsTOMLContinuation(val) && i+1 < len(lines) {
						i++
						next := strings.TrimSpace(stripTOMLComment(lines[i]))
						if next != "" {
							val += " " + next
						}
					}
					indent := leadingWhitespace(rawLine)
					updatedInline, err := rewriteTOMLInlineTable(val, newCmd, newArgs)
					if err != nil {
						return nil, err
					}
					replacementLine := fmt.Sprintf("%s%s = %s", indent, formatTOMLKey(serverName), updatedInline)
					out := make([]string, 0, len(lines)-(i-startIdx))
					out = append(out, lines[:startIdx]...)
					out = append(out, replacementLine)
					out = append(out, lines[i+1:]...)
					return []byte(strings.Join(out, lineSep)), nil
				}
			}
			continue
		}

		if !inTargetSection {
			continue
		}

		if eq := indexTOMLEquals(trimmed); eq > 0 {
			k := unquoteTOMLString(strings.TrimSpace(trimmed[:eq]))
			val := strings.TrimSpace(trimmed[eq+1:])
			startIdx := i
			for needsTOMLContinuation(val) && i+1 < len(lines) {
				i++
				next := strings.TrimSpace(stripTOMLComment(lines[i]))
				if next != "" {
					val += " " + next
				}
			}
			switch k {
			case "command":
				cmdLineIdx = startIdx
				cmdIndent = leadingWhitespace(rawLine)
			case "args":
				argsStartIdx = startIdx
				argsEndIdx = i
				argsIndent = leadingWhitespace(rawLine)
			}
		}
	}

	if !foundSection || cmdLineIdx < 0 {
		return nil, errMCPEntryNotFound
	}

	newCmdLine := fmt.Sprintf("%scommand = %s", cmdIndent, formatTOMLString(newCmd))
	newArgsLine := fmt.Sprintf("%sargs = %s", firstNonEmptyString(argsIndent, cmdIndent), formatTOMLStringArray(newArgs))

	out := make([]string, 0, len(lines)+1)
	for i := 0; i < len(lines); i++ {
		if i == cmdLineIdx {
			out = append(out, newCmdLine)
			if argsStartIdx < 0 {
				out = append(out, newArgsLine)
			}
			continue
		}
		if argsStartIdx >= 0 && i == argsStartIdx {
			out = append(out, newArgsLine)
			i = argsEndIdx
			continue
		}
		out = append(out, lines[i])
	}

	return []byte(strings.Join(out, lineSep)), nil
}

func parseTOMLInlineMCPServer(val string) (string, []string) {
	inner := strings.TrimSpace(val)
	if !strings.HasPrefix(inner, "{") || !strings.HasSuffix(inner, "}") {
		return "", nil
	}
	pairs := splitTOMLTopLevel(inner[1:len(inner)-1], ',')
	var cmd string
	var args []string
	for _, pair := range pairs {
		eq := indexTOMLEquals(pair)
		if eq <= 0 {
			continue
		}
		k := unquoteTOMLString(strings.TrimSpace(pair[:eq]))
		v := strings.TrimSpace(pair[eq+1:])
		switch k {
		case "command":
			cmd = unquoteTOMLString(v)
		case "args":
			args = parseTOMLStringArray(v)
		}
	}
	return cmd, args
}

func rewriteTOMLInlineTable(val, newCmd string, newArgs []string) (string, error) {
	trimmed := strings.TrimSpace(val)
	if !strings.HasPrefix(trimmed, "{") || !strings.HasSuffix(trimmed, "}") {
		return "", errors.New("expected TOML inline table")
	}
	pairs := splitTOMLTopLevel(trimmed[1:len(trimmed)-1], ',')
	outPairs := make([]string, 0, len(pairs)+1)
	sawCmd := false
	sawArgs := false
	for _, pair := range pairs {
		eq := indexTOMLEquals(pair)
		if eq <= 0 {
			continue
		}
		k := unquoteTOMLString(strings.TrimSpace(pair[:eq]))
		switch k {
		case "command":
			sawCmd = true
			outPairs = append(outPairs, fmt.Sprintf("command = %s", formatTOMLString(newCmd)))
			if !sawArgs {
				// Placeholder handled below if args wasn't present elsewhere.
			}
		case "args":
			sawArgs = true
			outPairs = append(outPairs, fmt.Sprintf("args = %s", formatTOMLStringArray(newArgs)))
		default:
			outPairs = append(outPairs, strings.TrimSpace(pair))
		}
	}
	if !sawCmd {
		return "", errors.New("inline MCP server missing command")
	}
	if !sawArgs {
		outPairs = append(outPairs, fmt.Sprintf("args = %s", formatTOMLStringArray(newArgs)))
	}
	return "{ " + strings.Join(outPairs, ", ") + " }", nil
}

func splitTOMLTopLevel(s string, sep rune) []string {
	var out []string
	var cur strings.Builder
	var inQuote rune
	escaped := false
	bracketDepth := 0
	braceDepth := 0

	for _, r := range s {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if inQuote == '"' && r == '\\' {
			cur.WriteRune(r)
			escaped = true
			continue
		}
		if inQuote != 0 {
			cur.WriteRune(r)
			if r == inQuote {
				inQuote = 0
			}
			continue
		}
		switch r {
		case '"', '\'':
			inQuote = r
			cur.WriteRune(r)
		case '[':
			bracketDepth++
			cur.WriteRune(r)
		case ']':
			bracketDepth--
			cur.WriteRune(r)
		case '{':
			braceDepth++
			cur.WriteRune(r)
		case '}':
			braceDepth--
			cur.WriteRune(r)
		default:
			if r == sep && bracketDepth == 0 && braceDepth == 0 {
				if part := strings.TrimSpace(cur.String()); part != "" {
					out = append(out, part)
				}
				cur.Reset()
				continue
			}
			cur.WriteRune(r)
		}
	}
	if part := strings.TrimSpace(cur.String()); part != "" {
		out = append(out, part)
	}
	return out
}

func formatTOMLKey(k string) string {
	if k != "" && isBareTOMLKey(k) {
		return k
	}
	return formatTOMLString(k)
}

func isBareTOMLKey(k string) bool {
	for _, r := range k {
		isAZ := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		is09 := r >= '0' && r <= '9'
		if !isAZ && !is09 && r != '_' && r != '-' {
			return false
		}
	}
	return true
}

func formatTOMLString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func formatTOMLStringArray(items []string) string {
	if len(items) == 0 {
		return "[]"
	}
	parts := make([]string, len(items))
	for i, item := range items {
		parts[i] = formatTOMLString(item)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func leadingWhitespace(s string) string {
	for i, r := range s {
		if r != ' ' && r != '\t' {
			return s[:i]
		}
	}
	return s
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func stripTOMLComment(line string) string {
	var inQuote rune
	escaped := false
	for i, r := range line {
		if escaped {
			escaped = false
			continue
		}
		if inQuote == '"' && r == '\\' {
			escaped = true
			continue
		}
		if inQuote != 0 {
			if r == inQuote {
				inQuote = 0
			}
			continue
		}
		if r == '"' || r == '\'' {
			inQuote = r
			continue
		}
		if r == '#' {
			return line[:i]
		}
	}
	return line
}

func indexTOMLEquals(line string) int {
	var inQuote rune
	escaped := false
	for i, r := range line {
		if escaped {
			escaped = false
			continue
		}
		if inQuote == '"' && r == '\\' {
			escaped = true
			continue
		}
		if inQuote != 0 {
			if r == inQuote {
				inQuote = 0
			}
			continue
		}
		if r == '"' || r == '\'' {
			inQuote = r
			continue
		}
		if r == '=' {
			return i
		}
	}
	return -1
}

func needsTOMLContinuation(val string) bool {
	if !strings.HasPrefix(val, "[") && !strings.HasPrefix(val, "{") {
		return false
	}
	var inQuote rune
	escaped := false
	bracketDepth := 0
	braceDepth := 0
	for _, r := range val {
		if escaped {
			escaped = false
			continue
		}
		if inQuote == '"' && r == '\\' {
			escaped = true
			continue
		}
		if inQuote != 0 {
			if r == inQuote {
				inQuote = 0
			}
			continue
		}
		switch r {
		case '"', '\'':
			inQuote = r
		case '[':
			bracketDepth++
		case ']':
			bracketDepth--
		case '{':
			braceDepth++
		case '}':
			braceDepth--
		}
	}
	return bracketDepth > 0 || braceDepth > 0
}

func splitTOMLDottedKey(s string) []string {
	var parts []string
	var cur strings.Builder
	var inQuote rune
	escaped := false

	for _, r := range s {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if inQuote == '"' && r == '\\' {
			escaped = true
			continue
		}
		if inQuote != 0 {
			if r == inQuote {
				inQuote = 0
			} else {
				cur.WriteRune(r)
			}
			continue
		}
		if r == '"' || r == '\'' {
			inQuote = r
			continue
		}
		if r == '.' {
			parts = append(parts, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		parts = append(parts, strings.TrimSpace(cur.String()))
	}
	return parts
}

func unquoteTOMLString(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		inner := s[1 : len(s)-1]
		inner = strings.ReplaceAll(inner, `\"`, `"`)
		inner = strings.ReplaceAll(inner, `\\`, `\`)
		inner = strings.ReplaceAll(inner, `\n`, "\n")
		inner = strings.ReplaceAll(inner, `\r`, "\r")
		inner = strings.ReplaceAll(inner, `\t`, "\t")
		return inner
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return s[1 : len(s)-1]
	}
	return s
}

func parseTOMLStringArray(s string) []string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil
	}
	inner := s[1 : len(s)-1]
	var out []string
	var cur strings.Builder
	var inQuote rune
	escaped := false
	hasToken := false

	flush := func() {
		tok := strings.TrimSpace(cur.String())
		if hasToken || tok != "" {
			out = append(out, unquoteTOMLString(tok))
		}
		cur.Reset()
		hasToken = false
	}

	for _, r := range inner {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if inQuote == '"' && r == '\\' {
			cur.WriteRune(r)
			escaped = true
			continue
		}
		if inQuote != 0 {
			cur.WriteRune(r)
			if r == inQuote {
				inQuote = 0
			}
			continue
		}
		if r == '"' || r == '\'' {
			inQuote = r
			hasToken = true
			cur.WriteRune(r)
			continue
		}
		if r == ',' {
			flush()
			continue
		}
		if r != ' ' && r != '\t' && r != '\r' && r != '\n' {
			hasToken = true
		}
		cur.WriteRune(r)
	}
	flush()
	return out
}
