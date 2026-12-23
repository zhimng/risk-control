package cleanup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"riskcontrol/internal/config"
	"riskcontrol/internal/filelock"
	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

const (
	backupsSubdir    = "backups"
	manifestFileName = "manifest.json"
)

// Options configures the safe cleanup and backup restore Manager.
type Options struct {
	StateDir string
	HomeDir  string // defaults to os.UserHomeDir()
	RootDir  string // defaults to "/"
}

// Manager plans, previews, executes, lists, and restores safe cleanups.
type Manager struct {
	mu       sync.Mutex
	stateDir string
	homeDir  string
	rootDir  string
	runCmd   func(ctx context.Context, name string, args ...string) ([]byte, error)
}

type plannedItem struct {
	item       model.CleanupItem
	targetPath string
	canRestore bool
	aiAsset    *model.AIAsset
	swAsset    *model.SoftwareAsset
	notes      []string
}

type backupManifest struct {
	Meta    model.BackupMeta `json:"meta"`
	Entries []backupEntry    `json:"entries"`
}

type backupEntry struct {
	Domain       string `json:"domain"`
	AssetID      string `json:"asset_id"`
	Name         string `json:"name"`
	Operation    string `json:"operation"`
	OriginalPath string `json:"original_path"`
	BackupRel    string `json:"backup_rel,omitempty"`
	SizeBytes    int64  `json:"size_bytes,omitempty"`
	Mode         uint32 `json:"mode,omitempty"`
	IsDir        bool   `json:"is_dir,omitempty"`
	IsSymlink    bool   `json:"is_symlink,omitempty"`
	LinkTarget   string `json:"link_target,omitempty"`
}

// NewManager creates a safe cleanup Manager rooted at opts.StateDir.
func NewManager(opts Options) (*Manager, error) {
	stateDir := strings.TrimSpace(opts.StateDir)
	if stateDir == "" {
		resolved, err := config.ResolveStateDir()
		if err != nil {
			return nil, fmt.Errorf("resolve state dir: %w", err)
		}
		stateDir = resolved
	}
	stateDir = filepath.Clean(stateDir)

	homeDir := strings.TrimSpace(opts.HomeDir)
	if homeDir == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil {
			homeDir = os.Getenv("HOME")
		}
	}
	if homeDir != "" {
		homeDir = filepath.Clean(homeDir)
	}

	rootDir := strings.TrimSpace(opts.RootDir)
	if rootDir == "" {
		rootDir = "/"
	}
	rootDir = filepath.Clean(rootDir)

	backupsDir := filepath.Join(stateDir, backupsSubdir)
	if err := os.MkdirAll(backupsDir, 0o700); err != nil {
		return nil, fmt.Errorf("create backups dir %s: %w", backupsDir, err)
	}
	_ = os.Chmod(stateDir, 0o700)
	_ = os.Chmod(backupsDir, 0o700)

	return &Manager{
		stateDir: stateDir,
		homeDir:  homeDir,
		rootDir:  rootDir,
		runCmd:   defaultRunCmd,
	}, nil
}

func defaultRunCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	return cmd.CombinedOutput()
}

func (m *Manager) backupsDir() string {
	return filepath.Join(m.stateDir, backupsSubdir)
}

// Preview computes a non-destructive cleanup plan for req against report.
func (m *Manager) Preview(ctx context.Context, report *model.ScanReport, req model.CleanupRequest, lang string) (*model.CleanupPlan, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	resolvedLang := resolveLang(lang, report)
	plan, _, err := m.buildPlan(report, req, resolvedLang)
	if err != nil {
		return nil, err
	}
	return plan, nil
}

// Execute performs the cleanup described by req, backing up files before mutation.
func (m *Manager) Execute(ctx context.Context, report *model.ScanReport, req model.CleanupRequest, lang string) (*model.CleanupResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	resolvedLang := resolveLang(lang, report)

	m.mu.Lock()
	defer m.mu.Unlock()

	plan, planned, err := m.buildPlan(report, req, resolvedLang)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	if len(planned) == 0 {
		return &model.CleanupResult{
			Success:     true,
			Action:      req.Action,
			Message:     i18n.Pick(resolvedLang, "未发现可清理的目标资产", "no matching assets to clean"),
			CompletedAt: now,
		}, nil
	}

	if !plan.CanRestore && len(planned) == 1 && planned[0].item.Operation == "uninstall_cmd" {
		return m.executeUninstallCmd(ctx, planned[0], req.Action, resolvedLang)
	}

	if err := os.MkdirAll(m.backupsDir(), 0o700); err != nil {
		return nil, fmt.Errorf("ensure backups dir: %w", err)
	}

	backupID := m.uniqueBackupID(now)
	backupDir := filepath.Join(m.backupsDir(), backupID)
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return nil, fmt.Errorf("create backup dir: %w", err)
	}
	cleanupBackupOnErr := true
	defer func() {
		if cleanupBackupOnErr {
			_ = os.RemoveAll(backupDir)
		}
	}()

	entries := make([]backupEntry, 0, len(planned))
	var reclaimed int64

	rollbackApplied := func() {
		for i := len(entries) - 1; i >= 0; i-- {
			_ = m.restoreEntry(backupDir, entries[i], resolvedLang)
		}
	}

	for idx, p := range planned {
		if err := ctx.Err(); err != nil {
			rollbackApplied()
			return nil, err
		}

		var entry backupEntry
		var opErr error
		switch p.item.Operation {
		case "quarantine_move":
			entry, opErr = m.applyQuarantineMove(backupDir, idx, p, resolvedLang)
		case "edit_config":
			entry, opErr = m.applyEditConfig(backupDir, idx, p, resolvedLang)
		default:
			opErr = fmt.Errorf("%s", i18n.Pick(resolvedLang,
				fmt.Sprintf("不支持的清理操作：%s", p.item.Operation),
				fmt.Sprintf("unsupported cleanup operation: %s", p.item.Operation)))
		}
		if opErr != nil {
			rollbackApplied()
			return nil, opErr
		}
		entries = append(entries, entry)
		reclaimed += entry.SizeBytes
	}

	summary := buildBackupSummary(req, planned, resolvedLang)
	manifest := backupManifest{
		Meta: model.BackupMeta{
			ID:        backupID,
			CreatedAt: now,
			Action:    req.Action,
			Summary:   summary,
			ItemCount: len(entries),
			SizeBytes: reclaimed,
			Restored:  false,
		},
		Entries: entries,
	}

	if err := writeManifestAtomic(backupDir, manifest); err != nil {
		rollbackApplied()
		return nil, err
	}

	cleanupBackupOnErr = false
	return &model.CleanupResult{
		Success:        true,
		Action:         req.Action,
		BackupID:       backupID,
		BackupPath:     backupDir,
		ReclaimedBytes: reclaimed,
		CleanedCount:   len(entries),
		Message: i18n.Pick(resolvedLang,
			fmt.Sprintf("已完成清理（共 %d 项），备份编号：%s", len(entries), backupID),
			fmt.Sprintf("cleaned %d item(s); backup ID: %s", len(entries), backupID)),
		CompletedAt: time.Now().UTC(),
	}, nil
}

// ListBackups returns all saved backup metadata ordered newest-first.
func (m *Manager) ListBackups() ([]model.BackupMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	entries, err := os.ReadDir(m.backupsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []model.BackupMeta{}, nil
		}
		return nil, fmt.Errorf("read backups dir: %w", err)
	}

	metas := make([]model.BackupMeta, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		manifestPath := filepath.Join(m.backupsDir(), entry.Name(), manifestFileName)
		mf, err := readManifest(manifestPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		metas = append(metas, mf.Meta)
	}

	sort.Slice(metas, func(i, j int) bool {
		if !metas[i].CreatedAt.Equal(metas[j].CreatedAt) {
			return metas[i].CreatedAt.After(metas[j].CreatedAt)
		}
		return metas[i].ID > metas[j].ID
	})
	return metas, nil
}

// Restore restores a previously created backup byte-for-byte and marks Restored=true.
func (m *Manager) Restore(backupID string, lang string) (*model.CleanupResult, error) {
	resolvedLang := i18n.Normalize(lang)
	cleanID := filepath.Base(strings.TrimSpace(backupID))
	if cleanID == "" || cleanID == "." || cleanID == ".." || cleanID != backupID {
		return nil, fmt.Errorf("%s", i18n.Pick(resolvedLang,
			fmt.Sprintf("无效的备份编号：%q", backupID),
			fmt.Sprintf("invalid backup ID: %q", backupID)))
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	backupDir := filepath.Join(m.backupsDir(), cleanID)
	manifestPath := filepath.Join(backupDir, manifestFileName)
	mf, err := readManifest(manifestPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%s", i18n.Pick(resolvedLang,
				fmt.Sprintf("未找到备份：%s", cleanID),
				fmt.Sprintf("backup not found: %s", cleanID)))
		}
		return nil, err
	}

	if mf.Meta.Restored {
		return nil, fmt.Errorf("%s", i18n.Pick(resolvedLang,
			fmt.Sprintf("备份 %s 已经恢复过，无法重复恢复", cleanID),
			fmt.Sprintf("backup %s has already been restored", cleanID)))
	}
	if len(mf.Entries) == 0 {
		return nil, fmt.Errorf("%s", i18n.Pick(resolvedLang,
			fmt.Sprintf("备份 %s 不包含可恢复的条目", cleanID),
			fmt.Sprintf("backup %s contains no restorable entries", cleanID)))
	}

	for _, entry := range mf.Entries {
		if err := m.ValidatePath(entry.OriginalPath, resolvedLang); err != nil {
			return nil, err
		}
		if entry.Operation == "quarantine_move" {
			if _, err := os.Lstat(entry.OriginalPath); err == nil {
				return nil, fmt.Errorf("%s", i18n.Pick(resolvedLang,
					fmt.Sprintf("目标路径已存在，无法覆盖恢复：%s", entry.OriginalPath),
					fmt.Sprintf("destination already exists, refusing overwrite on restore: %s", entry.OriginalPath)))
			}
		}
	}

	restoredCount := 0
	for i := len(mf.Entries) - 1; i >= 0; i-- {
		if err := m.restoreEntry(backupDir, mf.Entries[i], resolvedLang); err != nil {
			return nil, err
		}
		restoredCount++
	}

	mf.Meta.Restored = true
	if err := writeManifestAtomic(backupDir, *mf); err != nil {
		return nil, err
	}

	return &model.CleanupResult{
		Success:      true,
		Action:       "restore",
		BackupID:     cleanID,
		BackupPath:   backupDir,
		CleanedCount: restoredCount,
		Message: i18n.Pick(resolvedLang,
			fmt.Sprintf("已从备份 %s 恢复 %d 项内容", cleanID, restoredCount),
			fmt.Sprintf("restored %d item(s) from backup %s", restoredCount, cleanID)),
		CompletedAt: time.Now().UTC(),
	}, nil
}

func (m *Manager) buildPlan(report *model.ScanReport, req model.CleanupRequest, lang string) (*model.CleanupPlan, []plannedItem, error) {
	if report == nil {
		return nil, nil, fmt.Errorf("%s", i18n.Pick(lang, "扫描报告不能为空", "scan report must not be nil"))
	}

	action := strings.TrimSpace(req.Action)
	switch action {
	case "purge_npx_cache":
		return m.planPurgeNPXCache(report, lang)
	case "remove_asset":
		return m.planRemoveAsset(report, req, lang)
	default:
		return nil, nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("不支持的清理动作：%q", req.Action),
			fmt.Sprintf("unsupported cleanup action: %q", req.Action)))
	}
}

func (m *Manager) planPurgeNPXCache(report *model.ScanReport, lang string) (*model.CleanupPlan, []plannedItem, error) {
	type candidate struct {
		asset model.SoftwareAsset
		clean string
	}
	var cands []candidate
	for _, sw := range report.SoftwareAssets {
		if sw.Ecosystem != "npx_cache" {
			continue
		}
		if err := m.ValidatePath(sw.Path, lang); err != nil {
			return nil, nil, err
		}
		cands = append(cands, candidate{
			asset: sw,
			clean: filepath.Clean(sw.Path),
		})
	}

	// Sort shorter paths first so parent ~/.npm/_npx/<hash> supersedes nested node_modules/<pkg>.
	sort.Slice(cands, func(i, j int) bool {
		if len(cands[i].clean) != len(cands[j].clean) {
			return len(cands[i].clean) < len(cands[j].clean)
		}
		return cands[i].clean < cands[j].clean
	})

	var kept []candidate
	for _, c := range cands {
		covered := false
		for _, prev := range kept {
			if isSameOrSubpath(c.clean, prev.clean) {
				covered = true
				break
			}
		}
		if !covered {
			kept = append(kept, c)
		}
	}

	plan := &model.CleanupPlan{
		Action:     "purge_npx_cache",
		Items:      make([]model.CleanupItem, 0, len(kept)),
		CanRestore: len(kept) > 0,
	}
	planned := make([]plannedItem, 0, len(kept))

	for _, c := range kept {
		sw := c.asset
		sizeBytes := computePathSize(c.clean, sw.SizeBytes)
		item := model.CleanupItem{
			Domain:    "software",
			ID:        sw.ID,
			Name:      sw.Name,
			Path:      c.clean,
			Operation: "quarantine_move",
			SizeBytes: sizeBytes,
			Description: i18n.Pick(lang,
				fmt.Sprintf("隔离 npx 缓存目录 %s", sw.Name),
				fmt.Sprintf("Quarantine npx cache entry %s", sw.Name)),
		}
		plan.Items = append(plan.Items, item)
		plan.ReclaimBytes += sizeBytes
		swCopy := sw
		planned = append(planned, plannedItem{
			item:       item,
			targetPath: c.clean,
			canRestore: true,
			swAsset:    &swCopy,
		})
	}

	if len(kept) == 0 {
		plan.Notes = append(plan.Notes, i18n.Pick(lang,
			"当前报告中未发现影子 npx 缓存资产",
			"No shadow npx cache assets found in report"))
	} else {
		plan.Notes = append(plan.Notes, i18n.Pick(lang,
			"所有 npx 缓存文件将移入隔离备份目录，可随时通过恢复功能还原",
			"All npx cache directories will be quarantined to backup storage and can be restored anytime"))
	}

	return plan, planned, nil
}

func (m *Manager) planRemoveAsset(report *model.ScanReport, req model.CleanupRequest, lang string) (*model.CleanupPlan, []plannedItem, error) {
	domain := strings.TrimSpace(req.Domain)
	id := strings.TrimSpace(req.ID)
	if id == "" {
		return nil, nil, fmt.Errorf("%s", i18n.Pick(lang, "资产 ID 不能为空", "asset id must not be empty"))
	}

	switch domain {
	case "software":
		var found *model.SoftwareAsset
		for i := range report.SoftwareAssets {
			if report.SoftwareAssets[i].ID == id {
				found = &report.SoftwareAssets[i]
				break
			}
		}
		if found == nil {
			return nil, nil, fmt.Errorf("%s", i18n.Pick(lang,
				fmt.Sprintf("未找到软件资产：%s", id),
				fmt.Sprintf("software asset not found: %s", id)))
		}
		if err := m.ValidatePath(found.Path, lang); err != nil {
			return nil, nil, err
		}

		cleanPath := filepath.Clean(found.Path)
		switch found.Ecosystem {
		case "npx_cache", "local_bin", "uv_tool", "pipx", "npm_global", "macos_app":
			sizeBytes := computePathSize(cleanPath, found.SizeBytes)
			item := model.CleanupItem{
				Domain:    "software",
				ID:        found.ID,
				Name:      found.Name,
				Path:      cleanPath,
				Operation: "quarantine_move",
				SizeBytes: sizeBytes,
				Description: i18n.Pick(lang,
					fmt.Sprintf("将 %s（%s）移入隔离备份目录", found.Name, found.Ecosystem),
					fmt.Sprintf("Quarantine %s (%s) into backup storage", found.Name, found.Ecosystem)),
			}
			swCopy := *found
			plan := &model.CleanupPlan{
				Action:       "remove_asset",
				Items:        []model.CleanupItem{item},
				ReclaimBytes: sizeBytes,
				CanRestore:   true,
				Notes: []string{
					i18n.Pick(lang,
						"文件将移入隔离备份目录，可字节级完整恢复",
						"Target will be moved into quarantine backup storage and can be restored byte-for-byte"),
				},
			}
			return plan, []plannedItem{{
				item:       item,
				targetPath: cleanPath,
				canRestore: true,
				swAsset:    &swCopy,
			}}, nil

		case "homebrew_formula", "homebrew_cask":
			sizeBytes := computePathSize(cleanPath, found.SizeBytes)
			reinstallCmd := fmt.Sprintf("brew install %s", found.Name)
			item := model.CleanupItem{
				Domain:    "software",
				ID:        found.ID,
				Name:      found.Name,
				Path:      cleanPath,
				Operation: "uninstall_cmd",
				SizeBytes: sizeBytes,
				Description: i18n.Pick(lang,
					fmt.Sprintf("调用 Homebrew 卸载 %s", found.Name),
					fmt.Sprintf("Uninstall %s via Homebrew", found.Name)),
			}
			note := i18n.Pick(lang,
				fmt.Sprintf("Homebrew 卸载不可自动回滚，如需重装请运行：%s", reinstallCmd),
				fmt.Sprintf("Homebrew uninstall cannot be restored automatically; reinstall with: %s", reinstallCmd))
			swCopy := *found
			plan := &model.CleanupPlan{
				Action:       "remove_asset",
				Items:        []model.CleanupItem{item},
				ReclaimBytes: sizeBytes,
				CanRestore:   false,
				Notes:        []string{note},
			}
			return plan, []plannedItem{{
				item:       item,
				targetPath: cleanPath,
				canRestore: false,
				swAsset:    &swCopy,
				notes:      []string{note},
			}}, nil

		default:
			return nil, nil, fmt.Errorf("%s", i18n.Pick(lang,
				fmt.Sprintf("不支持清理该软件生态：%s", found.Ecosystem),
				fmt.Sprintf("unsupported software ecosystem for cleanup: %s", found.Ecosystem)))
		}

	case "ai_asset":
		var found *model.AIAsset
		for i := range report.AIAssets {
			if report.AIAssets[i].ID == id {
				found = &report.AIAssets[i]
				break
			}
		}
		if found == nil {
			return nil, nil, fmt.Errorf("%s", i18n.Pick(lang,
				fmt.Sprintf("未找到 AI 资产：%s", id),
				fmt.Sprintf("AI asset not found: %s", id)))
		}

		op, targetPath, err := m.classifyAIAssetOperation(*found, lang)
		if err != nil {
			return nil, nil, err
		}
		if err := m.ValidatePath(targetPath, lang); err != nil {
			return nil, nil, err
		}

		var sizeBytes int64
		var desc string
		var note string
		if op == "edit_config" {
			desc = i18n.Pick(lang,
				fmt.Sprintf("备份配置文件并精准移除 %s 条目 %s", found.AssetType, found.Name),
				fmt.Sprintf("Back up config and surgically remove %s entry %s", found.AssetType, found.Name))
			note = i18n.Pick(lang,
				"将完整备份原始配置文件并保留其余字段格式，可字节级还原",
				"Original config file will be backed up with sibling fields preserved for byte-exact restore")
		} else {
			sizeBytes = computePathSize(targetPath, 0)
			desc = i18n.Pick(lang,
				fmt.Sprintf("将 %s（%s）移入隔离备份目录", found.Name, found.AssetType),
				fmt.Sprintf("Quarantine %s (%s) into backup storage", found.Name, found.AssetType))
			note = i18n.Pick(lang,
				"目标目录或文件将移入隔离备份目录，可字节级完整恢复",
				"Target directory or file will be quarantined to backup storage for byte-exact restore")
		}

		item := model.CleanupItem{
			Domain:      "ai_asset",
			ID:          found.ID,
			Name:        found.Name,
			Path:        targetPath,
			Operation:   op,
			SizeBytes:   sizeBytes,
			Description: desc,
		}
		aiCopy := *found
		plan := &model.CleanupPlan{
			Action:       "remove_asset",
			Items:        []model.CleanupItem{item},
			ReclaimBytes: sizeBytes,
			CanRestore:   true,
			Notes:        []string{note},
		}
		return plan, []plannedItem{{
			item:       item,
			targetPath: targetPath,
			canRestore: true,
			aiAsset:    &aiCopy,
		}}, nil

	default:
		return nil, nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("不支持的资产域：%q", req.Domain),
			fmt.Sprintf("unsupported asset domain: %q", req.Domain)))
	}
}

func (m *Manager) classifyAIAssetOperation(asset model.AIAsset, lang string) (string, string, error) {
	cleanCfg := filepath.Clean(strings.TrimSpace(asset.ConfigPath))
	switch asset.AssetType {
	case "mcp_server", "hook":
		return "edit_config", cleanCfg, nil
	case "plugin":
		if strings.EqualFold(filepath.Base(cleanCfg), "settings.json") {
			return "edit_config", cleanCfg, nil
		}
		if info, err := os.Lstat(cleanCfg); err == nil && !info.IsDir() && strings.HasSuffix(strings.ToLower(cleanCfg), ".json") {
			if data, readErr := os.ReadFile(cleanCfg); readErr == nil {
				var probe struct {
					EnabledPlugins map[string]any `json:"enabledPlugins"`
				}
				if json.Unmarshal(data, &probe) == nil && len(probe.EnabledPlugins) > 0 {
					return "edit_config", cleanCfg, nil
				}
			}
		}
		return "quarantine_move", cleanCfg, nil
	case "skill":
		return "quarantine_move", cleanCfg, nil
	case "sidecar":
		if filepath.Base(cleanCfg) == "sidecar.json" && filepath.Base(filepath.Dir(filepath.Dir(cleanCfg))) == "sidecars" {
			return "quarantine_move", filepath.Dir(cleanCfg), nil
		}
		return "quarantine_move", cleanCfg, nil
	default:
		return "", "", fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("不支持清理的 AI 资产类型：%s", asset.AssetType),
			fmt.Sprintf("unsupported AI asset type for cleanup: %s", asset.AssetType)))
	}
}

func (m *Manager) executeUninstallCmd(ctx context.Context, p plannedItem, action, lang string) (*model.CleanupResult, error) {
	flag := "--formula"
	if p.swAsset != nil && p.swAsset.Ecosystem == "homebrew_cask" {
		flag = "--cask"
	}
	out, err := m.runCmd(ctx, "brew", "uninstall", flag, p.item.Name)
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail == "" {
			detail = err.Error()
		}
		return nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("执行 Homebrew 卸载 %s 失败：%s", p.item.Name, detail),
			fmt.Sprintf("brew uninstall %s failed: %s", p.item.Name, detail)))
	}
	reinstallCmd := fmt.Sprintf("brew install %s", p.item.Name)
	return &model.CleanupResult{
		Success:        true,
		Action:         action,
		ReclaimedBytes: p.item.SizeBytes,
		CleanedCount:   1,
		Message: i18n.Pick(lang,
			fmt.Sprintf("已通过 Homebrew 卸载 %s；如需重装可执行：%s", p.item.Name, reinstallCmd),
			fmt.Sprintf("uninstalled %s via Homebrew; reinstall with: %s", p.item.Name, reinstallCmd)),
		CompletedAt: time.Now().UTC(),
	}, nil
}

func (m *Manager) applyQuarantineMove(backupDir string, idx int, p plannedItem, lang string) (backupEntry, error) {
	target := p.targetPath
	info, err := os.Lstat(target)
	if err != nil {
		return backupEntry{}, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("目标路径不存在或无法访问：%s", target),
			fmt.Sprintf("target path missing or inaccessible: %s", target)))
	}

	rel := filepath.Join("payload", strconv.Itoa(idx), filepath.Base(target))
	dest := filepath.Join(backupDir, rel)
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return backupEntry{}, fmt.Errorf("create payload dir: %w", err)
	}

	entry := backupEntry{
		Domain:       p.item.Domain,
		AssetID:      p.item.ID,
		Name:         p.item.Name,
		Operation:    "quarantine_move",
		OriginalPath: target,
		BackupRel:    filepath.ToSlash(rel),
		Mode:         uint32(info.Mode()),
		IsDir:        info.IsDir(),
	}

	if info.Mode()&os.ModeSymlink != 0 {
		linkTarget, err := os.Readlink(target)
		if err != nil {
			return backupEntry{}, fmt.Errorf("read symlink %s: %w", target, err)
		}
		entry.IsSymlink = true
		entry.LinkTarget = linkTarget
		entry.SizeBytes = info.Size()
		if err := os.Symlink(linkTarget, dest); err != nil {
			return backupEntry{}, fmt.Errorf("backup symlink %s: %w", target, err)
		}
		if err := os.Remove(target); err != nil {
			_ = os.Remove(dest)
			return backupEntry{}, fmt.Errorf("remove symlink %s: %w", target, err)
		}
		return entry, nil
	}

	sizeBytes := computePathSize(target, p.item.SizeBytes)
	entry.SizeBytes = sizeBytes
	if err := movePath(target, dest); err != nil {
		return backupEntry{}, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("隔离移动路径失败（%s）：%v", target, err),
			fmt.Sprintf("failed to quarantine %s: %v", target, err)))
	}
	return entry, nil
}

func (m *Manager) applyEditConfig(backupDir string, idx int, p plannedItem, lang string) (backupEntry, error) {
	if p.aiAsset == nil {
		return backupEntry{}, errors.New("missing AI asset metadata for config edit")
	}
	target := p.targetPath
	info, err := os.Lstat(target)
	if err != nil {
		return backupEntry{}, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("配置文件不存在或无法访问：%s", target),
			fmt.Sprintf("config file missing or inaccessible: %s", target)))
	}
	if info.Mode()&os.ModeSymlink != 0 {
		// ValidatePath already checked symlink safety; stat real mode for rewrite.
		if st, statErr := os.Stat(target); statErr == nil {
			info = st
		}
	}

	release, err := filelock.Acquire(m.stateDir, filelock.ClientConfigs, filelock.DefaultTimeout)
	if err != nil {
		return backupEntry{}, err
	}
	defer release()

	origBytes, err := os.ReadFile(target)
	if err != nil {
		return backupEntry{}, fmt.Errorf("read config %s: %w", target, err)
	}

	updatedBytes, err := removeAIAssetConfigEntry(origBytes, *p.aiAsset, lang)
	if err != nil {
		return backupEntry{}, err
	}

	rel := filepath.Join("configs", strconv.Itoa(idx), filepath.Base(target))
	backupCfgPath := filepath.Join(backupDir, rel)
	if err := os.MkdirAll(filepath.Dir(backupCfgPath), 0o700); err != nil {
		return backupEntry{}, fmt.Errorf("create config backup dir: %w", err)
	}
	if err := writeFileAtomic(filepath.Dir(backupCfgPath), backupCfgPath, origBytes, 0o600); err != nil {
		return backupEntry{}, fmt.Errorf("backup config file: %w", err)
	}

	mode := info.Mode().Perm()
	if mode == 0 {
		mode = 0o600
	}
	if err := writeFileAtomic(filepath.Dir(target), target, updatedBytes, mode); err != nil {
		return backupEntry{}, fmt.Errorf("update config file %s: %w", target, err)
	}

	reclaimed := int64(len(origBytes) - len(updatedBytes))
	if reclaimed < 0 {
		reclaimed = 0
	}
	return backupEntry{
		Domain:       p.item.Domain,
		AssetID:      p.item.ID,
		Name:         p.item.Name,
		Operation:    "edit_config",
		OriginalPath: target,
		BackupRel:    filepath.ToSlash(rel),
		SizeBytes:    reclaimed,
		Mode:         uint32(mode),
	}, nil
}

func (m *Manager) restoreEntry(backupDir string, entry backupEntry, lang string) error {
	if err := m.ValidatePath(entry.OriginalPath, lang); err != nil {
		return err
	}

	switch entry.Operation {
	case "quarantine_move":
		if _, err := os.Lstat(entry.OriginalPath); err == nil {
			return fmt.Errorf("%s", i18n.Pick(lang,
				fmt.Sprintf("目标路径已存在，无法覆盖恢复：%s", entry.OriginalPath),
				fmt.Sprintf("destination already exists, refusing overwrite on restore: %s", entry.OriginalPath)))
		}
		if err := os.MkdirAll(filepath.Dir(entry.OriginalPath), 0o755); err != nil {
			return fmt.Errorf("ensure restore parent dir: %w", err)
		}
		if entry.IsSymlink {
			if err := os.Symlink(entry.LinkTarget, entry.OriginalPath); err != nil {
				return fmt.Errorf("restore symlink %s: %w", entry.OriginalPath, err)
			}
			return nil
		}
		src := filepath.Join(backupDir, filepath.FromSlash(entry.BackupRel))
		if err := movePath(src, entry.OriginalPath); err != nil {
			return fmt.Errorf("%s", i18n.Pick(lang,
				fmt.Sprintf("恢复路径失败（%s）：%v", entry.OriginalPath, err),
				fmt.Sprintf("failed to restore %s: %v", entry.OriginalPath, err)))
		}
		return nil

	case "edit_config":
		src := filepath.Join(backupDir, filepath.FromSlash(entry.BackupRel))
		origBytes, err := os.ReadFile(src)
		if err != nil {
			return fmt.Errorf("read backed up config %s: %w", src, err)
		}
		if err := os.MkdirAll(filepath.Dir(entry.OriginalPath), 0o755); err != nil {
			return fmt.Errorf("ensure config parent dir: %w", err)
		}
		mode := os.FileMode(entry.Mode).Perm()
		if mode == 0 {
			mode = 0o600
		}
		if err := writeFileAtomic(filepath.Dir(entry.OriginalPath), entry.OriginalPath, origBytes, mode); err != nil {
			return fmt.Errorf("restore config file %s: %w", entry.OriginalPath, err)
		}
		return nil

	default:
		return fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("不支持恢复的操作类型：%s", entry.Operation),
			fmt.Sprintf("unsupported restore operation: %s", entry.Operation)))
	}
}

func resolveLang(lang string, report *model.ScanReport) string {
	fallback := ""
	if report != nil {
		fallback = report.Language
	}
	return i18n.NormalizeOrDefault(lang, fallback)
}

func buildBackupSummary(req model.CleanupRequest, planned []plannedItem, lang string) string {
	if req.Action == "purge_npx_cache" {
		return i18n.Pick(lang,
			fmt.Sprintf("清理影子 npx 缓存（共 %d 项）", len(planned)),
			fmt.Sprintf("Purged shadow npx cache (%d item(s))", len(planned)))
	}
	if len(planned) == 1 {
		p := planned[0]
		if p.item.Operation == "edit_config" {
			return i18n.Pick(lang,
				fmt.Sprintf("从配置移除 %s（%s）", p.item.Name, filepath.Base(p.item.Path)),
				fmt.Sprintf("Removed %s from %s", p.item.Name, filepath.Base(p.item.Path)))
		}
		return i18n.Pick(lang,
			fmt.Sprintf("隔离清理 %s", p.item.Name),
			fmt.Sprintf("Quarantined %s", p.item.Name))
	}
	return i18n.Pick(lang,
		fmt.Sprintf("执行清理操作 %s（%d 项）", req.Action, len(planned)),
		fmt.Sprintf("Cleanup action %s (%d item(s))", req.Action, len(planned)))
}

func (m *Manager) uniqueBackupID(now time.Time) string {
	base := now.UTC().Format("20060102T150405")
	for attempt := 0; attempt < 16; attempt++ {
		var b [4]byte
		_, _ = rand.Read(b[:])
		id := fmt.Sprintf("bkp-%s-%s", base, hex.EncodeToString(b[:]))
		if _, err := os.Stat(filepath.Join(m.backupsDir(), id)); errors.Is(err, os.ErrNotExist) {
			return id
		}
	}
	return fmt.Sprintf("bkp-%s-%d", base, now.UTC().UnixNano())
}

func writeManifestAtomic(backupDir string, mf backupManifest) error {
	data, err := json.MarshalIndent(mf, "", "  ")
	if err != nil {
		return fmt.Errorf("encode backup manifest: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomic(backupDir, filepath.Join(backupDir, manifestFileName), data, 0o600)
}

func readManifest(path string) (*backupManifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var mf backupManifest
	if err := json.Unmarshal(data, &mf); err != nil {
		return nil, fmt.Errorf("decode backup manifest %s: %w", path, err)
	}
	return &mf, nil
}

func writeFileAtomic(dir, target string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(dir, ".riskctl-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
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
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	cleanupTmp = false
	return nil
}

func computePathSize(target string, fallback int64) int64 {
	info, err := os.Lstat(target)
	if err != nil {
		return fallback
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return info.Size()
	}
	if !info.IsDir() {
		return info.Size()
	}
	var total int64
	_ = filepath.WalkDir(target, func(_ string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if fi, err := d.Info(); err == nil && fi.Mode().IsRegular() {
			total += fi.Size()
		}
		return nil
	})
	if total == 0 && fallback > 0 {
		return fallback
	}
	return total
}

func movePath(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	if err := copyTreePreserve(src, dst); err != nil {
		_ = os.RemoveAll(dst)
		return err
	}
	return removeTreeForce(src)
}

func copyTreePreserve(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		return os.Symlink(target, dst)
	}
	if !info.IsDir() {
		return copyFilePreserve(src, dst, info)
	}

	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := copyTreePreserve(filepath.Join(src, entry.Name()), filepath.Join(dst, entry.Name())); err != nil {
			return err
		}
	}
	_ = os.Chmod(dst, info.Mode().Perm())
	_ = os.Chtimes(dst, info.ModTime(), info.ModTime())
	return nil
}

func copyFilePreserve(src, dst string, info fs.FileInfo) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	_ = os.Chmod(dst, info.Mode().Perm())
	_ = os.Chtimes(dst, info.ModTime(), info.ModTime())
	return nil
}

func removeTreeForce(target string) error {
	if err := os.RemoveAll(target); err == nil {
		return nil
	}
	_ = filepath.WalkDir(target, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			_ = os.Chmod(p, 0o755)
		}
		return nil
	})
	return os.RemoveAll(target)
}
