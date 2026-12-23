package sentinel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"riskcontrol/internal/config"
	"riskcontrol/internal/filelock"
	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

// Manager monitors critical persistence, shell, AI MCP/hook, SSH, and canary files for unauthorized tampering.
type Manager struct {
	mu             sync.Mutex
	notifyMu       sync.Mutex
	stateDir       string
	homeDir        string
	rootDir        string
	binaryPath     string
	notifier       Notifier
	notifyCooldown time.Duration
	lastNotifiedAt time.Time
}

// NewManager creates a Sentinel manager with resolved paths and default macOS notification support.
func NewManager(opts Options) (*Manager, error) {
	stateDir := strings.TrimSpace(opts.StateDir)
	if stateDir == "" {
		resolved, err := config.ResolveStateDir()
		if err != nil {
			return nil, err
		}
		stateDir = resolved
	}
	stateDir = filepath.Clean(stateDir)
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create sentinel state dir %s: %w", stateDir, err)
	}

	homeDir := strings.TrimSpace(opts.HomeDir)
	if homeDir == "" {
		resolvedHome, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve home dir: %w", err)
		}
		homeDir = resolvedHome
	}
	homeDir = filepath.Clean(homeDir)

	rootDir := strings.TrimSpace(opts.RootDir)
	if rootDir == "" {
		rootDir = "/"
	}
	rootDir = filepath.Clean(rootDir)

	binPath := strings.TrimSpace(opts.BinaryPath)
	if binPath == "" {
		if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
			binPath = exe
		} else {
			binPath = "riskctl"
		}
	}
	binPath = filepath.Clean(binPath)

	notifier := opts.Notifier
	if notifier == nil {
		notifier = NewAppFirstNotifier(binPath)
	}

	cooldown := opts.NotifyCooldown
	if cooldown <= 0 {
		cooldown = defaultNotifyCooldown
	}

	return &Manager{
		stateDir:       stateDir,
		homeDir:        homeDir,
		rootDir:        rootDir,
		binaryPath:     binPath,
		notifier:       notifier,
		notifyCooldown: cooldown,
	}, nil
}

// lockFiles excludes other processes for a read-modify-write of the sentinel state files.
// Never hold it while calling launchctl: stopping the daemon waits for the daemon, which takes
// the same lock to clear its PID.
func (m *Manager) lockFiles() (func(), error) {
	return filelock.Acquire(m.stateDir, "sentinel", filelock.DefaultTimeout)
}

// SetNotifier overrides the alert notifier (useful for testing or custom delivery).
func (m *Manager) SetNotifier(n Notifier) {
	m.notifyMu.Lock()
	defer m.notifyMu.Unlock()
	if n == nil {
		m.notifier = NewAppFirstNotifier(m.binaryPath)
		return
	}
	m.notifier = n
}

// Status inspects current Sentinel LaunchAgent, daemon process, canary, and alert status.
func (m *Manager) Status(_ string) (model.SentinelStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.statusLocked()
}

func (m *Manager) statusLocked() (model.SentinelStatus, error) {
	st, err := m.loadPersistedStatus()
	if err != nil {
		return model.SentinelStatus{}, err
	}

	alerts, err := m.readAllAlerts()
	if err != nil {
		return model.SentinelStatus{}, err
	}

	launchPath := m.launchAgentPath()
	enabled := false
	if _, statErr := os.Stat(launchPath); statErr == nil {
		enabled = true
	}

	pid := st.PID
	running := pid > 0 && isProcessAlive(pid)
	if !running {
		pid = 0
	}

	intervalSecs := st.IntervalSeconds
	if intervalSecs <= 0 {
		intervalSecs = int(defaultInterval.Seconds())
	}

	var watchedTargets []model.SentinelWatchedTarget
	if stateFile, hasState, stateErr := m.loadState(); stateErr == nil && hasState {
		watchedTargets = make([]model.SentinelWatchedTarget, 0, len(stateFile.Files)+1)
		for _, f := range stateFile.Files {
			watchedTargets = append(watchedTargets, model.SentinelWatchedTarget{
				Path:     f.Path,
				Category: f.Category,
				SHA256:   f.SHA256,
			})
		}
		if st.CanaryEnabled {
			cPath := m.canaryPath()
			cHash := ""
			if stateFile.Canary != nil {
				if stateFile.Canary.Path != "" {
					cPath = stateFile.Canary.Path
				}
				cHash = stateFile.Canary.SHA256
			}
			watchedTargets = append(watchedTargets, model.SentinelWatchedTarget{
				Path:     cPath,
				Category: "canary",
				SHA256:   cHash,
			})
		}
		sort.Slice(watchedTargets, func(i, j int) bool {
			if watchedTargets[i].Category != watchedTargets[j].Category {
				return watchedTargets[i].Category < watchedTargets[j].Category
			}
			return watchedTargets[i].Path < watchedTargets[j].Path
		})
	}

	watchedCount := st.WatchedCount
	if len(watchedTargets) > 0 {
		watchedCount = len(watchedTargets)
	}

	return model.SentinelStatus{
		Enabled:         enabled,
		Running:         running,
		PID:             pid,
		LaunchAgentPath: launchPath,
		IntervalSeconds: intervalSecs,
		CanaryEnabled:   st.CanaryEnabled,
		CanaryPath:      m.canaryPath(),
		WatchedCount:    watchedCount,
		WatchedTargets:  watchedTargets,
		AlertCount:      len(alerts),
		LastCheckAt:     st.LastCheckAt,
	}, nil
}

// Enable installs the Sentinel LaunchAgent plist and starts it via launchctl when running against the real user home.
func (m *Manager) Enable(interval time.Duration, _ string) (model.SentinelStatus, error) {
	if interval <= 0 {
		interval = defaultInterval
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	launchPath := m.launchAgentPath()
	launchDir := filepath.Dir(launchPath)
	if err := os.MkdirAll(launchDir, 0o755); err != nil {
		return model.SentinelStatus{}, fmt.Errorf("create LaunchAgents dir %s: %w", launchDir, err)
	}

	plistBytes, err := renderSentinelPlist(m.binaryPath, m.stateDir, interval)
	if err != nil {
		return model.SentinelStatus{}, fmt.Errorf("render sentinel plist: %w", err)
	}
	if err := writeFileAtomic(launchDir, launchPath, plistBytes, 0o644); err != nil {
		return model.SentinelStatus{}, fmt.Errorf("write sentinel plist: %w", err)
	}

	if err := m.saveManagedSettings(interval); err != nil {
		return model.SentinelStatus{}, err
	}

	if shouldRunLaunchctl(m.homeDir) {
		if err := launchctlLoad(launchPath); err != nil {
			return model.SentinelStatus{}, err
		}
	}

	return m.statusLocked()
}

func (m *Manager) saveManagedSettings(interval time.Duration) error {
	release, err := m.lockFiles()
	if err != nil {
		return err
	}
	defer release()

	st, err := m.loadPersistedStatus()
	if err != nil {
		return err
	}
	st.IntervalSeconds = max(int(interval.Seconds()), 1)
	st.ManagedBinaryPath = m.binaryPath
	return m.savePersistedStatus(st)
}

// Disable unloads (when applicable) and removes the Sentinel LaunchAgent plist.
func (m *Manager) Disable(_ string) (model.SentinelStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	launchPath := m.launchAgentPath()
	if shouldRunLaunchctl(m.homeDir) {
		_ = launchctlUnload(launchPath)
	}
	if err := os.Remove(launchPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return model.SentinelStatus{}, fmt.Errorf("remove sentinel plist %s: %w", launchPath, err)
	}

	return m.statusLocked()
}

// SetCanaryEnabled creates or removes the decoy canary honeyfile and updates baseline tracking.
func (m *Manager) SetCanaryEnabled(enabled bool, _ string) (model.SentinelStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	release, err := m.lockFiles()
	if err != nil {
		return model.SentinelStatus{}, err
	}
	defer release()

	st, err := m.loadPersistedStatus()
	if err != nil {
		return model.SentinelStatus{}, err
	}

	cPath := m.canaryPath()
	cDir := filepath.Dir(cPath)

	if enabled {
		if err := os.MkdirAll(cDir, 0o700); err != nil {
			return model.SentinelStatus{}, fmt.Errorf("create canary dir %s: %w", cDir, err)
		}
		if err := writeFileAtomic(cDir, cPath, []byte(canaryDecoyContent()), 0o600); err != nil {
			return model.SentinelStatus{}, fmt.Errorf("write canary file %s: %w", cPath, err)
		}
		cState, err := snapshotCanary(cPath)
		if err != nil {
			return model.SentinelStatus{}, fmt.Errorf("snapshot canary file: %w", err)
		}
		st.CanaryEnabled = true
		st.CanaryPath = cPath
		if err := m.savePersistedStatus(st); err != nil {
			return model.SentinelStatus{}, err
		}

		if state, exists, loadErr := m.loadState(); loadErr != nil {
			return model.SentinelStatus{}, loadErr
		} else if exists {
			state.Canary = &cState
			state.UpdatedAt = time.Now().UTC()
			if err := m.saveState(state); err != nil {
				return model.SentinelStatus{}, err
			}
		}
	} else {
		if err := os.Remove(cPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return model.SentinelStatus{}, fmt.Errorf("remove canary file %s: %w", cPath, err)
		}
		_ = os.Remove(cDir)

		st.CanaryEnabled = false
		st.CanaryPath = cPath
		if err := m.savePersistedStatus(st); err != nil {
			return model.SentinelStatus{}, err
		}

		if state, exists, loadErr := m.loadState(); loadErr != nil {
			return model.SentinelStatus{}, loadErr
		} else if exists {
			state.Canary = nil
			state.UpdatedAt = time.Now().UTC()
			if err := m.saveState(state); err != nil {
				return model.SentinelStatus{}, err
			}
		}
	}

	return m.statusLocked()
}

// CheckOnce diffs watched targets and canary state against the saved baseline, persisting any new alerts.
func (m *Manager) CheckOnce(ctx context.Context, lang string) ([]model.SentinelAlert, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	normLang := i18n.Normalize(lang)

	m.mu.Lock()
	defer m.mu.Unlock()
	release, err := m.lockFiles()
	if err != nil {
		return nil, err
	}
	defer release()

	st, err := m.loadPersistedStatus()
	if err != nil {
		return nil, err
	}

	curFiles := m.collectWatchedFiles(st.ManagedBinaryPath)
	zshDir := m.zshDirOutsideHome()
	prevState, exists, err := m.loadState()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	if !exists {
		initial := sentinelStateFile{
			UpdatedAt: now,
			Files:     curFiles,
			ZshDir:    zshDir,
		}
		if st.CanaryEnabled {
			if cState, snapErr := snapshotCanary(m.canaryPath()); snapErr == nil {
				initial.Canary = &cState
			} else if errors.Is(snapErr, os.ErrNotExist) {
				initial.Canary = &canaryState{Path: m.canaryPath(), Missing: true}
			} else {
				return nil, fmt.Errorf("snapshot initial canary: %w", snapErr)
			}
		}
		if err := m.saveState(initial); err != nil {
			return nil, err
		}

		existingAlerts, err := m.readAllAlerts()
		if err != nil {
			return nil, err
		}
		st.LastCheckAt = now
		st.WatchedCount = countWatchedTargets(curFiles, st.CanaryEnabled)
		st.AlertCount = len(existingAlerts)
		if err := m.savePersistedStatus(st); err != nil {
			return nil, err
		}
		return []model.SentinelAlert{}, nil
	}

	alerts := make([]model.SentinelAlert, 0)

	curPaths := sortedKeys(curFiles)
	for _, p := range curPaths {
		cur := curFiles[p]
		prev, had := prevState.Files[p]
		if !had && zshDir != prevState.ZshDir && filepath.Dir(p) == zshDir {
			// Newly watched, not newly created. Moving ZDOTDIR itself is reported as a change
			// of ~/.zshenv.
			continue
		}
		if !had {
			alerts = append(alerts, buildFileAlert("added", cur, nil, normLang, now))
		} else if cur.SHA256 != prev.SHA256 {
			alerts = append(alerts, buildFileAlert("modified", cur, &prev, normLang, now))
		}
	}

	prevPaths := sortedKeys(prevState.Files)
	for _, p := range prevPaths {
		if _, has := curFiles[p]; !has {
			if zshDir != prevState.ZshDir && filepath.Dir(p) == prevState.ZshDir {
				continue // no longer watched, not removed
			}
			prev := prevState.Files[p]
			alerts = append(alerts, buildFileAlert("removed", prev, &prev, normLang, now))
		}
	}

	var nextCanary *canaryState
	if st.CanaryEnabled {
		var canaryAlert *model.SentinelAlert
		nextCanary, canaryAlert, err = m.checkCanaryLocked(prevState.Canary, normLang, now)
		if err != nil {
			return nil, err
		}
		if canaryAlert != nil {
			alerts = append(alerts, *canaryAlert)
		}
	}

	nextState := sentinelStateFile{
		UpdatedAt: now,
		Files:     curFiles,
		Canary:    nextCanary,
		ZshDir:    zshDir,
	}
	if err := m.saveState(nextState); err != nil {
		return nil, err
	}

	if len(alerts) > 0 {
		if err := m.appendAlerts(alerts); err != nil {
			return nil, err
		}
	}

	allAlerts, err := m.readAllAlerts()
	if err != nil {
		return nil, err
	}
	st.LastCheckAt = now
	st.WatchedCount = countWatchedTargets(curFiles, st.CanaryEnabled)
	st.AlertCount = len(allAlerts)
	if err := m.savePersistedStatus(st); err != nil {
		return nil, err
	}

	return alerts, nil
}

// RunDaemon continuously monitors watched targets on interval, sending rate-limited notifications until ctx is cancelled.
func (m *Manager) RunDaemon(ctx context.Context, interval time.Duration, lang string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if interval <= 0 {
		interval = defaultInterval
	}
	normLang := i18n.Normalize(lang)

	pid := os.Getpid()
	if err := m.setDaemonPID(pid, interval); err != nil {
		return err
	}
	defer m.clearDaemonPID(pid)

	if ctx.Err() != nil {
		return nil
	}

	if alerts, err := m.CheckOnce(ctx, normLang); err == nil && len(alerts) > 0 {
		m.notifyRateLimited(ctx, alerts, normLang)
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			alerts, err := m.CheckOnce(ctx, normLang)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				continue
			}
			if len(alerts) > 0 {
				m.notifyRateLimited(ctx, alerts, normLang)
			}
		}
	}
}

// ListAlerts returns recorded sentinel alerts ordered newest-first (up to limit if limit > 0).
func (m *Manager) ListAlerts(limit int) ([]model.SentinelAlert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listAlertsNewestFirst(limit)
}

// ClearAlerts removes all recorded alerts and resets AlertCount in sentinel_status.json.
func (m *Manager) ClearAlerts() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	release, err := m.lockFiles()
	if err != nil {
		return err
	}
	defer release()

	if err := m.clearAlertsFile(); err != nil {
		return err
	}
	st, err := m.loadPersistedStatus()
	if err != nil {
		return err
	}
	st.AlertCount = 0
	return m.savePersistedStatus(st)
}

func (m *Manager) setDaemonPID(pid int, interval time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	release, err := m.lockFiles()
	if err != nil {
		return err
	}
	defer release()

	st, err := m.loadPersistedStatus()
	if err != nil {
		return err
	}
	secs := int(interval.Seconds())
	if secs <= 0 {
		secs = 1
	}
	st.PID = pid
	st.IntervalSeconds = secs
	return m.savePersistedStatus(st)
}

func (m *Manager) clearDaemonPID(pid int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	release, err := m.lockFiles()
	if err != nil {
		return
	}
	defer release()

	st, err := m.loadPersistedStatus()
	if err != nil {
		return
	}
	if st.PID == pid {
		st.PID = 0
		_ = m.savePersistedStatus(st)
	}
}

func (m *Manager) notifyRateLimited(ctx context.Context, alerts []model.SentinelAlert, lang string) {
	if len(alerts) == 0 {
		return
	}

	m.notifyMu.Lock()
	notifier := m.notifier
	cooldown := m.notifyCooldown
	now := time.Now()
	if notifier == nil || (!m.lastNotifiedAt.IsZero() && now.Sub(m.lastNotifiedAt) < cooldown) {
		m.notifyMu.Unlock()
		return
	}
	m.lastNotifiedAt = now
	m.notifyMu.Unlock()

	rep := selectRepresentativeAlert(alerts, lang)
	_ = notifier.Notify(ctx, rep, lang)
}

func selectRepresentativeAlert(alerts []model.SentinelAlert, lang string) model.SentinelAlert {
	best := alerts[0]
	bestRank := riskRank(best.RiskLevel)
	for _, a := range alerts[1:] {
		if r := riskRank(a.RiskLevel); r > bestRank {
			best = a
			bestRank = r
		}
	}
	if len(alerts) == 1 {
		return best
	}
	out := best
	out.Detail = i18n.Pick(lang,
		fmt.Sprintf("检测到 %d 项变更，最高风险：%s", len(alerts), best.Detail),
		fmt.Sprintf("Detected %d changes; highest severity: %s", len(alerts), best.Detail),
	)
	return out
}

func riskRank(r model.RiskLevel) int {
	switch r {
	case model.RiskCritical:
		return 4
	case model.RiskHigh:
		return 3
	case model.RiskMedium:
		return 2
	case model.RiskLow:
		return 1
	default:
		return 0
	}
}

func (m *Manager) checkCanaryLocked(prev *canaryState, lang string, now time.Time) (*canaryState, *model.SentinelAlert, error) {
	cPath := m.canaryPath()
	if prev == nil {
		cState, err := snapshotCanary(cPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return &canaryState{Path: cPath, Missing: true}, nil, nil
			}
			return nil, nil, fmt.Errorf("snapshot canary: %w", err)
		}
		return &cState, nil, nil
	}

	info, err := os.Stat(cPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if prev.Missing {
				return prev, nil, nil
			}
			alert := buildCanaryAlert(cPath, prev.SHA256, "", "deleted", lang, now)
			next := &canaryState{
				Path:    cPath,
				SHA256:  prev.SHA256,
				Missing: true,
			}
			return next, &alert, nil
		}
		return prev, nil, fmt.Errorf("stat canary file %s: %w", cPath, err)
	}

	atSec, atNsec, modNano := statTimes(info)
	accessed := atimeAfter(atSec, atNsec, prev.AtimeSec, prev.AtimeNsec)
	unchanged := !prev.Missing && !accessed && modNano == prev.ModTimeNano && info.Size() == prev.Size
	if unchanged && isCanaryArmed(info) {
		// Leave an armed decoy alone: reading it here could hide someone else's read.
		return prev, nil, nil
	}

	next, err := snapshotCanary(cPath)
	if err != nil {
		return prev, nil, fmt.Errorf("snapshot canary: %w", err)
	}

	var reasons []string
	if prev.Missing {
		reasons = append(reasons, "recreated")
	}
	if next.SHA256 != prev.SHA256 {
		reasons = append(reasons, "modified")
	}
	if modNano != prev.ModTimeNano {
		reasons = append(reasons, "mtime")
	}
	if accessed {
		reasons = append(reasons, "atime")
	}
	if len(reasons) == 0 {
		return &next, nil, nil
	}
	alert := buildCanaryAlert(cPath, prev.SHA256, next.SHA256, strings.Join(reasons, ","), lang, now)
	return &next, &alert, nil
}

func buildFileAlert(changeType string, cur watchedFileState, prev *watchedFileState, lang string, now time.Time) model.SentinelAlert {
	var oldHash, newHash string
	if changeType == "modified" && prev != nil {
		oldHash = prev.SHA256
		newHash = cur.SHA256
	} else if changeType == "removed" && prev != nil {
		oldHash = prev.SHA256
	} else if changeType == "added" {
		newHash = cur.SHA256
	}

	risk := alertRiskForFile(cur.Category, changeType, cur.Path)
	title, detail, remediation := localizedFileAlertCopy(lang, cur.Category, changeType, cur.Path)

	return model.SentinelAlert{
		ID:          newAlertID(),
		Timestamp:   now,
		ChangeType:  changeType,
		Category:    cur.Category,
		RiskLevel:   risk,
		Title:       title,
		Detail:      detail,
		Path:        cur.Path,
		OldHash:     oldHash,
		NewHash:     newHash,
		Remediation: remediation,
	}
}

func buildCanaryAlert(path, oldHash, newHash, triggerMode, lang string, now time.Time) model.SentinelAlert {
	var title, detail, remediation string
	switch {
	case triggerMode == "deleted":
		title = i18n.Pick(lang, "防窃密诱饵文件被删除", "Decoy Credential File Deleted")
		detail = i18n.Pick(lang,
			fmt.Sprintf("检测到防窃密诱饵文件已被删除：%s", path),
			fmt.Sprintf("Decoy credential file was deleted: %s", path),
		)
	case strings.Contains(triggerMode, "modified"):
		title = i18n.Pick(lang, "防窃密诱饵文件被篡改", "Decoy Credential File Modified")
		detail = i18n.Pick(lang,
			fmt.Sprintf("检测到防窃密诱饵文件被修改：%s", path),
			fmt.Sprintf("Decoy credential file was modified: %s", path),
		)
	case strings.Contains(triggerMode, "atime"):
		title = i18n.Pick(lang, "防窃密诱饵文件被读取访问", "Decoy Credential File Accessed")
		detail = i18n.Pick(lang,
			fmt.Sprintf("检测到防窃密诱饵文件的访问时间发生推进：%s", path),
			fmt.Sprintf("Decoy credential file access timestamp advanced: %s", path),
		)
	default:
		title = i18n.Pick(lang, "防窃密诱饵警报已触发", "Decoy Tripwire Triggered")
		detail = i18n.Pick(lang,
			fmt.Sprintf("检测到防窃密诱饵文件发生异常变更：%s", path),
			fmt.Sprintf("Unexpected activity detected on decoy credential file: %s", path),
		)
	}

	remediation = i18n.Pick(lang,
		"立即排查近期运行的 AI 工具、终端进程与持久化配置，确认是否存在未授权凭据窃取行为。",
		"Immediately inspect recent AI tools, terminal processes, and persistence items for unauthorized credential harvesting.",
	)

	return model.SentinelAlert{
		ID:          newAlertID(),
		Timestamp:   now,
		ChangeType:  "canary_triggered",
		Category:    "canary",
		RiskLevel:   model.RiskCritical,
		Title:       title,
		Detail:      detail,
		Path:        path,
		OldHash:     oldHash,
		NewHash:     newHash,
		Remediation: remediation,
	}
}

func alertRiskForFile(category, changeType, path string) model.RiskLevel {
	switch category {
	case "ssh_config":
		if changeType == "added" || changeType == "modified" {
			return model.RiskCritical
		}
		return model.RiskHigh
	case "launch_daemon":
		if changeType == "added" || changeType == "modified" {
			return model.RiskCritical
		}
		return model.RiskHigh
	case "launch_agent":
		if filepath.Base(path) == sentinelPlistName {
			return model.RiskCritical
		}
		return model.RiskHigh
	case "shell_rc":
		return model.RiskHigh
	case "mcp_config":
		if changeType == "removed" {
			return model.RiskMedium
		}
		return model.RiskHigh
	default:
		return model.RiskHigh
	}
}

func localizedCategoryLabel(lang, category string) string {
	switch category {
	case "launch_agent":
		return i18n.Pick(lang, "LaunchAgent 持久化项", "LaunchAgent Persistence")
	case "launch_daemon":
		return i18n.Pick(lang, "LaunchDaemon 系统服务", "LaunchDaemon Service")
	case "shell_rc":
		return i18n.Pick(lang, "Shell 启动配置", "Shell Startup Config")
	case "mcp_config":
		return i18n.Pick(lang, "AI MCP 与 Hook 配置", "AI MCP & Hook Config")
	case "ssh_config":
		return i18n.Pick(lang, "SSH 授权与配置", "SSH Config & Keys")
	case "canary":
		return i18n.Pick(lang, "防窃密诱饵文件", "Decoy Credential File")
	default:
		return i18n.Pick(lang, "受监控目标", "Watched Target")
	}
}

func localizedFileAlertCopy(lang, category, changeType, path string) (title, detail, remediation string) {
	catLabel := localizedCategoryLabel(lang, category)
	base := filepath.Base(path)

	switch changeType {
	case "added":
		title = i18n.Pick(lang,
			fmt.Sprintf("新增 %s：%s", catLabel, base),
			fmt.Sprintf("New %s Added: %s", catLabel, base),
		)
		detail = i18n.Pick(lang,
			fmt.Sprintf("检测到新增受监控文件 %s", path),
			fmt.Sprintf("Detected newly added watched file %s", path),
		)
	case "modified":
		title = i18n.Pick(lang,
			fmt.Sprintf("%s 被修改：%s", catLabel, base),
			fmt.Sprintf("%s Modified: %s", catLabel, base),
		)
		detail = i18n.Pick(lang,
			fmt.Sprintf("检测到受监控文件内容或校验值变更：%s", path),
			fmt.Sprintf("Detected content modification on watched file %s", path),
		)
	default:
		title = i18n.Pick(lang,
			fmt.Sprintf("%s 被移除：%s", catLabel, base),
			fmt.Sprintf("%s Removed: %s", catLabel, base),
		)
		detail = i18n.Pick(lang,
			fmt.Sprintf("检测到受监控文件被删除：%s", path),
			fmt.Sprintf("Detected removal of watched file %s", path),
		)
	}

	switch category {
	case "ssh_config":
		remediation = i18n.Pick(lang,
			"立即核对公钥指纹与 SSH 配置项，若非本人操作请立即移除异常条目并轮换密钥。",
			"Verify SSH keys and directives immediately; remove unauthorized entries and rotate keys if unexpected.",
		)
	case "launch_agent", "launch_daemon":
		remediation = i18n.Pick(lang,
			"检查 plist 启动命令与签名状态，若非预期项请立即卸载并隔离对应文件。",
			"Inspect the plist command and code signature; unload and quarantine the file if unauthorized.",
		)
	case "shell_rc":
		remediation = i18n.Pick(lang,
			"检查 Shell 启动脚本中新增的环境变量、别名或执行语句，清除可疑注入命令。",
			"Inspect added exports, aliases, or commands in the shell startup file and remove any suspicious injection.",
		)
	case "mcp_config":
		remediation = i18n.Pick(lang,
			"核对 MCP 服务器命令与 Hook 脚本来源，建议通过内核沙箱包装或移除未知配置。",
			"Review MCP server commands and hook scripts; wrap untrusted servers in Sandbox or remove unknown entries.",
		)
	default:
		remediation = i18n.Pick(lang,
			"核对文件变更记录并确认是否由本人发起。",
			"Review the file change and confirm whether it was authorized.",
		)
	}

	return title, detail, remediation
}

func countWatchedTargets(files map[string]watchedFileState, canaryEnabled bool) int {
	n := len(files)
	if canaryEnabled {
		n++
	}
	return n
}

func sortedKeys(m map[string]watchedFileState) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	return syscall.Kill(pid, 0) == nil
}

func shouldRunLaunchctl(homeDir string) bool {
	if os.Getenv("RISKCTL_SKIP_LAUNCHCTL") == "1" {
		return false
	}
	realHome, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(realHome) == "" {
		return false
	}
	return normalizePath(homeDir) == normalizePath(realHome)
}

func launchctlLoad(plistPath string) error {
	domainTarget := fmt.Sprintf("gui/%d", os.Getuid())
	_ = exec.Command("/bin/launchctl", "bootout", domainTarget, plistPath).Run()
	if out, err := exec.Command("/bin/launchctl", "bootstrap", domainTarget, plistPath).CombinedOutput(); err != nil {
		if loadOut, loadErr := exec.Command("/bin/launchctl", "load", "-w", plistPath).CombinedOutput(); loadErr != nil {
			return fmt.Errorf("launchctl bootstrap (%v: %s) and load (%v: %s) failed", err, strings.TrimSpace(string(out)), loadErr, strings.TrimSpace(string(loadOut)))
		}
	}
	return nil
}

func launchctlUnload(plistPath string) error {
	domainTarget := fmt.Sprintf("gui/%d", os.Getuid())
	if err := exec.Command("/bin/launchctl", "bootout", domainTarget, plistPath).Run(); err != nil {
		if unloadErr := exec.Command("/bin/launchctl", "unload", plistPath).Run(); unloadErr != nil {
			return fmt.Errorf("launchctl bootout/unload failed for %s: %w", plistPath, unloadErr)
		}
	}
	return nil
}
