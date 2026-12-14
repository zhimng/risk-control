package sentinel

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"riskcontrol/internal/model"
)

func (m *Manager) statePath() string {
	return filepath.Join(m.stateDir, stateFileName)
}

func (m *Manager) statusPath() string {
	return filepath.Join(m.stateDir, statusFileName)
}

func (m *Manager) alertsPath() string {
	return filepath.Join(m.stateDir, alertsFileName)
}

func (m *Manager) canaryPath() string {
	return filepath.Join(m.stateDir, canaryDirName, canaryFileName)
}

func (m *Manager) launchAgentPath() string {
	return filepath.Join(m.homeDir, "Library", "LaunchAgents", sentinelPlistName)
}

func (m *Manager) loadState() (sentinelStateFile, bool, error) {
	data, err := os.ReadFile(m.statePath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sentinelStateFile{}, false, nil
		}
		return sentinelStateFile{}, false, fmt.Errorf("read sentinel state: %w", err)
	}
	var st sentinelStateFile
	if err := json.Unmarshal(data, &st); err != nil {
		return sentinelStateFile{}, false, fmt.Errorf("decode sentinel state: %w", err)
	}
	if st.Files == nil {
		st.Files = map[string]watchedFileState{}
	}
	return st, true, nil
}

func (m *Manager) saveState(st sentinelStateFile) error {
	if err := os.MkdirAll(m.stateDir, 0o700); err != nil {
		return fmt.Errorf("create state dir %s: %w", m.stateDir, err)
	}
	if st.Files == nil {
		st.Files = map[string]watchedFileState{}
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("encode sentinel state: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomic(m.stateDir, m.statePath(), data, 0o600)
}

func (m *Manager) loadPersistedStatus() (persistedStatus, error) {
	data, err := os.ReadFile(m.statusPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return persistedStatus{
				IntervalSeconds: int(defaultInterval.Seconds()),
				CanaryPath:      m.canaryPath(),
			}, nil
		}
		return persistedStatus{}, fmt.Errorf("read sentinel status: %w", err)
	}
	var st persistedStatus
	if err := json.Unmarshal(data, &st); err != nil {
		return persistedStatus{}, fmt.Errorf("decode sentinel status: %w", err)
	}
	if st.IntervalSeconds <= 0 {
		st.IntervalSeconds = int(defaultInterval.Seconds())
	}
	if strings.TrimSpace(st.CanaryPath) == "" {
		st.CanaryPath = m.canaryPath()
	}
	return st, nil
}

func (m *Manager) savePersistedStatus(st persistedStatus) error {
	if err := os.MkdirAll(m.stateDir, 0o700); err != nil {
		return fmt.Errorf("create state dir %s: %w", m.stateDir, err)
	}
	if st.IntervalSeconds <= 0 {
		st.IntervalSeconds = int(defaultInterval.Seconds())
	}
	if strings.TrimSpace(st.CanaryPath) == "" {
		st.CanaryPath = m.canaryPath()
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("encode sentinel status: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomic(m.stateDir, m.statusPath(), data, 0o600)
}

func (m *Manager) appendAlerts(alerts []model.SentinelAlert) error {
	if len(alerts) == 0 {
		return nil
	}
	if err := os.MkdirAll(m.stateDir, 0o700); err != nil {
		return fmt.Errorf("create state dir %s: %w", m.stateDir, err)
	}

	var buf []byte
	for _, a := range alerts {
		line, err := json.Marshal(a)
		if err != nil {
			return fmt.Errorf("marshal sentinel alert: %w", err)
		}
		buf = append(buf, line...)
		buf = append(buf, '\n')
	}

	f, err := os.OpenFile(m.alertsPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open sentinel alerts file: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod sentinel alerts file: %w", err)
	}
	if _, err := f.Write(buf); err != nil {
		_ = f.Close()
		return fmt.Errorf("append sentinel alerts: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync sentinel alerts: %w", err)
	}
	return f.Close()
}

func (m *Manager) readAllAlerts() ([]model.SentinelAlert, error) {
	f, err := os.Open(m.alertsPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []model.SentinelAlert{}, nil
		}
		return nil, fmt.Errorf("open sentinel alerts file: %w", err)
	}
	defer f.Close()

	alerts := []model.SentinelAlert{}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		raw := strings.TrimSpace(scanner.Text())
		if raw == "" {
			continue
		}
		var a model.SentinelAlert
		if err := json.Unmarshal([]byte(raw), &a); err != nil {
			return nil, fmt.Errorf("decode sentinel alert line %d: %w", lineNo, err)
		}
		alerts = append(alerts, a)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan sentinel alerts file: %w", err)
	}
	return alerts, nil
}

func (m *Manager) listAlertsNewestFirst(limit int) ([]model.SentinelAlert, error) {
	alerts, err := m.readAllAlerts()
	if err != nil {
		return nil, err
	}
	for i, j := 0, len(alerts)-1; i < j; i, j = i+1, j-1 {
		alerts[i], alerts[j] = alerts[j], alerts[i]
	}
	sort.SliceStable(alerts, func(i, j int) bool {
		return alerts[i].Timestamp.After(alerts[j].Timestamp)
	})
	if limit > 0 && len(alerts) > limit {
		alerts = alerts[:limit]
	}
	return alerts, nil
}

func (m *Manager) clearAlertsFile() error {
	if err := os.MkdirAll(m.stateDir, 0o700); err != nil {
		return fmt.Errorf("create state dir %s: %w", m.stateDir, err)
	}
	return writeFileAtomic(m.stateDir, m.alertsPath(), nil, 0o600)
}

func writeFileAtomic(dir, target string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("ensure dir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".sentinel-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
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
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if len(data) > 0 {
		if _, err := tmp.Write(data); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("write temp file: %w", err)
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("rename temp file to %s: %w", target, err)
	}
	cleanup = false
	return nil
}

func newAlertID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("snt-%d", time.Now().UTC().UnixNano())
	}
	return fmt.Sprintf("snt-%s-%s", time.Now().UTC().Format("20060102T150405"), hex.EncodeToString(b[:]))
}
