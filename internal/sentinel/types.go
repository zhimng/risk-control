package sentinel

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

const (
	defaultInterval       = 5 * time.Second
	defaultNotifyCooldown = 30 * time.Second
	defaultOSAScriptPath  = "/usr/bin/osascript"
	sentinelLaunchLabel   = "com.riskcontrol.sentinel"
	sentinelPlistName     = "com.riskcontrol.sentinel.plist"
	canaryDirName         = "canary"
	canaryFileName        = "vault_credentials.env"
	stateFileName         = "sentinel_state.json"
	statusFileName        = "sentinel_status.json"
	alertsFileName        = "sentinel_alerts.jsonl"
)

// Notifier delivers native alert notifications when sentinel detects tampering or canary triggers.
type Notifier interface {
	Notify(ctx context.Context, alert model.SentinelAlert, lang string) error
}

// Options configures Sentinel manager paths and optional runtime overrides.
type Options struct {
	StateDir       string
	HomeDir        string
	RootDir        string
	BinaryPath     string
	Notifier       Notifier      `json:"-"`
	NotifyCooldown time.Duration `json:"-"`
}

// OSAScriptNotifier displays macOS native banner notifications via /usr/bin/osascript.
type OSAScriptNotifier struct {
	OSAScriptPath string
	Timeout       time.Duration
}

// Notify sends a safely escaped macOS notification banner for the given SentinelAlert.
func (n *OSAScriptNotifier) Notify(ctx context.Context, alert model.SentinelAlert, lang string) error {
	osaPath := strings.TrimSpace(n.OSAScriptPath)
	if osaPath == "" {
		osaPath = defaultOSAScriptPath
	}
	timeout := n.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if ctx == nil {
		ctx = context.Background()
	}
	notifyCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	script := BuildNotificationScript(alert, lang)
	cmd := exec.CommandContext(notifyCtx, osaPath, "-e", script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("osascript notify failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// BuildNotificationScript renders a safely escaped AppleScript display notification command.
func BuildNotificationScript(alert model.SentinelAlert, lang string) string {
	normLang := i18n.Normalize(lang)
	title := i18n.Pick(normLang, "RiskControl 哨兵安全告警", "RiskControl Sentinel Alert")
	subtitle := strings.TrimSpace(alert.Title)
	if subtitle == "" {
		subtitle = localizedCategoryLabel(normLang, alert.Category)
	}
	body := strings.TrimSpace(alert.Detail)
	if body == "" {
		body = alert.Path
	}
	return fmt.Sprintf(
		`display notification "%s" with title "%s" subtitle "%s"`,
		escapeAppleScriptString(truncateText(body, 220)),
		escapeAppleScriptString(truncateText(title, 80)),
		escapeAppleScriptString(truncateText(subtitle, 100)),
	)
}

func escapeAppleScriptString(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			// Skip CR to avoid AppleScript literal newline issues.
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f {
				continue
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}

func truncateText(s string, maxRunes int) string {
	runes := []rune(strings.TrimSpace(s))
	if maxRunes <= 3 || len(runes) <= maxRunes {
		return string(runes)
	}
	return string(runes[:maxRunes-3]) + "..."
}

type watchedFileState struct {
	Path        string `json:"path"`
	Category    string `json:"category"`
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	ModTimeNano int64  `json:"mod_time_nano"`
}

type canaryState struct {
	Path        string `json:"path"`
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	ModTimeNano int64  `json:"mod_time_nano"`
	AtimeSec    int64  `json:"atime_sec"`
	AtimeNsec   int64  `json:"atime_nsec"`
	Missing     bool   `json:"missing,omitempty"`
}

type sentinelStateFile struct {
	UpdatedAt time.Time                   `json:"updated_at"`
	Files     map[string]watchedFileState `json:"files"`
	Canary    *canaryState                `json:"canary,omitempty"`
}

type persistedStatus struct {
	PID               int       `json:"pid,omitempty"`
	IntervalSeconds   int       `json:"interval_seconds"`
	CanaryEnabled     bool      `json:"canary_enabled"`
	CanaryPath        string    `json:"canary_path,omitempty"`
	ManagedBinaryPath string    `json:"managed_binary_path,omitempty"`
	WatchedCount      int       `json:"watched_count"`
	AlertCount        int       `json:"alert_count"`
	LastCheckAt       time.Time `json:"last_check_at,omitempty"`
}
