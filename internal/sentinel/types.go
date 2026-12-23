package sentinel

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

const (
	defaultInterval       = 5 * time.Second
	defaultNotifyCooldown = 30 * time.Second
	defaultOSAScriptPath  = "/usr/bin/osascript"
	defaultOpenPath       = "/usr/bin/open"
	defaultPgrepPath      = "/usr/bin/pgrep"
	defaultAppBundleID    = "com.riskcontrol.app"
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

// AppFirstNotifier prefers native UNUserNotificationCenter delivery via RiskControl.app.
// When RiskControl.app is already running, it watches sentinel_alerts.jsonl directly so no osascript
// notification (which macOS attributes to Script Editor) is ever emitted. When the app is installed
// but closed, it silently wakes RiskControl.app via the riskcontrol:// URL scheme to post the native
// banner. Only pure CLI environments without an installed app bundle fall back to OSAScriptNotifier.
type AppFirstNotifier struct {
	BinaryPath string
	OpenPath   string
	PgrepPath  string
	Timeout    time.Duration
	Fallback   Notifier

	isAppRunningFn  func(ctx context.Context) bool
	findAppBundleFn func() string
	openAlertURLFn  func(ctx context.Context, appBundlePath, alertURL string) error
}

// NewAppFirstNotifier creates the default sentinel notifier preferring RiskControl.app native notifications.
func NewAppFirstNotifier(binaryPath string) *AppFirstNotifier {
	return &AppFirstNotifier{
		BinaryPath: strings.TrimSpace(binaryPath),
		OpenPath:   defaultOpenPath,
		PgrepPath:  defaultPgrepPath,
		Timeout:    5 * time.Second,
		Fallback:   &OSAScriptNotifier{},
	}
}

// BuildSentinelAlertURL returns the custom URL scheme used to wake RiskControl.app silently for notification delivery.
func BuildSentinelAlertURL(alertID string) string {
	id := strings.TrimSpace(alertID)
	if id == "" {
		return "riskcontrol://sentinel-alert?notify=1"
	}
	return "riskcontrol://sentinel-alert?notify=1&id=" + url.QueryEscape(id)
}

// Notify delegates banner delivery to RiskControl.app whenever possible, falling back to osascript only in pure CLI setups.
func (n *AppFirstNotifier) Notify(ctx context.Context, alert model.SentinelAlert, lang string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := n.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	notifyCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// 1. If RiskControl.app is running, its DispatchSource file watcher delivers the native
	// UNUserNotificationCenter alert directly from sentinel_alerts.jsonl.
	if n.isAppRunning(notifyCtx) {
		return nil
	}

	// 2. If RiskControl.app is installed but not running, wake it silently in the background
	// via riskcontrol://sentinel-alert?notify=1 so the banner still belongs to RiskControl.app.
	if appBundle := n.findAppBundle(); appBundle != "" {
		alertURL := BuildSentinelAlertURL(alert.ID)
		if err := n.openAlertURL(notifyCtx, appBundle, alertURL); err == nil {
			return nil
		}
	}

	// 3. Pure CLI fallback (no RiskControl.app bundle available or wake failed).
	if n.Fallback != nil {
		return n.Fallback.Notify(notifyCtx, alert, lang)
	}
	return nil
}

func (n *AppFirstNotifier) isAppRunning(ctx context.Context) bool {
	if n.isAppRunningFn != nil {
		return n.isAppRunningFn(ctx)
	}
	pgrepPath := strings.TrimSpace(n.PgrepPath)
	if pgrepPath == "" {
		pgrepPath = defaultPgrepPath
	}
	cmd := exec.CommandContext(ctx, pgrepPath, "-f", `RiskControl\.app/Contents/MacOS/RiskControl`)
	return cmd.Run() == nil
}

func (n *AppFirstNotifier) findAppBundle() string {
	if n.findAppBundleFn != nil {
		return strings.TrimSpace(n.findAppBundleFn())
	}
	return defaultFindAppBundle(n.BinaryPath)
}

func (n *AppFirstNotifier) openAlertURL(ctx context.Context, appBundlePath, alertURL string) error {
	if n.openAlertURLFn != nil {
		return n.openAlertURLFn(ctx, appBundlePath, alertURL)
	}
	openPath := strings.TrimSpace(n.OpenPath)
	if openPath == "" {
		openPath = defaultOpenPath
	}
	cmd := exec.CommandContext(ctx, openPath, "-g", "-j", "-a", appBundlePath, alertURL)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("open alert url failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func extractAppBundlePath(binaryPath string) string {
	cleaned := filepath.Clean(strings.TrimSpace(binaryPath))
	if cleaned == "" || cleaned == "." {
		return ""
	}
	cur := cleaned
	for {
		if strings.HasSuffix(cur, ".app") {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
}

func defaultFindAppBundle(binaryPath string) string {
	candidates := make([]string, 0, 3)
	if fromBin := extractAppBundlePath(binaryPath); fromBin != "" {
		candidates = append(candidates, fromBin)
	}
	candidates = append(candidates, "/Applications/RiskControl.app")
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		candidates = append(candidates, filepath.Join(home, "Applications", "RiskControl.app"))
	}
	for _, candidate := range candidates {
		infoPlist := filepath.Join(candidate, "Contents", "Info.plist")
		if info, err := os.Stat(infoPlist); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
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
	title := i18n.Pick(normLang, "RiskControl 安全告警", "RiskControl Security Alert")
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
	ZshDir    string                      `json:"zsh_dir,omitempty"` // set when ZDOTDIR moves the zsh files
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
