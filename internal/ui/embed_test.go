package ui

import (
	"io/fs"
	"strings"
	"testing"
	"unicode"
)

func TestEmbeddedAssets(t *testing.T) {
	assets, err := Assets()
	if err != nil {
		t.Fatalf("Assets() error = %v", err)
	}

	required := []struct {
		name     string
		contains []string
	}{
		{
			name: "index.html",
			contains: []string{
				"RiskControl",
				`id="themeSwitcher"`,
				`id="langSwitcher"`,
				`id="inspectorDrawer"`,
				`id="backupsDrawer"`,
				`id="cleanupModal"`,
				`id="simulatorForm"`,
				`id="ledgerTbody"`,
				`data-tab="gateway"`,
				`data-tab="sandbox"`,
				`id="sentinelCard"`,
				`id="sandboxCard"`,
				`id="mcpSandboxCard"`,
				`id="sentinelAlertsTbody"`,
				`id="sbplCodeBox"`,
				`id="sandboxCheckForm"`,
				`data-theme-opt="system"`,
				`data-lang-opt="zh-Hans"`,
				`data-lang-opt="en"`,
			},
		},
		{
			name: "styles.css",
			contains: []string{
				"--bg",
				"prefers-color-scheme: light",
				`data-theme="light"`,
				".inspector-drawer",
				".sev-badge",
				".cleanup-modal-body",
				".sim-result",
				".ledger-header",
				".sandbox-verifier-box",
				".sbpl-details",
				".mcp-sandbox-list",
				".mcp-item-card",
			},
		},
		{
			name: "app.js",
			contains: []string{
				"history.replaceState",
				"'zh-Hans'",
				"en: {",
				"/api/report?lang=",
				"/api/scan?lang=",
				"/api/cleanup/preview?lang=",
				"/api/cleanup/apply?lang=",
				"/api/cleanup/backups",
				"/api/cleanup/restore?lang=",
				"/api/shim/status",
				"/api/shim/toggle",
				"/api/intercept/evaluate?lang=",
				"/api/ledger",
				"/api/ledger/clear",
				"/api/sandbox/profile?lang=",
				"/api/sandbox/check?lang=",
				"/api/sandbox/mcp?lang=",
				"/api/sandbox/mcp/wrap?lang=",
				"/api/sandbox/mcp/unwrap?lang=",
				"/api/sentinel/status?lang=",
				"/api/sentinel/toggle?lang=",
				"/api/sentinel/canary?lang=",
				"/api/sentinel/check?lang=",
				"/api/sentinel/alerts",
				"/api/sentinel/alerts/clear",
				"renderSandboxAndSentinel",
				"sentinel_alert",
				"openInspector",
				"openCleanupModal",
				"openBackupsDrawer",
				"applyTheme",
				"switchLanguage",
			},
		},
	}

	contents := make(map[string]string, len(required))
	for _, tc := range required {
		data, err := fs.ReadFile(assets, tc.name)
		if err != nil {
			t.Fatalf("ReadFile(%q) error = %v", tc.name, err)
		}
		if len(data) == 0 {
			t.Fatalf("%q is empty", tc.name)
		}
		text := string(data)
		contents[tc.name] = text
		for _, marker := range tc.contains {
			if !strings.Contains(text, marker) {
				t.Fatalf("%q does not contain expected marker %q", tc.name, marker)
			}
		}
	}

	// Ensure zero mixed Chinese-English parenthetical labels remain in HTML or JS.
	forbiddenMixed := []string{
		"(Baseline Diff)",
		"(Top Findings)",
		"(Critical)",
		"(High)",
		"(Medium)",
		"(Low)",
		"(Fail)",
		"(Warn)",
		"(Pass)",
		"(Record All AI)",
		"(Prompt High Risk)",
		"(Protected Vault Paths)",
		"(npx -y / uvx)",
	}
	for _, fname := range []string{"index.html", "app.js"} {
		for _, bad := range forbiddenMixed {
			if strings.Contains(contents[fname], bad) {
				t.Fatalf("%s still contains mixed Chinese-English label %q", fname, bad)
			}
		}
	}

	// Ensure app.js contains zero unsafe innerHTML or eval calls.
	if strings.Contains(contents["app.js"], "innerHTML") || strings.Contains(contents["app.js"], "eval(") {
		t.Fatalf("app.js must not contain innerHTML or eval(")
	}

	// Ensure the `en` dictionary in app.js contains zero CJK characters and matches keys with `zh-Hans`.
	js := contents["app.js"]
	zhStart := strings.Index(js, "'zh-Hans': {")
	enStart := strings.Index(js, "    en: {")
	dictEnd := strings.Index(js, "\n  };")
	if zhStart < 0 || enStart < 0 || dictEnd < enStart {
		t.Fatalf("failed to locate I18N zh-Hans / en dictionary blocks in app.js")
	}
	zhBlock := js[zhStart:enStart]
	enBlock := js[enStart:dictEnd]

	for _, r := range enBlock {
		if unicode.Is(unicode.Han, r) {
			t.Fatalf("en dictionary block in app.js contains CJK character %q", r)
		}
	}

	zhKeys := extractDictKeys(zhBlock)
	enKeys := extractDictKeys(enBlock)
	if len(zhKeys) < 80 {
		t.Fatalf("expected comprehensive zh-Hans dictionary, got %d keys", len(zhKeys))
	}
	for k := range zhKeys {
		if !enKeys[k] {
			t.Fatalf("en dictionary missing key %q present in zh-Hans", k)
		}
	}
	for k := range enKeys {
		if !zhKeys[k] {
			t.Fatalf("zh-Hans dictionary missing key %q present in en", k)
		}
	}
}

func extractDictKeys(block string) map[string]bool {
	keys := make(map[string]bool)
	for _, line := range strings.Split(block, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "'zh-Hans'") || strings.HasPrefix(trimmed, "en:") || strings.HasPrefix(trimmed, "}") {
			continue
		}
		if colon := strings.IndexByte(trimmed, ':'); colon > 0 {
			key := strings.TrimSpace(trimmed[:colon])
			if key != "" && !strings.ContainsAny(key, " /") {
				keys[key] = true
			}
		}
	}
	return keys
}
