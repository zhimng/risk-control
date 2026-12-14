package sandbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"unicode"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

var mixedZhEnBracketPattern = regexp.MustCompile(`[\p{Han}][^(]*\([A-Za-z][^)]*\)`)

func assertPureLang(t *testing.T, lang, label, text string) {
	t.Helper()
	if strings.TrimSpace(text) == "" {
		t.Fatalf("%s (%s): unexpected empty text", label, lang)
	}
	if i18n.IsZh(lang) {
		if mixedZhEnBracketPattern.MatchString(text) {
			t.Errorf("%s (%s): mixed Chinese/English bracket detected in %q", label, lang, text)
		}
		return
	}
	for _, r := range text {
		if unicode.Is(unicode.Han, r) {
			t.Errorf("%s (%s): unexpected CJK rune %q in English text %q", label, lang, r, text)
			break
		}
	}
}

func testStableID(prefix string, parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return fmt.Sprintf("%s:%s", prefix, hex.EncodeToString(h.Sum(nil))[:12])
}

func TestNormalizeSpec(t *testing.T) {
	home := "/Users/alice"

	std := NormalizeSpec(model.SandboxProfileSpec{
		WorkDir:          "~/workspace/app",
		ExtraReadPaths:   []string{"~/docs", "~/docs"},
		ExtraWritePaths:  []string{"~/tmp-out"},
		ExtraDeniedPaths: []string{"~/.secret-dir"},
	}, home)

	if std.Preset != PresetStandard {
		t.Fatalf("Preset = %q, want %q", std.Preset, PresetStandard)
	}
	if std.NetworkMode != NetworkOutbound {
		t.Fatalf("NetworkMode = %q, want %q", std.NetworkMode, NetworkOutbound)
	}
	if std.WorkDir != "/Users/alice/workspace/app" {
		t.Fatalf("WorkDir = %q, want /Users/alice/workspace/app", std.WorkDir)
	}
	if !reflect.DeepEqual(std.ExtraReadPaths, []string{"/Users/alice/docs"}) {
		t.Fatalf("ExtraReadPaths = %v", std.ExtraReadPaths)
	}
	if !reflect.DeepEqual(std.ExtraWritePaths, []string{"/Users/alice/tmp-out"}) {
		t.Fatalf("ExtraWritePaths = %v", std.ExtraWritePaths)
	}
	if !reflect.DeepEqual(std.ExtraDeniedPaths, []string{"/Users/alice/.secret-dir"}) {
		t.Fatalf("ExtraDeniedPaths = %v", std.ExtraDeniedPaths)
	}

	strict := NormalizeSpec(model.SandboxProfileSpec{Preset: "STRICT"}, home)
	if strict.Preset != PresetStrict || strict.NetworkMode != NetworkNone {
		t.Fatalf("strict normalized = %+v", strict)
	}
}

func TestGenerateProfileAndValidation(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	workDir := filepath.Join(home, "work")

	for _, lang := range []string{i18n.LangZhHans, i18n.LangEN} {
		stdRes, err := GenerateProfile(model.SandboxProfileSpec{
			Preset:  PresetStandard,
			WorkDir: workDir,
		}, []string{"~/custom-vault"}, home, lang)
		if err != nil {
			t.Fatalf("GenerateProfile standard (%s) error: %v", lang, err)
		}
		if err := ValidateSBPL(stdRes.SBPL); err != nil {
			t.Fatalf("ValidateSBPL standard (%s) error: %v\nSBPL:\n%s", lang, err, stdRes.SBPL)
		}
		assertPureLang(t, lang, "GenerateProfile.Summary", stdRes.Summary)

		for _, mustContain := range []string{
			"(version 1)",
			"(deny default)",
			"(allow process-exec)",
			"(allow process-fork)",
			"(allow mach-lookup)",
			"(allow sysctl-read)",
			"(allow network*)",
			"(allow file-read*)",
			filepath.Join(home, ".ssh"),
			filepath.Join(home, ".aws"),
			filepath.Join(home, ".gnupg"),
			filepath.Join(home, ".kube"),
			filepath.Join(home, ".config", "op"),
			filepath.Join(home, ".1password"),
			filepath.Join(home, "Library", "Group Containers", "2BUA8C4S2C.com.1password"),
			filepath.Join(home, "Library", "Application Support", "1Password"),
			filepath.Join(home, "Library", "Keychains"),
			filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "Default", "Cookies"),
			filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "Default", "Login Data"),
			filepath.Join(home, "Library", "Safari"),
			filepath.Join(home, "Library", "Application Support", "Arc", "User Data", "Default", "Login Data"),
			filepath.Join(home, "Library", "Application Support", "Firefox", "Profiles"),
			filepath.Join(home, "Library", "Application Support", "BraveSoftware", "Brave-Browser", "Default", "Cookies"),
			filepath.Join(home, "Library", "Application Support", "Microsoft Edge", "Default", "Login Data"),
			filepath.Join(home, ".npmrc"),
			filepath.Join(home, ".pypirc"),
			filepath.Join(home, ".netrc"),
			filepath.Join(home, ".env"),
			filepath.Join(home, "custom-vault"),
			filepath.Join(home, "Library", "LaunchAgents"),
			"/Library/LaunchAgents",
			"/Library/LaunchDaemons",
			filepath.Join(home, ".zshrc"),
			filepath.Join(home, ".zshenv"),
			workDir,
		} {
			if !strings.Contains(stdRes.SBPL, mustContain) {
				t.Errorf("standard SBPL missing %q", mustContain)
			}
		}

		strictRes, err := GenerateProfile(model.SandboxProfileSpec{
			Preset:      PresetStrict,
			WorkDir:     workDir,
			NetworkMode: NetworkLoopback,
		}, nil, home, lang)
		if err != nil {
			t.Fatalf("GenerateProfile strict (%s) error: %v", lang, err)
		}
		if err := ValidateSBPL(strictRes.SBPL); err != nil {
			t.Fatalf("ValidateSBPL strict (%s) error: %v", lang, err)
		}
		assertPureLang(t, lang, "GenerateProfile.Strict.Summary", strictRes.Summary)
		if !strings.Contains(strictRes.SBPL, `(allow network* (local ip "localhost:*") (remote ip "localhost:*"))`) {
			t.Errorf("loopback SBPL missing localhost rule:\n%s", strictRes.SBPL)
		}
		if strings.Contains(strictRes.SBPL, "(allow file-read*)\n") {
			t.Errorf("strict SBPL must not emit blanket (allow file-read*)")
		}
	}
}

func TestSBPLInjectionSafetyAndValidation(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	evilPath := filepath.Join(home, `bad") (allow default) ("dir`+"\n\r\x00\x7f"+`\tail`)

	res, err := GenerateProfile(model.SandboxProfileSpec{
		Preset:           PresetStandard,
		ExtraDeniedPaths: []string{evilPath},
	}, []string{`~/quote"path\n` + "\x01"}, home, i18n.LangEN)
	if err != nil {
		t.Fatalf("GenerateProfile with injection path failed: %v", err)
	}
	if err := ValidateSBPL(res.SBPL); err != nil {
		t.Fatalf("ValidateSBPL failed on escaped path: %v\n%s", err, res.SBPL)
	}
	if !strings.Contains(res.SBPL, `bad\") (allow default) (\"`) {
		t.Fatalf("expected escaped quote sequence in SBPL, got:\n%s", res.SBPL)
	}
	for _, line := range strings.Split(res.SBPL, "\n") {
		if strings.TrimSpace(line) == "(allow default)" {
			t.Fatalf("SBPL injection succeeded: unescaped top-level (allow default) line")
		}
	}

	invalidSBPLs := []string{
		"",
		"(allow default)",
		"(version 1)\n(deny default",
		"(version 1)\n(deny default))",
		"(version 1)\n(deny file-read* (subpath \"/tmp/unclosed))",
		"(version 1)\n(deny file-read* (subpath \"/tmp/\x00bad\"))",
		"(version 1)\n(deny default)\x07",
	}
	for _, raw := range invalidSBPLs {
		if err := ValidateSBPL(raw); err == nil {
			t.Errorf("ValidateSBPL(%q) expected error, got nil", raw)
		}
	}
}

func TestEvaluateAccess(t *testing.T) {
	// Intentionally place home inside t.TempDir() (which sits under /var/folders or /tmp)
	// to verify deny rules beat /tmp and /var/folders write allows!
	home := filepath.Join(t.TempDir(), "fakehome")
	workDir := filepath.Join(home, "project")
	extraWrite := filepath.Join(home, "artifacts")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Symlink inside /tmp pointing to ~/.ssh/id_ed25519 should still be denied.
	symlinkInTmp := filepath.Join(t.TempDir(), "ssh-link")
	if err := os.Symlink(filepath.Join(home, ".ssh", "id_ed25519"), symlinkInTmp); err != nil {
		t.Fatal(err)
	}

	specStd := model.SandboxProfileSpec{
		Preset:          PresetStandard,
		WorkDir:         workDir,
		NetworkMode:     NetworkLoopback,
		ExtraWritePaths: []string{extraWrite},
	}

	type testCase struct {
		name        string
		spec        model.SandboxProfileSpec
		op          string
		target      string
		wantAllowed bool
	}

	cases := []testCase{
		{"read ssh denied", specStd, OpFileRead, filepath.Join(home, ".ssh", "id_ed25519"), false},
		{"read 1password denied", specStd, OpFileRead, "~/Library/Group Containers/2BUA8C4S2C.com.1password/Library/Application Support/1Password/Data/1password.sqlite", false},
		{"read chrome cookies denied", specStd, OpFileRead, "~/Library/Application Support/Google/Chrome/Default/Cookies", false},
		{"read npmrc denied", specStd, OpFileRead, "~/.npmrc", false},
		{"read symlink to ssh denied", specStd, OpFileRead, symlinkInTmp, false},
		{"read normal file standard allowed", specStd, OpFileRead, filepath.Join(home, "notes.txt"), true},
		{"write launchagent denied", specStd, OpFileWrite, filepath.Join(home, "Library", "LaunchAgents", "evil.plist"), false},
		{"write system launchdaemon denied", specStd, OpFileWrite, "/Library/LaunchDaemons/com.evil.plist", false},
		{"write zshrc denied", specStd, OpFileWrite, "~/.zshrc", false},
		{"write ssh denied", specStd, OpFileWrite, "~/.ssh/authorized_keys", false},
		{"write workdir allowed", specStd, OpFileWrite, filepath.Join(workDir, "main.go"), true},
		{"write extra allowed", specStd, OpFileWrite, filepath.Join(extraWrite, "out.json"), true},
		{"write tmp allowed", specStd, OpFileWrite, "/tmp/ok.txt", true},
		{"write dev null allowed", specStd, OpFileWrite, "/dev/null", true},
		{"write outside workdir denied", specStd, OpFileWrite, "/Users/alice/Documents/doc.txt", false},
		{"network loopback localhost allowed", specStd, OpNetwork, "http://localhost:8080/health", true},
		{"network loopback 127.0.0.1 allowed", specStd, OpNetwork, "127.0.0.1:3000", true},
		{"network loopback ipv6 allowed", specStd, OpNetwork, "[::1]:9000", true},
		{"network loopback external denied", specStd, OpNetwork, "api.github.com:443", false},
		{"strict read workdir allowed", model.SandboxProfileSpec{Preset: PresetStrict, WorkDir: workDir}, OpFileRead, filepath.Join(workDir, "src.go"), true},
		{"strict read system allowed", model.SandboxProfileSpec{Preset: PresetStrict, WorkDir: workDir}, OpFileRead, "/usr/bin/env", true},
		{"strict read outside denied", model.SandboxProfileSpec{Preset: PresetStrict, WorkDir: workDir}, OpFileRead, "/Users/other/secret.txt", false},
		{"strict network none denied", model.SandboxProfileSpec{Preset: PresetStrict}, OpNetwork, "localhost:8080", false},
		{"outbound network allowed", model.SandboxProfileSpec{Preset: PresetStandard, NetworkMode: NetworkOutbound}, OpNetwork, "example.com:443", true},
	}

	for _, lang := range []string{i18n.LangZhHans, i18n.LangEN} {
		for _, tc := range cases {
			ev, err := EvaluateAccess(tc.spec, nil, home, tc.op, tc.target, lang)
			if err != nil {
				t.Fatalf("%s (%s): unexpected error: %v", tc.name, lang, err)
			}
			if ev.Allowed != tc.wantAllowed {
				t.Errorf("%s (%s): Allowed=%v, want %v (rule=%q, reason=%q)",
					tc.name, lang, ev.Allowed, tc.wantAllowed, ev.MatchedRule, ev.Reason)
			}
			assertPureLang(t, lang, "EvaluateAccess.Reason/"+tc.name, ev.Reason)
		}
	}

	if _, err := EvaluateAccess(specStd, nil, home, "bad-op", "/tmp/a", i18n.LangZhHans); err == nil {
		t.Fatal("expected error for invalid op")
	}
	if _, err := EvaluateAccess(specStd, nil, home, OpFileRead, "", i18n.LangEN); err == nil {
		t.Fatal("expected error for empty target")
	}
}

func TestRunSandboxedMockRunner(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	workDir := filepath.Join(home, "work")

	var capturedSBPL string
	var capturedCmd string
	var capturedArgs []string
	var capturedStdin string

	restore := setSandboxRunnerForTest(func(_ context.Context, sbpl string, cmdName string, cmdArgs []string, streams Streams) (int, error) {
		capturedSBPL = sbpl
		capturedCmd = cmdName
		capturedArgs = append([]string(nil), cmdArgs...)
		if streams.Stdin != nil {
			var b bytes.Buffer
			_, _ = b.ReadFrom(streams.Stdin)
			capturedStdin = b.String()
		}
		if streams.Stdout != nil {
			_, _ = streams.Stdout.Write([]byte("mock-stdout"))
		}
		if streams.Stderr != nil {
			_, _ = streams.Stderr.Write([]byte("mock-stderr"))
		}
		return 42, nil
	})
	defer restore()

	var stdout, stderr bytes.Buffer
	code, err := RunSandboxed(
		context.Background(),
		model.SandboxProfileSpec{Preset: PresetStrict, WorkDir: workDir},
		nil,
		home,
		"npx",
		[]string{"-y", "@demo/mcp@1.0.0"},
		Streams{
			Stdin:  strings.NewReader("hello-stdin"),
			Stdout: &stdout,
			Stderr: &stderr,
		},
	)
	if err != nil {
		t.Fatalf("RunSandboxed returned error: %v", err)
	}
	if code != 42 {
		t.Fatalf("exit code = %d, want 42", code)
	}
	if err := ValidateSBPL(capturedSBPL); err != nil {
		t.Fatalf("captured SBPL invalid: %v", err)
	}
	if capturedCmd != "npx" || !reflect.DeepEqual(capturedArgs, []string{"-y", "@demo/mcp@1.0.0"}) {
		t.Fatalf("captured cmd=%q args=%v", capturedCmd, capturedArgs)
	}
	if capturedStdin != "hello-stdin" || stdout.String() != "mock-stdout" || stderr.String() != "mock-stderr" {
		t.Fatalf("stream forwarding mismatch: in=%q out=%q err=%q", capturedStdin, stdout.String(), stderr.String())
	}

	if _, err := RunSandboxed(context.Background(), model.SandboxProfileSpec{}, nil, home, "   ", nil, Streams{}); err == nil {
		t.Fatal("expected error for empty cmdName")
	}

	// Verify runner error propagation.
	restoreErr := setSandboxRunnerForTest(func(_ context.Context, _ string, _ string, _ []string, _ Streams) (int, error) {
		return 1, errors.New("runner boom")
	})
	defer restoreErr()
	if code, err := RunSandboxed(context.Background(), model.SandboxProfileSpec{}, nil, home, "echo", nil, Streams{}); err == nil || code != 1 {
		t.Fatalf("expected (1, err), got (%d, %v)", code, err)
	}
}

func TestMCPManagerJSONAndClaudeProjectScope(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	stateDir := filepath.Join(tmp, "state")
	binPath := "/usr/local/bin/riskctl"

	claudePath := filepath.Join(home, ".claude.json")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}

	origClaudeJSON := `{
  "theme": "dark",
  "mcpServers": {
    "demo_stdio": {
      "command": "npx",
      "args": ["-y", "@demo/mcp@1.0.0"],
      "env": {
        "API_TOKEN": "ref"
      }
    },
    "remote_http": {
      "type": "http",
      "url": "https://mcp.example.com/mcp"
    },
    "sibling_srv": {
      "command": "uvx",
      "args": ["mcp-server-git==0.6.2"]
    }
  },
  "projects": {
    "/Users/alice/proj": {
      "mcpServers": {
        "demo_stdio": {
          "command": "node",
          "args": ["proj-mcp.js"]
        }
      }
    }
  }
}
`
	if err := os.WriteFile(claudePath, []byte(origClaudeJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	topID := testStableID("ai:claude:mcp", "demo_stdio", claudePath, "")
	projID := testStableID("ai:claude:mcp", "demo_stdio", claudePath, "project:/Users/alice/proj")
	remoteID := testStableID("ai:claude:mcp", "remote_http", claudePath, "")
	siblingID := testStableID("ai:claude:mcp", "sibling_srv", claudePath, "")

	report := &model.ScanReport{
		AIAssets: []model.AIAsset{
			{
				ID: topID, Client: "claude", AssetType: "mcp_server", Name: "demo_stdio",
				ConfigPath: claudePath, Command: "npx", Args: []string{"-y", "@demo/mcp@1.0.0"}, Transport: "stdio",
			},
			{
				ID: projID, Client: "claude", AssetType: "mcp_server", Name: "demo_stdio",
				ConfigPath: claudePath, Command: "node", Args: []string{"proj-mcp.js"}, Transport: "stdio",
				Notes: "project:/Users/alice/proj",
			},
			{
				ID: remoteID, Client: "claude", AssetType: "mcp_server", Name: "remote_http",
				ConfigPath: claudePath, Transport: "http",
			},
			{
				ID: siblingID, Client: "claude", AssetType: "mcp_server", Name: "sibling_srv",
				ConfigPath: claudePath, Command: "uvx", Args: []string{"mcp-server-git==0.6.2"}, Transport: "stdio",
			},
		},
	}

	mgr, err := NewMCPManager(MCPOptions{StateDir: stateDir, HomeDir: home, BinaryPath: binPath})
	if err != nil {
		t.Fatalf("NewMCPManager error: %v", err)
	}

	// ListStatus in both languages + purity checks.
	for _, lang := range []string{i18n.LangZhHans, i18n.LangEN} {
		statuses, err := mgr.ListStatus(report, lang)
		if err != nil {
			t.Fatalf("ListStatus (%s) error: %v", lang, err)
		}
		if len(statuses) != 4 {
			t.Fatalf("ListStatus len = %d, want 4", len(statuses))
		}
		for _, st := range statuses {
			assertPureLang(t, lang, "ListStatus.Reason/"+st.Name, st.Reason)
			if st.AssetID == remoteID && st.Eligible {
				t.Errorf("remote HTTP server should not be eligible")
			}
			if st.AssetID == topID && (!st.Eligible || st.IsWrapped) {
				t.Errorf("topID initial status unexpected: %+v", st)
			}
		}
	}

	// Wrap top-level demo_stdio.
	wrapRes, err := mgr.Wrap(report, topID, PresetStandard, i18n.LangZhHans)
	if err != nil {
		t.Fatalf("Wrap error: %v", err)
	}
	assertPureLang(t, i18n.LangZhHans, "Wrap.Message", wrapRes.Message)
	if !wrapRes.Success || !wrapRes.IsWrapped || wrapRes.Preset != PresetStandard || wrapRes.BackupID == "" {
		t.Fatalf("unexpected wrapRes: %+v", wrapRes)
	}

	// Verify backup file exists with 0600 permissions inside 0700 dir.
	backupFile := filepath.Join(stateDir, backupsDirName, wrapRes.BackupID, ".claude.json")
	bInfo, err := os.Stat(backupFile)
	if err != nil {
		t.Fatalf("backup file missing: %v", err)
	}
	if bInfo.Mode().Perm() != 0o600 {
		t.Errorf("backup file mode = %o, want 0600", bInfo.Mode().Perm())
	}

	// Verify project-scoped demo_stdio and sibling_srv were untouched while top-level demo_stdio was wrapped.
	afterWrapData, _ := os.ReadFile(claudePath)
	var parsed map[string]any
	if err := json.Unmarshal(afterWrapData, &parsed); err != nil {
		t.Fatalf("modified .claude.json invalid JSON: %v\n%s", err, string(afterWrapData))
	}
	if parsed["theme"] != "dark" {
		t.Errorf("top-level theme lost: %v", parsed["theme"])
	}

	// Idempotent second Wrap with same preset must NOT double-wrap!
	wrapAgain, err := mgr.Wrap(report, topID, PresetStandard, i18n.LangEN)
	if err != nil {
		t.Fatalf("idempotent Wrap error: %v", err)
	}
	assertPureLang(t, i18n.LangEN, "WrapIdempotent.Message", wrapAgain.Message)
	afterSecondWrapData, _ := os.ReadFile(claudePath)
	if !bytes.Equal(afterWrapData, afterSecondWrapData) {
		t.Fatalf("idempotent Wrap modified config file unexpectedly")
	}

	// Wrap project-scoped demo_stdio with strict preset!
	projWrapRes, err := mgr.Wrap(report, projID, PresetStrict, i18n.LangEN)
	if err != nil {
		t.Fatalf("project Wrap error: %v", err)
	}
	if !projWrapRes.IsWrapped || projWrapRes.Preset != PresetStrict {
		t.Fatalf("unexpected projWrapRes: %+v", projWrapRes)
	}

	// ListStatus reflects live wrapped state even without re-scanning.
	statuses, err := mgr.ListStatus(report, i18n.LangEN)
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range statuses {
		switch st.AssetID {
		case topID:
			if !st.IsWrapped || st.Preset != PresetStandard || st.OriginalCommand != "npx" || !reflect.DeepEqual(st.OriginalArgs, []string{"-y", "@demo/mcp@1.0.0"}) {
				t.Errorf("topID wrapped status mismatch: %+v", st)
			}
		case projID:
			if !st.IsWrapped || st.Preset != PresetStrict || st.OriginalCommand != "node" || !reflect.DeepEqual(st.OriginalArgs, []string{"proj-mcp.js"}) {
				t.Errorf("projID wrapped status mismatch: %+v", st)
			}
		case siblingID:
			if st.IsWrapped || st.CurrentCommand != "uvx" {
				t.Errorf("siblingID should remain unwrapped: %+v", st)
			}
		}
	}

	// Switch top-level preset from standard -> strict without double-wrapping.
	if _, err := mgr.Wrap(report, topID, PresetStrict, i18n.LangEN); err != nil {
		t.Fatalf("re-wrap preset switch error: %v", err)
	}
	statusesAfterSwitch, _ := mgr.ListStatus(report, i18n.LangEN)
	for _, st := range statusesAfterSwitch {
		if st.AssetID == topID {
			if st.OriginalCommand != "npx" || st.Preset != PresetStrict {
				t.Fatalf("preset switch failed: %+v", st)
			}
		}
	}

	// Unwrap both servers and verify original commands/args restored.
	unwrapTop, err := mgr.Unwrap(topID, i18n.LangZhHans)
	if err != nil {
		t.Fatalf("Unwrap topID error: %v", err)
	}
	assertPureLang(t, i18n.LangZhHans, "Unwrap.Message", unwrapTop.Message)
	if unwrapTop.IsWrapped {
		t.Fatalf("expected IsWrapped=false after Unwrap")
	}

	unwrapProj, err := mgr.Unwrap(projID, i18n.LangEN)
	if err != nil {
		t.Fatalf("Unwrap projID error: %v", err)
	}
	assertPureLang(t, i18n.LangEN, "UnwrapProj.Message", unwrapProj.Message)

	finalStatuses, _ := mgr.ListStatus(report, i18n.LangEN)
	for _, st := range finalStatuses {
		if st.IsWrapped {
			t.Errorf("expected unwrapped after Unwrap: %+v", st)
		}
	}

	// Attempting to wrap non-stdio HTTP server must fail cleanly.
	if _, err := mgr.Wrap(report, remoteID, PresetStandard, i18n.LangZhHans); err == nil {
		t.Fatal("expected error wrapping remote HTTP MCP server")
	} else {
		assertPureLang(t, i18n.LangZhHans, "WrapRemoteErr", err.Error())
	}
}

func TestMCPManagerCodexTOMLAndFallbackUnwrap(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	stateDir := filepath.Join(tmp, "state")
	codexDir := filepath.Join(home, ".codex")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatal(err)
	}

	tomlPath := filepath.Join(codexDir, "config.toml")
	origTOML := `# Codex configuration
model = "gpt-5"

[mcp_servers.alpha]
command = "npx"
args = [
  "-y",
  "@alpha/mcp@1.2.3",
]

[mcp_servers.alpha.env]
API_KEY = "env-ref"

[mcp_servers.beta]
command = "uvx"
args = ["beta-mcp==0.1.0"]
`
	if err := os.WriteFile(tomlPath, []byte(origTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	alphaID := testStableID("ai:codex:mcp", "alpha", tomlPath, "")
	betaID := testStableID("ai:codex:mcp", "beta", tomlPath, "")

	report := &model.ScanReport{
		AIAssets: []model.AIAsset{
			{
				ID: alphaID, Client: "codex", AssetType: "mcp_server", Name: "alpha",
				ConfigPath: tomlPath, Command: "npx", Args: []string{"-y", "@alpha/mcp@1.2.3"}, Transport: "stdio",
			},
			{
				ID: betaID, Client: "codex", AssetType: "mcp_server", Name: "beta",
				ConfigPath: tomlPath, Command: "uvx", Args: []string{"beta-mcp==0.1.0"}, Transport: "stdio",
			},
		},
	}

	mgr, err := NewMCPManager(MCPOptions{StateDir: stateDir, HomeDir: home, BinaryPath: "/opt/riskctl/riskctl"})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := mgr.Wrap(report, alphaID, PresetStrict, i18n.LangEN); err != nil {
		t.Fatalf("TOML Wrap error: %v", err)
	}

	wrappedBytes, _ := os.ReadFile(tomlPath)
	wrappedText := string(wrappedBytes)
	if !strings.Contains(wrappedText, `# Codex configuration`) || !strings.Contains(wrappedText, `[mcp_servers.alpha.env]`) || !strings.Contains(wrappedText, `[mcp_servers.beta]`) {
		t.Fatalf("TOML comments/subtable/sibling lost:\n%s", wrappedText)
	}

	cmd, args, ok := readTOMLMCPServer(wrappedBytes, "alpha")
	if !ok || cmd != "/opt/riskctl/riskctl" || !reflect.DeepEqual(args, []string{"sandbox", "exec", "--preset", "strict", "--", "npx", "-y", "@alpha/mcp@1.2.3"}) {
		t.Fatalf("wrapped TOML alpha mismatch: ok=%v cmd=%q args=%v", ok, cmd, args)
	}

	// Simulate fresh MCPManager without sandbox_mcp.json to test fallback discovery from `sandbox exec ... --`.
	if err := os.Remove(filepath.Join(stateDir, mcpStateFileName)); err != nil {
		t.Fatal(err)
	}
	mgr2, err := NewMCPManager(MCPOptions{StateDir: stateDir, HomeDir: home, BinaryPath: "/opt/riskctl/riskctl"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr2.Unwrap(alphaID, i18n.LangEN); err != nil {
		t.Fatalf("fallback Unwrap TOML error: %v", err)
	}

	restoredBytes, _ := os.ReadFile(tomlPath)
	cmd2, args2, ok2 := readTOMLMCPServer(restoredBytes, "alpha")
	if !ok2 || cmd2 != "npx" || !reflect.DeepEqual(args2, []string{"-y", "@alpha/mcp@1.2.3"}) {
		t.Fatalf("restored TOML alpha mismatch: ok=%v cmd=%q args=%v\n%s", ok2, cmd2, args2, string(restoredBytes))
	}
	betaCmd, betaArgs, betaOK := readTOMLMCPServer(restoredBytes, "beta")
	if !betaOK || betaCmd != "uvx" || !reflect.DeepEqual(betaArgs, []string{"beta-mcp==0.1.0"}) {
		t.Fatalf("sibling beta altered: ok=%v cmd=%q args=%v", betaOK, betaCmd, betaArgs)
	}
}

func TestMCPManagerJSONNoArgsAndTOMLInlineTable(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	stateDir := filepath.Join(tmp, "state")
	cursorDir := filepath.Join(home, ".cursor")
	codexDir := filepath.Join(home, ".codex")
	if err := os.MkdirAll(cursorDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatal(err)
	}

	cursorPath := filepath.Join(cursorDir, "mcp.json")
	if err := os.WriteFile(cursorPath, []byte("{\n  \"mcpServers\": {\n    \"local_bin\": {\n      \"command\": \"/usr/local/bin/my-mcp\"\n    }\n  }\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tomlPath := filepath.Join(codexDir, "config.toml")
	if err := os.WriteFile(tomlPath, []byte("[mcp_servers]\ninline_srv = { command = \"npx\", args = [\"-y\", \"@demo/inline@1.0.0\"] }\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cursorID := testStableID("ai:cursor:mcp", "local_bin", cursorPath, "")
	inlineID := testStableID("ai:codex:mcp", "inline_srv", tomlPath, "")

	report := &model.ScanReport{
		AIAssets: []model.AIAsset{
			{
				ID: cursorID, Client: "cursor", AssetType: "mcp_server", Name: "local_bin",
				ConfigPath: cursorPath, Command: "/usr/local/bin/my-mcp", Transport: "stdio",
			},
			{
				ID: inlineID, Client: "codex", AssetType: "mcp_server", Name: "inline_srv",
				ConfigPath: tomlPath, Command: "npx", Args: []string{"-y", "@demo/inline@1.0.0"}, Transport: "stdio",
			},
		},
	}

	mgr, err := NewMCPManager(MCPOptions{StateDir: stateDir, HomeDir: home, BinaryPath: "/usr/local/bin/riskctl"})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := mgr.Wrap(report, cursorID, PresetStandard, i18n.LangEN); err != nil {
		t.Fatalf("cursor Wrap error: %v", err)
	}
	if _, err := mgr.Wrap(report, inlineID, PresetStandard, i18n.LangEN); err != nil {
		t.Fatalf("inline TOML Wrap error: %v", err)
	}

	statuses, err := mgr.ListStatus(report, i18n.LangEN)
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range statuses {
		if !st.IsWrapped {
			t.Fatalf("expected %s to be wrapped", st.Name)
		}
	}

	if _, err := mgr.Unwrap(cursorID, i18n.LangEN); err != nil {
		t.Fatalf("cursor Unwrap error: %v", err)
	}
	if _, err := mgr.Unwrap(inlineID, i18n.LangEN); err != nil {
		t.Fatalf("inline TOML Unwrap error: %v", err)
	}

	statusesAfter, err := mgr.ListStatus(report, i18n.LangEN)
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range statusesAfter {
		if st.IsWrapped {
			t.Fatalf("expected %s to be unwrapped", st.Name)
		}
	}
}
