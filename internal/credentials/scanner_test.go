package credentials

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"riskcontrol/internal/model"
)

func TestMaskSecret(t *testing.T) {
	longTok := "sk-ant-api03-secretvalue123456789xyz"
	masked := MaskSecret(longTok)
	if strings.Contains(masked, longTok) {
		t.Fatalf("masked secret still contains full secret: %q", masked)
	}
	if !strings.HasPrefix(masked, "sk-a****...***xyz") {
		t.Fatalf("unexpected long mask format: %q", masked)
	}

	shortTok := "s3cr3tPass!"
	shortMasked := MaskSecret(shortTok)
	if strings.Contains(shortMasked, shortTok) || strings.Contains(shortMasked, "s3cr") {
		t.Fatalf("short secret leaked characters in mask: %q", shortMasked)
	}
	if !strings.HasPrefix(shortMasked, "[REDACTED len=11 sha256=") {
		t.Fatalf("unexpected short mask format: %q", shortMasked)
	}
}

func TestOnePasswordPostureAndBrowserChecks(t *testing.T) {
	home := t.TempDir()
	root := t.TempDir()

	// Create op CLI binary in RootDir.
	opBin := filepath.Join(root, "opt", "homebrew", "bin", "op")
	mustWriteFile(t, opBin, "#!/bin/sh\n", 0o755)

	// Create ~/.config/op with insecure 0755 permissions.
	opCfgDir := filepath.Join(home, ".config", "op")
	if err := os.MkdirAll(opCfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(opCfgDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Create 1Password SSH agent socket file and ~/.ssh/config pointing to it.
	sockPath := filepath.Join(home, "Library", "Group Containers", "2BUA8C4S2C.com.1password", "t", "agent.sock")
	mustWriteFile(t, sockPath, "", 0o600)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(sshDir, "config"), "Host *\n  IdentityAgent \"~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock\"\n", 0o600)

	// Create browser password DBs containing sentinel text that MUST NOT be read.
	browserSentinel := "SUPER_SENSITIVE_SQLITE_BINARY_DO_NOT_READ_99999"
	chromeDB := filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "Default", "Login Data")
	arcDB := filepath.Join(home, "Library", "Application Support", "Arc", "User Data", "Default", "Login Data")
	safariPlist := filepath.Join(home, "Library", "Safari", "Passwords.plist")
	mustWriteFile(t, chromeDB, browserSentinel, 0o600)
	mustWriteFile(t, arcDB, browserSentinel, 0o600)
	mustWriteFile(t, safariPlist, browserSentinel, 0o600)

	opSvcTok := "ops_eyJ0eXAiOiJKV1QiLCJhbGciOiJFZERTQSJ9_FAKE_SERVICE_TOKEN_VALUE"
	opConnTok := "opconn_fake_connect_token_9876543210"
	opSessTok := "fake_session_token_value_1234567890"

	s := &scanner{
		environ: func() []string {
			return []string{
				"PATH=/usr/bin:/bin",
				"OP_SERVICE_ACCOUNT_TOKEN=" + opSvcTok,
				"OP_CONNECT_TOKEN=" + opConnTok,
				"OP_SESSION_myteam=" + opSessTok,
			}
		},
		getenv: func(k string) string {
			if k == "SSH_AUTH_SOCK" {
				return sockPath
			}
			return ""
		},
	}

	frag, err := s.Scan(context.Background(), model.ScanOptions{HomeDir: home, RootDir: root})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	raw, err := json.Marshal(frag)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	jsonText := string(raw)

	for _, secret := range []string{opSvcTok, opConnTok, opSessTok, browserSentinel} {
		if strings.Contains(jsonText, secret) {
			t.Fatalf("raw secret or browser DB content leaked into JSON output: %q", secret)
		}
	}

	// Verify key checks exist.
	assertCheckStatus(t, frag.CredentialChecks, "1password", "OP_SERVICE_ACCOUNT_TOKEN", "fail", model.RiskCritical)
	assertCheckStatus(t, frag.CredentialChecks, "1password", "OP_CONNECT_TOKEN", "fail", model.RiskCritical)
	assertCheckStatus(t, frag.CredentialChecks, "1password", "OP_SESSION_myteam", "fail", model.RiskCritical)
	assertCheckStatus(t, frag.CredentialChecks, "1password", "1Password CLI (op) installed", "pass", model.RiskInfo)
	assertCheckStatus(t, frag.CredentialChecks, "1password", "1Password CLI config directory permissions too permissive", "fail", model.RiskHigh)
	assertCheckStatus(t, frag.CredentialChecks, "1password", "1Password SSH Agent active", "pass", model.RiskInfo)
	assertCheckStatus(t, frag.CredentialChecks, "1password", "Browser built-in password store detected", "warn", model.RiskMedium)
	assertCheckStatus(t, frag.CredentialChecks, "1password", "1Password Touch ID & 2-5 min idle auto-lock", "manual_verify", model.RiskInfo)
	assertCheckStatus(t, frag.CredentialChecks, "1password", "1Password 30-second clipboard auto-clear", "manual_verify", model.RiskInfo)
	assertCheckStatus(t, frag.CredentialChecks, "1password", "Per-command biometric prompt for op CLI", "manual_verify", model.RiskInfo)
}

func TestOnePasswordMissingCLIAgentAreInfoNotWarn(t *testing.T) {
	home := t.TempDir()
	root := t.TempDir()

	// Presence of browser password store must remain a warning while missing op CLI and 1Password SSH Agent are info recommendations.
	mustWriteFile(t, filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "Default", "Login Data"), "SENTINEL", 0o600)

	s := &scanner{
		environ: func() []string { return nil },
		getenv:  func(string) string { return "" },
	}
	frag, err := s.Scan(context.Background(), model.ScanOptions{HomeDir: home, RootDir: root})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	assertCheckStatus(t, frag.CredentialChecks, "1password", "1Password CLI (op) not detected", "info", model.RiskInfo)
	assertCheckStatus(t, frag.CredentialChecks, "1password", "1Password SSH Agent not detected", "info", model.RiskInfo)
	assertCheckStatus(t, frag.CredentialChecks, "1password", "Browser built-in password store detected", "warn", model.RiskMedium)
}

func TestPlaintextSecretsNeverLeakAndSafeReferencesIgnored(t *testing.T) {
	home := t.TempDir()
	root := t.TempDir()

	// Distinct realistic fake test secrets across all file categories (split to avoid static secret scanner false positives).
	fakeAnthropic := "sk-ant-" + "api03-FAKE_ANTHROPIC_SECRET_TOKEN_XYZ12345"
	fakeOpenAI := "sk-proj-" + "FAKE_OPENAI_PROJECT_KEY_ABCDEF987654"
	fakeGitHub := "ghp" + "_FAKEGITHUBPERSONALACCESSTOKEN123456"
	fakeGitHubFine := "github_pat" + "_FAKE_FINE_GRAINED_PAT_1234567890"
	fakeSlack := "xoxb" + "-123456789012-1234567890123-FAKESLACKTOKEN"
	fakeAWSKey := "AKIA" + "IOSFODNN7EXAMPLE"
	fakeAWSSecret := "wJalrXUtnFEMI/" + "K7MDENG/bPxRfiCYEXAMPLEKEY"
	fakeNPM := "npm" + "_FAKENPMAUTHTOKEN1234567890ABCDEF"
	fakePyPI := "pypi" + "-FAKEPYPITOKEN1234567890ABCDEFGH"
	fakeGenericSecret := "Sup3rS3cretCustomAppToken!987"
	fakeBearer := "sk-" + "FAKEGENERICBEARERKEY1234567890AB"

	// 1. MCP JSON configs
	mustWriteFile(t, filepath.Join(home, ".claude.json"), `{
		"projects": {
			"/repo": {
				"mcpServers": {
					"anthropic": {
						"command": "node",
						"env": {
							"ANTHROPIC_API_KEY": "`+fakeAnthropic+`",
							"SAFE_OP_KEY": "op://Dev/Anthropic/api_key",
							"SAFE_VAR_KEY": "${ANTHROPIC_API_KEY}"
						}
					}
				}
			}
		}
	}`, 0o600)

	mustWriteFile(t, filepath.Join(home, "claude_desktop_config.json"), `{
		"mcpServers": {
			"github": {
				"command": "npx",
				"env": {
					"GITHUB_PERSONAL_ACCESS_TOKEN": "`+fakeGitHub+`"
				}
			}
		}
	}`, 0o600)

	mustWriteFile(t, filepath.Join(home, ".gemini", "antigravity", "mcp_config.json"), `{
		"mcpServers": {
			"openai": {
				"command": "npx",
				"env": {
					"OPENAI_API_KEY": "`+fakeOpenAI+`"
				}
			}
		}
	}`, 0o600)

	// Safe MCP configs using op:// and ${...}
	mustWriteFile(t, filepath.Join(home, ".gemini", "config", "mcp.json"), `{
		"mcpServers": {
			"safe": {
				"command": "op",
				"env": {
					"API_KEY": "op://Vault/Item/credential",
					"TOKEN": "${RUNTIME_TOKEN}"
				}
			}
		}
	}`, 0o600)

	mustWriteFile(t, filepath.Join(home, ".cursor", "mcp.json"), `{
		"mcpServers": {
			"slack": {
				"env": {
					"SLACK_BOT_TOKEN": "`+fakeSlack+`"
				},
				"headers": {
					"Authorization": "Bearer `+fakeBearer+`"
				}
			}
		}
	}`, 0o600)

	mustWriteFile(t, filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"), `{
		"mcpServers": {
			"custom": {
				"env": {
					"CUSTOM_API_SECRET": "`+fakeGenericSecret+`"
				}
			}
		}
	}`, 0o600)

	// 2. Shell RC files
	mustWriteFile(t, filepath.Join(home, ".zshrc"), `
# Safe references
export OPENAI_API_KEY="op://Dev/OpenAI/key"
export ANTHROPIC_API_KEY="$(op read 'op://Dev/Anthropic/key')"
export SAFE_REF="${MY_SECRET}"
export PATH="/usr/local/bin:$PATH"
# Hardcoded secret
export GITHUB_TOKEN="`+fakeGitHubFine+`"
`, 0o600)

	mustWriteFile(t, filepath.Join(home, ".zshenv"), "API_TOKEN="+fakeGenericSecret+" # trailing comment\n", 0o600)
	mustWriteFile(t, filepath.Join(home, ".bashrc"), "export SAFE_ONLY=\"${SAFE_ONLY}\"\n", 0o600)
	mustWriteFile(t, filepath.Join(home, ".bash_profile"), "export SLACK_TOKEN='"+fakeSlack+"'\n", 0o600)

	// 3. Dotfiles (.env, .npmrc, .pypirc, .aws/credentials)
	mustWriteFile(t, filepath.Join(home, ".env"), "DATABASE_PASSWORD="+fakeGenericSecret+"\nSAFE_KEY=op://Dev/DB/pass\n", 0o600)
	mustWriteFile(t, filepath.Join(home, ".npmrc"), "//registry.npmjs.org/:_authToken="+fakeNPM+"\n", 0o600)
	mustWriteFile(t, filepath.Join(home, ".pypirc"), "[pypi]\nusername = __token__\npassword = "+fakePyPI+"\n", 0o600)
	mustWriteFile(t, filepath.Join(home, ".aws", "credentials"), "[default]\naws_access_key_id = "+fakeAWSKey+"\naws_secret_access_key = "+fakeAWSSecret+"\n", 0o600)

	s := &scanner{
		environ: func() []string { return nil },
		getenv:  func(string) string { return "" },
	}
	frag, err := s.Scan(context.Background(), model.ScanOptions{HomeDir: home, RootDir: root})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	rawJSON, err := json.Marshal(frag)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	jsonText := string(rawJSON)

	allRawSecrets := []string{
		fakeAnthropic,
		fakeOpenAI,
		fakeGitHub,
		fakeGitHubFine,
		fakeSlack,
		fakeAWSKey,
		fakeAWSSecret,
		fakeNPM,
		fakePyPI,
		fakeGenericSecret,
		fakeBearer,
	}
	for _, secret := range allRawSecrets {
		if strings.Contains(jsonText, secret) {
			t.Fatalf("SECURITY VIOLATION: raw secret %q appeared in marshaled ScanFragment JSON", secret)
		}
	}

	// Verify expected detections
	assertCheckStatus(t, frag.CredentialChecks, "mcp_secret", "ANTHROPIC_API_KEY", "fail", model.RiskCritical)
	assertCheckStatus(t, frag.CredentialChecks, "mcp_secret", "GITHUB_PERSONAL_ACCESS_TOKEN", "fail", model.RiskCritical)
	assertCheckStatus(t, frag.CredentialChecks, "mcp_secret", "OPENAI_API_KEY", "fail", model.RiskCritical)
	assertCheckStatus(t, frag.CredentialChecks, "mcp_secret", "MCP config clean: .gemini/config/mcp.json", "pass", model.RiskInfo)
	assertCheckStatus(t, frag.CredentialChecks, "mcp_secret", "SLACK_BOT_TOKEN", "fail", model.RiskCritical)
	assertCheckStatus(t, frag.CredentialChecks, "mcp_secret", "Authorization", "fail", model.RiskCritical)
	assertCheckStatus(t, frag.CredentialChecks, "mcp_secret", "CUSTOM_API_SECRET", "fail", model.RiskHigh)

	assertCheckStatus(t, frag.CredentialChecks, "shell_secret", "GITHUB_TOKEN", "fail", model.RiskCritical)
	assertCheckStatus(t, frag.CredentialChecks, "shell_secret", "API_TOKEN", "fail", model.RiskHigh)
	assertCheckStatus(t, frag.CredentialChecks, "shell_secret", "Shell file clean: .bashrc", "pass", model.RiskInfo)
	assertCheckStatus(t, frag.CredentialChecks, "shell_secret", "SLACK_TOKEN", "fail", model.RiskCritical)

	assertCheckStatus(t, frag.CredentialChecks, "env_file", "DATABASE_PASSWORD", "fail", model.RiskHigh)
	assertCheckStatus(t, frag.CredentialChecks, "env_file", ".npmrc", "fail", model.RiskCritical)
	assertCheckStatus(t, frag.CredentialChecks, "env_file", ".pypirc", "fail", model.RiskCritical)
	assertCheckStatus(t, frag.CredentialChecks, "env_file", "aws_access_key_id", "fail", model.RiskCritical)
	assertCheckStatus(t, frag.CredentialChecks, "env_file", "aws_secret_access_key", "fail", model.RiskCritical)

	// Safe keys in .claude.json and .zshrc must NOT produce fail checks.
	for _, chk := range frag.CredentialChecks {
		if strings.Contains(chk.Title, "SAFE_OP_KEY") || strings.Contains(chk.Title, "SAFE_VAR_KEY") || strings.Contains(chk.Title, "SAFE_REF") {
			t.Fatalf("safe reference variable unexpectedly flagged: %+v", chk)
		}
	}
}

func TestSSHKeyHygiene(t *testing.T) {
	home := t.TempDir()
	root := t.TempDir()

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sshDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Non-key files should be skipped
	mustWriteFile(t, filepath.Join(sshDir, "id_ed25519.pub"), "ssh-ed25519 AAAA... user@host\n", 0o644)
	mustWriteFile(t, filepath.Join(sshDir, "known_hosts"), "github.com ssh-ed25519 AAAA...\n", 0o644)

	// 1. Unencrypted OpenSSH key with bad permissions (0644)
	unencOpenSSH := buildSyntheticOpenSSHKey("none")
	mustWriteFile(t, filepath.Join(sshDir, "id_ed25519"), unencOpenSSH, 0o644)

	// 2. Encrypted OpenSSH key with 0600 permissions
	encOpenSSH := buildSyntheticOpenSSHKey("aes256-ctr")
	mustWriteFile(t, filepath.Join(sshDir, "id_ed25519_work"), encOpenSSH, 0o600)

	// 3. Unencrypted legacy PEM (.pem) with 0400 permissions
	mustWriteFile(t, filepath.Join(sshDir, "legacy.pem"), "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----\n", 0o400)

	// 4. Encrypted legacy PEM with 0600 permissions
	mustWriteFile(t, filepath.Join(sshDir, "id_rsa"), "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,11223344\n\nAAAA\n-----END RSA PRIVATE KEY-----\n", 0o600)

	// 5. Encrypted PKCS#8 with 0600
	mustWriteFile(t, filepath.Join(sshDir, "id_ecdsa"), "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIF...\n-----END ENCRYPTED PRIVATE KEY-----\n", 0o600)

	// 6. Unencrypted PKCS#8 with 0600
	mustWriteFile(t, filepath.Join(sshDir, "pkcs8_plain.pem"), "-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----\n", 0o600)

	s := &scanner{
		environ: func() []string { return nil },
		getenv:  func(string) string { return "" },
	}
	frag, err := s.Scan(context.Background(), model.ScanOptions{HomeDir: home, RootDir: root})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	assertCheckStatus(t, frag.CredentialChecks, "ssh_key", "~/.ssh directory permissions too permissive", "fail", model.RiskHigh)
	assertCheckStatus(t, frag.CredentialChecks, "ssh_key", "Insecure SSH private key permissions: id_ed25519", "fail", model.RiskHigh)
	assertCheckStatus(t, frag.CredentialChecks, "ssh_key", "Unencrypted SSH private key on disk: id_ed25519", "warn", model.RiskMedium)
	assertCheckStatus(t, frag.CredentialChecks, "ssh_key", "SSH private key protected: id_ed25519_work", "pass", model.RiskInfo)
	assertCheckStatus(t, frag.CredentialChecks, "ssh_key", "Unencrypted SSH private key on disk: legacy.pem", "warn", model.RiskMedium)
	assertCheckStatus(t, frag.CredentialChecks, "ssh_key", "SSH private key protected: id_rsa", "pass", model.RiskInfo)
	assertCheckStatus(t, frag.CredentialChecks, "ssh_key", "SSH private key protected: id_ecdsa", "pass", model.RiskInfo)
	assertCheckStatus(t, frag.CredentialChecks, "ssh_key", "Unencrypted SSH private key on disk: pkcs8_plain.pem", "warn", model.RiskMedium)
}

func TestPermissionDeniedEmitsWarning(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not restrict root user")
	}

	home := t.TempDir()
	root := t.TempDir()

	zshrc := filepath.Join(home, ".zshrc")
	mustWriteFile(t, zshrc, "export SECRET_KEY=sk-ant-1234567890abcdef\n", 0o600)
	if err := os.Chmod(zshrc, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(zshrc, 0o600) })

	s := NewScanner()
	if s.Name() != "credentials" {
		t.Fatalf("unexpected scanner name: %q", s.Name())
	}

	frag, err := s.Scan(context.Background(), model.ScanOptions{HomeDir: home, RootDir: root})
	if err != nil {
		t.Fatalf("Scan should return warnings on permission denied, got error: %v", err)
	}

	foundWarn := false
	for _, w := range frag.Warnings {
		if w.Scanner == "credentials" && w.Path == zshrc {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("expected ScanWarning for %s, got warnings: %+v", zshrc, frag.Warnings)
	}
}

func TestContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := NewScanner().Scan(ctx, model.ScanOptions{HomeDir: t.TempDir(), RootDir: t.TempDir()})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got: %v", err)
	}
}

func buildSyntheticOpenSSHKey(cipher string) string {
	var buf []byte
	buf = append(buf, []byte("openssh-key-v1\x00")...)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(cipher)))
	buf = append(buf, lenBuf[:]...)
	buf = append(buf, []byte(cipher)...)
	// Append synthetic padding bytes (never real key material)
	buf = append(buf, make([]byte, 32)...)
	encoded := base64.StdEncoding.EncodeToString(buf)
	return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + encoded + "\n-----END OPENSSH PRIVATE KEY-----\n"
}

func mustWriteFile(t *testing.T, path, content string, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, perm); err != nil {
		t.Fatal(err)
	}
}

func assertCheckStatus(t *testing.T, checks []model.CredentialCheck, category, titleSubstr, wantStatus string, wantRisk model.RiskLevel) {
	t.Helper()
	for _, c := range checks {
		if c.Category == category && strings.Contains(c.Title, titleSubstr) {
			if c.Status != wantStatus {
				t.Fatalf("check %q status = %q, want %q (detail=%q)", c.Title, c.Status, wantStatus, c.Detail)
			}
			if c.RiskLevel != wantRisk {
				t.Fatalf("check %q risk = %q, want %q", c.Title, c.RiskLevel, wantRisk)
			}
			return
		}
	}
	t.Fatalf("missing expected check: category=%q titleSubstr=%q; checks=%+v", category, titleSubstr, checks)
}

func containsHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func TestCredentials_LocalizationZhAndEn(t *testing.T) {
	home := t.TempDir()
	root := t.TempDir()

	// 1Password fixtures: bad ~/.config/op perm, unused SSH agent socket, Chrome Login Data sentinel.
	opCfgDir := filepath.Join(home, ".config", "op")
	if err := os.MkdirAll(opCfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(opCfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(home, ".1password", "agent.sock")
	mustWriteFile(t, sockPath, "", 0o600)

	browserSentinel := "BROWSER_SECRET_SENTINEL_DO_NOT_READ"
	mustWriteFile(t, filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "Default", "Login Data"), browserSentinel, 0o600)

	// Secret fixtures: MCP secret + invalid MCP JSON warning + shell secret + clean shell + dotfile secret + clean dotfile.
	fakeAnthropic := "sk-ant-api03-FAKE_LOC_ANTHROPIC_SECRET_123456"
	fakeGitHub := "ghp_FAKELOCGITHUBACCESSTOKEN1234567890"
	fakeEnvSecret := "Sup3rS3cretLocToken!999"
	opSvcTok := "ops_fake_localization_service_token_1234567890"

	mustWriteFile(t, filepath.Join(home, ".claude.json"), `{"mcpServers":{"claude":{"env":{"ANTHROPIC_API_KEY":"`+fakeAnthropic+`"}}}}`, 0o600)
	mustWriteFile(t, filepath.Join(home, ".cursor", "mcp.json"), `{invalid json`, 0o600)
	mustWriteFile(t, filepath.Join(home, ".gemini", "config", "mcp.json"), `{"mcpServers":{"safe":{"env":{"KEY":"op://Vault/Item/key"}}}}`, 0o600)
	mustWriteFile(t, filepath.Join(home, ".zshrc"), "export GITHUB_TOKEN=\""+fakeGitHub+"\"\n", 0o600)
	mustWriteFile(t, filepath.Join(home, ".bashrc"), "export SAFE_VAR=\"${SAFE_VAR}\"\n", 0o600)
	mustWriteFile(t, filepath.Join(home, ".env"), "API_SECRET="+fakeEnvSecret+"\n", 0o600)
	mustWriteFile(t, filepath.Join(home, ".npmrc"), "//registry.npmjs.org/:always-auth=true\n", 0o600)

	if os.Geteuid() != 0 {
		zshenv := filepath.Join(home, ".zshenv")
		mustWriteFile(t, zshenv, "export SECRET=sk-ant-1234567890abcdef\n", 0o600)
		if err := os.Chmod(zshenv, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(zshenv, 0o600) })
	}

	// SSH fixtures: 0755 ~/.ssh, unencrypted OpenSSH key (0644), encrypted PKCS#8 key (0600).
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sshDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(sshDir, "id_ed25519"), buildSyntheticOpenSSHKey("none"), 0o644)
	mustWriteFile(t, filepath.Join(sshDir, "id_ecdsa"), "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIF...\n-----END ENCRYPTED PRIVATE KEY-----\n", 0o600)

	s := &scanner{
		environ: func() []string {
			return []string{"OP_SERVICE_ACCOUNT_TOKEN=" + opSvcTok}
		},
		getenv: func(string) string { return "" },
	}

	secrets := []string{opSvcTok, browserSentinel, fakeAnthropic, fakeGitHub, fakeEnvSecret}

	// 1. Chinese ("zh-Hans") scan
	zhFrag, err := s.Scan(context.Background(), model.ScanOptions{HomeDir: home, RootDir: root, Language: "zh-Hans"})
	if err != nil {
		t.Fatalf("zh-Hans Scan failed: %v", err)
	}
	if len(zhFrag.CredentialChecks) == 0 || len(zhFrag.Findings) == 0 || len(zhFrag.Warnings) == 0 {
		t.Fatalf("expected non-empty checks/findings/warnings, got checks=%d findings=%d warnings=%d",
			len(zhFrag.CredentialChecks), len(zhFrag.Findings), len(zhFrag.Warnings))
	}
	zhJSON, err := json.Marshal(zhFrag)
	if err != nil {
		t.Fatalf("zh-Hans json.Marshal failed: %v", err)
	}
	zhText := string(zhJSON)
	for _, sec := range secrets {
		if strings.Contains(zhText, sec) {
			t.Fatalf("SECURITY VIOLATION (zh-Hans): raw secret %q leaked", sec)
		}
	}
	for _, chk := range zhFrag.CredentialChecks {
		if !containsHan(chk.Title) {
			t.Errorf("zh-Hans CredentialCheck.Title missing Chinese prose: %q", chk.Title)
		}
		if !containsHan(chk.Detail) {
			t.Errorf("zh-Hans CredentialCheck.Detail missing Chinese prose: %q", chk.Detail)
		}
		if chk.Remediation != "" && !containsHan(chk.Remediation) {
			t.Errorf("zh-Hans CredentialCheck.Remediation missing Chinese prose: %q", chk.Remediation)
		}
		if strings.Contains(chk.Title, " (") || strings.Contains(chk.Detail, " (") || strings.Contains(chk.Remediation, " (") {
			t.Errorf("zh-Hans CredentialCheck contains mixed parenthetical formatting: %+v", chk)
		}
	}
	for _, f := range zhFrag.Findings {
		if !containsHan(f.Title) || !containsHan(f.Description) {
			t.Errorf("zh-Hans Finding missing Chinese prose: %+v", f)
		}
		if f.Remediation != "" && !containsHan(f.Remediation) {
			t.Errorf("zh-Hans Finding.Remediation missing Chinese prose: %q", f.Remediation)
		}
	}
	for _, w := range zhFrag.Warnings {
		if !containsHan(w.Message) {
			t.Errorf("zh-Hans ScanWarning.Message missing Chinese prose: %q", w.Message)
		}
	}

	// 2. English ("en") scan
	enFrag, err := s.Scan(context.Background(), model.ScanOptions{HomeDir: home, RootDir: root, Language: "en"})
	if err != nil {
		t.Fatalf("en Scan failed: %v", err)
	}
	if len(enFrag.CredentialChecks) == 0 || len(enFrag.Findings) == 0 || len(enFrag.Warnings) == 0 {
		t.Fatalf("expected non-empty en checks/findings/warnings, got checks=%d findings=%d warnings=%d",
			len(enFrag.CredentialChecks), len(enFrag.Findings), len(enFrag.Warnings))
	}
	enJSON, err := json.Marshal(enFrag)
	if err != nil {
		t.Fatalf("en json.Marshal failed: %v", err)
	}
	enText := string(enJSON)
	for _, sec := range secrets {
		if strings.Contains(enText, sec) {
			t.Fatalf("SECURITY VIOLATION (en): raw secret %q leaked", sec)
		}
	}
	if containsHan(enText) {
		t.Fatalf("en ScanFragment JSON unexpectedly contains CJK characters: %s", enText)
	}
}
