package credentials

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

const sshHeaderReadLimit = 1024

func (s *scanner) scanSSH(ctx context.Context, homeDir, lang string, frag *model.ScanFragment) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	sshDir := filepath.Join(homeDir, ".ssh")
	dirInfo, err := os.Stat(sshDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
				ID:       stableID("ssh_key", "dir", "absent"),
				Category: "ssh_key",
				Title: i18n.Pick(lang,
					"~/.ssh 目录不存在",
					"~/.ssh directory not present",
				),
				Status:    "pass",
				RiskLevel: model.RiskInfo,
				Path:      sshDir,
				Detail: i18n.Pick(lang,
					"磁盘上未找到 ~/.ssh 目录。",
					"No ~/.ssh directory found on disk.",
				),
			})
			return nil
		}
		appendPathWarning(frag, lang, sshDir, err)
		return nil
	}
	if !dirInfo.IsDir() {
		return nil
	}

	dirPerm := dirInfo.Mode().Perm()
	if dirPerm != 0o700 {
		detail := i18n.Pick(lang,
			fmt.Sprintf("~/.ssh 目录权限为 %04o（必须为 0700）", dirPerm),
			fmt.Sprintf("~/.ssh directory permissions are %04o (must be 0700)", dirPerm),
		)
		rem := i18n.Pick(lang,
			fmt.Sprintf("请运行 `chmod 700 %s`。", sshDir),
			fmt.Sprintf("Run `chmod 700 %s`.", sshDir),
		)
		frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
			ID:       stableID("ssh_key", "dir_perm"),
			Category: "ssh_key",
			Title: i18n.Pick(lang,
				"~/.ssh 目录权限过于宽松",
				"~/.ssh directory permissions too permissive",
			),
			Status:      "fail",
			RiskLevel:   model.RiskHigh,
			Path:        sshDir,
			Detail:      detail,
			Remediation: rem,
		})
		frag.Findings = append(frag.Findings, model.Finding{
			ID:        stableID("finding", "ssh_key", "dir_perm"),
			Scanner:   scannerName,
			Category:  "ssh_key",
			RiskLevel: model.RiskHigh,
			Title: i18n.Pick(lang,
				"~/.ssh 目录权限不安全",
				"Insecure ~/.ssh directory permissions",
			),
			Description: i18n.Pick(lang,
				"~/.ssh 目录权限允许所有者以外的其他用户或进程访问。",
				"The ~/.ssh directory permissions allow access beyond the owner.",
			),
			Path:        sshDir,
			Evidence:    detail,
			Remediation: rem,
		})
	} else {
		frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
			ID:       stableID("ssh_key", "dir_perm"),
			Category: "ssh_key",
			Title: i18n.Pick(lang,
				"~/.ssh 目录权限正常",
				"~/.ssh directory permissions",
			),
			Status:    "pass",
			RiskLevel: model.RiskInfo,
			Path:      sshDir,
			Detail: i18n.Pick(lang,
				"~/.ssh 目录权限为 0700。",
				"~/.ssh directory permissions are 0700.",
			),
		})
	}

	entries, err := os.ReadDir(sshDir)
	if err != nil {
		appendPathWarning(frag, lang, sshDir, err)
		return nil
	}

	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if shouldSkipSSHNonKey(name) {
			continue
		}

		keyPath := filepath.Join(sshDir, name)
		info, statErr := os.Stat(keyPath)
		if statErr != nil {
			appendPathWarning(frag, lang, keyPath, statErr)
			continue
		}
		if info.IsDir() {
			continue
		}

		headerBytes, readErr := readSSHHeader(keyPath)
		if readErr != nil {
			appendPathWarning(frag, lang, keyPath, readErr)
			continue
		}
		headerStr := string(headerBytes)
		isCandidateByName := isPrivateKeyFilename(name)
		hasPrivateArmor := strings.Contains(headerStr, "-----BEGIN ") && strings.Contains(headerStr, "PRIVATE KEY-----")
		if !isCandidateByName && !hasPrivateArmor {
			continue
		}

		perm := info.Mode().Perm()
		permOK := perm == 0o600 || perm == 0o400
		if !permOK {
			detail := i18n.Pick(lang,
				fmt.Sprintf("私钥文件权限为 %04o（必须为 0600 或 0400）", perm),
				fmt.Sprintf("Private key permissions are %04o (must be 0600 or 0400)", perm),
			)
			rem := i18n.Pick(lang,
				fmt.Sprintf("请运行 `chmod 600 %s`，或将私钥迁移至 Secretive（安全隔区）或 1Password SSH Agent。", keyPath),
				fmt.Sprintf("Run `chmod 600 %s`, or migrate the key into Secretive (Secure Enclave) or 1Password SSH Agent.", keyPath),
			)
			frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
				ID:       stableID("ssh_key", "perm", name),
				Category: "ssh_key",
				Title: i18n.Pick(lang,
					fmt.Sprintf("SSH 私钥文件权限不安全：%s", name),
					fmt.Sprintf("Insecure SSH private key permissions: %s", name),
				),
				Status:      "fail",
				RiskLevel:   model.RiskHigh,
				Path:        keyPath,
				Detail:      detail,
				Remediation: rem,
			})
			frag.Findings = append(frag.Findings, model.Finding{
				ID:        stableID("finding", "ssh_key", "perm", name),
				Scanner:   scannerName,
				Category:  "ssh_key",
				RiskLevel: model.RiskHigh,
				Title: i18n.Pick(lang,
					fmt.Sprintf("SSH 私钥文件权限不安全（%s）", name),
					fmt.Sprintf("Insecure SSH private key file permissions (%s)", name),
				),
				Description: i18n.Pick(lang,
					fmt.Sprintf("SSH 私钥 %s 的权限为 %04o，而非 0600 或 0400。", name, perm),
					fmt.Sprintf("SSH private key %s has permissions %04o instead of 0600/0400.", name, perm),
				),
				Path:        keyPath,
				Evidence:    detail,
				Remediation: rem,
			})
		}

		encState, armorType, encDetail := inspectPrivateKeyArmor(headerStr, lang)
		switch encState {
		case keyUnencrypted:
			rem := i18n.Pick(lang,
				fmt.Sprintf("请使用高强度口令加密 %s（`ssh-keygen -p -f %s`），或迁移至 Secretive（macOS 安全隔区）或 1Password SSH Agent，避免未加密私钥驻留磁盘。", name, keyPath),
				fmt.Sprintf("Encrypt %s with a strong passphrase (`ssh-keygen -p -f %s`), or migrate to Secretive (macOS Secure Enclave) or 1Password SSH Agent so private keys never reside unencrypted on disk.", name, keyPath),
			)
			frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
				ID:       stableID("ssh_key", "unencrypted", name),
				Category: "ssh_key",
				Title: i18n.Pick(lang,
					fmt.Sprintf("磁盘上存在未加密的 SSH 私钥：%s", name),
					fmt.Sprintf("Unencrypted SSH private key on disk: %s", name),
				),
				Status:      "warn",
				RiskLevel:   model.RiskMedium,
				Path:        keyPath,
				Detail:      encDetail,
				Remediation: rem,
			})
			frag.Findings = append(frag.Findings, model.Finding{
				ID:        stableID("finding", "ssh_key", "unencrypted", name),
				Scanner:   scannerName,
				Category:  "ssh_key",
				RiskLevel: model.RiskMedium,
				Title: i18n.Pick(lang,
					fmt.Sprintf("磁盘上存在未加密的 SSH 私钥（%s）", name),
					fmt.Sprintf("Unencrypted SSH private key on disk (%s)", name),
				),
				Description: i18n.Pick(lang,
					fmt.Sprintf("私钥 %s（%s）在磁盘上未设置口令加密存储。", name, armorType),
					fmt.Sprintf("Private key %s (%s) is stored without passphrase encryption on disk.", name, armorType),
				),
				Path:        keyPath,
				Evidence:    encDetail,
				Remediation: rem,
			})
		case keyEncrypted:
			if permOK {
				frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
					ID:       stableID("ssh_key", "ok", name),
					Category: "ssh_key",
					Title: i18n.Pick(lang,
						fmt.Sprintf("SSH 私钥已受保护：%s", name),
						fmt.Sprintf("SSH private key protected: %s", name),
					),
					Status:    "pass",
					RiskLevel: model.RiskInfo,
					Path:      keyPath,
					Detail: i18n.Pick(lang,
						fmt.Sprintf("%s 权限为 %04o。", encDetail, perm),
						fmt.Sprintf("%s; permissions %04o.", encDetail, perm),
					),
				})
			}
		case keyUnknownArmor:
			if hasPrivateArmor || isCandidateByName {
				frag.CredentialChecks = append(frag.CredentialChecks, model.CredentialCheck{
					ID:       stableID("ssh_key", "unknown", name),
					Category: "ssh_key",
					Title: i18n.Pick(lang,
						fmt.Sprintf("SSH 私钥加密状态未确认：%s", name),
						fmt.Sprintf("SSH private key encryption unverified: %s", name),
					),
					Status:    "warn",
					RiskLevel: model.RiskLow,
					Path:      keyPath,
					Detail:    encDetail,
					Remediation: i18n.Pick(lang,
						"请确认该私钥已设置口令保护，或将其迁移至 Secretive 或 1Password SSH Agent。",
						"Verify the key is passphrase-protected or migrate to Secretive / 1Password SSH Agent.",
					),
				})
			}
		}
	}

	return nil
}

func shouldSkipSSHNonKey(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, ".pub") {
		return true
	}
	switch lower {
	case "config", "known_hosts", "known_hosts.old", "authorized_keys", "authorized_keys2", "environment", ".ds_store", "agent.sock":
		return true
	}
	return false
}

func isPrivateKeyFilename(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, ".pub") {
		return false
	}
	if strings.HasSuffix(lower, ".pem") {
		return true
	}
	switch lower {
	case "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "id_ecdsa_sk", "id_ed25519_sk":
		return true
	}
	return strings.HasPrefix(lower, "id_")
}

func readSSHHeader(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, sshHeaderReadLimit))
}

type keyEncryptionState int

const (
	keyUnknownArmor keyEncryptionState = iota
	keyEncrypted
	keyUnencrypted
)

func inspectPrivateKeyArmor(header, lang string) (keyEncryptionState, string, string) {
	lines := strings.Split(strings.ReplaceAll(header, "\r\n", "\n"), "\n")
	beginIdx := -1
	beginLine := ""
	for i, l := range lines {
		trimmed := strings.TrimSpace(l)
		if strings.HasPrefix(trimmed, "-----BEGIN ") && strings.Contains(trimmed, "PRIVATE KEY-----") {
			beginIdx = i
			beginLine = trimmed
			break
		}
	}
	if beginIdx == -1 {
		return keyUnknownArmor, i18n.Pick(lang, "未知格式", "unknown"), i18n.Pick(lang,
			"文件未包含可识别的 PEM 或 OpenSSH 私钥头标识。",
			"File does not contain a recognized PEM/OpenSSH private key armor header.",
		)
	}

	switch {
	case strings.Contains(beginLine, "ENCRYPTED PRIVATE KEY"):
		return keyEncrypted, i18n.Pick(lang, "PKCS#8 已加密", "PKCS#8 Encrypted"), i18n.Pick(lang,
			"私钥头标识为 ENCRYPTED PRIVATE KEY（PKCS#8 已加密）。",
			"Private key armor header is ENCRYPTED PRIVATE KEY (PKCS#8 encrypted).",
		)

	case strings.Contains(beginLine, "BEGIN PRIVATE KEY"):
		return keyUnencrypted, i18n.Pick(lang, "PKCS#8 未加密", "PKCS#8 Unencrypted"), i18n.Pick(lang,
			"私钥头标识为 PRIVATE KEY（磁盘上为未加密的 PKCS#8）。",
			"Private key armor header is PRIVATE KEY (unencrypted PKCS#8 on disk).",
		)

	case strings.Contains(beginLine, "OPENSSH PRIVATE KEY"):
		cipher, ok := parseOpenSSHKeyCipher(lines[beginIdx+1:])
		if !ok {
			return keyUnknownArmor, "OpenSSH", i18n.Pick(lang,
				"无法从 OpenSSH 私钥头确认加密算法。",
				"OpenSSH private key header could not confirm cipher encryption.",
			)
		}
		if cipher == "none" {
			return keyUnencrypted, "OpenSSH", i18n.Pick(lang,
				"OpenSSH 私钥头使用 cipher=none（磁盘上未加密）。",
				"OpenSSH private key armor header uses cipher=none (unencrypted on disk).",
			)
		}
		return keyEncrypted, "OpenSSH", i18n.Pick(lang,
			fmt.Sprintf("OpenSSH 私钥已加密（cipher=%s）。", cipher),
			fmt.Sprintf("OpenSSH private key is encrypted (cipher=%s).", cipher),
		)

	case strings.Contains(beginLine, "RSA PRIVATE KEY"),
		strings.Contains(beginLine, "EC PRIVATE KEY"),
		strings.Contains(beginLine, "DSA PRIVATE KEY"):
		for _, l := range lines[beginIdx+1:] {
			trimmed := strings.TrimSpace(l)
			if trimmed == "" {
				break
			}
			upper := strings.ToUpper(trimmed)
			if strings.HasPrefix(upper, "PROC-TYPE:") && strings.Contains(upper, "ENCRYPTED") {
				return keyEncrypted, i18n.Pick(lang, "PEM 已加密", "PEM Encrypted"), i18n.Pick(lang,
					"传统 PEM 私钥头包含 Proc-Type ENCRYPTED 加密标识。",
					"Legacy PEM private key header indicates Proc-Type ENCRYPTED.",
				)
			}
			if strings.HasPrefix(upper, "DEK-INFO:") {
				return keyEncrypted, i18n.Pick(lang, "PEM 已加密", "PEM Encrypted"), i18n.Pick(lang,
					"传统 PEM 私钥头包含 DEK-Info 加密信息。",
					"Legacy PEM private key header includes DEK-Info encryption.",
				)
			}
		}
		return keyUnencrypted, i18n.Pick(lang, "PEM 未加密", "PEM Unencrypted"), i18n.Pick(lang,
			fmt.Sprintf("传统 PEM 封装（%s）缺少 Proc-Type: 4,ENCRYPTED 或 DEK-Info 头（磁盘上未加密）。", beginLine),
			fmt.Sprintf("Legacy PEM armor (%s) lacks Proc-Type: 4,ENCRYPTED / DEK-Info header (unencrypted on disk).", beginLine),
		)

	default:
		return keyUnknownArmor, "PEM", i18n.Pick(lang,
			fmt.Sprintf("无法确认私钥封装头（%s）的加密状态。", beginLine),
			fmt.Sprintf("Private key armor header (%s) encryption status could not be confirmed.", beginLine),
		)
	}
}

func parseOpenSSHKeyCipher(bodyLines []string) (string, bool) {
	var b64 strings.Builder
	for _, l := range bodyLines {
		trimmed := strings.TrimSpace(l)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "-----END ") {
			break
		}
		b64.WriteString(trimmed)
		if b64.Len() >= 128 {
			break
		}
	}
	raw := b64.String()
	// Align to 4-byte base64 boundary since header read may truncate mid-line.
	aligned := (len(raw) / 4) * 4
	if aligned < 28 {
		return "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(raw[:aligned])
	if err != nil {
		return "", false
	}
	const magic = "openssh-key-v1\x00"
	if len(decoded) < len(magic)+4 || string(decoded[:len(magic)]) != magic {
		return "", false
	}
	offset := len(magic)
	cipherLen := int(binary.BigEndian.Uint32(decoded[offset : offset+4]))
	offset += 4
	if cipherLen <= 0 || cipherLen > 64 || offset+cipherLen > len(decoded) {
		return "", false
	}
	return string(decoded[offset : offset+cipherLen]), true
}
