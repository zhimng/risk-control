package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"riskcontrol/internal/config"
	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

// HashFileSHA256 computes the lowercase hex SHA-256 digest of a regular file (following symlinks).
func HashFileSHA256(path string) (string, error) {
	norm := config.NormalizeBinaryPath(path)
	if norm == "" {
		return "", errors.New("binary path must not be empty")
	}

	info, err := os.Stat(norm)
	if err != nil {
		return "", fmt.Errorf("stat %s: %w", norm, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", norm)
	}

	f, err := os.Open(norm)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", norm, err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash %s: %w", norm, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ListTrustedBinaries returns all hash-pinned trusted binaries from policy.json.
func (e *Engine) ListTrustedBinaries() ([]model.TrustedBinary, error) {
	return e.configStore.ListTrustedBinaries()
}

// TrustBinary validates path as a regular file, computes its SHA-256 fingerprint,
// persists it to policy.json, and updates the cached report if present.
func (e *Engine) TrustBinary(path, name string) (model.TrustedBinary, error) {
	norm := config.NormalizeBinaryPath(path)
	if norm == "" {
		return model.TrustedBinary{}, errors.New("binary path must not be empty")
	}

	hash, err := HashFileSHA256(norm)
	if err != nil {
		return model.TrustedBinary{}, err
	}

	resolvedName := strings.TrimSpace(name)
	if resolvedName == "" {
		resolvedName = filepath.Base(norm)
	}

	tb := model.TrustedBinary{
		Path:      norm,
		Hash:      hash,
		Name:      resolvedName,
		TrustedAt: time.Now().UTC(),
	}
	saved, err := e.configStore.AddTrustedBinary(tb)
	if err != nil {
		return model.TrustedBinary{}, err
	}

	e.refreshCachedReportTrust()
	return saved, nil
}

// UntrustBinary removes the matching trusted binary entry from policy.json
// and invalidates any cached report so subsequent queries reflect the change.
func (e *Engine) UntrustBinary(path string) (bool, error) {
	removed, err := e.configStore.RemoveTrustedBinary(path)
	if err != nil || !removed {
		return removed, err
	}

	e.mu.Lock()
	e.latest = nil
	e.mu.Unlock()
	_ = os.Remove(e.latestReportPath())
	return true, nil
}

func (e *Engine) refreshCachedReportTrust() {
	e.mu.RLock()
	cached := cloneReport(e.latest)
	e.mu.RUnlock()

	if cached == nil {
		diskRep, err := e.loadLatestFromDisk()
		if err != nil || diskRep == nil {
			return
		}
		cached = diskRep
	}

	lang := cached.Language
	if strings.TrimSpace(lang) == "" {
		lang = e.resolveLanguage("")
	}

	e.reconcileReportTrust(cached, lang)
	sortReportSlices(cached)
	cached.Summary = computeSummary(cached)
	e.attachLatestDiff(cached, lang)

	e.mu.Lock()
	e.latest = cloneReport(cached)
	e.mu.Unlock()

	_ = e.saveLatestToDisk(cached)
}

func (e *Engine) reconcileReportTrust(report *model.ScanReport, resolvedLang string) {
	if report == nil {
		return
	}

	// Strip prior trust findings so reconciliation is idempotent on cached reports.
	cleanFindings := make([]model.Finding, 0, len(report.Findings))
	for _, f := range report.Findings {
		if f.Scanner == "trust" {
			continue
		}
		cleanFindings = append(cleanFindings, f)
	}
	report.Findings = cleanFindings

	trusted, err := e.configStore.ListTrustedBinaries()
	if err != nil || len(trusted) == 0 {
		for i := range report.PersistenceItems {
			report.PersistenceItems[i].TrustStatus = ""
		}
		return
	}

	hashCache := make(map[string]string)
	var suppressUnsignedPaths []string

	for i := range report.PersistenceItems {
		item := &report.PersistenceItems[i]
		if strings.TrimSpace(item.Path) == "" {
			continue
		}

		tb, ok := findMatchingTrustedBinary(trusted, item.Path)
		if !ok {
			item.TrustStatus = ""
			continue
		}

		var currentHash string
		if isSHA256Hex(item.Hash) {
			currentHash = strings.ToLower(strings.TrimSpace(item.Hash))
		} else {
			cacheKey := config.ResolveBinaryPath(item.Path)
			if cached, exists := hashCache[cacheKey]; exists {
				currentHash = cached
			} else {
				h, hashErr := HashFileSHA256(item.Path)
				if hashErr == nil {
					currentHash = h
				}
				hashCache[cacheKey] = currentHash
			}
		}

		if currentHash != "" && strings.EqualFold(currentHash, tb.Hash) {
			item.TrustStatus = "trusted"
			item.Hash = currentHash
			if !item.Signed && !isWildcardExposure(*item) {
				item.RiskLevel = model.RiskInfo
				suppressUnsignedPaths = append(suppressUnsignedPaths, item.Path)
			}
			continue
		}

		item.TrustStatus = "changed"
		item.Hash = currentHash
		if riskRank(model.RiskHigh) < riskRank(item.RiskLevel) {
			item.RiskLevel = model.RiskHigh
		}

		currentDisplay := currentHash
		if currentDisplay == "" {
			currentDisplay = i18n.Pick(resolvedLang, "不可用（文件不存在或无法读取）", "unavailable (file missing or unreadable)")
		}

		report.Findings = append(report.Findings, model.Finding{
			ID:        trustFindingID(item.ID, tb.Path),
			Scanner:   "trust",
			Category:  "latent_risk",
			RiskLevel: model.RiskHigh,
			Title: i18n.Pick(resolvedLang,
				fmt.Sprintf("已信任程序指纹已变更：%s", item.Name),
				fmt.Sprintf("Trusted binary fingerprint changed: %s", item.Name),
			),
			Description: i18n.Pick(resolvedLang,
				fmt.Sprintf("程序 %s（%s）的当前 SHA-256 指纹（%s）与已信任指纹（%s）不一致，可能已通过 Homebrew 等途径升级，或存在被篡改风险。", item.Name, item.Path, currentDisplay, tb.Hash),
				fmt.Sprintf("The current SHA-256 fingerprint (%s) of %s (%s) differs from the trusted fingerprint (%s). The binary may have been upgraded via Homebrew or potentially tampered with.", currentDisplay, item.Name, item.Path, tb.Hash),
			),
			Path:     item.Path,
			Evidence: fmt.Sprintf("trusted=%s current=%s", tb.Hash, currentDisplay),
			Remediation: i18n.Pick(resolvedLang,
				fmt.Sprintf("请核实 %s 的变更来源；确认安全后可执行 `riskctl trust add --path %q` 重新绑定指纹，否则请立即排查并移除信任。", item.Path, item.Path),
				fmt.Sprintf("Verify why %s changed; if legitimate, re-pin with `riskctl trust add --path %q`, otherwise investigate and remove trust.", item.Path, item.Path),
			),
		})
	}

	if len(suppressUnsignedPaths) > 0 {
		kept := make([]model.Finding, 0, len(report.Findings))
		for _, f := range report.Findings {
			if shouldSuppressUnsignedFinding(f, suppressUnsignedPaths) {
				continue
			}
			kept = append(kept, f)
		}
		report.Findings = kept
	}
}

func findMatchingTrustedBinary(trusted []model.TrustedBinary, path string) (model.TrustedBinary, bool) {
	for _, tb := range trusted {
		if config.PathsMatch(tb.Path, path) {
			return tb, true
		}
	}
	return model.TrustedBinary{}, false
}

func shouldSuppressUnsignedFinding(f model.Finding, trustedPaths []string) bool {
	if f.Scanner != "persistence" || strings.TrimSpace(f.Path) == "" {
		return false
	}
	if !matchesAnyTrustedPath(f.Path, trustedPaths) {
		return false
	}
	if isWildcardFinding(f) {
		return false
	}
	return true
}

func matchesAnyTrustedPath(path string, targets []string) bool {
	for _, target := range targets {
		if config.PathsMatch(path, target) {
			return true
		}
	}
	return false
}

func isWildcardExposure(item model.PersistenceItem) bool {
	if item.RiskLevel != model.RiskCritical && item.RiskLevel != model.RiskHigh {
		return false
	}
	return isWildcardListenAddr(item.Address)
}

func isWildcardListenAddr(addr string) bool {
	addr = strings.TrimSpace(addr)
	return strings.HasPrefix(addr, "*:") ||
		strings.HasPrefix(addr, "0.0.0.0:") ||
		strings.HasPrefix(addr, "[::]:") ||
		strings.HasPrefix(addr, ":::")
}

func isWildcardFinding(f model.Finding) bool {
	if f.RiskLevel != model.RiskCritical && f.RiskLevel != model.RiskHigh {
		return false
	}
	combined := f.Title + " " + f.Evidence
	return strings.Contains(combined, "0.0.0.0:") ||
		strings.Contains(combined, "(*:") ||
		strings.Contains(combined, "= *:") ||
		strings.Contains(combined, "addr=*:") ||
		strings.Contains(combined, "地址=*:") ||
		strings.Contains(combined, "[::]:") ||
		strings.Contains(combined, ":::")
}

func isSHA256Hex(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func trustFindingID(itemID, trustedPath string) string {
	sum := sha256.Sum256([]byte(itemID + "|" + trustedPath))
	return "find-trust-" + hex.EncodeToString(sum[:6])
}
