package credentials

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"strings"
	"unicode"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

var (
	awsAccessKeyRe = regexp.MustCompile(`^AKIA[0-9A-Z]{16}$`)
	slackTokenRe   = regexp.MustCompile(`^xox[baprs]-[A-Za-z0-9-]{10,}$`)
)

// knownTokenPrefixes lists high-confidence API token prefixes.
var knownTokenPrefixes = []struct {
	prefix string
	minLen int
	name   string
	zhName string
}{
	{prefix: "sk-ant-", minLen: 12, name: "Anthropic API key", zhName: "Anthropic API 密钥"},
	{prefix: "sk-proj-", minLen: 12, name: "OpenAI project API key", zhName: "OpenAI 项目 API 密钥"},
	{prefix: "github_pat_", minLen: 16, name: "GitHub fine-grained PAT", zhName: "GitHub 细粒度 PAT"},
	{prefix: "ghp_", minLen: 14, name: "GitHub classic PAT", zhName: "GitHub 经典 PAT"},
	{prefix: "gho_", minLen: 14, name: "GitHub OAuth token", zhName: "GitHub OAuth 令牌"},
	{prefix: "ghs_", minLen: 14, name: "GitHub server token", zhName: "GitHub 服务端令牌"},
	{prefix: "glpat-", minLen: 14, name: "GitLab PAT", zhName: "GitLab PAT"},
	{prefix: "npm_", minLen: 14, name: "npm access token", zhName: "npm 访问令牌"},
	{prefix: "pypi-", minLen: 14, name: "PyPI API token", zhName: "PyPI API 令牌"},
	{prefix: "AIza", minLen: 24, name: "Google API key", zhName: "Google API 密钥"},
	{prefix: "sk-", minLen: 16, name: "API secret key (sk-*)", zhName: "API 密钥（sk-*）"},
}

var sensitiveKeyMarkers = []string{
	"_KEY",
	"_TOKEN",
	"_SECRET",
	"_PASSWORD",
	"_PASSWD",
	"_PASS",
	"_CREDENTIAL",
	"_AUTH",
	"API_KEY",
	"APIKEY",
	"AUTH_TOKEN",
	"ACCESS_TOKEN",
	"SECRET_KEY",
	"PRIVATE_KEY",
	"AWS_ACCESS_KEY_ID",
	"AWS_SECRET_ACCESS_KEY",
	"AWS_SESSION_TOKEN",
	"PASSWORD",
	"_AUTHTOKEN",
}

var placeholderValues = map[string]struct{}{
	"changeme":       {},
	"change_me":      {},
	"change-me":      {},
	"placeholder":    {},
	"your_key_here":  {},
	"your-key-here":  {},
	"your_api_key":   {},
	"your-api-key":   {},
	"your_token":     {},
	"your-token":     {},
	"insert_here":    {},
	"replace_me":     {},
	"example":        {},
	"sample":         {},
	"dummy":          {},
	"none":           {},
	"null":           {},
	"nil":            {},
	"true":           {},
	"false":          {},
	"__token__":      {},
	"redacted":       {},
}

// ShortSHA256 returns the first 8 hex characters of the SHA-256 digest of s.
func ShortSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:8]
}

// MaskSecret obscures a secret value so raw credentials are never persisted or displayed.
// Long tokens keep at most the first 4 and last 3 characters; shorter values are fully redacted.
func MaskSecret(s string) string {
	s = strings.TrimSpace(s)
	n := len(s)
	if n == 0 {
		return "[EMPTY]"
	}
	h := ShortSHA256(s)
	if n >= 16 {
		return fmt.Sprintf("%s****...***%s [len=%d sha256=%s]", s[:4], s[n-3:], n, h)
	}
	return fmt.Sprintf("[REDACTED len=%d sha256=%s]", n, h)
}

// IsSecretReference reports whether val uses a 1Password reference, variable expansion,
// or shell command substitution rather than a hardcoded plaintext literal.
func IsSecretReference(val string) bool {
	v := strings.TrimSpace(val)
	if v == "" {
		return true
	}
	if strings.HasPrefix(v, "op://") {
		return true
	}
	if strings.Contains(v, "${") {
		return true
	}
	if strings.HasPrefix(v, "$(") || strings.HasPrefix(v, "`") {
		return true
	}
	if strings.HasPrefix(v, "$") && !strings.ContainsAny(v, " \t") {
		return true
	}
	return false
}

// ShannonEntropy computes the Shannon entropy (bits per byte) of s.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func hasMixedClasses(s string) bool {
	var lower, upper, digit, sym bool
	for _, r := range s {
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		case !unicode.IsSpace(r):
			sym = true
		}
	}
	classes := 0
	for _, b := range []bool{lower, upper, digit, sym} {
		if b {
			classes++
		}
	}
	return classes >= 2
}

func isPlaceholderOrPath(v string) bool {
	lower := strings.ToLower(strings.TrimSpace(v))
	if _, ok := placeholderValues[lower]; ok {
		return true
	}
	if strings.HasPrefix(lower, "<") && strings.HasSuffix(lower, ">") {
		return true
	}
	if strings.HasPrefix(lower, "your-") || strings.HasPrefix(lower, "your_") {
		return true
	}
	if strings.Trim(lower, "*xX.-_") == "" {
		return true
	}
	// Filesystem paths or URLs without embedded credentials are not secret literals.
	if strings.HasPrefix(v, "/") || strings.HasPrefix(v, "~/") || strings.HasPrefix(v, "./") {
		return true
	}
	if (strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")) && !strings.Contains(v, "@") {
		return true
	}
	return false
}

func isSensitiveKey(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if upper == "" {
		return false
	}
	// Ignore explicit path/dir/file/enable/timeout metadata keys.
	for _, benignSuffix := range []string{"_PATH", "_DIR", "_FILE", "_URL", "_HOST", "_PORT", "_ENABLED", "_TIMEOUT", "_MODEL", "_REGION"} {
		if strings.HasSuffix(upper, benignSuffix) {
			return false
		}
	}
	for _, marker := range sensitiveKeyMarkers {
		if strings.HasSuffix(upper, marker) || upper == marker || strings.Contains(upper, marker) {
			return true
		}
	}
	return false
}

// matchKnownToken checks whether v matches a recognized API token/key format.
func matchKnownToken(v, lang string) (string, bool) {
	if awsAccessKeyRe.MatchString(v) {
		return i18n.Pick(lang, "AWS 访问密钥 ID", "AWS Access Key ID"), true
	}
	if slackTokenRe.MatchString(v) {
		return i18n.Pick(lang, "Slack 令牌", "Slack token"), true
	}
	for _, kp := range knownTokenPrefixes {
		if strings.HasPrefix(v, kp.prefix) && len(v) >= kp.minLen && !strings.ContainsAny(v, " \t\r\n") {
			return i18n.Pick(lang, kp.zhName, kp.name), true
		}
	}
	return "", false
}

// LooksLikeSecret inspects a key-value pair and reports whether val appears to be a hardcoded secret.
func LooksLikeSecret(key, val string) (bool, model.RiskLevel, string) {
	return looksLikeSecretWithLang(key, val, i18n.LangEN)
}

func looksLikeSecretWithLang(key, val, lang string) (bool, model.RiskLevel, string) {
	v := strings.TrimSpace(val)
	if v == "" || IsSecretReference(v) {
		return false, "", ""
	}
	candidate := v
	if len(v) > 7 && strings.EqualFold(v[:7], "bearer ") {
		candidate = strings.TrimSpace(v[7:])
		if candidate == "" || IsSecretReference(candidate) {
			return false, "", ""
		}
	}
	if tokenKind, ok := matchKnownToken(candidate, lang); ok {
		reason := i18n.Pick(lang,
			fmt.Sprintf("检测到硬编码的 %s", tokenKind),
			fmt.Sprintf("Detected hardcoded %s", tokenKind),
		)
		return true, model.RiskCritical, reason
	}
	if !isSensitiveKey(key) {
		return false, "", ""
	}
	if isPlaceholderOrPath(candidate) {
		return false, "", ""
	}
	if len(candidate) >= 8 && (ShannonEntropy(candidate) >= 2.8 || hasMixedClasses(candidate) || len(candidate) >= 16) {
		reason := i18n.Pick(lang,
			fmt.Sprintf("向 %s 赋值了疑似硬编码凭证", key),
			fmt.Sprintf("Hardcoded credential-like value assigned to %s", key),
		)
		return true, model.RiskHigh, reason
	}
	return false, "", ""
}

func stableID(parts ...string) string {
	joined := strings.Join(parts, "|")
	return "cred-" + ShortSHA256(joined)
}
