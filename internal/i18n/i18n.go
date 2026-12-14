package i18n

import (
	"os"
	"strings"
)

const (
	LangZhHans = "zh-Hans"
	LangEN     = "en"
)

// Normalize normalizes a language tag. Empty string defaults to LangEN so existing unit tests without ScanOptions.Language remain 100% backward-compatible.
func Normalize(lang string) string {
	v := strings.ToLower(strings.TrimSpace(lang))
	if strings.HasPrefix(v, "zh") {
		return LangZhHans
	}
	if strings.HasPrefix(v, "en") {
		return LangEN
	}
	return LangEN
}

// NormalizeOrDefault returns Normalize(fallback) when lang is empty, or Normalize(lang) otherwise.
func NormalizeOrDefault(lang, fallback string) string {
	if strings.TrimSpace(lang) == "" {
		return Normalize(fallback)
	}
	return Normalize(lang)
}

// DetectSystemLang inspects environment locale variables, defaulting to LangZhHans.
func DetectSystemLang() string {
	for _, key := range []string{"RISKCTL_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		if val := strings.ToLower(strings.TrimSpace(os.Getenv(key))); val != "" {
			if strings.HasPrefix(val, "zh") {
				return LangZhHans
			}
			if strings.HasPrefix(val, "en") {
				return LangEN
			}
		}
	}
	return LangZhHans
}

func IsZh(lang string) bool {
	return Normalize(lang) == LangZhHans
}

func Pick(lang, zh, en string) string {
	if IsZh(lang) {
		return zh
	}
	return en
}

func JoinReasons(lang string, parts []string) string {
	if IsZh(lang) {
		return strings.Join(parts, "；")
	}
	return strings.Join(parts, "; ")
}
