package i18n

import (
	"testing"
)

func TestNormalize(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", LangEN},
		{"   ", LangEN},
		{"en", LangEN},
		{"EN-US", LangEN},
		{"en_US.UTF-8", LangEN},
		{"zh", LangZhHans},
		{"zh-Hans", LangZhHans},
		{"zh-CN", LangZhHans},
		{"ZH_TW", LangZhHans},
		{"fr", LangEN},
	}
	for _, tc := range cases {
		if got := Normalize(tc.in); got != tc.want {
			t.Errorf("Normalize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeOrDefault(t *testing.T) {
	if got := NormalizeOrDefault("", LangZhHans); got != LangZhHans {
		t.Errorf("got %q, want %q", got, LangZhHans)
	}
	if got := NormalizeOrDefault("  ", LangEN); got != LangEN {
		t.Errorf("got %q, want %q", got, LangEN)
	}
	if got := NormalizeOrDefault("zh-CN", LangEN); got != LangZhHans {
		t.Errorf("got %q, want %q", got, LangZhHans)
	}
	if got := NormalizeOrDefault("en-GB", LangZhHans); got != LangEN {
		t.Errorf("got %q, want %q", got, LangEN)
	}
}

func TestDetectSystemLang(t *testing.T) {
	for _, k := range []string{"RISKCTL_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		t.Setenv(k, "")
	}
	if got := DetectSystemLang(); got != LangZhHans {
		t.Errorf("empty env: got %q, want %q", got, LangZhHans)
	}

	t.Setenv("LANG", "en_US.UTF-8")
	if got := DetectSystemLang(); got != LangEN {
		t.Errorf("LANG=en_US.UTF-8: got %q, want %q", got, LangEN)
	}

	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	if got := DetectSystemLang(); got != LangZhHans {
		t.Errorf("LC_ALL=zh_CN.UTF-8: got %q, want %q", got, LangZhHans)
	}

	t.Setenv("RISKCTL_LANG", "en")
	if got := DetectSystemLang(); got != LangEN {
		t.Errorf("RISKCTL_LANG=en: got %q, want %q", got, LangEN)
	}
}

func TestHelpers(t *testing.T) {
	if !IsZh("zh-Hans") || IsZh("en") || IsZh("") {
		t.Errorf("unexpected IsZh results")
	}
	if got := Pick("zh-Hans", "中文", "English"); got != "中文" {
		t.Errorf("Pick zh got %q", got)
	}
	if got := Pick("en", "中文", "English"); got != "English" {
		t.Errorf("Pick en got %q", got)
	}
	if got := JoinReasons("zh-Hans", []string{"原因一", "原因二"}); got != "原因一；原因二" {
		t.Errorf("JoinReasons zh got %q", got)
	}
	if got := JoinReasons("en", []string{"one", "two"}); got != "one; two" {
		t.Errorf("JoinReasons en got %q", got)
	}
}
