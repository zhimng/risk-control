// Package shellrc locates the zsh startup files that are really in use.
package shellrc

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	// NAME=value anywhere a shell accepts an assignment, with a quoted or bare value.
	reAssign = regexp.MustCompile(`(?:^|[\s;&({])([A-Za-z_]\w*)=("(?:[^"\\]|\\.)*"|'[^']*'|[^\s;&|)]*)`)
	// ${NAME:=value} and ${NAME=value}
	reDefaultAssign = regexp.MustCompile(`\$\{([A-Za-z_]\w*):?=([^}]*)\}`)
	// $NAME, ${NAME}, ${NAME:-fallback}
	reVariable = regexp.MustCompile(`\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)(?::?-([^}]*))?\})`)
)

// ZshDir returns the directory zsh reads .zprofile and .zshrc from. That is homeDir unless
// ~/.zshenv sets ZDOTDIR.
//
// The file is parsed, never run: the app has Full Disk Access, and a shell started by it would
// hand that access to whatever code the startup files contain. Values that need a shell to
// compute are ignored; "riskctl shim verify" finds out when that leaves a gap.
func ZshDir(homeDir string) string {
	content, err := os.ReadFile(filepath.Join(homeDir, ".zshenv"))
	if err != nil {
		return homeDir
	}
	dir := parseZDotDir(string(content), homeDir)
	if dir == "" || !filepath.IsAbs(dir) {
		return homeDir
	}
	dir = filepath.Clean(dir)
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return homeDir
	}
	return dir
}

// ZshFiles returns the zsh startup files in use, ~/.zshenv first. A shell started by another
// one inherits ZDOTDIR and then reads .zshenv from there as well.
func ZshFiles(homeDir string) []string {
	dir := ZshDir(homeDir)
	files := []string{filepath.Join(homeDir, ".zshenv")}
	if dir != filepath.Clean(homeDir) && dir != homeDir {
		files = append(files, filepath.Join(dir, ".zshenv"))
	}
	return append(files, filepath.Join(dir, ".zprofile"), filepath.Join(dir, ".zshrc"))
}

func parseZDotDir(content, homeDir string) string {
	vars := map[string]string{"HOME": homeDir}
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, m := range reDefaultAssign.FindAllStringSubmatch(line, -1) {
			if vars[m[1]] == "" {
				assign(vars, m[1], m[2], homeDir)
			}
		}
		for _, m := range reAssign.FindAllStringSubmatch(line, -1) {
			assign(vars, m[1], m[2], homeDir)
		}
	}
	return vars["ZDOTDIR"]
}

func assign(vars map[string]string, name, raw, homeDir string) {
	if value, ok := expand(raw, vars, homeDir); ok {
		vars[name] = value
	}
}

func expand(raw string, vars map[string]string, homeDir string) (string, bool) {
	if len(raw) >= 2 && raw[0] == '\'' && raw[len(raw)-1] == '\'' {
		return raw[1 : len(raw)-1], true
	}
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		raw = raw[1 : len(raw)-1]
	} else if raw == "~" || strings.HasPrefix(raw, "~/") {
		raw = homeDir + raw[1:]
	}
	if strings.Contains(raw, "$(") || strings.Contains(raw, "`") {
		return "", false
	}

	known := true
	value := reVariable.ReplaceAllStringFunc(raw, func(ref string) string {
		m := reVariable.FindStringSubmatch(ref)
		name := m[1] + m[2]
		if v := vars[name]; v != "" {
			return v
		}
		if m[3] != "" {
			if v, ok := expand(m[3], vars, homeDir); ok {
				return v
			}
		}
		if name == "XDG_CONFIG_HOME" {
			return filepath.Join(homeDir, ".config")
		}
		known = false
		return ""
	})
	return value, known && !strings.Contains(value, "$")
}
