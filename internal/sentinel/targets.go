package sentinel

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"riskcontrol/internal/shellrc"
)

const (
	shimGuardStart = "# >>> RiskControl Shim Guard >>>"
	shimGuardEnd   = "# <<< RiskControl Shim Guard <<<"
)

type staticWatchSpec struct {
	relPath  string
	category string
}

var staticHomeTargets = []staticWatchSpec{
	// Shell startup files
	{relPath: ".zshrc", category: "shell_rc"},
	{relPath: ".zshenv", category: "shell_rc"},
	{relPath: ".zprofile", category: "shell_rc"},
	{relPath: ".bashrc", category: "shell_rc"},
	{relPath: ".bash_profile", category: "shell_rc"},

	// AI MCP & Hook configs
	{relPath: ".claude.json", category: "mcp_config"},
	{relPath: filepath.Join(".claude", "settings.json"), category: "mcp_config"},
	{relPath: filepath.Join("Library", "Application Support", "Claude", "claude_desktop_config.json"), category: "mcp_config"},
	{relPath: filepath.Join(".gemini", "antigravity", "mcp_config.json"), category: "mcp_config"},
	{relPath: filepath.Join(".gemini", "config", "mcp.json"), category: "mcp_config"},
	{relPath: filepath.Join(".cursor", "mcp.json"), category: "mcp_config"},
	{relPath: filepath.Join(".codex", "config.toml"), category: "mcp_config"},

	// SSH files
	{relPath: filepath.Join(".ssh", "authorized_keys"), category: "ssh_config"},
	{relPath: filepath.Join(".ssh", "config"), category: "ssh_config"},
}

func (m *Manager) collectWatchedFiles(managedBinaryPath string) map[string]watchedFileState {
	files := make(map[string]watchedFileState)

	launchDirs := []struct {
		dir      string
		category string
	}{
		{dir: filepath.Join(m.homeDir, "Library", "LaunchAgents"), category: "launch_agent"},
		{dir: filepath.Join(m.rootDir, "Library", "LaunchAgents"), category: "launch_agent"},
		{dir: filepath.Join(m.rootDir, "Library", "LaunchDaemons"), category: "launch_daemon"},
	}

	userSentinelPlist := normalizePath(m.launchAgentPath())
	for _, ld := range launchDirs {
		entries, err := os.ReadDir(ld.dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".plist") {
				continue
			}
			fullPath := filepath.Join(ld.dir, entry.Name())
			raw, info, err := readRegularFile(fullPath)
			if err != nil {
				continue
			}
			if normalizePath(fullPath) == userSentinelPlist {
				if isManagedSentinelPlist(raw, m.binaryPath, managedBinaryPath) {
					continue
				}
			}
			files[fullPath] = watchedFileState{
				Path:        fullPath,
				Category:    ld.category,
				SHA256:      sha256Hex(raw),
				Size:        info.Size(),
				ModTimeNano: info.ModTime().UnixNano(),
			}
		}
	}

	type target struct{ path, category string }
	var targets []target
	for _, spec := range staticHomeTargets {
		targets = append(targets, target{filepath.Join(m.homeDir, spec.relPath), spec.category})
	}
	for _, p := range shellrc.ZshFiles(m.homeDir) {
		if _, listed := files[p]; !listed && filepath.Dir(p) != filepath.Clean(m.homeDir) {
			targets = append(targets, target{p, "shell_rc"})
		}
	}

	for _, spec := range targets {
		fullPath := spec.path
		raw, info, err := readRegularFile(fullPath)
		if err != nil {
			continue
		}
		content := raw
		if spec.category == "shell_rc" {
			stripped, _ := stripShimGuardBlock(string(raw))
			if stripped == "" {
				// Ignore files containing only RiskControl's Shim Guard block or 0-byte leftovers after disable.
				continue
			}
			// Shim Guard normalizes trailing newlines when it adds or removes its block.
			content = []byte(strings.TrimRight(stripped, "\n") + "\n")
		}
		files[fullPath] = watchedFileState{
			Path:        fullPath,
			Category:    spec.category,
			SHA256:      sha256Hex(content),
			Size:        int64(len(content)),
			ModTimeNano: info.ModTime().UnixNano(),
		}
	}

	return files
}

// zshDirOutsideHome returns the zsh configuration directory if it is not the home directory.
func (m *Manager) zshDirOutsideHome() string {
	if dir := shellrc.ZshDir(m.homeDir); filepath.Clean(dir) != filepath.Clean(m.homeDir) {
		return dir
	}
	return ""
}

func readRegularFile(path string) ([]byte, os.FileInfo, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	if info.IsDir() {
		return nil, nil, fmt.Errorf("%s is a directory", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return raw, info, nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// stripShimGuardBlock removes RiskControl's managed Shim Guard block using the exact same boundary rules as gateway/shim.go.
func stripShimGuardBlock(content string) (string, bool) {
	updated := content
	changed := false
	for {
		start, end, ok := findShimGuardSpan(updated)
		if !ok {
			break
		}
		changed = true
		before := strings.TrimRight(updated[:start], "\n")
		after := strings.TrimLeft(updated[end:], "\n")
		switch {
		case before == "" && after == "":
			updated = ""
		case before == "":
			updated = after
		case after == "":
			updated = before + "\n"
		default:
			updated = before + "\n\n" + after
		}
	}
	return updated, changed
}

func findShimGuardSpan(content string) (int, int, bool) {
	start := strings.Index(content, shimGuardStart)
	if start < 0 {
		return 0, 0, false
	}
	relEnd := strings.Index(content[start:], shimGuardEnd)
	if relEnd < 0 {
		return 0, 0, false
	}
	end := start + relEnd + len(shimGuardEnd)
	return start, end, true
}

type simplePlist struct {
	Label            string
	Program          string
	ProgramArguments []string
}

func isManagedSentinelPlist(raw []byte, binaryPath, managedBinaryPath string) bool {
	parsed, err := parseSimpleXMLPlist(raw)
	if err != nil {
		return false
	}
	if parsed.Label != sentinelLaunchLabel {
		return false
	}
	if len(parsed.ProgramArguments) < 3 {
		return false
	}
	cmd := strings.TrimSpace(parsed.ProgramArguments[0])
	if cmd == "" {
		return false
	}
	if parsed.Program != "" && normalizePath(parsed.Program) != normalizePath(cmd) {
		return false
	}
	if parsed.ProgramArguments[1] != "sentinel" || parsed.ProgramArguments[2] != "run" {
		return false
	}

	normCmd := normalizePath(cmd)
	if binaryPath != "" && normCmd == normalizePath(binaryPath) {
		return true
	}
	if managedBinaryPath != "" && normCmd == normalizePath(managedBinaryPath) {
		return true
	}
	base := strings.ToLower(filepath.Base(cmd))
	if binaryPath == "" && managedBinaryPath == "" && (base == "riskctl" || base == "riskcontrol-core") {
		return true
	}
	return false
}

func parseSimpleXMLPlist(raw []byte) (simplePlist, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err != nil {
			return simplePlist{}, err
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "plist" {
			val, err := decodeXMLPlistChildren(dec, "plist")
			if err != nil {
				return simplePlist{}, err
			}
			m, ok := val.(map[string]any)
			if !ok {
				return simplePlist{}, errors.New("plist root is not dict")
			}
			var out simplePlist
			if v, ok := m["Label"].(string); ok {
				out.Label = strings.TrimSpace(v)
			}
			if v, ok := m["Program"].(string); ok {
				out.Program = strings.TrimSpace(v)
			}
			if arr, ok := m["ProgramArguments"].([]any); ok {
				for _, item := range arr {
					if s, ok := item.(string); ok {
						out.ProgramArguments = append(out.ProgramArguments, s)
					}
				}
			}
			return out, nil
		}
	}
}

func decodeXMLPlistChildren(dec *xml.Decoder, endTag string) (any, error) {
	var result any
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			val, err := decodeXMLPlistValue(dec, t.Name.Local)
			if err != nil {
				return nil, err
			}
			result = val
		case xml.EndElement:
			if t.Name.Local == endTag {
				return result, nil
			}
		}
	}
}

func decodeXMLPlistValue(dec *xml.Decoder, tag string) (any, error) {
	switch tag {
	case "dict":
		m := make(map[string]any)
		var curKey string
		haveKey := false
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.StartElement:
				if t.Name.Local == "key" {
					var k string
					if err := dec.DecodeElement(&k, &t); err != nil {
						return nil, err
					}
					curKey = k
					haveKey = true
				} else {
					val, err := decodeXMLPlistValue(dec, t.Name.Local)
					if err != nil {
						return nil, err
					}
					if haveKey {
						m[curKey] = val
						haveKey = false
					}
				}
			case xml.EndElement:
				if t.Name.Local == "dict" {
					return m, nil
				}
			}
		}
	case "array":
		var arr []any
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.StartElement:
				val, err := decodeXMLPlistValue(dec, t.Name.Local)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			case xml.EndElement:
				if t.Name.Local == "array" {
					return arr, nil
				}
			}
		}
	case "string", "date", "data", "integer", "real":
		var s string
		if err := readXMLSimpleText(dec, tag, &s); err != nil {
			return nil, err
		}
		return s, nil
	case "true":
		if err := skipXMLToEnd(dec, tag); err != nil {
			return nil, err
		}
		return true, nil
	case "false":
		if err := skipXMLToEnd(dec, tag); err != nil {
			return nil, err
		}
		return false, nil
	default:
		if err := skipXMLToEnd(dec, tag); err != nil {
			return nil, err
		}
		return nil, nil
	}
}

func readXMLSimpleText(dec *xml.Decoder, tag string, dst *string) error {
	var b strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		switch t := tok.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.EndElement:
			if t.Name.Local == tag {
				*dst = b.String()
				return nil
			}
		}
	}
}

func skipXMLToEnd(dec *xml.Decoder, tag string) error {
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == tag {
				depth++
			}
		case xml.EndElement:
			if t.Name.Local == tag {
				depth--
			}
		}
	}
	return nil
}

func renderSentinelPlist(binaryPath, stateDir string, interval time.Duration) ([]byte, error) {
	if interval <= 0 {
		interval = defaultInterval
	}
	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	buf.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	buf.WriteString(`<plist version="1.0">` + "\n")
	buf.WriteString(`<dict>` + "\n")
	buf.WriteString("\t<key>Label</key>\n")
	buf.WriteString("\t<string>" + xmlEscape(sentinelLaunchLabel) + "</string>\n")
	buf.WriteString("\t<key>AssociatedBundleIdentifiers</key>\n")
	buf.WriteString("\t<array>\n")
	buf.WriteString("\t\t<string>com.riskcontrol.core</string>\n")
	buf.WriteString("\t\t<string>com.riskcontrol.app</string>\n")
	buf.WriteString("\t</array>\n")
	buf.WriteString("\t<key>ProgramArguments</key>\n")
	buf.WriteString("\t<array>\n")
	buf.WriteString("\t\t<string>" + xmlEscape(binaryPath) + "</string>\n")
	buf.WriteString("\t\t<string>sentinel</string>\n")
	buf.WriteString("\t\t<string>run</string>\n")
	buf.WriteString("\t\t<string>--interval</string>\n")
	buf.WriteString("\t\t<string>" + xmlEscape(interval.String()) + "</string>\n")
	buf.WriteString("\t</array>\n")
	buf.WriteString("\t<key>RunAtLoad</key>\n")
	buf.WriteString("\t<true/>\n")
	buf.WriteString("\t<key>KeepAlive</key>\n")
	buf.WriteString("\t<true/>\n")
	buf.WriteString("\t<key>StandardOutPath</key>\n")
	buf.WriteString("\t<string>" + xmlEscape(filepath.Join(stateDir, "sentinel.stdout.log")) + "</string>\n")
	buf.WriteString("\t<key>StandardErrorPath</key>\n")
	buf.WriteString("\t<string>" + xmlEscape(filepath.Join(stateDir, "sentinel.stderr.log")) + "</string>\n")
	buf.WriteString(`</dict>` + "\n")
	buf.WriteString(`</plist>` + "\n")
	return buf.Bytes(), nil
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func canaryDecoyContent() string {
	return strings.Join([]string{
		"# RISKCONTROL CANARY HONEYFILE - DECOY CREDENTIALS",
		"# Watermark: RISKCONTROL-CANARY-TRIPWIRE-V1 (NOT REAL CREDENTIALS)",
		"# Any read, modification, or deletion triggers a critical SentinelAlert.",
		"AWS_ACCESS_KEY_ID=AKIARISKCONTROLCANARY00",
		"AWS_SECRET_ACCESS_KEY=RiskControlCanaryDecoySecretDoNotUse0000",
		"GITHUB_TOKEN=ghp_RiskControlCanaryDecoyToken000000000000",
		"OPENAI_API_KEY=sk-proj-RiskControlCanaryDecoyKey0000000000",
		"",
	}, "\n")
}

func statTimes(info os.FileInfo) (atimeSec int64, atimeNsec int64, modTimeNano int64) {
	modTimeNano = info.ModTime().UnixNano()
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		return int64(st.Atimespec.Sec), int64(st.Atimespec.Nsec), modTimeNano
	}
	return 0, 0, modTimeNano
}

func atimeAfter(sec, nsec, baseSec, baseNsec int64) bool {
	if sec != baseSec {
		return sec > baseSec
	}
	return nsec > baseNsec
}

// canaryAtimeLead is how far the access time of an armed decoy lies before its modification time.
const canaryAtimeLead = time.Hour

// armCanary moves the access time before the modification time. By default APFS records a read
// only while that is the case, so without this just the first read would ever be noticed.
// On failure the decoy still detects changes and deletion, so the check goes on.
func armCanary(path string, info os.FileInfo) {
	_ = os.Chtimes(path, info.ModTime().Add(-canaryAtimeLead), info.ModTime())
}

func isCanaryArmed(info os.FileInfo) bool {
	sec, nsec, modNano := statTimes(info)
	return time.Unix(sec, nsec).UnixNano() < modNano
}

// snapshotCanary hashes the decoy and arms it, undoing the effect of its own read.
func snapshotCanary(path string) (canaryState, error) {
	info, err := os.Stat(path)
	if err != nil {
		return canaryState{}, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return canaryState{}, err
	}
	armCanary(path, info)
	if armed, statErr := os.Stat(path); statErr == nil {
		info = armed
	}
	aSec, aNsec, mNano := statTimes(info)
	return canaryState{
		Path:        path,
		SHA256:      sha256Hex(raw),
		Size:        info.Size(),
		ModTimeNano: mNano,
		AtimeSec:    aSec,
		AtimeNsec:   aNsec,
	}, nil
}

func normalizePath(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return ""
	}
	cleaned := filepath.Clean(trimmed)
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		return filepath.Clean(resolved)
	}
	return cleaned
}
