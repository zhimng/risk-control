package cleanup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

var errConfigEntryNotFound = errors.New("config entry not found")

type jsonMember struct {
	Key      string
	KeyStart int
	ValStart int
	ValEnd   int
}

func removeAIAssetConfigEntry(data []byte, asset model.AIAsset, lang string) ([]byte, error) {
	lang = i18n.Normalize(lang)
	base := strings.ToLower(filepath.Base(asset.ConfigPath))

	if strings.HasSuffix(base, ".toml") {
		updated, err := removeCodexTOMLServer(data, asset.Name)
		if err != nil {
			return nil, fmt.Errorf("%s", i18n.Pick(lang,
				fmt.Sprintf("无法从 TOML 配置移除 %s：%v", asset.Name, err),
				fmt.Sprintf("failed to remove %s from TOML config: %v", asset.Name, err)))
		}
		return updated, nil
	}

	if !json.Valid(data) {
		return nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("配置文件 JSON 格式无效：%s", asset.ConfigPath),
			fmt.Sprintf("invalid JSON in config file: %s", asset.ConfigPath)))
	}

	switch asset.AssetType {
	case "mcp_server":
		if strings.EqualFold(filepath.Base(asset.ConfigPath), ".claude.json") {
			return removeClaudeDotJSONMCP(data, asset, lang)
		}
		// Try mcpServers first, then mcp_servers (Codex JSON).
		for _, rootKey := range []string{"mcpServers", "mcp_servers"} {
			updated, err := removeJSONKey(data, rootKey, asset.Name)
			if err == nil {
				return updated, nil
			}
			if !errors.Is(err, errConfigEntryNotFound) {
				return nil, err
			}
		}
		return nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("未在配置中找到 MCP 服务条目：%s", asset.Name),
			fmt.Sprintf("MCP server entry %q not found in config", asset.Name)))

	case "hook":
		// Hook asset names may be "<event>" or "<event>#<index>" when multiple commands share an event.
		if updated, err := removeJSONKey(data, "hooks", asset.Name); err == nil {
			return updated, nil
		} else if !errors.Is(err, errConfigEntryNotFound) {
			return nil, err
		}
		if event, ok := stripHookSuffix(asset.Name); ok {
			if updated, err := removeJSONKey(data, "hooks", event); err == nil {
				return updated, nil
			} else if !errors.Is(err, errConfigEntryNotFound) {
				return nil, err
			}
		}
		return nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("未在配置中找到 Hook 条目：%s", asset.Name),
			fmt.Sprintf("hook entry %q not found in config", asset.Name)))

	case "plugin":
		if updated, err := removeJSONKey(data, "enabledPlugins", asset.Name); err == nil {
			return updated, nil
		} else if !errors.Is(err, errConfigEntryNotFound) {
			return nil, err
		}
		return nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("未在配置中找到插件条目：%s", asset.Name),
			fmt.Sprintf("plugin entry %q not found in config", asset.Name)))

	default:
		return nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("不支持配置编辑的资产类型：%s", asset.AssetType),
			fmt.Sprintf("unsupported config edit asset type: %s", asset.AssetType)))
	}
}

func removeClaudeDotJSONMCP(data []byte, asset model.AIAsset, lang string) ([]byte, error) {
	var root struct {
		MCPServers map[string]json.RawMessage `json:"mcpServers"`
		Projects   map[string]struct {
			MCPServers map[string]json.RawMessage `json:"mcpServers"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("%s", i18n.Pick(lang,
			fmt.Sprintf("解析 .claude.json 失败：%v", err),
			fmt.Sprintf("failed to parse .claude.json: %v", err)))
	}

	// 1. Exact ID match for top-level mcpServers.
	if asset.ID != "" && asset.ID == stableAIID("ai:claude:mcp", asset.Name, asset.ConfigPath, "") {
		if updated, err := removeJSONKey(data, "mcpServers", asset.Name); err == nil {
			return updated, nil
		}
	}

	// 2. Exact ID match for project-scoped entry projects.<projPath>.mcpServers.<name>.
	for projPath := range root.Projects {
		if asset.ID != "" && asset.ID == stableAIID("ai:claude:mcp", asset.Name, asset.ConfigPath, "project:"+projPath) {
			if updated, err := removeJSONKey(data, "projects", projPath, "mcpServers", asset.Name); err == nil {
				return updated, nil
			}
		}
	}

	// 3. Scope hint in Notes (e.g. "project:/tmp/proj" or "项目级配置：/tmp/proj").
	for projPath := range root.Projects {
		if strings.Contains(asset.Notes, "project:"+projPath) || strings.Contains(asset.Notes, "项目级配置："+projPath) {
			if updated, err := removeJSONKey(data, "projects", projPath, "mcpServers", asset.Name); err == nil {
				return updated, nil
			}
		}
	}

	// 4. Fallback for synthetic test IDs: top-level first, then project-scoped entries.
	if _, ok := root.MCPServers[asset.Name]; ok {
		if updated, err := removeJSONKey(data, "mcpServers", asset.Name); err == nil {
			return updated, nil
		}
	}
	for projPath, proj := range root.Projects {
		if _, ok := proj.MCPServers[asset.Name]; ok {
			if updated, err := removeJSONKey(data, "projects", projPath, "mcpServers", asset.Name); err == nil {
				return updated, nil
			}
		}
	}

	return nil, fmt.Errorf("%s", i18n.Pick(lang,
		fmt.Sprintf("未在 .claude.json 中找到 MCP 服务条目：%s", asset.Name),
		fmt.Sprintf("MCP server entry %q not found in .claude.json", asset.Name)))
}

func stripHookSuffix(name string) (string, bool) {
	idx := strings.LastIndex(name, "#")
	if idx <= 0 || idx == len(name)-1 {
		return "", false
	}
	if _, err := strconv.Atoi(name[idx+1:]); err != nil {
		return "", false
	}
	return name[:idx], true
}

func stableAIID(prefix string, parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	sum := hex.EncodeToString(h.Sum(nil))[:12]
	return fmt.Sprintf("%s:%s", prefix, sum)
}

// removeJSONKey surgically removes path[len(path)-1] from the JSON object located
// at path[:len(path)-1], preserving all sibling fields, ordering, and formatting.
func removeJSONKey(data []byte, path ...string) ([]byte, error) {
	if len(path) == 0 {
		return nil, errConfigEntryNotFound
	}
	cur := skipJSONWS(data, 0)
	if cur >= len(data) || data[cur] != '{' {
		return nil, errors.New("JSON root is not an object")
	}

	for _, key := range path[:len(path)-1] {
		_, members, err := parseJSONObjectMembers(data, cur)
		if err != nil {
			return nil, err
		}
		found := false
		for _, m := range members {
			if m.Key == key {
				cur = m.ValStart
				found = true
				break
			}
		}
		if !found || cur >= len(data) || data[cur] != '{' {
			return nil, errConfigEntryNotFound
		}
	}

	targetKey := path[len(path)-1]
	objEnd, members, err := parseJSONObjectMembers(data, cur)
	if err != nil {
		return nil, err
	}

	idx := -1
	for i, m := range members {
		if m.Key == targetKey {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, errConfigEntryNotFound
	}

	var cutStart, cutEnd int
	switch {
	case len(members) == 1:
		cutStart = cur + 1
		cutEnd = objEnd - 1
	case idx < len(members)-1:
		cutStart = members[idx].KeyStart
		cutEnd = members[idx+1].KeyStart
	default:
		cutStart = members[idx-1].ValEnd
		cutEnd = members[idx].ValEnd
	}

	out := make([]byte, 0, len(data)-(cutEnd-cutStart))
	out = append(out, data[:cutStart]...)
	out = append(out, data[cutEnd:]...)
	if !json.Valid(out) {
		return nil, errors.New("surgical JSON edit produced invalid JSON")
	}
	return out, nil
}

func skipJSONWS(data []byte, i int) int {
	for i < len(data) {
		switch data[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

func parseJSONString(data []byte, i int) (string, int, error) {
	if i >= len(data) || data[i] != '"' {
		return "", i, errors.New("expected JSON string")
	}
	start := i
	i++
	escaped := false
	for i < len(data) {
		b := data[i]
		if escaped {
			escaped = false
			i++
			continue
		}
		if b == '\\' {
			escaped = true
			i++
			continue
		}
		if b == '"' {
			end := i + 1
			var s string
			if err := json.Unmarshal(data[start:end], &s); err != nil {
				return "", end, err
			}
			return s, end, nil
		}
		i++
	}
	return "", i, errors.New("unterminated JSON string")
}

func skipJSONValue(data []byte, i int) (int, error) {
	if i >= len(data) {
		return i, errors.New("unexpected end of JSON value")
	}
	switch data[i] {
	case '"':
		_, end, err := parseJSONString(data, i)
		return end, err
	case '{', '[':
		depth := 0
		inStr := false
		escaped := false
		for i < len(data) {
			b := data[i]
			if inStr {
				if escaped {
					escaped = false
				} else if b == '\\' {
					escaped = true
				} else if b == '"' {
					inStr = false
				}
				i++
				continue
			}
			switch b {
			case '"':
				inStr = true
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return i + 1, nil
				}
			}
			i++
		}
		return i, errors.New("unterminated JSON container")
	default:
		for i < len(data) {
			switch data[i] {
			case ',', '}', ']', ' ', '\t', '\r', '\n':
				return i, nil
			}
			i++
		}
		return i, nil
	}
}

func parseJSONObjectMembers(data []byte, objStart int) (int, []jsonMember, error) {
	if objStart >= len(data) || data[objStart] != '{' {
		return 0, nil, errors.New("expected JSON object")
	}
	i := skipJSONWS(data, objStart+1)
	if i < len(data) && data[i] == '}' {
		return i + 1, nil, nil
	}

	var members []jsonMember
	for i < len(data) {
		i = skipJSONWS(data, i)
		keyStart := i
		key, afterKey, err := parseJSONString(data, keyStart)
		if err != nil {
			return 0, nil, err
		}
		i = skipJSONWS(data, afterKey)
		if i >= len(data) || data[i] != ':' {
			return 0, nil, errors.New("expected ':' after JSON key")
		}
		valStart := skipJSONWS(data, i+1)
		valEnd, err := skipJSONValue(data, valStart)
		if err != nil {
			return 0, nil, err
		}
		members = append(members, jsonMember{
			Key:      key,
			KeyStart: keyStart,
			ValStart: valStart,
			ValEnd:   valEnd,
		})
		i = skipJSONWS(data, valEnd)
		if i < len(data) && data[i] == ',' {
			i++
			continue
		}
		if i < len(data) && data[i] == '}' {
			return i + 1, members, nil
		}
		return 0, nil, errors.New("expected ',' or '}' in JSON object")
	}
	return 0, nil, errors.New("unterminated JSON object")
}

// removeCodexTOMLServer surgically removes [mcp_servers.<name>] and any
// [mcp_servers.<name>.*] subtable blocks from Codex config.toml while preserving
// comments, global keys, and all sibling tables byte-for-byte.
func removeCodexTOMLServer(data []byte, serverName string) ([]byte, error) {
	if strings.TrimSpace(serverName) == "" {
		return nil, errConfigEntryNotFound
	}
	lineSep := "\n"
	if bytes.Contains(data, []byte("\r\n")) {
		lineSep = "\r\n"
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(text, "\n")

	out := make([]string, 0, len(lines))
	skipSection := false
	removed := false
	inMCPServersTable := false

	for i := 0; i < len(lines); i++ {
		rawLine := lines[i]
		trimmed := strings.TrimSpace(stripTOMLComment(rawLine))

		if strings.HasPrefix(trimmed, "[") && !strings.HasPrefix(trimmed, "[[") {
			if endIdx := strings.LastIndex(trimmed, "]"); endIdx > 0 {
				header := strings.TrimSpace(trimmed[1:endIdx])
				parts := splitTOMLDottedKey(header)
				inMCPServersTable = len(parts) == 1 && parts[0] == "mcp_servers"
				if len(parts) >= 2 && parts[0] == "mcp_servers" && parts[1] == serverName {
					skipSection = true
					removed = true
					// Drop a single blank separator line directly before the removed section.
					if len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
						out = out[:len(out)-1]
					}
					continue
				}
				if skipSection {
					skipSection = false
				}
			}
		}

		if skipSection {
			continue
		}

		if inMCPServersTable && trimmed != "" {
			if eq := indexTOMLEquals(trimmed); eq > 0 {
				k := unquoteTOMLString(strings.TrimSpace(trimmed[:eq]))
				if k == serverName {
					removed = true
					val := strings.TrimSpace(trimmed[eq+1:])
					for needsTOMLContinuation(val) && i+1 < len(lines) {
						i++
						next := strings.TrimSpace(stripTOMLComment(lines[i]))
						if next != "" {
							val += " " + next
						}
					}
					continue
				}
			}
		}

		out = append(out, rawLine)
	}

	if !removed {
		return nil, errConfigEntryNotFound
	}

	res := strings.Join(out, lineSep)
	return []byte(res), nil
}

func stripTOMLComment(line string) string {
	var inQuote rune
	escaped := false
	for i, r := range line {
		if escaped {
			escaped = false
			continue
		}
		if inQuote == '"' && r == '\\' {
			escaped = true
			continue
		}
		if inQuote != 0 {
			if r == inQuote {
				inQuote = 0
			}
			continue
		}
		if r == '"' || r == '\'' {
			inQuote = r
			continue
		}
		if r == '#' {
			return line[:i]
		}
	}
	return line
}

func indexTOMLEquals(line string) int {
	var inQuote rune
	escaped := false
	for i, r := range line {
		if escaped {
			escaped = false
			continue
		}
		if inQuote == '"' && r == '\\' {
			escaped = true
			continue
		}
		if inQuote != 0 {
			if r == inQuote {
				inQuote = 0
			}
			continue
		}
		if r == '"' || r == '\'' {
			inQuote = r
			continue
		}
		if r == '=' {
			return i
		}
	}
	return -1
}

func needsTOMLContinuation(val string) bool {
	if !strings.HasPrefix(val, "[") && !strings.HasPrefix(val, "{") {
		return false
	}
	var inQuote rune
	escaped := false
	bracketDepth := 0
	braceDepth := 0
	for _, r := range val {
		if escaped {
			escaped = false
			continue
		}
		if inQuote == '"' && r == '\\' {
			escaped = true
			continue
		}
		if inQuote != 0 {
			if r == inQuote {
				inQuote = 0
			}
			continue
		}
		switch r {
		case '"', '\'':
			inQuote = r
		case '[':
			bracketDepth++
		case ']':
			bracketDepth--
		case '{':
			braceDepth++
		case '}':
			braceDepth--
		}
	}
	return bracketDepth > 0 || braceDepth > 0
}

func splitTOMLDottedKey(s string) []string {
	var parts []string
	var cur strings.Builder
	var inQuote rune
	escaped := false

	for _, r := range s {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if inQuote == '"' && r == '\\' {
			escaped = true
			continue
		}
		if inQuote != 0 {
			if r == inQuote {
				inQuote = 0
			} else {
				cur.WriteRune(r)
			}
			continue
		}
		if r == '"' || r == '\'' {
			inQuote = r
			continue
		}
		if r == '.' {
			parts = append(parts, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		parts = append(parts, strings.TrimSpace(cur.String()))
	}
	return parts
}

func unquoteTOMLString(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		inner := s[1 : len(s)-1]
		inner = strings.ReplaceAll(inner, `\"`, `"`)
		inner = strings.ReplaceAll(inner, `\\`, `\`)
		return inner
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return s[1 : len(s)-1]
	}
	return s
}
