package inventory

import (
	"strings"
)

type rawMCPServer struct {
	Command     string            `json:"command"`
	Args        []string          `json:"args"`
	Env         map[string]string `json:"env"`
	Transport   string            `json:"transport"`
	Type        string            `json:"type"`
	URL         string            `json:"url"`
	ServerURL   string            `json:"serverUrl"`
	HTTPURL     string            `json:"http_url"`
	Disabled    bool              `json:"disabled"`
	Enabled     *bool             `json:"enabled"`
	Description string            `json:"description"`
}

// parseCodexTOML parses [mcp_servers.<name>] and [mcp_servers.<name>.env] sections from Codex config.toml.
// Env values are never retained; only key names are recorded with empty values.
func parseCodexTOML(data []byte) map[string]rawMCPServer {
	servers := make(map[string]rawMCPServer)
	lines := strings.Split(string(data), "\n")

	var currentServer string
	var inEnvSubtable bool

	for i := 0; i < len(lines); i++ {
		line := stripTOMLComment(lines[i])
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Section header: [...]
		if strings.HasPrefix(line, "[") && !strings.HasPrefix(line, "[[") {
			endIdx := strings.LastIndex(line, "]")
			if endIdx > 0 {
				header := strings.TrimSpace(line[1:endIdx])
				parts := splitTOMLDottedKey(header)
				currentServer = ""
				inEnvSubtable = false
				if len(parts) == 2 && parts[0] == "mcp_servers" && parts[1] != "" {
					currentServer = parts[1]
				} else if len(parts) == 3 && parts[0] == "mcp_servers" && parts[1] != "" && parts[2] == "env" {
					currentServer = parts[1]
					inEnvSubtable = true
				}
				if currentServer != "" {
					if _, exists := servers[currentServer]; !exists {
						servers[currentServer] = rawMCPServer{Env: make(map[string]string)}
					}
				}
			}
			continue
		}

		if currentServer == "" {
			continue
		}

		eqIdx := indexTOMLEquals(line)
		if eqIdx <= 0 {
			continue
		}
		key := unquoteTOMLKey(strings.TrimSpace(line[:eqIdx]))
		val := strings.TrimSpace(line[eqIdx+1:])

		// Handle multiline arrays or inline tables.
		for needsTOMLContinuation(val) && i+1 < len(lines) {
			i++
			next := strings.TrimSpace(stripTOMLComment(lines[i]))
			if next != "" {
				val += " " + next
			}
		}

		srv := servers[currentServer]
		if srv.Env == nil {
			srv.Env = make(map[string]string)
		}

		if inEnvSubtable {
			if key != "" {
				srv.Env[key] = ""
			}
			servers[currentServer] = srv
			continue
		}

		switch key {
		case "command":
			srv.Command = unquoteTOMLString(val)
		case "args":
			srv.Args = parseTOMLStringArray(val)
		case "transport":
			srv.Transport = unquoteTOMLString(val)
		case "type":
			srv.Type = unquoteTOMLString(val)
		case "url":
			srv.URL = unquoteTOMLString(val)
		case "http_url":
			srv.HTTPURL = unquoteTOMLString(val)
		case "serverUrl":
			srv.ServerURL = unquoteTOMLString(val)
		case "disabled":
			srv.Disabled = val == "true"
		case "enabled":
			if val == "true" || val == "false" {
				b := val == "true"
				srv.Enabled = &b
			}
		case "env":
			for _, k := range parseTOMLInlineTableKeys(val) {
				srv.Env[k] = ""
			}
		}
		servers[currentServer] = srv
	}

	return servers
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

func unquoteTOMLKey(s string) string {
	return unquoteTOMLString(s)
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

func parseTOMLStringArray(s string) []string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil
	}
	inner := s[1 : len(s)-1]
	var out []string
	var cur strings.Builder
	var inQuote rune
	escaped := false
	hasToken := false

	flush := func() {
		tok := strings.TrimSpace(cur.String())
		if hasToken || tok != "" {
			out = append(out, unquoteTOMLString(tok))
		}
		cur.Reset()
		hasToken = false
	}

	for _, r := range inner {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if inQuote == '"' && r == '\\' {
			cur.WriteRune(r)
			escaped = true
			continue
		}
		if inQuote != 0 {
			cur.WriteRune(r)
			if r == inQuote {
				inQuote = 0
			}
			continue
		}
		if r == '"' || r == '\'' {
			inQuote = r
			hasToken = true
			cur.WriteRune(r)
			continue
		}
		if r == ',' {
			flush()
			continue
		}
		if r != ' ' && r != '\t' && r != '\r' && r != '\n' {
			hasToken = true
		}
		cur.WriteRune(r)
	}
	flush()
	return out
}

func parseTOMLInlineTableKeys(s string) []string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "{") || !strings.HasSuffix(s, "}") {
		return nil
	}
	inner := s[1 : len(s)-1]
	var keys []string
	var cur strings.Builder
	var inQuote rune
	escaped := false

	flushPair := func() {
		pair := strings.TrimSpace(cur.String())
		cur.Reset()
		if pair == "" {
			return
		}
		if eq := indexTOMLEquals(pair); eq > 0 {
			k := unquoteTOMLKey(strings.TrimSpace(pair[:eq]))
			if k != "" {
				keys = append(keys, k)
			}
		}
	}

	for _, r := range inner {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if inQuote == '"' && r == '\\' {
			cur.WriteRune(r)
			escaped = true
			continue
		}
		if inQuote != 0 {
			cur.WriteRune(r)
			if r == inQuote {
				inQuote = 0
			}
			continue
		}
		if r == '"' || r == '\'' {
			inQuote = r
			cur.WriteRune(r)
			continue
		}
		if r == ',' {
			flushPair()
			continue
		}
		cur.WriteRune(r)
	}
	flushPair()
	return keys
}
