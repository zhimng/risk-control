package gateway

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// ProcessInfo represents a single process entry parsed from ps output.
type ProcessInfo struct {
	PID  int
	PPID int
	Comm string
	Args string
}

// ProcessInspection summarizes caller attribution and ancestor chain.
type ProcessInspection struct {
	CallerType   string // "ai" or "human"
	AIAgent      string // "claude", "cursor", "antigravity", "codex", "windsurf", "mcp_server", or ""
	ProcessChain string // e.g. "claude -> zsh -> npx"
}

// ProcessLister lists running processes for ancestor inspection.
type ProcessLister func(ctx context.Context) ([]ProcessInfo, error)

// CallerDetectorOptions injects process-table and environment dependencies for testing.
type CallerDetectorOptions struct {
	Tool          string
	StartPPID     int
	ProcessLister ProcessLister
	Getenv        func(string) string
}

// DetectCaller inspects environment variables and ancestor processes to determine whether an AI agent or human invoked the command.
func DetectCaller(ctx context.Context, opts CallerDetectorOptions) ProcessInspection {
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	lister := opts.ProcessLister
	if lister == nil {
		lister = listProcessesPS
	}
	ppid := opts.StartPPID
	if ppid <= 0 {
		ppid = os.Getppid()
	}

	envCallerAI, envAgent := detectAIFromEnv(getenv)

	var procs []ProcessInfo
	if ctx == nil {
		ctx = context.Background()
	}
	if listed, err := lister(ctx); err == nil {
		procs = listed
	}

	chainNames, procAgent := walkAncestors(procs, ppid)

	callerType := "human"
	aiAgent := ""
	if envAgent != "" {
		callerType = "ai"
		aiAgent = envAgent
	} else if procAgent != "" {
		callerType = "ai"
		aiAgent = procAgent
	} else if envCallerAI {
		callerType = "ai"
	}

	toolName := strings.TrimSpace(opts.Tool)
	if len(chainNames) == 0 && aiAgent != "" {
		chainNames = []string{aiAgent}
	}
	if toolName != "" {
		chainNames = append(chainNames, toolName)
	}

	return ProcessInspection{
		CallerType:   callerType,
		AIAgent:      aiAgent,
		ProcessChain: strings.Join(chainNames, " -> "),
	}
}

func detectAIFromEnv(getenv func(string) string) (isAI bool, agent string) {
	if isTruthyEnv(getenv("CLAUDECODE")) || strings.TrimSpace(getenv("CLAUDE_CODE_ENTRYPOINT")) != "" {
		return true, "claude"
	}
	if strings.TrimSpace(getenv("CURSOR_TRACE_ID")) != "" {
		return true, "cursor"
	}
	if isTruthyEnv(getenv("ANTIGRAVITY_AGENT")) || strings.TrimSpace(getenv("ANTIGRAVITY_AGENT")) != "" {
		return true, "antigravity"
	}
	if isTruthyEnv(getenv("CODEX_SANDBOX")) || strings.TrimSpace(getenv("CODEX_SANDBOX")) != "" {
		return true, "codex"
	}
	if isTruthyEnv(getenv("WINDSURF_AGENT")) || strings.TrimSpace(getenv("WINDSURF_SESSION")) != "" {
		return true, "windsurf"
	}
	if isTruthyEnv(getenv("MCP_SERVER")) {
		return true, "mcp_server"
	}

	rawCaller := strings.TrimSpace(getenv("RISKCTL_CALLER_AI"))
	if rawCaller != "" && !isFalseEnv(rawCaller) {
		if known := matchAIAgentName(rawCaller); known != "" {
			return true, known
		}
		if explicit := strings.TrimSpace(getenv("RISKCTL_AI_AGENT")); explicit != "" {
			if known := matchAIAgentName(explicit); known != "" {
				return true, known
			}
			return true, strings.ToLower(explicit)
		}
		return true, ""
	}
	return false, ""
}

func isTruthyEnv(v string) bool {
	s := strings.ToLower(strings.TrimSpace(v))
	return s != "" && s != "0" && s != "false" && s != "no" && s != "off"
}

func isFalseEnv(v string) bool {
	s := strings.ToLower(strings.TrimSpace(v))
	return s == "0" || s == "false" || s == "no" || s == "off"
}

func listProcessesPS(ctx context.Context) ([]ProcessInfo, error) {
	cmd := exec.CommandContext(ctx, "/bin/ps", "-axo", "pid=,ppid=,comm=,args=")
	out, err := cmd.Output()
	if err != nil {
		// Fallback to session-scoped ps -o if -axo fails.
		cmd2 := exec.CommandContext(ctx, "/bin/ps", "-o", "pid=,ppid=,comm=,args=")
		out2, err2 := cmd2.Output()
		if err2 != nil {
			return nil, err
		}
		out = out2
	}
	return ParsePSOutput(string(out)), nil
}

// ParsePSOutput parses lines formatted by `ps -o pid=,ppid=,comm=,args=`.
func ParsePSOutput(raw string) []ProcessInfo {
	lines := strings.Split(raw, "\n")
	procs := make([]ProcessInfo, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		pidStr, rest, ok := cutFirstField(trimmed)
		if !ok {
			continue
		}
		pid, err := strconv.Atoi(pidStr)
		if err != nil {
			continue
		}
		ppidStr, rest, ok := cutFirstField(rest)
		if !ok {
			continue
		}
		ppid, err := strconv.Atoi(ppidStr)
		if err != nil {
			continue
		}
		comm, args := splitCommAndArgs(rest)
		if comm == "" && args == "" {
			continue
		}
		procs = append(procs, ProcessInfo{
			PID:  pid,
			PPID: ppid,
			Comm: comm,
			Args: args,
		})
	}
	return procs
}

func cutFirstField(s string) (field string, rest string, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", "", false
	}
	idx := strings.IndexAny(s, " \t")
	if idx < 0 {
		return s, "", true
	}
	return s[:idx], strings.TrimSpace(s[idx+1:]), true
}

func splitCommAndArgs(rest string) (string, string) {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return "", ""
	}
	// If comm contains ".app/Contents/MacOS/<Bin>", split right after the binary name if args follow.
	if idx := strings.Index(rest, ".app/Contents/MacOS/"); idx >= 0 {
		afterPrefix := idx + len(".app/Contents/MacOS/")
		if spaceIdx := strings.IndexAny(rest[afterPrefix:], " \t"); spaceIdx >= 0 {
			splitAt := afterPrefix + spaceIdx
			return strings.TrimSpace(rest[:splitAt]), strings.TrimSpace(rest[splitAt+1:])
		}
		return rest, rest
	}
	first, after, ok := cutFirstField(rest)
	if !ok {
		return rest, ""
	}
	if after == "" {
		return first, first
	}
	return first, after
}

func walkAncestors(procs []ProcessInfo, startPID int) (chain []string, detectedAgent string) {
	if len(procs) == 0 || startPID <= 0 {
		return nil, ""
	}

	byPID := make(map[int]ProcessInfo, len(procs))
	for _, p := range procs {
		byPID[p.PID] = p
	}

	const maxDepth = 32
	visited := make(map[int]bool, maxDepth)
	reversedNames := make([]string, 0, 8)

	curr := startPID
	for depth := 0; depth < maxDepth && curr > 1; depth++ {
		if visited[curr] {
			break
		}
		visited[curr] = true

		info, ok := byPID[curr]
		if !ok {
			break
		}

		shortName := shortProcessName(info)
		if shortName != "" {
			reversedNames = append(reversedNames, shortName)
		}
		if detectedAgent == "" {
			detectedAgent = matchAIAgentName(info.Comm + " " + info.Args)
		}

		if info.PPID <= 1 || info.PPID == curr {
			break
		}
		curr = info.PPID
	}

	if len(reversedNames) == 0 {
		return nil, detectedAgent
	}

	// Reverse to root-to-leaf order and keep at most the last 6 ancestors for readability.
	chain = make([]string, 0, len(reversedNames))
	for i := len(reversedNames) - 1; i >= 0; i-- {
		chain = append(chain, reversedNames[i])
	}
	if len(chain) > 6 {
		chain = chain[len(chain)-6:]
	}
	return chain, detectedAgent
}

func shortProcessName(info ProcessInfo) string {
	raw := strings.TrimSpace(info.Comm)
	if raw == "" {
		raw = strings.TrimSpace(info.Args)
		if first, _, ok := cutFirstField(raw); ok {
			raw = first
		}
	}
	raw = strings.TrimPrefix(raw, "-") // login shells like -zsh
	if raw == "" {
		return ""
	}
	base := filepath.Base(raw)
	if base == "." || base == "/" {
		return raw
	}
	return base
}

func matchAIAgentName(text string) string {
	s := strings.ToLower(strings.TrimSpace(text))
	if s == "" {
		return ""
	}
	switch {
	case strings.Contains(s, "claude"):
		return "claude"
	case strings.Contains(s, "cursor"):
		return "cursor"
	case strings.Contains(s, "antigravity"):
		return "antigravity"
	case strings.Contains(s, "codex"):
		return "codex"
	case strings.Contains(s, "windsurf"):
		return "windsurf"
	case strings.Contains(s, "mcp-server"),
		strings.Contains(s, "mcp_server"),
		strings.Contains(s, "modelcontextprotocol"):
		return "mcp_server"
	default:
		return ""
	}
}
