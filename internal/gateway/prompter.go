package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

const (
	// ExitCodeBlocked is returned when an intercepted command is denied by policy, user, or timeout.
	ExitCodeBlocked = 77

	DecisionAllowed        = "allowed"
	DecisionApprovedByUser = "approved_by_user"
	DecisionDeniedByUser   = "denied_by_user"
	DecisionBlockedTimeout = "blocked_timeout"
	DecisionBlockedPolicy  = "blocked_policy"

	defaultPromptTimeoutSeconds = 60
)

// PromptRequest carries contextual details shown to the user before allowing a high-risk AI install.
type PromptRequest struct {
	Tool         string
	CommandLine  string
	WorkingDir   string
	Packages     []string
	CallerType   string
	AIAgent      string
	ProcessChain string
	RiskLevel    model.RiskLevel
	Reasons      []string
	Lang         string
}

// Prompter asks for interactive confirmation and returns one of the Decision* constants.
type Prompter interface {
	Prompt(ctx context.Context, req PromptRequest) (string, error)
}

// OSAScriptPrompter presents a native macOS critical alert via /usr/bin/osascript with a 60s fail-closed timeout.
type OSAScriptPrompter struct {
	OSAScriptPath string
	Timeout       time.Duration
}

// Prompt displays a native macOS critical alert and fails closed on cancel, error, or timeout.
func (p *OSAScriptPrompter) Prompt(ctx context.Context, req PromptRequest) (string, error) {
	osaPath := strings.TrimSpace(p.OSAScriptPath)
	if osaPath == "" {
		osaPath = "/usr/bin/osascript"
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = (defaultPromptTimeoutSeconds + 5) * time.Second
	}

	if ctx == nil {
		ctx = context.Background()
	}
	promptCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	script := BuildOSAScript(req)
	cmd := exec.CommandContext(promptCtx, osaPath, "-e", script)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	outStr := strings.TrimSpace(stdout.String())
	if strings.Contains(outStr, "gave up:true") || errors.Is(promptCtx.Err(), context.DeadlineExceeded) {
		return DecisionBlockedTimeout, err
	}
	if err == nil && (strings.Contains(outStr, "button returned:允许继续") || strings.Contains(outStr, "button returned:Allow")) {
		return DecisionApprovedByUser, nil
	}
	if err != nil {
		return DecisionDeniedByUser, fmt.Errorf("osascript prompt denied: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return DecisionDeniedByUser, nil
}

// BuildOSAScript renders a safely escaped AppleScript critical alert dialog for the given PromptRequest.
func BuildOSAScript(req PromptRequest) string {
	lang := i18n.Normalize(req.Lang)

	allowBtn := i18n.Pick(lang, "允许继续", "Allow")
	denyBtn := i18n.Pick(lang, "阻止执行", "Deny")
	title := i18n.Pick(lang, "RiskControl 安全拦截确认", "RiskControl Security Confirmation")

	agentLabel := req.AIAgent
	if strings.TrimSpace(agentLabel) == "" {
		agentLabel = i18n.Pick(lang, "未知 AI 客户端", "Unknown AI Client")
	}

	riskLabel := localizedRiskLabel(lang, req.RiskLevel)
	reasonText := i18n.JoinReasons(lang, req.Reasons)
	if strings.TrimSpace(reasonText) == "" {
		reasonText = i18n.Pick(lang, "AI 发起高风险软件安装请求", "AI requested a high-risk package installation")
	}

	var bodyLines []string
	if i18n.IsZh(lang) {
		bodyLines = []string{
			fmt.Sprintf("风险等级：%s", riskLabel),
			fmt.Sprintf("调用来源：%s", agentLabel),
			fmt.Sprintf("执行命令：%s", truncatePromptText(req.CommandLine, 240)),
		}
		if strings.TrimSpace(req.WorkingDir) != "" {
			bodyLines = append(bodyLines, fmt.Sprintf("工作目录：%s", truncatePromptText(req.WorkingDir, 180)))
		}
		if strings.TrimSpace(req.ProcessChain) != "" {
			bodyLines = append(bodyLines, fmt.Sprintf("进程链路：%s", truncatePromptText(req.ProcessChain, 180)))
		}
		bodyLines = append(bodyLines, fmt.Sprintf("拦截原因：%s", truncatePromptText(reasonText, 300)))
	} else {
		bodyLines = []string{
			fmt.Sprintf("Risk Level: %s", riskLabel),
			fmt.Sprintf("Caller: %s", agentLabel),
			fmt.Sprintf("Command: %s", truncatePromptText(req.CommandLine, 240)),
		}
		if strings.TrimSpace(req.WorkingDir) != "" {
			bodyLines = append(bodyLines, fmt.Sprintf("Working Dir: %s", truncatePromptText(req.WorkingDir, 180)))
		}
		if strings.TrimSpace(req.ProcessChain) != "" {
			bodyLines = append(bodyLines, fmt.Sprintf("Process Chain: %s", truncatePromptText(req.ProcessChain, 180)))
		}
		bodyLines = append(bodyLines, fmt.Sprintf("Reasons: %s", truncatePromptText(reasonText, 300)))
	}

	msg := strings.Join(bodyLines, "\n")
	return fmt.Sprintf(
		`display alert "%s" message "%s" as critical buttons {"%s", "%s"} default button "%s" cancel button "%s" giving up after %d`,
		escapeAppleScriptString(title),
		escapeAppleScriptString(msg),
		escapeAppleScriptString(denyBtn),
		escapeAppleScriptString(allowBtn),
		escapeAppleScriptString(denyBtn),
		escapeAppleScriptString(denyBtn),
		defaultPromptTimeoutSeconds,
	)
}

func escapeAppleScriptString(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			// Normalize CRLF/CR to space or skip when paired with \n.
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f {
				continue
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}

func truncatePromptText(s string, maxRunes int) string {
	runes := []rune(strings.TrimSpace(s))
	if len(runes) <= maxRunes {
		return string(runes)
	}
	return string(runes[:maxRunes-3]) + "..."
}

func localizedRiskLabel(lang string, risk model.RiskLevel) string {
	if i18n.IsZh(lang) {
		switch risk {
		case model.RiskCritical:
			return "严重"
		case model.RiskHigh:
			return "高"
		case model.RiskMedium:
			return "中"
		case model.RiskLow:
			return "低"
		default:
			return "信息"
		}
	}
	switch risk {
	case model.RiskCritical:
		return "CRITICAL"
	case model.RiskHigh:
		return "HIGH"
	case model.RiskMedium:
		return "MEDIUM"
	case model.RiskLow:
		return "LOW"
	default:
		return "INFO"
	}
}
