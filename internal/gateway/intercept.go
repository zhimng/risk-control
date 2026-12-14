package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"riskcontrol/internal/config"
	"riskcontrol/internal/i18n"
	"riskcontrol/internal/ledger"
	"riskcontrol/internal/model"
)

// EvalOptions configures dry-run command evaluation for CLI/UI simulation and runtime interception.
type EvalOptions struct {
	Tool          string
	Args          []string
	WorkingDir    string
	ForceAICaller bool
	ForceAIAgent  string
	Policy        model.PolicyConfig
	Lang          string
}

// InterceptOptions configures live command interception and execution.
type InterceptOptions struct {
	StateDir   string
	HomeDir    string
	Tool       string
	Args       []string
	WorkingDir string
	Policy     model.PolicyConfig
	Ledger     *ledger.Store
	Lang       string
	Stdin      io.Reader
	Stdout     io.Writer
	Stderr     io.Writer

	// Optional dependency overrides for unit tests (nil uses production defaults).
	Prompter      Prompter      `json:"-"`
	ProcessLister ProcessLister `json:"-"`
	Getenv        func(string) string `json:"-"`
	Environ       []string      `json:"-"`
}

// EvaluateCommand classifies a tool invocation, detects AI caller context, scores supply-chain risk, and applies Mode A/B policy.
func EvaluateCommand(opts EvalOptions) model.InterceptEval {
	caller := DetectCaller(context.Background(), CallerDetectorOptions{
		Tool: opts.Tool,
	})
	return evaluateWithCaller(opts, caller)
}

func evaluateWithCaller(opts EvalOptions, caller ProcessInspection) model.InterceptEval {
	lang := i18n.NormalizeOrDefault(opts.Lang, opts.Policy.Language)
	mode := normalizeInterceptMode(opts.Policy.InterceptMode)

	if opts.ForceAICaller {
		caller.CallerType = "ai"
	}
	if strings.TrimSpace(opts.ForceAIAgent) != "" {
		caller.AIAgent = strings.TrimSpace(opts.ForceAIAgent)
	}

	analysis := AnalyzeCommand(opts.Tool, opts.Args, opts.WorkingDir, caller.CallerType, lang)
	isAI := caller.CallerType == "ai"

	var wouldRecord, wouldPrompt bool
	if analysis.IsInstallOp {
		if mode == config.InterceptModeB {
			wouldRecord = isAI
			wouldPrompt = isAI
		} else {
			wouldRecord = isAI && opts.Policy.RecordAllAI
			wouldPrompt = isAI && opts.Policy.PromptHighRisk && (analysis.RiskLevel == model.RiskHigh || analysis.RiskLevel == model.RiskCritical)
		}
	}

	summary := buildEvalSummary(lang, analysis.IsInstallOp, wouldPrompt, wouldRecord)

	return model.InterceptEval{
		Tool:        strings.TrimSpace(opts.Tool),
		CommandLine: formatCommandLine(opts.Tool, opts.Args),
		IsInstallOp: analysis.IsInstallOp,
		Packages:    analysis.Packages,
		IsGlobal:    analysis.IsGlobal,
		CallerType:  caller.CallerType,
		AIAgent:     caller.AIAgent,
		RiskLevel:   analysis.RiskLevel,
		Reasons:     analysis.Reasons,
		WouldPrompt: wouldPrompt,
		WouldRecord: wouldRecord,
		Mode:        mode,
		Summary:     summary,
	}
}

// RunIntercept evaluates a shimmed tool invocation, prompts when required by policy, executes the real binary, and logs to the audit ledger.
func RunIntercept(ctx context.Context, opts InterceptOptions) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}

	stateDir := strings.TrimSpace(opts.StateDir)
	if stateDir == "" {
		if envHome := strings.TrimSpace(getenv(config.EnvHome)); envHome != "" {
			stateDir = filepath.Clean(envHome)
		} else {
			resolved, err := config.ResolveStateDir()
			if err != nil {
				return 1, err
			}
			stateDir = resolved
		}
	}
	shimDir := filepath.Join(stateDir, shimsSubdir)

	workingDir := strings.TrimSpace(opts.WorkingDir)
	if workingDir == "" {
		if wd, err := os.Getwd(); err == nil {
			workingDir = wd
		}
	}

	lang := i18n.NormalizeOrDefault(opts.Lang, opts.Policy.Language)

	caller := DetectCaller(ctx, CallerDetectorOptions{
		Tool:          opts.Tool,
		ProcessLister: opts.ProcessLister,
		Getenv:        getenv,
	})

	eval := evaluateWithCaller(EvalOptions{
		Tool:       opts.Tool,
		Args:       opts.Args,
		WorkingDir: workingDir,
		Policy:     opts.Policy,
		Lang:       lang,
	}, caller)

	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	decision := DecisionAllowed
	if eval.WouldPrompt {
		if strings.TrimSpace(getenv("RISKCTL_NONINTERACTIVE")) == "1" {
			decision = DecisionBlockedPolicy
			writeBlockedNotice(stderr, lang, opts.Tool, decision, eval.Reasons)
			recordInterceptEvent(opts.Ledger, eval, opts.Args, workingDir, caller.ProcessChain, decision, ExitCodeBlocked)
			return ExitCodeBlocked, nil
		}

		prompter := opts.Prompter
		if prompter == nil {
			prompter = &OSAScriptPrompter{}
		}
		promptDecision, promptErr := prompter.Prompt(ctx, PromptRequest{
			Tool:         eval.Tool,
			CommandLine:  eval.CommandLine,
			WorkingDir:   workingDir,
			Packages:     eval.Packages,
			CallerType:   eval.CallerType,
			AIAgent:      eval.AIAgent,
			ProcessChain: caller.ProcessChain,
			RiskLevel:    eval.RiskLevel,
			Reasons:      eval.Reasons,
			Lang:         lang,
		})

		if promptDecision != DecisionApprovedByUser {
			switch promptDecision {
			case DecisionDeniedByUser, DecisionBlockedTimeout, DecisionBlockedPolicy:
				decision = promptDecision
			default:
				if errors.Is(promptErr, context.DeadlineExceeded) {
					decision = DecisionBlockedTimeout
				} else {
					decision = DecisionDeniedByUser
				}
			}
			writeBlockedNotice(stderr, lang, opts.Tool, decision, eval.Reasons)
			recordInterceptEvent(opts.Ledger, eval, opts.Args, workingDir, caller.ProcessChain, decision, ExitCodeBlocked)
			return ExitCodeBlocked, nil
		}
		decision = DecisionApprovedByUser
	}

	env := opts.Environ
	if env == nil {
		env = os.Environ()
	}
	envPATH := lookupPATH(env, getenv)
	realBin, err := ResolveRealBinary(opts.Tool, shimDir, envPATH)
	if err != nil {
		if eval.WouldRecord || eval.WouldPrompt {
			recordInterceptEvent(opts.Ledger, eval, opts.Args, workingDir, caller.ProcessChain, decision, 127)
		}
		return 127, err
	}

	cleanedEnv := replaceEnvPATH(env, StripShimDirFromPATH(shimDir, envPATH))
	exitCode, execErr := runRealBinary(ctx, realBin, opts.Args, workingDir, cleanedEnv, opts.Stdin, opts.Stdout, stderr)

	if eval.WouldRecord || eval.WouldPrompt {
		recordInterceptEvent(opts.Ledger, eval, opts.Args, workingDir, caller.ProcessChain, decision, exitCode)
	}
	return exitCode, execErr
}

func runRealBinary(
	ctx context.Context,
	realBin string,
	args []string,
	workingDir string,
	env []string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
) (int, error) {
	if stdin == nil {
		stdin = os.Stdin
	}
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}

	cmd := exec.CommandContext(ctx, realBin, args...)
	cmd.Dir = workingDir
	cmd.Env = env
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return 1, fmt.Errorf("execute %s: %w", realBin, err)
}

func recordInterceptEvent(
	store *ledger.Store,
	eval model.InterceptEval,
	args []string,
	workingDir string,
	processChain string,
	decision string,
	exitCode int,
) {
	if store == nil {
		return
	}
	ev := model.InstallEvent{
		Timestamp:    time.Now().UTC(),
		Tool:         eval.Tool,
		Args:         append([]string(nil), args...),
		CommandLine:  eval.CommandLine,
		WorkingDir:   workingDir,
		Packages:     append([]string(nil), eval.Packages...),
		IsGlobal:     eval.IsGlobal,
		CallerType:   eval.CallerType,
		AIAgent:      eval.AIAgent,
		ProcessChain: processChain,
		RiskLevel:    eval.RiskLevel,
		Reasons:      append([]string(nil), eval.Reasons...),
		Decision:     decision,
		ExitCode:     exitCode,
		RolledBack:   false,
	}
	_ = store.Append(ev)
}

func writeBlockedNotice(w io.Writer, lang, tool, decision string, reasons []string) {
	if w == nil {
		return
	}
	reasonText := i18n.JoinReasons(lang, reasons)
	if i18n.IsZh(lang) {
		var reasonDesc string
		switch decision {
		case DecisionBlockedTimeout:
			reasonDesc = "确认超时，已按默认拒绝策略拦截"
		case DecisionBlockedPolicy:
			reasonDesc = "非交互环境下命中高风险拦截策略，已自动阻止"
		default:
			reasonDesc = "用户拒绝执行"
		}
		_, _ = fmt.Fprintf(w, "[RiskControl] 已拦截 %s：%s（%s）\n", tool, reasonDesc, reasonText)
		return
	}

	var reasonDesc string
	switch decision {
	case DecisionBlockedTimeout:
		reasonDesc = "confirmation timed out; blocked fail-closed"
	case DecisionBlockedPolicy:
		reasonDesc = "blocked by fail-closed policy in non-interactive mode"
	default:
		reasonDesc = "denied by user"
	}
	_, _ = fmt.Fprintf(w, "[RiskControl] Blocked %s: %s (%s)\n", tool, reasonDesc, reasonText)
}

func buildEvalSummary(lang string, isInstallOp, wouldPrompt, wouldRecord bool) string {
	if !isInstallOp {
		return i18n.Pick(lang, "非安装或非动态执行命令，直接放行", "Non-install command; allowed without interception")
	}
	if wouldPrompt {
		return i18n.Pick(lang, "AI 发起需确认的软件安装操作，执行前将触发拦截确认", "AI package installation requires interactive confirmation before execution")
	}
	if wouldRecord {
		return i18n.Pick(lang, "AI 发起软件安装操作，将记录至审计台账并放行", "AI package installation will be recorded to the audit ledger and allowed")
	}
	return i18n.Pick(lang, "非 AI 发起或当前策略无需拦截，直接放行", "Human-initiated or exempt under policy; allowed without prompt")
}

func formatCommandLine(tool string, args []string) string {
	parts := make([]string, 0, 1+len(args))
	if t := strings.TrimSpace(tool); t != "" {
		parts = append(parts, t)
	}
	for _, a := range args {
		parts = append(parts, a)
	}
	return strings.Join(parts, " ")
}

func lookupPATH(env []string, getenv func(string) string) string {
	for _, entry := range env {
		if strings.HasPrefix(entry, "PATH=") {
			return strings.TrimPrefix(entry, "PATH=")
		}
	}
	if getenv != nil {
		return getenv("PATH")
	}
	return os.Getenv("PATH")
}

func replaceEnvPATH(env []string, newPATH string) []string {
	out := make([]string, 0, len(env)+1)
	replaced := false
	for _, entry := range env {
		if strings.HasPrefix(entry, "PATH=") {
			if !replaced {
				out = append(out, "PATH="+newPATH)
				replaced = true
			}
			continue
		}
		out = append(out, entry)
	}
	if !replaced {
		out = append(out, "PATH="+newPATH)
	}
	return out
}
