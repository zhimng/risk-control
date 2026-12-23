package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"riskcontrol/internal/engine"
	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
	"riskcontrol/internal/server"
)

// Compile-time guarantee that the engine satisfies the optional Phase 2 server backend.
var _ server.Phase2Backend = (*engine.Engine)(nil)

// exitCodeError carries a process exit code (e.g. child exit status or 77 when blocked) up to main.
type exitCodeError struct {
	code int
	err  error
}

func (e *exitCodeError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return fmt.Sprintf("exit status %d", e.code)
}

func (e *exitCodeError) Unwrap() error { return e.err }

// newEngineFunc is overridable in tests to inject an isolated engine.
var newEngineFunc = newDefaultEngine

// parseInterspersed parses flags while collecting positional arguments that appear before, between, or after flags.
// Arguments following a literal "--" are returned verbatim as positionals.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			return nil, err
		}
		remaining := fs.Args()
		if len(remaining) == 0 {
			return positional, nil
		}
		// Detect whether flag parsing stopped because of an explicit "--" terminator.
		consumed := len(rest) - len(remaining)
		if consumed > 0 && rest[consumed-1] == "--" {
			return append(positional, remaining...), nil
		}
		positional = append(positional, remaining[0])
		rest = remaining[1:]
	}
}

func splitSubcommand(args []string, def string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return def, args
}

func newCLIContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 120*time.Second)
}

// ---------------------------------------------------------------------------
// riskctl cleanup
// ---------------------------------------------------------------------------

func runCleanupCmd(args []string, stdout, stderr io.Writer) error {
	sub, rest := splitSubcommand(args, "")
	switch sub {
	case "preview", "apply":
		return runCleanupPlanCmd(sub, rest, stdout, stderr)
	case "backups":
		return runCleanupBackupsCmd(rest, stdout, stderr)
	case "restore":
		return runCleanupRestoreCmd(rest, stdout, stderr)
	default:
		return fmt.Errorf("unknown cleanup subcommand %q (expected preview, apply, backups, or restore)", sub)
	}
}

func validateCleanupRequest(req model.CleanupRequest, lang string) error {
	switch req.Action {
	case "purge_npx_cache":
		return nil
	case "remove_asset":
		if req.Domain != "software" && req.Domain != "ai_asset" {
			return errors.New(i18n.Pick(lang,
				"移除资产时必须指定 --domain software 或 --domain ai_asset",
				"remove_asset requires --domain software or --domain ai_asset"))
		}
		if strings.TrimSpace(req.ID) == "" {
			return errors.New(i18n.Pick(lang,
				"移除资产时必须通过 --id 指定资产编号",
				"remove_asset requires --id <asset id>"))
		}
		return nil
	default:
		return errors.New(i18n.Pick(lang,
			fmt.Sprintf("无效的清理操作 %q：仅支持 remove_asset 或 purge_npx_cache", req.Action),
			fmt.Sprintf("invalid cleanup action %q: must be remove_asset or purge_npx_cache", req.Action)))
	}
}

func runCleanupPlanCmd(sub string, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("cleanup "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output as JSON")
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
	action := fs.String("action", "", "cleanup action: remove_asset or purge_npx_cache")
	domain := fs.String("domain", "", "asset domain for remove_asset: software or ai_asset")
	id := fs.String("id", "", "asset id for remove_asset")
	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}

	eng, err := newEngineFunc()
	if err != nil {
		return err
	}
	lang, err := resolveCLILang(*langFlag, eng)
	if err != nil {
		return err
	}
	req := model.CleanupRequest{
		Action: strings.TrimSpace(*action),
		Domain: strings.TrimSpace(*domain),
		ID:     strings.TrimSpace(*id),
	}
	if err := validateCleanupRequest(req, lang); err != nil {
		return err
	}

	ctx, cancel := newCLIContext()
	defer cancel()

	if sub == "preview" {
		plan, err := eng.PreviewCleanup(ctx, req, lang)
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeJSON(stdout, plan)
		}
		printCleanupPlan(stdout, plan, lang)
		return nil
	}

	res, err := eng.ExecuteCleanup(ctx, req, lang)
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(stdout, res)
	}
	printCleanupResult(stdout, res, lang)
	return nil
}

func runCleanupBackupsCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("cleanup backups", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output as JSON")
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	eng, err := newEngineFunc()
	if err != nil {
		return err
	}
	lang, err := resolveCLILang(*langFlag, eng)
	if err != nil {
		return err
	}
	metas, err := eng.ListCleanupBackups()
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(stdout, metas)
	}
	printBackups(stdout, metas, lang)
	return nil
}

func runCleanupRestoreCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("cleanup restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output as JSON")
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
	positional, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	eng, err := newEngineFunc()
	if err != nil {
		return err
	}
	lang, err := resolveCLILang(*langFlag, eng)
	if err != nil {
		return err
	}
	if len(positional) != 1 || strings.TrimSpace(positional[0]) == "" {
		return errors.New(i18n.Pick(lang,
			"用法: riskctl cleanup restore <备份编号> [--json] [--lang <zh-Hans|en>]",
			"usage: riskctl cleanup restore <backup_id> [--json] [--lang <zh-Hans|en>]"))
	}
	res, err := eng.RestoreCleanupBackup(positional[0], lang)
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(stdout, res)
	}
	printCleanupResult(stdout, res, lang)
	return nil
}

// ---------------------------------------------------------------------------
// riskctl shim
// ---------------------------------------------------------------------------

func runShimCmd(args []string, stdout, stderr io.Writer) error {
	sub, rest := splitSubcommand(args, "status")
	fs := flag.NewFlagSet("shim "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output as JSON")
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
	if _, err := parseInterspersed(fs, rest); err != nil {
		return err
	}
	eng, err := newEngineFunc()
	if err != nil {
		return err
	}
	lang, err := resolveCLILang(*langFlag, eng)
	if err != nil {
		return err
	}

	if sub == "verify" {
		checks, err := eng.VerifyShims()
		if err != nil {
			return err
		}
		if *jsonOut {
			if err := writeJSON(stdout, checks); err != nil {
				return err
			}
		} else {
			printShimChecks(stdout, checks, lang)
		}
		for _, c := range checks {
			if !c.OK {
				return &exitCodeError{code: 1}
			}
		}
		return nil
	}

	var st model.ShimStatus
	switch sub {
	case "status":
		st, err = eng.ShimStatus()
	case "enable":
		st, err = eng.SetShimEnabled(true)
	case "disable":
		st, err = eng.SetShimEnabled(false)
	default:
		return fmt.Errorf("unknown shim subcommand %q (expected status, enable, disable, or verify)", sub)
	}
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(stdout, st)
	}
	switch sub {
	case "enable":
		fmt.Fprintln(stdout, i18n.Pick(lang,
			"已启用拦截保护垫片。新开的终端会话将自动生效，可运行 riskctl shim verify 检查。",
			"Shim Guard enabled. New terminal sessions will pick it up automatically; run riskctl shim verify to check."))
	case "disable":
		fmt.Fprintln(stdout, i18n.Pick(lang,
			"已停用拦截保护垫片，并已从终端配置文件中移除受管 PATH 区块。",
			"Shim Guard disabled and the managed PATH block was removed from the shell profiles."))
	}
	printShimStatus(stdout, st, lang)
	return nil
}

// ---------------------------------------------------------------------------
// riskctl intercept
// ---------------------------------------------------------------------------

func runInterceptCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: riskctl intercept evaluate [--json] [--lang <zh-Hans|en>] [--caller-ai] [--ai-agent <name>] -- <tool> <args...> | riskctl intercept <tool> -- <args...>")
	}
	if args[0] == "evaluate" {
		return runInterceptEvaluateCmd(args[1:], stdout, stderr)
	}
	return runInterceptLiveCmd(args, stdin, stdout, stderr)
}

func runInterceptEvaluateCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("intercept evaluate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output as JSON")
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
	callerAI := fs.Bool("caller-ai", false, "simulate an AI agent caller")
	aiAgent := fs.String("ai-agent", "", "simulated AI agent name (implies --caller-ai)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cmdArgs := fs.Args()

	eng, err := newEngineFunc()
	if err != nil {
		return err
	}
	lang, err := resolveCLILang(*langFlag, eng)
	if err != nil {
		return err
	}
	if len(cmdArgs) == 0 || strings.TrimSpace(cmdArgs[0]) == "" {
		return errors.New(i18n.Pick(lang,
			"用法: riskctl intercept evaluate [--json] [--lang <zh-Hans|en>] [--caller-ai] [--ai-agent <名称>] -- <工具> <参数...>",
			"usage: riskctl intercept evaluate [--json] [--lang <zh-Hans|en>] [--caller-ai] [--ai-agent <name>] -- <tool> <args...>"))
	}
	eval, err := eng.EvaluateInterceptWithAgent(cmdArgs[0], cmdArgs[1:], *callerAI, *aiAgent, lang)
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(stdout, eval)
	}
	printInterceptEval(stdout, eval, lang)
	return nil
}

func runInterceptLiveCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	tool := strings.TrimSpace(args[0])
	rest := args[1:]
	if len(rest) > 0 && rest[0] == "--" {
		rest = rest[1:]
	}
	if tool == "" || strings.HasPrefix(tool, "-") {
		return errors.New("usage: riskctl intercept <tool> -- <args...>")
	}

	eng, err := newEngineFunc()
	if err != nil {
		return err
	}
	ctx, stop := signalContext()
	defer stop()

	code, runErr := eng.RunIntercept(ctx, tool, rest, "", engine.InterceptIO{
		Stdin:  stdin,
		Stdout: stdout,
		Stderr: stderr,
	})
	if runErr != nil {
		if code == 0 {
			code = 1
		}
		return &exitCodeError{code: code, err: runErr}
	}
	if code != 0 {
		return &exitCodeError{code: code}
	}
	return nil
}

// ---------------------------------------------------------------------------
// riskctl ledger
// ---------------------------------------------------------------------------

func runLedgerCmd(args []string, stdout, stderr io.Writer) error {
	sub, rest := splitSubcommand(args, "list")
	fs := flag.NewFlagSet("ledger "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output as JSON")
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
	limit := 200
	if sub == "list" {
		fs.IntVar(&limit, "limit", 200, "maximum number of events to return")
	}
	if _, err := parseInterspersed(fs, rest); err != nil {
		return err
	}
	eng, err := newEngineFunc()
	if err != nil {
		return err
	}
	lang, err := resolveCLILang(*langFlag, eng)
	if err != nil {
		return err
	}

	switch sub {
	case "list":
		events, err := eng.ListLedger(limit)
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeJSON(stdout, events)
		}
		printLedger(stdout, events, lang)
		return nil
	case "clear":
		if err := eng.ClearLedger(); err != nil {
			return err
		}
		if *jsonOut {
			return writeJSON(stdout, map[string]any{"success": true, "cleared": true})
		}
		fmt.Fprintln(stdout, i18n.Pick(lang, "已清空 AI 安装审计台账。", "AI install audit ledger cleared."))
		return nil
	default:
		return fmt.Errorf("unknown ledger subcommand %q (expected list or clear)", sub)
	}
}

// ---------------------------------------------------------------------------
// Human-readable bilingual renderers
// ---------------------------------------------------------------------------

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

func localizeCleanupAction(action, lang string) string {
	switch action {
	case "remove_asset":
		return i18n.Pick(lang, "移除资产", "Remove asset")
	case "purge_npx_cache":
		return i18n.Pick(lang, "清理 npx 缓存", "Purge npx caches")
	case "restore":
		return i18n.Pick(lang, "恢复备份", "Restore backup")
	default:
		return action
	}
}

func localizeOperation(op, lang string) string {
	switch op {
	case "quarantine_move":
		return i18n.Pick(lang, "隔离移动", "Quarantine move")
	case "edit_config":
		return i18n.Pick(lang, "精准编辑配置", "Surgical config edit")
	case "uninstall_cmd":
		return i18n.Pick(lang, "卸载命令", "Uninstall command")
	default:
		return op
	}
}

func localizeDecision(decision, lang string) string {
	switch decision {
	case "allowed":
		return i18n.Pick(lang, "已放行", "Allowed")
	case "approved_by_user":
		return i18n.Pick(lang, "用户批准", "Approved by user")
	case "denied_by_user":
		return i18n.Pick(lang, "用户拒绝", "Denied by user")
	case "blocked_timeout":
		return i18n.Pick(lang, "超时拦截", "Blocked (timeout)")
	case "blocked_policy":
		return i18n.Pick(lang, "策略拦截", "Blocked (policy)")
	default:
		return decision
	}
}

func localizeCaller(caller, lang string) string {
	switch caller {
	case "ai":
		return i18n.Pick(lang, "AI 代理", "AI agent")
	case "human":
		return i18n.Pick(lang, "人工", "Human")
	default:
		return caller
	}
}

func localizeMode(mode, lang string) string {
	switch strings.ToUpper(strings.TrimSpace(mode)) {
	case "B":
		return i18n.Pick(lang, "模式 B（审批全部 AI 安装）", "Mode B (prompt all AI installs)")
	default:
		return i18n.Pick(lang, "模式 A（记录全部并审批高危）", "Mode A (record all, prompt high-risk)")
	}
}

func yesNo(v bool, lang string) string {
	if v {
		return i18n.Pick(lang, "是", "yes")
	}
	return i18n.Pick(lang, "否", "no")
}

func joinOrDash(items []string) string {
	if len(items) == 0 {
		return "-"
	}
	return strings.Join(items, ", ")
}

func printCleanupPlan(w io.Writer, p *model.CleanupPlan, lang string) {
	fmt.Fprintln(w, i18n.Pick(lang,
		"=== 安全清理预览（演练模式，不会修改任何文件）===",
		"=== Safe Cleanup Preview (dry run, no files are modified) ==="))
	fmt.Fprintln(w, i18n.Pick(lang,
		fmt.Sprintf("操作: %s | 项目数: %d | 预计释放: %s | 可恢复: %s",
			localizeCleanupAction(p.Action, lang), len(p.Items), humanBytes(p.ReclaimBytes), yesNo(p.CanRestore, lang)),
		fmt.Sprintf("Action: %s | Items: %d | Reclaimable: %s | Restorable: %s",
			localizeCleanupAction(p.Action, lang), len(p.Items), humanBytes(p.ReclaimBytes), yesNo(p.CanRestore, lang)),
	))
	if len(p.Items) == 0 {
		fmt.Fprintln(w, i18n.Pick(lang, "没有可清理的项目。", "Nothing to clean up."))
	}
	for _, it := range p.Items {
		fmt.Fprintf(w, "  [%s] %s | %s | %s\n", localizeOperation(it.Operation, lang), it.Name, it.Path, humanBytes(it.SizeBytes))
		if strings.TrimSpace(it.Description) != "" {
			fmt.Fprintf(w, "      %s\n", it.Description)
		}
	}
	for _, n := range p.Notes {
		fmt.Fprintf(w, "  * %s\n", n)
	}
}

func printCleanupResult(w io.Writer, r *model.CleanupResult, lang string) {
	status := i18n.Pick(lang, "成功", "succeeded")
	if !r.Success {
		status = i18n.Pick(lang, "未完成", "did not complete")
	}
	fmt.Fprintln(w, i18n.Pick(lang,
		fmt.Sprintf("%s%s：已处理 %d 项，释放 %s", localizeCleanupAction(r.Action, lang), status, r.CleanedCount, humanBytes(r.ReclaimedBytes)),
		fmt.Sprintf("%s %s: %d item(s) processed, %s reclaimed", localizeCleanupAction(r.Action, lang), status, r.CleanedCount, humanBytes(r.ReclaimedBytes)),
	))
	if r.BackupID != "" {
		fmt.Fprintln(w, i18n.Pick(lang,
			fmt.Sprintf("备份编号: %s", r.BackupID),
			fmt.Sprintf("Backup: %s", r.BackupID)))
	}
	if r.BackupPath != "" {
		fmt.Fprintln(w, i18n.Pick(lang,
			fmt.Sprintf("备份位置: %s", r.BackupPath),
			fmt.Sprintf("Backup path: %s", r.BackupPath)))
	}
	if strings.TrimSpace(r.Message) != "" {
		fmt.Fprintln(w, r.Message)
	}
}

func printBackups(w io.Writer, metas []model.BackupMeta, lang string) {
	if len(metas) == 0 {
		fmt.Fprintln(w, i18n.Pick(lang, "暂无隔离备份。", "No quarantine backups yet."))
		return
	}
	fmt.Fprintf(w, "%-34s  %-20s  %-14s  %5s  %10s  %s\n",
		i18n.Pick(lang, "备份编号", "BACKUP"),
		i18n.Pick(lang, "创建时间", "CREATED (UTC)"),
		i18n.Pick(lang, "操作", "ACTION"),
		i18n.Pick(lang, "项目", "ITEMS"),
		i18n.Pick(lang, "大小", "SIZE"),
		i18n.Pick(lang, "状态", "STATUS"))
	for _, m := range metas {
		state := i18n.Pick(lang, "可恢复", "restorable")
		if m.Restored {
			state = i18n.Pick(lang, "已恢复", "restored")
		}
		fmt.Fprintf(w, "%-34s  %-20s  %-14s  %5d  %10s  %s\n",
			m.ID, m.CreatedAt.UTC().Format("2006-01-02 15:04:05"), localizeCleanupAction(m.Action, lang), m.ItemCount, humanBytes(m.SizeBytes), state)
		if strings.TrimSpace(m.Summary) != "" {
			fmt.Fprintf(w, "    %s\n", m.Summary)
		}
	}
}

func printShimChecks(w io.Writer, checks []model.ShimShellCheck, lang string) {
	if len(checks) == 0 {
		fmt.Fprintln(w, i18n.Pick(lang, "未找到可检查的 zsh 或 bash。", "No zsh or bash found to check."))
		return
	}
	for _, c := range checks {
		switch {
		case c.OK:
			fmt.Fprintln(w, c.Shell+": "+i18n.Pick(lang, "已拦截", "intercepted"))
		case c.Error != "":
			fmt.Fprintln(w, c.Shell+": "+i18n.Pick(lang, "无法检查", "could not be checked")+" ("+c.Error+")")
		default:
			fmt.Fprintln(w, c.Shell+": "+i18n.Pick(lang, "有工具未被拦截", "some tools are not intercepted"))
			for _, b := range c.Bypassed {
				fmt.Fprintln(w, "  "+b)
			}
		}
	}
}

func printShimStatus(w io.Writer, st model.ShimStatus, lang string) {
	state := i18n.Pick(lang, "未启用", "disabled")
	if st.Enabled {
		state = i18n.Pick(lang, "已启用", "enabled")
	}
	fmt.Fprintln(w, i18n.Pick(lang, "拦截保护垫片状态: "+state, "Shim Guard status: "+state))
	fmt.Fprintln(w, i18n.Pick(lang, "拦截模式: ", "Intercept mode: ")+localizeMode(st.InterceptMode, lang))
	fmt.Fprintln(w, i18n.Pick(lang, "垫片目录: ", "Shim directory: ")+st.ShimDir)
	fmt.Fprintln(w, i18n.Pick(lang, "终端配置文件: ", "Shell profiles: ")+joinOrDash(st.ShellRCPaths))
	if len(st.ActiveTools) > 0 && len(st.MissingRCPaths) > 0 {
		fmt.Fprintln(w, i18n.Pick(lang, "尚未覆盖的配置文件（重新启用即可补全）: ", "Profiles not covered yet (enable again to fix): ")+joinOrDash(st.MissingRCPaths))
	}
	fmt.Fprintln(w, i18n.Pick(lang, "拦截核心程序: ", "Intercept binary: ")+st.BinaryPath)
	fmt.Fprintln(w, i18n.Pick(lang, "受管工具: ", "Managed tools: ")+joinOrDash(st.ManagedTools))
	fmt.Fprintln(w, i18n.Pick(lang, "已生效工具: ", "Active tools: ")+joinOrDash(st.ActiveTools))
}

func printInterceptEval(w io.Writer, e model.InterceptEval, lang string) {
	fmt.Fprintln(w, i18n.Pick(lang, "=== 拦截策略评估（模拟，不会执行命令）===", "=== Intercept Policy Evaluation (simulation, command not executed) ==="))
	fmt.Fprintln(w, i18n.Pick(lang, "命令: ", "Command: ")+e.CommandLine)
	fmt.Fprintln(w, i18n.Pick(lang, "安装或动态执行: ", "Install or dynamic exec: ")+yesNo(e.IsInstallOp, lang))
	fmt.Fprintln(w, i18n.Pick(lang, "软件包: ", "Packages: ")+joinOrDash(e.Packages))
	fmt.Fprintln(w, i18n.Pick(lang, "全局安装: ", "Global install: ")+yesNo(e.IsGlobal, lang))
	caller := localizeCaller(e.CallerType, lang)
	if e.AIAgent != "" {
		caller = i18n.Pick(lang, caller+"："+e.AIAgent, caller+" ("+e.AIAgent+")")
	}
	fmt.Fprintln(w, i18n.Pick(lang, "调用方: ", "Caller: ")+caller)
	fmt.Fprintln(w, i18n.Pick(lang, "风险等级: ", "Risk level: ")+localizeRiskLabel(e.RiskLevel, lang))
	fmt.Fprintln(w, i18n.Pick(lang, "策略模式: ", "Policy mode: ")+localizeMode(e.Mode, lang))
	fmt.Fprintln(w, i18n.Pick(lang, "将弹窗审批: ", "Would prompt: ")+yesNo(e.WouldPrompt, lang))
	fmt.Fprintln(w, i18n.Pick(lang, "将写入台账: ", "Would record: ")+yesNo(e.WouldRecord, lang))
	if len(e.Reasons) > 0 {
		fmt.Fprintln(w, i18n.Pick(lang, "风险原因:", "Reasons:"))
		for _, r := range e.Reasons {
			fmt.Fprintf(w, "  - %s\n", r)
		}
	}
	if e.Summary != "" {
		fmt.Fprintln(w, i18n.Pick(lang, "结论: ", "Verdict: ")+e.Summary)
	}
}

func printLedger(w io.Writer, events []model.InstallEvent, lang string) {
	if len(events) == 0 {
		fmt.Fprintln(w, i18n.Pick(lang, "审计台账为空，尚未记录任何 AI 安装操作。", "The audit ledger is empty; no AI install operations recorded yet."))
		return
	}
	fmt.Fprintf(w, "%-20s  %-8s  %-10s  %-14s  %-6s  %s\n",
		i18n.Pick(lang, "时间", "TIME (UTC)"),
		i18n.Pick(lang, "工具", "TOOL"),
		i18n.Pick(lang, "调用方", "CALLER"),
		i18n.Pick(lang, "决策", "DECISION"),
		i18n.Pick(lang, "风险", "RISK"),
		i18n.Pick(lang, "命令", "COMMAND"))
	for _, ev := range events {
		caller := localizeCaller(ev.CallerType, lang)
		if ev.AIAgent != "" {
			caller = ev.AIAgent
		}
		fmt.Fprintf(w, "%-20s  %-8s  %-10s  %-14s  %-6s  %s\n",
			ev.Timestamp.UTC().Format("2006-01-02 15:04:05"), ev.Tool, caller,
			localizeDecision(ev.Decision, lang), localizeRiskLabel(ev.RiskLevel, lang), ev.CommandLine)
	}
}

// signalContext returns a context for live interception. Terminal SIGINT is delivered to the child by the
// foreground process group, so the parent ignores it and keeps waiting to record the ledger entry; SIGTERM
// aimed at the parent cancels the context, which terminates the child.
func signalContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		for {
			select {
			case sig := <-sigCh:
				if sig == syscall.SIGTERM {
					cancel()
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	return ctx, func() {
		signal.Stop(sigCh)
		cancel()
	}
}

// exitCodeFor maps an error returned by run to a process exit code and whether it should be printed.
func exitCodeFor(err error) (int, bool) {
	var ece *exitCodeError
	if errors.As(err, &ece) {
		return ece.code, ece.err != nil
	}
	return 1, true
}
