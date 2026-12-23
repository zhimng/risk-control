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
	"riskcontrol/internal/sandbox"
	"riskcontrol/internal/server"
)

// Compile-time guarantee that the engine satisfies the optional Phase 3 server backend.
var _ server.Phase3Backend = (*engine.Engine)(nil)

var runSandboxExecFunc = (*engine.Engine).RunSandboxExec

// ---------------------------------------------------------------------------
// riskctl sandbox
// ---------------------------------------------------------------------------

func runSandboxCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	sub, rest := splitSubcommand(args, "")
	switch sub {
	case "profile":
		return runSandboxProfileCmd(rest, stdout, stderr)
	case "check":
		return runSandboxCheckCmd(rest, stdout, stderr)
	case "exec":
		return runSandboxExecCmd(rest, stdin, stdout, stderr)
	case "list-mcp":
		return runSandboxListMCPCmd(rest, stdout, stderr)
	case "wrap-mcp":
		return runSandboxWrapMCPCmd(rest, stdout, stderr)
	case "unwrap-mcp":
		return runSandboxUnwrapMCPCmd(rest, stdout, stderr)
	default:
		return fmt.Errorf("unknown sandbox subcommand %q (expected profile, check, exec, list-mcp, wrap-mcp, or unwrap-mcp)", sub)
	}
}

func runSandboxProfileCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sandbox profile", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output as JSON")
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
	preset := fs.String("preset", sandbox.PresetStandard, "sandbox preset: standard or strict")
	workDir := fs.String("workdir", "", "allowed workspace directory")
	netMode := fs.String("net", "", "network mode: outbound, loopback, or none")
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

	spec := model.SandboxProfileSpec{
		Preset:      strings.TrimSpace(*preset),
		WorkDir:     strings.TrimSpace(*workDir),
		NetworkMode: strings.TrimSpace(*netMode),
	}
	res, err := eng.GenerateSandboxProfile(spec, lang)
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(stdout, res)
	}
	printSandboxProfile(stdout, res, lang)
	return nil
}

func runSandboxCheckCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sandbox check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output as JSON")
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
	op := fs.String("op", "", "operation: file-read, file-write, or network")
	target := fs.String("target", "", "target path or host")
	preset := fs.String("preset", sandbox.PresetStandard, "sandbox preset: standard or strict")
	workDir := fs.String("workdir", "", "allowed workspace directory")
	netMode := fs.String("net", "", "network mode: outbound, loopback, or none")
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

	if strings.TrimSpace(*op) == "" || strings.TrimSpace(*target) == "" {
		return errors.New(i18n.Pick(lang,
			"用法: riskctl sandbox check --op <file-read|file-write|network> --target <路径或主机> [--preset standard|strict] [--workdir <目录>] [--net outbound|loopback|none] [--json] [--lang <zh-Hans|en>]",
			"usage: riskctl sandbox check --op <file-read|file-write|network> --target <path_or_host> [--preset standard|strict] [--workdir <dir>] [--net outbound|loopback|none] [--json] [--lang <zh-Hans|en>]"))
	}

	spec := model.SandboxProfileSpec{
		Preset:      strings.TrimSpace(*preset),
		WorkDir:     strings.TrimSpace(*workDir),
		NetworkMode: strings.TrimSpace(*netMode),
	}
	eval, err := eng.CheckSandboxAccess(spec, *op, *target, lang)
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(stdout, eval)
	}
	printSandboxAccessEval(stdout, eval, lang)
	return nil
}

func runSandboxExecCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sandbox exec", flag.ContinueOnError)
	fs.SetOutput(stderr)
	preset := fs.String("preset", sandbox.PresetStandard, "sandbox preset: standard or strict")
	workDir := fs.String("workdir", "", "allowed workspace directory")
	netMode := fs.String("net", "", "network mode: outbound, loopback, or none")
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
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
			"用法: riskctl sandbox exec [--preset standard|strict] [--workdir <目录>] [--net outbound|loopback|none] -- <命令> <参数...>",
			"usage: riskctl sandbox exec [--preset standard|strict] [--workdir <dir>] [--net outbound|loopback|none] -- <cmd> <args...>"))
	}

	spec := model.SandboxProfileSpec{
		Preset:      strings.TrimSpace(*preset),
		WorkDir:     strings.TrimSpace(*workDir),
		NetworkMode: strings.TrimSpace(*netMode),
	}

	ctx, stop := signalContext()
	defer stop()

	code, runErr := runSandboxExecFunc(eng, ctx, spec, cmdArgs[0], cmdArgs[1:], sandbox.Streams{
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

func runSandboxListMCPCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sandbox list-mcp", flag.ContinueOnError)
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

	ctx, cancel := newCLIContext()
	defer cancel()

	statuses, err := eng.ListMCPSandboxStatus(ctx, lang)
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(stdout, statuses)
	}
	printMCPWrapStatuses(stdout, statuses, lang)
	return nil
}

func runSandboxWrapMCPCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sandbox wrap-mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output as JSON")
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
	assetID := fs.String("id", "", "MCP server asset ID")
	workDir := fs.String("workdir", "", "project directory the MCP server may write to, or none to remove it")
	preset := fs.String("preset", sandbox.PresetStandard, "sandbox preset: standard or strict")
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
	if strings.TrimSpace(*assetID) == "" {
		return errors.New(i18n.Pick(lang,
			"必须通过 --id 指定 MCP 服务资产编号",
			"MCP server asset id must be specified via --id"))
	}

	ctx, cancel := newCLIContext()
	defer cancel()

	res, err := eng.WrapMCPSandbox(ctx, *assetID, *preset, *workDir, lang)
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(stdout, res)
	}
	printMCPWrapResult(stdout, res, lang)
	return nil
}

func runSandboxUnwrapMCPCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sandbox unwrap-mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output as JSON")
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
	assetID := fs.String("id", "", "MCP server asset ID")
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
	if strings.TrimSpace(*assetID) == "" {
		return errors.New(i18n.Pick(lang,
			"必须通过 --id 指定 MCP 服务资产编号",
			"MCP server asset id must be specified via --id"))
	}

	res, err := eng.UnwrapMCPSandbox(*assetID, lang)
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(stdout, res)
	}
	printMCPWrapResult(stdout, res, lang)
	return nil
}

// ---------------------------------------------------------------------------
// riskctl sentinel
// ---------------------------------------------------------------------------

func runSentinelCmd(args []string, stdout, stderr io.Writer) error {
	sub, rest := splitSubcommand(args, "status")
	switch sub {
	case "status":
		return runSentinelStatusCmd(rest, stdout, stderr)
	case "enable":
		return runSentinelEnableCmd(rest, stdout, stderr)
	case "disable":
		return runSentinelDisableCmd(rest, stdout, stderr)
	case "canary":
		return runSentinelCanaryCmd(rest, stdout, stderr)
	case "check":
		return runSentinelCheckCmd(rest, stdout, stderr)
	case "run":
		return runSentinelRunCmd(rest, stdout, stderr)
	case "alerts":
		return runSentinelAlertsCmd(rest, stdout, stderr)
	case "clear-alerts":
		return runSentinelClearAlertsCmd(rest, stdout, stderr)
	default:
		return fmt.Errorf("unknown sentinel subcommand %q (expected status, enable, disable, canary, check, run, alerts, or clear-alerts)", sub)
	}
}

func runSentinelStatusCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sentinel status", flag.ContinueOnError)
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
	st, err := eng.SentinelStatus(lang)
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(stdout, st)
	}
	printSentinelStatus(stdout, st, lang)
	return nil
}

func runSentinelEnableCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sentinel enable", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output as JSON")
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
	interval := fs.Duration("interval", 5*time.Second, "polling interval")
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
	secs := durationToIntervalSeconds(*interval)
	st, err := eng.SetSentinelEnabled(true, secs, lang)
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(stdout, st)
	}
	fmt.Fprintln(stdout, i18n.Pick(lang,
		"已启用后台哨兵监控，并写入 LaunchAgent 配置。",
		"Background sentinel enabled and LaunchAgent configuration written."))
	printSentinelStatus(stdout, st, lang)
	return nil
}

func runSentinelDisableCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sentinel disable", flag.ContinueOnError)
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
	st, err := eng.SetSentinelEnabled(false, 0, lang)
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(stdout, st)
	}
	fmt.Fprintln(stdout, i18n.Pick(lang,
		"已停用后台哨兵监控，并移除 LaunchAgent 配置。",
		"Background sentinel disabled and LaunchAgent configuration removed."))
	printSentinelStatus(stdout, st, lang)
	return nil
}

func runSentinelCanaryCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sentinel canary", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output as JSON")
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
	enable := fs.Bool("enable", false, "enable Canary honeyfile tripwire")
	disable := fs.Bool("disable", false, "disable Canary honeyfile tripwire")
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
	if *enable && *disable {
		return errors.New(i18n.Pick(lang,
			"不能同时指定 --enable 与 --disable",
			"cannot specify both --enable and --disable"))
	}
	if !*enable && !*disable {
		return errors.New(i18n.Pick(lang,
			"请指定 --enable 或 --disable",
			"please specify either --enable or --disable"))
	}
	st, err := eng.SetSentinelCanary(*enable, lang)
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(stdout, st)
	}
	if *enable {
		fmt.Fprintln(stdout, i18n.Pick(lang,
			"已部署 Canary 诱饵凭据文件并开启访问绊线监控。",
			"Canary honeyfile deployed and tripwire monitoring enabled."))
	} else {
		fmt.Fprintln(stdout, i18n.Pick(lang,
			"已停用 Canary 诱饵凭据绊线并清理诱饵文件。",
			"Canary tripwire disabled and honeyfile removed."))
	}
	printSentinelStatus(stdout, st, lang)
	return nil
}

func runSentinelCheckCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sentinel check", flag.ContinueOnError)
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

	ctx, cancel := newCLIContext()
	defer cancel()

	alerts, err := eng.RunSentinelCheck(ctx, lang)
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(stdout, alerts)
	}
	if len(alerts) == 0 {
		fmt.Fprintln(stdout, i18n.Pick(lang,
			"哨兵巡检完成，未检测到异常变更。",
			"Sentinel check completed; no unauthorized changes detected."))
		return nil
	}
	printSentinelAlerts(stdout, alerts, lang)
	return nil
}

func runSentinelRunCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sentinel run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
	interval := fs.Duration("interval", 5*time.Second, "polling interval")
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
	if *interval <= 0 {
		*interval = 5 * time.Second
	}

	fmt.Fprintln(stdout, i18n.Pick(lang,
		fmt.Sprintf("正在启动后台哨兵轮询（间隔 %s）...", interval.String()),
		fmt.Sprintf("Starting background sentinel daemon (interval %s)...", interval.String())))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return eng.RunSentinelDaemon(ctx, *interval, lang)
}

func runSentinelAlertsCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sentinel alerts", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output as JSON")
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
	limit := fs.Int("limit", 200, "maximum number of alerts to return")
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
	alerts, err := eng.ListSentinelAlerts(*limit)
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(stdout, alerts)
	}
	printSentinelAlerts(stdout, alerts, lang)
	return nil
}

func runSentinelClearAlertsCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sentinel clear-alerts", flag.ContinueOnError)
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
	if err := eng.ClearSentinelAlerts(); err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(stdout, map[string]any{"success": true, "cleared": true})
	}
	fmt.Fprintln(stdout, i18n.Pick(lang, "已清空哨兵安全告警记录。", "Sentinel alerts cleared."))
	return nil
}

func durationToIntervalSeconds(d time.Duration) int {
	if d <= 0 {
		return 5
	}
	secs := int(d.Seconds())
	if secs <= 0 {
		return 1
	}
	return secs
}

// ---------------------------------------------------------------------------
// Phase 3 human-readable bilingual renderers
// ---------------------------------------------------------------------------

func localizeSandboxPreset(preset, lang string) string {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case sandbox.PresetStrict:
		return i18n.Pick(lang, "严格", "strict")
	case sandbox.PresetStandard:
		return i18n.Pick(lang, "标准", "standard")
	default:
		return preset
	}
}

func localizeNetworkMode(mode, lang string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case sandbox.NetworkOutbound:
		return i18n.Pick(lang, "允许出站", "outbound")
	case sandbox.NetworkLoopback:
		return i18n.Pick(lang, "仅回环", "loopback")
	case sandbox.NetworkNone:
		return i18n.Pick(lang, "完全断网", "none")
	default:
		return mode
	}
}

func localizeSentinelChangeType(ct, lang string) string {
	if !i18n.IsZh(lang) {
		return strings.ToUpper(ct)
	}
	switch ct {
	case "added":
		return "新增"
	case "modified":
		return "篡改"
	case "removed":
		return "删除"
	case "canary_triggered":
		return "Canary 触发"
	default:
		return ct
	}
}

func localizeSentinelCategory(cat, lang string) string {
	if !i18n.IsZh(lang) {
		return cat
	}
	switch cat {
	case "launch_agent":
		return "LaunchAgent"
	case "launch_daemon":
		return "LaunchDaemon"
	case "shell_rc":
		return "Shell 启动配置"
	case "mcp_config":
		return "MCP 配置"
	case "ssh_config":
		return "SSH 配置"
	case "canary":
		return "Canary 诱饵"
	default:
		return cat
	}
}

func printSandboxProfile(w io.Writer, res model.SandboxProfileResult, lang string) {
	fmt.Fprintln(w, i18n.Pick(lang,
		"=== Seatbelt 内核沙箱策略配置 ===",
		"=== Seatbelt Kernel Sandbox Profile ==="))
	fmt.Fprintln(w, i18n.Pick(lang, "预设模式: ", "Preset: ")+localizeSandboxPreset(res.Preset, lang))
	fmt.Fprintln(w, i18n.Pick(lang, "网络策略: ", "Network mode: ")+localizeNetworkMode(res.NetworkMode, lang))
	if res.WorkDir != "" {
		fmt.Fprintln(w, i18n.Pick(lang, "工作目录: ", "Work dir: ")+res.WorkDir)
	}
	fmt.Fprintln(w, i18n.Pick(lang,
		fmt.Sprintf("阻断敏感路径数: %d | 允许写入目录数: %d", len(res.DeniedPaths), len(res.WritableDirs)),
		fmt.Sprintf("Denied paths: %d | Writable dirs: %d", len(res.DeniedPaths), len(res.WritableDirs))))
	if res.Summary != "" {
		fmt.Fprintln(w, i18n.Pick(lang, "摘要: ", "Summary: ")+res.Summary)
	}
	fmt.Fprintln(w, "--- SBPL ---")
	fmt.Fprintln(w, res.SBPL)
}

func printSandboxAccessEval(w io.Writer, eval model.SandboxAccessEval, lang string) {
	verdict := i18n.Pick(lang, "已拒绝", "DENIED")
	if eval.Allowed {
		verdict = i18n.Pick(lang, "已允许", "ALLOWED")
	}
	fmt.Fprintln(w, i18n.Pick(lang, "=== Seatbelt 沙箱访问规则评估 ===", "=== Seatbelt Sandbox Access Evaluation ==="))
	fmt.Fprintln(w, i18n.Pick(lang, "结论: ", "Verdict: ")+verdict)
	fmt.Fprintln(w, i18n.Pick(lang, "操作: ", "Operation: ")+eval.Operation)
	fmt.Fprintln(w, i18n.Pick(lang, "目标: ", "Target: ")+eval.Target)
	fmt.Fprintln(w, i18n.Pick(lang, "预设: ", "Preset: ")+localizeSandboxPreset(eval.Preset, lang))
	fmt.Fprintln(w, i18n.Pick(lang, "命中规则: ", "Matched rule: ")+eval.MatchedRule)
	if eval.Reason != "" {
		fmt.Fprintln(w, i18n.Pick(lang, "说明: ", "Reason: ")+eval.Reason)
	}
}

func printMCPWrapStatuses(w io.Writer, items []model.MCPWrapStatus, lang string) {
	if len(items) == 0 {
		fmt.Fprintln(w, i18n.Pick(lang, "未发现 MCP 服务资产。", "No MCP server assets found."))
		return
	}
	fmt.Fprintf(w, "%-20s  %-12s  %-8s  %-10s  %-10s  %s\n",
		i18n.Pick(lang, "资产编号", "ASSET ID"),
		i18n.Pick(lang, "客户端", "CLIENT"),
		i18n.Pick(lang, "传输", "TRANS"),
		i18n.Pick(lang, "沙箱状态", "WRAPPED"),
		i18n.Pick(lang, "可包装", "ELIGIBLE"),
		i18n.Pick(lang, "名称", "NAME"))
	for _, it := range items {
		wrappedStr := yesNo(it.IsWrapped, lang)
		if it.IsWrapped && it.Preset != "" {
			wrappedStr = it.Preset
		}
		fmt.Fprintf(w, "%-20s  %-12s  %-8s  %-10s  %-10s  %s\n",
			it.AssetID, it.Client, it.Transport, wrappedStr, yesNo(it.Eligible, lang), it.Name)
		if it.Reason != "" {
			fmt.Fprintf(w, "    %s\n", it.Reason)
		}
		if it.WorkDir != "" {
			fmt.Fprintf(w, "    %s%s\n", i18n.Pick(lang, "可写项目目录: ", "Writable workspace: "), it.WorkDir)
		}
	}
}

func printMCPWrapResult(w io.Writer, res *model.MCPWrapResult, lang string) {
	state := i18n.Pick(lang, "已解除沙箱包装", "unwrapped")
	if res.IsWrapped {
		state = i18n.Pick(lang, "已启用沙箱包装", "wrapped")
	}
	fmt.Fprintln(w, i18n.Pick(lang,
		fmt.Sprintf("MCP 服务 %s %s", res.Name, state),
		fmt.Sprintf("MCP server %s %s", res.Name, state)))
	fmt.Fprintln(w, i18n.Pick(lang, "资产编号: ", "Asset ID: ")+res.AssetID)
	fmt.Fprintln(w, i18n.Pick(lang, "配置文件: ", "Config path: ")+res.ConfigPath)
	if res.Preset != "" {
		fmt.Fprintln(w, i18n.Pick(lang, "预设模式: ", "Preset: ")+localizeSandboxPreset(res.Preset, lang))
	}
	if res.IsWrapped {
		workDir := res.WorkDir
		if workDir == "" {
			workDir = i18n.Pick(lang, "未指定（仅可写包管理器缓存与临时目录）", "none (only package caches and temporary directories are writable)")
		}
		fmt.Fprintln(w, i18n.Pick(lang, "可写项目目录: ", "Writable workspace: ")+workDir)
	}
	if res.BackupID != "" {
		fmt.Fprintln(w, i18n.Pick(lang, "备份编号: ", "Backup ID: ")+res.BackupID)
	}
	if res.Message != "" {
		fmt.Fprintln(w, res.Message)
	}
}

func printSentinelStatus(w io.Writer, st model.SentinelStatus, lang string) {
	enabledStr := i18n.Pick(lang, "未启用", "disabled")
	if st.Enabled {
		enabledStr = i18n.Pick(lang, "已启用", "enabled")
	}
	runningStr := i18n.Pick(lang, "未运行", "stopped")
	if st.Running {
		runningStr = i18n.Pick(lang, fmt.Sprintf("运行中 (PID %d)", st.PID), fmt.Sprintf("running (PID %d)", st.PID))
	}
	canaryStr := i18n.Pick(lang, "未启用", "disabled")
	if st.CanaryEnabled {
		canaryStr = i18n.Pick(lang, "已启用", "enabled")
	}
	fmt.Fprintln(w, i18n.Pick(lang, "=== 后台哨兵与 Canary 状态 ===", "=== Background Sentinel & Canary Status ==="))
	fmt.Fprintln(w, i18n.Pick(lang, "LaunchAgent 状态: ", "LaunchAgent status: ")+enabledStr)
	fmt.Fprintln(w, i18n.Pick(lang, "守护进程状态: ", "Daemon status: ")+runningStr)
	fmt.Fprintln(w, i18n.Pick(lang, "LaunchAgent 路径: ", "LaunchAgent path: ")+st.LaunchAgentPath)
	fmt.Fprintln(w, i18n.Pick(lang,
		fmt.Sprintf("轮询间隔: %d 秒", st.IntervalSeconds),
		fmt.Sprintf("Poll interval: %d s", st.IntervalSeconds)))
	fmt.Fprintln(w, i18n.Pick(lang, "Canary 诱饵状态: ", "Canary status: ")+canaryStr)
	if st.CanaryPath != "" {
		fmt.Fprintln(w, i18n.Pick(lang, "Canary 诱饵路径: ", "Canary path: ")+st.CanaryPath)
	}
	fmt.Fprintln(w, i18n.Pick(lang,
		fmt.Sprintf("受监控目标数: %d | 告警数: %d", st.WatchedCount, st.AlertCount),
		fmt.Sprintf("Watched targets: %d | Alerts: %d", st.WatchedCount, st.AlertCount)))
	if !st.LastCheckAt.IsZero() {
		fmt.Fprintln(w, i18n.Pick(lang, "最近巡检时间: ", "Last check: ")+st.LastCheckAt.UTC().Format(time.RFC3339))
	}
}

func printSentinelAlerts(w io.Writer, alerts []model.SentinelAlert, lang string) {
	if len(alerts) == 0 {
		fmt.Fprintln(w, i18n.Pick(lang, "暂无哨兵安全告警记录。", "No sentinel security alerts recorded yet."))
		return
	}
	fmt.Fprintf(w, "%-20s  %-8s  %-14s  %-16s  %s\n",
		i18n.Pick(lang, "时间", "TIME (UTC)"),
		i18n.Pick(lang, "等级", "RISK"),
		i18n.Pick(lang, "变更类型", "CHANGE"),
		i18n.Pick(lang, "分类", "CATEGORY"),
		i18n.Pick(lang, "目标路径", "PATH"))
	for _, a := range alerts {
		fmt.Fprintf(w, "%-20s  %-8s  %-14s  %-16s  %s\n",
			a.Timestamp.UTC().Format("2006-01-02 15:04:05"),
			localizeRiskLabel(a.RiskLevel, lang),
			localizeSentinelChangeType(a.ChangeType, lang),
			localizeSentinelCategory(a.Category, lang),
			a.Path)
		if a.Title != "" || a.Detail != "" {
			fmt.Fprintf(w, "    %s — %s\n", a.Title, a.Detail)
		}
	}
}
