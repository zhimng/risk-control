package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"riskcontrol/internal/config"
	"riskcontrol/internal/credentials"
	"riskcontrol/internal/engine"
	"riskcontrol/internal/i18n"
	"riskcontrol/internal/inventory"
	"riskcontrol/internal/model"
	"riskcontrol/internal/persistence"
	"riskcontrol/internal/server"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		code, printErr := exitCodeFor(err)
		if printErr {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
		}
		os.Exit(code)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	return runWithStdin(args, os.Stdin, stdout, stderr)
}

func runWithStdin(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printUsage(stdout, detectUsageLang(nil))
		return nil
	}

	switch args[0] {
	case "help", "-h", "--help":
		printUsage(stdout, detectUsageLang(args[1:]))
		return nil
	case "scan":
		return runScanCmd(args[1:], stdout, stderr)
	case "report":
		return runReportCmd(args[1:], stdout, stderr)
	case "baseline":
		return runBaselineCmd(args[1:], stdout, stderr)
	case "policy":
		return runPolicyCmd(args[1:], stdin, stdout, stderr)
	case "ui":
		return runUICmd(args[1:], stdout, stderr)
	case "cleanup":
		return runCleanupCmd(args[1:], stdout, stderr)
	case "shim":
		return runShimCmd(args[1:], stdout, stderr)
	case "intercept":
		return runInterceptCmd(args[1:], stdin, stdout, stderr)
	case "ledger":
		return runLedgerCmd(args[1:], stdout, stderr)
	case "sandbox":
		return runSandboxCmd(args[1:], stdin, stdout, stderr)
	case "sentinel":
		return runSentinelCmd(args[1:], stdout, stderr)
	case "trust":
		return runTrustCmd(args[1:], stdout, stderr)
	default:
		printUsage(stderr, detectUsageLang(args))
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func newDefaultEngine() (*engine.Engine, error) {
	return engine.New(engine.Options{
		Scanners: []model.Scanner{
			persistence.NewScanner(),
			inventory.NewScanner(),
			credentials.NewScanner(),
		},
	})
}

func parseExplicitLang(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return "", nil
	}
	if strings.HasPrefix(v, "zh") {
		return i18n.LangZhHans, nil
	}
	if strings.HasPrefix(v, "en") {
		return i18n.LangEN, nil
	}
	return "", fmt.Errorf("invalid --lang %q: must be %q or %q", raw, i18n.LangZhHans, i18n.LangEN)
}

func resolveCLILang(flagLang string, eng *engine.Engine) (string, error) {
	if explicit, err := parseExplicitLang(flagLang); err != nil {
		return "", err
	} else if explicit != "" {
		return explicit, nil
	}
	if eng != nil {
		if pol, err := eng.GetPolicy(); err == nil && strings.TrimSpace(pol.Language) != "" {
			return i18n.Normalize(pol.Language), nil
		}
	}
	return i18n.DetectSystemLang(), nil
}

func detectUsageLang(args []string) string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "--lang=") {
			if lang, err := parseExplicitLang(strings.TrimPrefix(arg, "--lang=")); err == nil && lang != "" {
				return lang
			}
		}
		if (arg == "--lang" || arg == "-lang") && i+1 < len(args) {
			if lang, err := parseExplicitLang(args[i+1]); err == nil && lang != "" {
				return lang
			}
		}
	}
	if stateDir, err := config.ResolveStateDir(); err == nil {
		if store, err := config.NewStore(stateDir); err == nil {
			if pol, err := store.GetPolicy(); err == nil && strings.TrimSpace(pol.Language) != "" {
				return i18n.Normalize(pol.Language)
			}
		}
	}
	return i18n.DetectSystemLang()
}

func runScanCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output full ScanReport as JSON")
	saveBase := fs.Bool("save-baseline", false, "save the scan result as a new baseline snapshot")
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	eng, err := newDefaultEngine()
	if err != nil {
		return err
	}
	lang, err := resolveCLILang(*langFlag, eng)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	report, err := eng.RunScanWithLang(ctx, lang)
	if err != nil {
		return err
	}

	var savedMeta *model.BaselineMeta
	if *saveBase {
		savedMeta, err = eng.SaveBaseline(report)
		if err != nil {
			return fmt.Errorf("save baseline: %w", err)
		}
	}

	if *jsonOut {
		if savedMeta != nil {
			fmt.Fprintln(stderr, i18n.Pick(lang,
				fmt.Sprintf("已保存基线: %s (评分=%d, 项数=%d)", savedMeta.ID, savedMeta.Score, savedMeta.ItemCount),
				fmt.Sprintf("Saved baseline: %s (score=%d, items=%d)", savedMeta.ID, savedMeta.Score, savedMeta.ItemCount),
			))
		}
		return writeJSON(stdout, report)
	}

	printReportSummary(stdout, report, lang)
	if savedMeta != nil {
		fmt.Fprintln(stdout, i18n.Pick(lang,
			fmt.Sprintf("\n已保存安全基线: %s (评分=%d, 资产/发现数=%d)", savedMeta.ID, savedMeta.Score, savedMeta.ItemCount),
			fmt.Sprintf("\nSaved security baseline: %s (score=%d, items=%d)", savedMeta.ID, savedMeta.Score, savedMeta.ItemCount),
		))
	}
	return nil
}

func runReportCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output full ScanReport as JSON")
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	eng, err := newDefaultEngine()
	if err != nil {
		return err
	}
	lang, err := resolveCLILang(*langFlag, eng)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	report, err := eng.LatestReportWithLang(ctx, lang)
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(stdout, report)
	}
	printReportSummary(stdout, report, lang)
	return nil
}

func runBaselineCmd(args []string, stdout, stderr io.Writer) error {
	sub := "list"
	var rest []string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	} else {
		rest = args
	}

	eng, err := newDefaultEngine()
	if err != nil {
		return err
	}

	switch sub {
	case "list":
		fs := flag.NewFlagSet("baseline list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		jsonOut := fs.Bool("json", false, "output baselines as JSON")
		langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		lang, err := resolveCLILang(*langFlag, eng)
		if err != nil {
			return err
		}
		metas, err := eng.ListBaselines()
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeJSON(stdout, metas)
		}
		if len(metas) == 0 {
			fmt.Fprintln(stdout, i18n.Pick(lang,
				"暂无已保存的安全基线。请先运行 `riskctl baseline save` 或 `riskctl scan --save-baseline`。",
				"No saved security baselines yet. Run `riskctl baseline save` or `riskctl scan --save-baseline` first.",
			))
			return nil
		}
		fmt.Fprintf(stdout, "%-30s  %-24s  %5s  %6s\n",
			i18n.Pick(lang, "基线 ID", "BASELINE ID"),
			i18n.Pick(lang, "创建时间 (UTC)", "CREATED AT (UTC)"),
			i18n.Pick(lang, "评分", "SCORE"),
			i18n.Pick(lang, "项目数", "ITEMS"),
		)
		for _, m := range metas {
			fmt.Fprintf(stdout, "%-30s  %-24s  %5d  %6d\n",
				m.ID, m.CreatedAt.UTC().Format(time.RFC3339), m.Score, m.ItemCount)
		}
		return nil

	case "save":
		fs := flag.NewFlagSet("baseline save", flag.ContinueOnError)
		fs.SetOutput(stderr)
		jsonOut := fs.Bool("json", false, "output saved baseline metadata as JSON")
		langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		lang, err := resolveCLILang(*langFlag, eng)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		report, err := eng.LatestReportWithLang(ctx, lang)
		if err != nil {
			return err
		}
		meta, err := eng.SaveBaseline(report)
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeJSON(stdout, meta)
		}
		fmt.Fprintln(stdout, i18n.Pick(lang,
			fmt.Sprintf("已保存安全基线: %s (评分=%d, 资产/发现数=%d, 时间=%s)", meta.ID, meta.Score, meta.ItemCount, meta.CreatedAt.UTC().Format(time.RFC3339)),
			fmt.Sprintf("Saved security baseline: %s (score=%d, items=%d, time=%s)", meta.ID, meta.Score, meta.ItemCount, meta.CreatedAt.UTC().Format(time.RFC3339)),
		))
		return nil

	case "diff":
		fs := flag.NewFlagSet("baseline diff", flag.ContinueOnError)
		fs.SetOutput(stderr)
		jsonOut := fs.Bool("json", false, "output diff as JSON")
		langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		lang, err := resolveCLILang(*langFlag, eng)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		report, err := eng.RunScanWithLang(ctx, lang)
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeJSON(stdout, report.BaselineDiff)
		}
		printBaselineDiff(stdout, report.BaselineDiff, lang)
		return nil

	default:
		return fmt.Errorf("unknown baseline subcommand %q (expected list, save, or diff)", sub)
	}
}

func runPolicyCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	sub := "show"
	var rest []string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	} else {
		rest = args
	}

	eng, err := newDefaultEngine()
	if err != nil {
		return err
	}

	switch sub {
	case "show":
		p, err := eng.GetPolicy()
		if err != nil {
			return err
		}
		return writeJSON(stdout, p)

	case "set-mode":
		if len(rest) != 1 {
			return errors.New("usage: riskctl policy set-mode <A|B>")
		}
		mode := strings.ToUpper(strings.TrimSpace(rest[0]))
		updated, err := eng.ModifyPolicy(func(p *model.PolicyConfig) {
			p.InterceptMode = mode
			p.RecordAllAI = true
			p.PromptHighRisk = true
		})
		if err != nil {
			return err
		}
		return writeJSON(stdout, updated)

	case "set-lang":
		if len(rest) != 1 {
			return errors.New("usage: riskctl policy set-lang <zh-Hans|en>")
		}
		langArg := strings.TrimSpace(rest[0])
		if langArg == "" {
			return errors.New("usage: riskctl policy set-lang <zh-Hans|en>")
		}
		updated, err := eng.ModifyPolicy(func(p *model.PolicyConfig) { p.Language = langArg })
		if err != nil {
			return err
		}
		return writeJSON(stdout, updated)

	case "update":
		if len(rest) > 0 {
			return errors.New("usage: riskctl policy update (reads PolicyConfig JSON from stdin)")
		}
		if stdin == nil {
			return errors.New("stdin is required for policy update")
		}
		raw, err := io.ReadAll(io.LimitReader(stdin, 1<<20))
		if err != nil {
			return fmt.Errorf("read policy JSON from stdin: %w", err)
		}
		if len(strings.TrimSpace(string(raw))) == 0 {
			return errors.New("empty stdin: expected PolicyConfig JSON")
		}
		var incoming model.PolicyConfig
		if err := json.Unmarshal(raw, &incoming); err != nil {
			return fmt.Errorf("decode PolicyConfig JSON: %w", err)
		}
		updated, err := eng.UpdatePolicy(incoming)
		if err != nil {
			return err
		}
		return writeJSON(stdout, updated)

	default:
		return fmt.Errorf("unknown policy subcommand %q (expected show, set-mode, set-lang, or update)", sub)
	}
}

func runUICmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", "127.0.0.1:8787", "loopback listen address (127.0.0.1 / ::1 / localhost)")
	noOpen := fs.Bool("no-open", false, "do not automatically open the browser")
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	eng, err := newDefaultEngine()
	if err != nil {
		return err
	}
	lang, err := resolveCLILang(*langFlag, eng)
	if err != nil {
		return err
	}

	srv, err := server.New(server.Config{Addr: *addr}, eng)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	boundAddr, err := srv.Start(ctx)
	if err != nil {
		return err
	}

	url := fmt.Sprintf("http://%s/?token=%s", boundAddr, srv.Token())
	fmt.Fprintln(stdout, i18n.Pick(lang,
		"RiskControl Web 控制台已启动（仅限本机回环访问）",
		"RiskControl Web console started (loopback access only)",
	))
	fmt.Fprintln(stdout, i18n.Pick(lang,
		fmt.Sprintf("访问地址: %s", url),
		fmt.Sprintf("URL: %s", url),
	))
	fmt.Fprintln(stdout, i18n.Pick(lang,
		"按 Ctrl+C 停止服务。",
		"Press Ctrl+C to stop.",
	))

	if !*noOpen {
		if err := openBrowser(url); err != nil {
			fmt.Fprintln(stderr, i18n.Pick(lang,
				fmt.Sprintf("警告: 无法自动打开浏览器: %v", err),
				fmt.Sprintf("warning: could not open browser automatically: %v", err),
			))
		}
	}

	<-ctx.Done()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, context.Canceled) {
		return fmt.Errorf("shutdown server: %w", err)
	}
	fmt.Fprintln(stdout, i18n.Pick(lang,
		"\nRiskControl Web 控制台已安全关闭。",
		"\nRiskControl Web console shut down cleanly.",
	))
	return nil
}

func openBrowser(url string) error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("auto-open unsupported on %s", runtime.GOOS)
	}
	cmd := exec.Command("open", url)
	return cmd.Start()
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func printReportSummary(w io.Writer, r *model.ScanReport, lang string) {
	lang = i18n.Normalize(lang)
	if i18n.IsZh(lang) {
		fmt.Fprintf(w, "=== RiskControl 安全体检报告 (%s) ===\n", r.ReportID)
		fmt.Fprintf(w, "主机: %s | 系统: %s (%s) | 耗时: %dms\n", r.Hostname, r.OSVersion, r.Arch, r.DurationMs)
		fmt.Fprintf(w, "综合安全评分: %d / 100\n", r.Summary.SecurityScore)
		fmt.Fprintf(w, "风险分布: 严重=%d  高危=%d  中危=%d  低危=%d\n",
			r.Summary.CriticalCount, r.Summary.HighCount, r.Summary.MediumCount, r.Summary.LowCount)
		fmt.Fprintf(w, "资产统计: 持久化=%d  软件/缓存=%d  AI 资产=%d  凭据问题=%d  警告=%d\n",
			r.Summary.PersistenceCount, r.Summary.SoftwareCount, r.Summary.AIAssetCount, r.Summary.CredIssueCount, len(r.Warnings))

		if len(r.Summary.ByDimension) > 0 {
			fmt.Fprintf(w, "五维健康度: 潜伏风险=%d  软件蔓延=%d  AI 供应链=%d  AI 影子资产=%d  凭据防线=%d\n",
				r.Summary.ByDimension["latent_risk"],
				r.Summary.ByDimension["software_sprawl"],
				r.Summary.ByDimension["ai_supply_chain"],
				r.Summary.ByDimension["ai_shadow_assets"],
				r.Summary.ByDimension["credential_safety"],
			)
		}

		if len(r.Findings) > 0 {
			limit := len(r.Findings)
			if limit > 15 {
				limit = 15
			}
			fmt.Fprintf(w, "\n重点风险发现 (显示前 %d / %d 条):\n", limit, len(r.Findings))
			for i := 0; i < limit; i++ {
				f := r.Findings[i]
				loc := f.Path
				if loc == "" {
					loc = "-"
				}
				fmt.Fprintf(w, "  [%s] (%s) %s | %s\n", localizeRiskLabel(f.RiskLevel, lang), localizeScannerLabel(f.Scanner, lang), f.Title, loc)
			}
		} else {
			fmt.Fprintln(w, "\n未发现明显风险项。")
		}
	} else {
		fmt.Fprintf(w, "=== RiskControl Security Report (%s) ===\n", r.ReportID)
		fmt.Fprintf(w, "Host: %s | OS: %s (%s) | Duration: %dms\n", r.Hostname, r.OSVersion, r.Arch, r.DurationMs)
		fmt.Fprintf(w, "Security Score: %d / 100\n", r.Summary.SecurityScore)
		fmt.Fprintf(w, "Risk Distribution: Critical=%d  High=%d  Medium=%d  Low=%d\n",
			r.Summary.CriticalCount, r.Summary.HighCount, r.Summary.MediumCount, r.Summary.LowCount)
		fmt.Fprintf(w, "Asset Summary: Persistence=%d  Software/Cache=%d  AI Assets=%d  Credential Issues=%d  Warnings=%d\n",
			r.Summary.PersistenceCount, r.Summary.SoftwareCount, r.Summary.AIAssetCount, r.Summary.CredIssueCount, len(r.Warnings))

		if len(r.Summary.ByDimension) > 0 {
			fmt.Fprintf(w, "Dimension Scores: Latent Risk=%d  Software Sprawl=%d  AI Supply Chain=%d  AI Shadow Assets=%d  Credential Safety=%d\n",
				r.Summary.ByDimension["latent_risk"],
				r.Summary.ByDimension["software_sprawl"],
				r.Summary.ByDimension["ai_supply_chain"],
				r.Summary.ByDimension["ai_shadow_assets"],
				r.Summary.ByDimension["credential_safety"],
			)
		}

		if len(r.Findings) > 0 {
			limit := len(r.Findings)
			if limit > 15 {
				limit = 15
			}
			fmt.Fprintf(w, "\nTop Findings (showing %d of %d):\n", limit, len(r.Findings))
			for i := 0; i < limit; i++ {
				f := r.Findings[i]
				loc := f.Path
				if loc == "" {
					loc = "-"
				}
				fmt.Fprintf(w, "  [%s] (%s) %s | %s\n", localizeRiskLabel(f.RiskLevel, lang), localizeScannerLabel(f.Scanner, lang), f.Title, loc)
			}
		} else {
			fmt.Fprintln(w, "\nNo significant risk findings detected.")
		}
	}

	if r.BaselineDiff.HasBaseline {
		fmt.Fprintln(w)
		printBaselineDiff(w, r.BaselineDiff, lang)
	}
}

func printBaselineDiff(w io.Writer, d model.BaselineDiff, lang string) {
	lang = i18n.Normalize(lang)
	if !d.HasBaseline {
		fmt.Fprintln(w, i18n.Pick(lang,
			"尚未建立安全基线，无法对比差异。运行 `riskctl baseline save` 创建基线。",
			"No security baseline saved yet. Run `riskctl baseline save` to create one.",
		))
		return
	}
	if i18n.IsZh(lang) {
		fmt.Fprintf(w, "基线对比 (%s @ %s): 新增=%d  变更=%d  移除=%d\n",
			d.BaselineID, d.BaselineTime.UTC().Format(time.RFC3339), d.AddedCount, d.ModifiedCount, d.RemovedCount)
		for i, e := range d.Entries {
			if i >= 20 {
				fmt.Fprintf(w, "  ... 其余 %d 条变更请使用 --json 或在桌面端 / Web 控制台查看\n", len(d.Entries)-20)
				break
			}
			fmt.Fprintf(w, "  [%s] %s/%s: %s (%s)\n", localizeChangeType(e.ChangeType, lang), localizeDomain(e.Domain, lang), e.Name, e.Detail, e.Path)
		}
		return
	}

	fmt.Fprintf(w, "Baseline Diff (%s @ %s): Added=%d  Modified=%d  Removed=%d\n",
		d.BaselineID, d.BaselineTime.UTC().Format(time.RFC3339), d.AddedCount, d.ModifiedCount, d.RemovedCount)
	for i, e := range d.Entries {
		if i >= 20 {
			fmt.Fprintf(w, "  ... %d more changes omitted; use --json or view in the desktop / Web console\n", len(d.Entries)-20)
			break
		}
		fmt.Fprintf(w, "  [%s] %s/%s: %s (%s)\n", localizeChangeType(e.ChangeType, lang), localizeDomain(e.Domain, lang), e.Name, e.Detail, e.Path)
	}
}

func localizeRiskLabel(level model.RiskLevel, lang string) string {
	if !i18n.IsZh(lang) {
		return strings.ToUpper(string(level))
	}
	switch level {
	case model.RiskCritical:
		return "严重"
	case model.RiskHigh:
		return "高危"
	case model.RiskMedium:
		return "中危"
	case model.RiskLow:
		return "低危"
	default:
		return "提示"
	}
}

func localizeScannerLabel(scanner, lang string) string {
	if !i18n.IsZh(lang) {
		return scanner
	}
	switch strings.ToLower(scanner) {
	case "persistence":
		return "持久化"
	case "inventory":
		return "软件与AI资产"
	case "credentials":
		return "凭据防线"
	case "trust":
		return "程序信任"
	default:
		return scanner
	}
}

func localizeChangeType(changeType, lang string) string {
	if !i18n.IsZh(lang) {
		return strings.ToUpper(changeType)
	}
	switch changeType {
	case "added":
		return "新增"
	case "modified":
		return "变更"
	case "removed":
		return "移除"
	default:
		return changeType
	}
}

func localizeDomain(domain, lang string) string {
	if !i18n.IsZh(lang) {
		return domain
	}
	switch domain {
	case "persistence":
		return "持久化"
	case "software":
		return "软件"
	case "ai_asset":
		return "AI 资产"
	case "finding":
		return "风险发现"
	default:
		return domain
	}
}

func printUsage(w io.Writer, lang string) {
	if i18n.IsZh(lang) {
		fmt.Fprintln(w, `RiskControl (riskctl) — macOS 终端与 AI 风控管家

用法:
  riskctl scan [--json] [--save-baseline] [--lang <zh-Hans|en>]
      执行全量本地安全体检（潜伏持久化、软件与影子依赖、AI 资产、1Password 与凭据防线）

  riskctl report [--json] [--lang <zh-Hans|en>]
      读取最新缓存的安全体检报告（若无缓存或语言不匹配则自动执行扫描）

  riskctl baseline [list|save|diff] [--json] [--lang <zh-Hans|en>]
      list  列出历史安全基线
      save  将当前或最近一次体检结果保存为安全基线
      diff  实时扫描并与最新安全基线对比变化

  riskctl policy [show|set-mode <A|B>|set-lang <zh-Hans|en>|update]
      show                  查看当前 AI 拦截与敏感路径保护策略
      set-mode A|B          切换策略模式 (A: 记录全部+高危审批; B: 全部 AI 安装审批)
      set-lang zh-Hans|en   设置默认报告与输出语言
      update                从标准输入读取 PolicyConfig JSON 并验证更新策略

  riskctl ui [--addr 127.0.0.1:8787] [--no-open] [--lang <zh-Hans|en>]
      启动仅限本机回环访问的认证 Web 安全控制台

  riskctl cleanup preview|apply --action <remove_asset|purge_npx_cache> [--domain <software|ai_asset>] [--id <编号>] [--json] [--lang <zh-Hans|en>]
      preview  演练模式预览安全清理计划，不修改任何文件
      apply    先隔离备份再执行安全清理
  riskctl cleanup backups [--json]
      列出隔离备份
  riskctl cleanup restore <备份编号> [--json] [--lang <zh-Hans|en>]
      按字节原样恢复隔离备份

  riskctl shim status|enable|disable|verify [--json]
      查看、启用或停用拦截保护垫片（受管 PATH 区块写入 zsh 与 bash 启动文件）
      verify  启动真实的 zsh 与 bash，检查安装命令是否确实被拦截

  riskctl intercept evaluate [--json] [--lang <zh-Hans|en>] [--caller-ai] [--ai-agent <名称>] -- <工具> <参数...>
      模拟评估一条安装命令的风险与模式 A/B 审批结论，不执行命令
  riskctl intercept <工具> -- <参数...>
      由垫片调用的实时拦截入口；返回子进程退出码，被拒绝或拦截时返回 77

  riskctl ledger list [--json] [--limit 200]
  riskctl ledger clear [--json]
      查看或清空 AI 安装审计台账

  riskctl sandbox profile [--json] [--lang <zh-Hans|en>] [--preset standard|strict] [--workdir <目录>] [--net outbound|loopback|none]
      生成并校验 Apple Seatbelt SBPL 内核沙箱策略配置
  riskctl sandbox check --op <file-read|file-write|network> --target <路径或主机> [--preset standard|strict] [--workdir <目录>] [--net outbound|loopback|none] [--json] [--lang <zh-Hans|en>]
      模拟评估指定路径或网络目标的沙箱访问权限
  riskctl sandbox exec [--preset standard|strict] [--workdir <目录>] [--net outbound|loopback|none] -- <命令> <参数...>
      在 Seatbelt 内核沙箱中隔离执行指定命令
  riskctl sandbox list-mcp|wrap-mcp|unwrap-mcp [--json] [--lang <zh-Hans|en>] [--id <资产编号>] [--preset standard|strict] [--workdir <项目目录|none>]
      列出、一键包装或解除包装支持 stdio 的 MCP 服务

  riskctl sentinel status|enable|disable|canary|check|run|alerts|clear-alerts [--json] [--lang <zh-Hans|en>]
      管理后台哨兵监控、Canary 诱饵凭据绊线、立即巡检及安全告警记录

  riskctl trust [list|add|remove] [--path <路径>] [--name <名称>] [--json] [--lang <zh-Hans|en>]
      list    列出已绑定路径与 SHA-256 指纹的信任程序
      add     计算可执行文件 SHA-256 并绑定信任（如程序被升级或篡改将触发高危告警）
      remove  移除指定路径的程序指纹信任`)
		return
	}

	fmt.Fprintln(w, `RiskControl (riskctl) — macOS Endpoint & AI Risk Guard

Usage:
  riskctl scan [--json] [--save-baseline] [--lang <zh-Hans|en>]
      Run a full local security scan (persistence, software & shadow dependencies, AI assets, 1Password & credentials)

  riskctl report [--json] [--lang <zh-Hans|en>]
      Show the latest cached security report (runs a fresh scan if missing or language differs)

  riskctl baseline [list|save|diff] [--json] [--lang <zh-Hans|en>]
      list  List saved security baselines
      save  Save the latest security report as a baseline snapshot
      diff  Run a scan and compare changes against the latest baseline

  riskctl policy [show|set-mode <A|B>|set-lang <zh-Hans|en>|update]
      show                  Show current AI interception and protected path policy
      set-mode A|B          Switch policy mode (A: record all + prompt high-risk; B: prompt all AI installs)
      set-lang zh-Hans|en   Set default report and output language
      update                Read PolicyConfig JSON from stdin, validate, and persist

  riskctl ui [--addr 127.0.0.1:8787] [--no-open] [--lang <zh-Hans|en>]
      Start the loopback-only authenticated Web security console

  riskctl cleanup preview|apply --action <remove_asset|purge_npx_cache> [--domain <software|ai_asset>] [--id <id>] [--json] [--lang <zh-Hans|en>]
      preview  Dry-run the safe cleanup plan without modifying files
      apply    Quarantine-backup first, then perform the safe cleanup
  riskctl cleanup backups [--json]
      List quarantine backups
  riskctl cleanup restore <backup_id> [--json] [--lang <zh-Hans|en>]
      Restore a quarantine backup byte-for-byte

  riskctl shim status|enable|disable|verify [--json]
      Show, enable, or disable Shim Guard (managed PATH block in zsh and bash startup files)
      verify  Start real zsh and bash shells and check that install commands are intercepted

  riskctl intercept evaluate [--json] [--lang <zh-Hans|en>] [--caller-ai] [--ai-agent <name>] -- <tool> <args...>
      Simulate risk scoring and the Mode A/B approval verdict without executing
  riskctl intercept <tool> -- <args...>
      Live interception entry used by shims; exits with the child exit code, or 77 when denied/blocked

  riskctl ledger list [--json] [--limit 200]
  riskctl ledger clear [--json]
      Show or clear the AI install audit ledger

  riskctl sandbox profile [--json] [--lang <zh-Hans|en>] [--preset standard|strict] [--workdir <dir>] [--net outbound|loopback|none]
      Generate and validate an Apple Seatbelt SBPL kernel sandbox profile
  riskctl sandbox check --op <file-read|file-write|network> --target <path_or_host> [--preset standard|strict] [--workdir <dir>] [--net outbound|loopback|none] [--json] [--lang <zh-Hans|en>]
      Simulate sandbox access evaluation for a file path or network host
  riskctl sandbox exec [--preset standard|strict] [--workdir <dir>] [--net outbound|loopback|none] -- <cmd> <args...>
      Execute a command inside the Seatbelt kernel sandbox
  riskctl sandbox list-mcp|wrap-mcp|unwrap-mcp [--json] [--lang <zh-Hans|en>] [--id <asset_id>] [--preset standard|strict] [--workdir <project_dir|none>]
      List, wrap, or unwrap eligible stdio MCP servers

  riskctl sentinel status|enable|disable|canary|check|run|alerts|clear-alerts [--json] [--lang <zh-Hans|en>]
      Manage background sentinel monitoring, Canary honeyfile tripwire, checks, and alerts

  riskctl trust [list|add|remove] [--path <path>] [--name <name>] [--json] [--lang <zh-Hans|en>]
      list    List hash-pinned trusted binaries
      add     Compute binary SHA-256 and pin trust (triggers high-risk finding if file changes)
      remove  Remove a binary from the trusted list`)
}
