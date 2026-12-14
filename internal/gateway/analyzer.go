package gateway

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

// AnalysisResult captures the parsed command structure and supply-chain risk score.
type AnalysisResult struct {
	IsInstallOp bool
	Packages    []string
	IsGlobal    bool
	RiskLevel   model.RiskLevel
	Reasons     []string
}

var popularPackages = []string{
	// Python / AI ecosystem
	"requests", "urllib3", "pydantic", "fastapi", "openai", "anthropic", "langchain",
	"numpy", "pandas", "torch", "scipy", "flask", "django", "httpx", "aiohttp",
	"boto3", "pytest", "setuptools", "cryptography", "pillow", "pyyaml",
	"beautifulsoup4", "uvicorn", "fastmcp", "chromadb", "tiktoken", "transformers",
	// JavaScript / TypeScript ecosystem
	"lodash", "axios", "express", "react", "next", "vite", "typescript", "chalk",
	"commander", "dotenv", "puppeteer", "playwright", "modelcontextprotocol",
	"eslint", "prettier", "webpack", "tailwindcss", "prisma", "vitest", "jest",
	"cheerio", "yargs", "inquirer", "execa", "semver", "uuid", "rxjs", "svelte", "astro",
	// Homebrew / CLI
	"wget", "curl", "ripgrep", "ffmpeg", "python", "node", "docker", "kubectl", "terraform", "neovim", "tmux",
}

var officialRegistryHosts = map[string]bool{
	"registry.npmjs.org":    true,
	"registry.yarnpkg.com":  true,
	"pypi.org":              true,
	"files.pythonhosted.org": true,
}

// AnalyzeCommand inspects a package-manager or runner invocation for install activity and supply-chain risk.
func AnalyzeCommand(tool string, args []string, workingDir, callerType, lang string) AnalysisResult {
	normTool := strings.ToLower(strings.TrimSpace(filepath.Base(tool)))
	normLang := i18n.Normalize(lang)

	parsed := parseToolCommand(normTool, args)
	if !parsed.isInstallOp {
		return AnalysisResult{
			IsInstallOp: false,
			Packages:    nil,
			IsGlobal:    false,
			RiskLevel:   model.RiskInfo,
			Reasons:     nil,
		}
	}

	risk := model.RiskLow
	var reasons []string
	addReason := func(level model.RiskLevel, zh, en string) {
		if riskRank(level) > riskRank(risk) {
			risk = level
		}
		reasons = append(reasons, i18n.Pick(normLang, zh, en))
	}

	// 1. Check critical flags / shell injection / remote URLs & tarballs.
	if parsed.unsafePerm {
		addReason(
			model.RiskCritical,
			"启用了 --unsafe-perm，允许安装脚本以更高权限执行",
			"Uses --unsafe-perm, allowing install scripts to run with elevated privileges",
		)
	}
	if parsed.hasShellMeta {
		addReason(
			model.RiskCritical,
			"参数中包含管道或命令拼接符号，存在命令注入风险",
			"Arguments contain shell pipe or command chaining tokens with injection risk",
		)
	}
	if len(parsed.remoteTargets) > 0 {
		addReason(
			model.RiskCritical,
			fmt.Sprintf("包含远程 URL 或压缩包来源：%s", strings.Join(parsed.remoteTargets, ", ")),
			fmt.Sprintf("Installs from remote URL or archive target: %s", strings.Join(parsed.remoteTargets, ", ")),
		)
	}

	// 2. Check typosquatting against curated popular packages.
	for _, pkg := range parsed.packages {
		if match, ok := detectTyposquat(pkg); ok {
			addReason(
				model.RiskCritical,
				fmt.Sprintf("疑似仿冒热门包 %s：%s", match, pkg),
				fmt.Sprintf("Potential typosquatting of popular package %s: %s", match, pkg),
			)
		}
	}

	// 3. Check non-official custom registries / package indexes.
	for _, reg := range parsed.customRegistries {
		addReason(
			model.RiskHigh,
			fmt.Sprintf("使用了非官方包源：%s", reg),
			fmt.Sprintf("Uses non-official package registry or index: %s", reg),
		)
	}

	// 4. Unpinned dynamic execution (npx / uvx / pnpm dlx / yarn dlx / bun x / uv tool run / pipx run).
	if parsed.dynamicExec {
		unpinned := findUnpinnedPackages(normTool, parsed.packages)
		if len(parsed.packages) == 0 || len(unpinned) > 0 {
			targetDesc := strings.Join(unpinned, ", ")
			if targetDesc == "" {
				targetDesc = normTool
			}
			addReason(
				model.RiskHigh,
				fmt.Sprintf("%s 未锁定具体版本号，每次执行可能拉取未知新版本：%s", normTool, targetDesc),
				fmt.Sprintf("%s executes an unpinned package without an exact version: %s", normTool, targetDesc),
			)
		}
	}

	// 5. Bare npm/pnpm/yarn/bun install in directory with package.json lifecycle scripts.
	if parsed.bareJSInstall && !parsed.ignoreScripts && strings.TrimSpace(workingDir) != "" {
		if hooks := detectPackageJSONInstallHooks(workingDir); len(hooks) > 0 {
			addReason(
				model.RiskHigh,
				fmt.Sprintf("工作目录的 package.json 包含安装生命周期脚本（%s）且未启用 --ignore-scripts", strings.Join(hooks, ", ")),
				fmt.Sprintf("Working directory package.json defines install lifecycle scripts (%s) without --ignore-scripts", strings.Join(hooks, ", ")),
			)
		}
	}

	// 6. Global installation check.
	if parsed.isGlobal {
		if callerType == "ai" {
			addReason(
				model.RiskHigh,
				"AI 发起全局软件包安装，可能影响系统环境与后续命令解析",
				"AI-initiated global package installation may alter system-wide environment and PATH resolution",
			)
		} else {
			addReason(
				model.RiskMedium,
				"全局软件包安装将修改系统或用户全局环境",
				"Global package installation modifies system or user-wide environment",
			)
		}
	}

	if len(reasons) == 0 {
		reasons = append(reasons, i18n.Pick(
			normLang,
			"本地依赖安装操作，未触发高风险特征",
			"Local package installation with no high-risk indicators",
		))
	}

	return AnalysisResult{
		IsInstallOp: true,
		Packages:    parsed.packages,
		IsGlobal:    parsed.isGlobal,
		RiskLevel:   risk,
		Reasons:     reasons,
	}
}

type parsedCommand struct {
	isInstallOp      bool
	dynamicExec      bool
	bareJSInstall    bool
	isGlobal         bool
	unsafePerm       bool
	ignoreScripts    bool
	hasShellMeta     bool
	packages         []string
	remoteTargets    []string
	customRegistries []string
}

func parseToolCommand(tool string, args []string) parsedCommand {
	var out parsedCommand
	if len(args) == 0 {
		return out
	}

	// Quick scan for global help/version invocations with no install subcommand.
	if hasEarlyHelpOrVersion(args) {
		return out
	}

	switch tool {
	case "npx":
		out.isInstallOp = true
		out.dynamicExec = true
		parseNPXArgs(args, &out)
	case "uvx":
		out.isInstallOp = true
		out.dynamicExec = true
		parseUVXArgs(args, &out)
	case "npm":
		parseNodeManagerArgs(tool, args, &out)
	case "pnpm":
		parseNodeManagerArgs(tool, args, &out)
	case "yarn":
		parseYarnArgs(args, &out)
	case "bun":
		parseBunArgs(args, &out)
	case "brew":
		parseBrewArgs(args, &out)
	case "pip", "pip3":
		parsePipArgs(args, &out)
	case "uv":
		parseUVArgs(args, &out)
	case "pipx":
		parsePipxArgs(args, &out)
	default:
		return out
	}

	if !out.isInstallOp {
		return parsedCommand{}
	}

	// Scan all args for shared critical/high indicators (URLs, shell metacharacters, unsafe-perm, custom registries).
	scanCommonSecurityFlags(tool, args, &out)
	return out
}

func hasEarlyHelpOrVersion(args []string) bool {
	if len(args) == 0 {
		return true
	}
	first := strings.TrimSpace(args[0])
	switch first {
	case "--version", "-v", "-V", "--help", "-h", "help":
		return true
	}
	// If all args are just help/version flags, treat as non-install.
	hasPositional := false
	hasHelp := false
	for _, a := range args {
		t := strings.TrimSpace(a)
		if t == "--version" || t == "-V" || t == "--help" || t == "-h" {
			hasHelp = true
			continue
		}
		if !strings.HasPrefix(t, "-") {
			hasPositional = true
			break
		}
	}
	return hasHelp && !hasPositional
}

func parseNPXArgs(args []string, out *parsedCommand) {
	var explicitPkgs []string
	var positional []string
	skipNext := false
	consumePkgNext := false

	for _, raw := range args {
		a := strings.TrimSpace(raw)
		if a == "" {
			continue
		}
		if consumePkgNext {
			explicitPkgs = append(explicitPkgs, a)
			consumePkgNext = false
			continue
		}
		if skipNext {
			skipNext = false
			continue
		}
		if a == "--" {
			continue
		}
		if a == "-p" || a == "--package" {
			consumePkgNext = true
			continue
		}
		if strings.HasPrefix(a, "--package=") {
			explicitPkgs = append(explicitPkgs, strings.TrimPrefix(a, "--package="))
			continue
		}
		if strings.HasPrefix(a, "-p=") {
			explicitPkgs = append(explicitPkgs, strings.TrimPrefix(a, "-p="))
			continue
		}
		if a == "-c" || a == "--call" || a == "--node-options" || a == "--userconfig" || a == "--cache" || a == "--registry" {
			skipNext = true
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		positional = append(positional, a)
	}

	if len(explicitPkgs) > 0 {
		out.packages = append(out.packages, explicitPkgs...)
	} else if len(positional) > 0 {
		out.packages = append(out.packages, positional[0])
	}
}

func parseUVXArgs(args []string, out *parsedCommand) {
	var fromPkg string
	var positional []string
	skipNext := false
	consumeFromNext := false

	for _, raw := range args {
		a := strings.TrimSpace(raw)
		if a == "" {
			continue
		}
		if consumeFromNext {
			fromPkg = a
			consumeFromNext = false
			continue
		}
		if skipNext {
			skipNext = false
			continue
		}
		if a == "--" {
			continue
		}
		if a == "--from" {
			consumeFromNext = true
			continue
		}
		if strings.HasPrefix(a, "--from=") {
			fromPkg = strings.TrimPrefix(a, "--from=")
			continue
		}
		if a == "--with" || a == "--with-editable" || a == "--python" || a == "-p" ||
			a == "--index-url" || a == "--default-index" || a == "--extra-index-url" ||
			a == "--index" || a == "--find-links" || a == "-f" ||
			a == "--constraints" || a == "-c" || a == "--overrides" || a == "--env-file" {
			skipNext = true
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		positional = append(positional, a)
	}

	if fromPkg != "" {
		out.packages = append(out.packages, fromPkg)
	} else if len(positional) > 0 {
		out.packages = append(out.packages, positional[0])
	}
}

func parseNodeManagerArgs(tool string, args []string, out *parsedCommand) {
	subIdx, sub := findSubcommand(args, map[string]bool{
		"--prefix": true, "-C": true, "--filter": true, "--registry": true, "--userconfig": true, "--cache": true,
	})
	if sub == "" {
		return
	}

	switch sub {
	case "i", "install", "add", "isntall":
		out.isInstallOp = true
	case "dlx":
		if tool == "pnpm" {
			out.isInstallOp = true
			out.dynamicExec = true
		}
	case "exec", "x":
		if tool == "npm" {
			out.isInstallOp = true
			out.dynamicExec = true
		}
	case "create", "init":
		out.isInstallOp = true
		out.dynamicExec = true
	default:
		return
	}

	rest := args[subIdx+1:]
	for _, a := range rest {
		t := strings.TrimSpace(a)
		if t == "-g" || t == "--global" || t == "--location=global" {
			out.isGlobal = true
		}
	}
	// Also check global flags placed before subcommand (e.g. npm -g install foo).
	for _, a := range args[:subIdx] {
		t := strings.TrimSpace(a)
		if t == "-g" || t == "--global" || t == "--location=global" {
			out.isGlobal = true
		}
	}

	pkgs := collectPositionalArgs(rest, map[string]bool{
		"--registry": true, "--prefix": true, "--userconfig": true, "--cache": true, "--tag": true, "--filter": true,
	})
	out.packages = append(out.packages, pkgs...)
	if (sub == "i" || sub == "install") && len(out.packages) == 0 {
		out.bareJSInstall = true
	}
}

func parseYarnArgs(args []string, out *parsedCommand) {
	subIdx, sub := findSubcommand(args, map[string]bool{"--cwd": true, "--registry": true})
	if sub == "" {
		return
	}

	rest := args[subIdx+1:]
	if sub == "global" {
		sub2Idx, sub2 := findSubcommand(rest, map[string]bool{"--cwd": true, "--registry": true})
		if sub2 == "add" || sub2 == "install" {
			out.isInstallOp = true
			out.isGlobal = true
			out.packages = collectPositionalArgs(rest[sub2Idx+1:], map[string]bool{"--registry": true, "--cwd": true})
		}
		return
	}

	switch sub {
	case "add", "install", "create":
		out.isInstallOp = true
		if sub == "create" {
			out.dynamicExec = true
		}
	case "dlx":
		out.isInstallOp = true
		out.dynamicExec = true
	default:
		return
	}

	for _, a := range args {
		t := strings.TrimSpace(a)
		if t == "-g" || t == "--global" {
			out.isGlobal = true
		}
	}
	out.packages = collectPositionalArgs(rest, map[string]bool{"--registry": true, "--cwd": true})
	if sub == "install" && len(out.packages) == 0 {
		out.bareJSInstall = true
	}
}

func parseBunArgs(args []string, out *parsedCommand) {
	subIdx, sub := findSubcommand(args, map[string]bool{"--cwd": true, "--registry": true})
	if sub == "" {
		return
	}

	switch sub {
	case "add", "i", "install":
		out.isInstallOp = true
	case "x", "create":
		out.isInstallOp = true
		out.dynamicExec = true
	default:
		return
	}

	for _, a := range args {
		t := strings.TrimSpace(a)
		if t == "-g" || t == "--global" {
			out.isGlobal = true
		}
	}
	out.packages = collectPositionalArgs(args[subIdx+1:], map[string]bool{"--registry": true, "--cwd": true})
	if (sub == "i" || sub == "install") && len(out.packages) == 0 {
		out.bareJSInstall = true
	}
}

func parseBrewArgs(args []string, out *parsedCommand) {
	subIdx, sub := findSubcommand(args, nil)
	if sub != "install" && sub != "reinstall" {
		return
	}
	out.isInstallOp = true
	out.isGlobal = true
	out.packages = collectPositionalArgs(args[subIdx+1:], nil)
}

func parsePipArgs(args []string, out *parsedCommand) {
	subIdx, sub := findSubcommand(args, map[string]bool{
		"-i": true, "--index-url": true, "--extra-index-url": true, "--trusted-host": true, "--cache-dir": true,
	})
	if sub != "install" {
		return
	}
	out.isInstallOp = true

	rest := args[subIdx+1:]
	for _, a := range rest {
		t := strings.TrimSpace(a)
		if t == "--break-system-packages" || t == "--system" {
			out.isGlobal = true
		}
	}
	out.packages = collectPositionalArgs(rest, map[string]bool{
		"-r": true, "--requirement": true,
		"-c": true, "--constraint": true,
		"-i": true, "--index-url": true, "--extra-index-url": true,
		"-f": true, "--find-links": true,
		"-t": true, "--target": true,
		"--prefix": true, "--root": true, "--platform": true,
		"--python-version": true, "--implementation": true, "--abi": true,
		"--cache-dir": true, "--trusted-host": true,
	})
}

func parseUVArgs(args []string, out *parsedCommand) {
	subIdx, sub := findSubcommand(args, map[string]bool{
		"--directory": true, "--project": true, "--python": true, "-p": true, "--index-url": true, "--default-index": true,
	})
	if sub == "" {
		return
	}
	rest := args[subIdx+1:]

	switch sub {
	case "add":
		out.isInstallOp = true
		out.packages = collectPositionalArgs(rest, map[string]bool{
			"-r": true, "--requirement": true, "--index": true, "--index-url": true, "--default-index": true, "--extra-index-url": true, "--python": true, "-p": true,
		})
	case "tool":
		sub2Idx, sub2 := findSubcommand(rest, nil)
		if sub2 == "install" {
			out.isInstallOp = true
			out.isGlobal = true
			out.packages = collectPositionalArgs(rest[sub2Idx+1:], map[string]bool{
				"--from": true, "--with": true, "--python": true, "-p": true, "--index-url": true, "--default-index": true, "--extra-index-url": true,
			})
		} else if sub2 == "run" {
			out.isInstallOp = true
			out.dynamicExec = true
			parseUVXArgs(rest[sub2Idx+1:], out)
		}
	case "pip":
		sub2Idx, sub2 := findSubcommand(rest, nil)
		if sub2 == "install" {
			out.isInstallOp = true
			pipRest := rest[sub2Idx+1:]
			for _, a := range pipRest {
				if strings.TrimSpace(a) == "--system" || strings.TrimSpace(a) == "--break-system-packages" {
					out.isGlobal = true
				}
			}
			out.packages = collectPositionalArgs(pipRest, map[string]bool{
				"-r": true, "--requirement": true, "-c": true, "--constraint": true,
				"-i": true, "--index-url": true, "--default-index": true, "--extra-index-url": true,
				"--python": true, "-p": true, "--target": true, "-t": true,
			})
		}
	}
}

func parsePipxArgs(args []string, out *parsedCommand) {
	subIdx, sub := findSubcommand(args, nil)
	switch sub {
	case "install", "inject":
		out.isInstallOp = true
		out.isGlobal = true
		out.packages = collectPositionalArgs(args[subIdx+1:], map[string]bool{
			"--python": true, "--index-url": true, "-i": true, "--pip-args": true,
		})
	case "run":
		out.isInstallOp = true
		out.dynamicExec = true
		out.packages = collectPositionalArgs(args[subIdx+1:], map[string]bool{
			"--spec": true, "--python": true, "--index-url": true, "-i": true, "--pip-args": true,
		})
	}
}

func findSubcommand(args []string, flagsWithVal map[string]bool) (int, string) {
	skipNext := false
	for i, raw := range args {
		a := strings.TrimSpace(raw)
		if a == "" {
			continue
		}
		if skipNext {
			skipNext = false
			continue
		}
		if a == "--" {
			if i+1 < len(args) {
				return i + 1, strings.ToLower(strings.TrimSpace(args[i+1]))
			}
			return -1, ""
		}
		if strings.HasPrefix(a, "-") {
			if flagsWithVal != nil && flagsWithVal[a] {
				skipNext = true
			}
			continue
		}
		return i, strings.ToLower(a)
	}
	return -1, ""
}

func collectPositionalArgs(args []string, flagsWithVal map[string]bool) []string {
	var out []string
	skipNext := false
	afterDoubleDash := false

	for _, raw := range args {
		a := strings.TrimSpace(raw)
		if a == "" {
			continue
		}
		if skipNext {
			skipNext = false
			continue
		}
		if !afterDoubleDash && a == "--" {
			afterDoubleDash = true
			continue
		}
		if !afterDoubleDash && strings.HasPrefix(a, "-") {
			if flagsWithVal != nil && flagsWithVal[a] {
				skipNext = true
			}
			continue
		}
		out = append(out, a)
	}
	return out
}

func scanCommonSecurityFlags(tool string, args []string, out *parsedCommand) {
	for i := 0; i < len(args); i++ {
		raw := strings.TrimSpace(args[i])
		if raw == "" {
			continue
		}
		lower := strings.ToLower(raw)

		if lower == "--ignore-scripts" {
			out.ignoreScripts = true
		}
		if lower == "--unsafe-perm" || strings.HasPrefix(lower, "--unsafe-perm=true") || strings.HasPrefix(lower, "--unsafe-perm=1") {
			out.unsafePerm = true
		}
		if containsShellMetachar(raw) {
			out.hasShellMeta = true
		}

		// Custom registry / index flags.
		if regVal, ok := extractFlagValue(args, &i, "--registry", "--index-url", "--extra-index-url", "--default-index", "-i"); ok {
			if isCustomRegistryURL(tool, regVal) {
				out.customRegistries = append(out.customRegistries, regVal)
			}
			continue
		}

		if !strings.HasPrefix(raw, "-") && isRemoteOrArchiveTarget(raw) {
			out.remoteTargets = append(out.remoteTargets, raw)
		}
	}
}

func extractFlagValue(args []string, idx *int, flags ...string) (string, bool) {
	cur := strings.TrimSpace(args[*idx])
	lower := strings.ToLower(cur)
	for _, f := range flags {
		if lower == f {
			if *idx+1 < len(args) {
				*idx++
				return strings.TrimSpace(args[*idx]), true
			}
			return "", false
		}
		if strings.HasPrefix(lower, f+"=") {
			return strings.TrimSpace(cur[len(f)+1:]), true
		}
	}
	return "", false
}

func isCustomRegistryURL(tool, rawURL string) bool {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		// Non-standard value or missing host -> treat as suspicious custom source.
		return true
	}
	host := strings.ToLower(u.Hostname())
	if !officialRegistryHosts[host] {
		return true
	}
	// Ensure npm isn't pointed at pypi or vice versa if someone tries weird stuff, though both are official.
	_ = tool
	return false
}

func isRemoteOrArchiveTarget(arg string) bool {
	lower := strings.ToLower(strings.TrimSpace(arg))
	prefixes := []string{
		"http://", "https://", "git+http://", "git+https://", "git+ssh://",
		"git://", "ssh://", "ftp://", "github:", "gitlab:", "bitbucket:",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	archiveSuffixes := []string{".tgz", ".tar.gz", ".tar.bz2", ".tar.xz", ".zip", ".whl"}
	for _, suf := range archiveSuffixes {
		if strings.HasSuffix(lower, suf) {
			return true
		}
	}
	return false
}

func containsShellMetachar(arg string) bool {
	// Check for pipe/chain/subshell injection patterns embedded in an argument.
	tokens := []string{"|", "&&", "||", ";", "$(", "`"}
	for _, tok := range tokens {
		if strings.Contains(arg, tok) {
			return true
		}
	}
	return false
}

func findUnpinnedPackages(tool string, pkgs []string) []string {
	var unpinned []string
	for _, pkg := range pkgs {
		if !isPackageVersionPinned(tool, pkg) {
			unpinned = append(unpinned, pkg)
		}
	}
	return unpinned
}

func isPackageVersionPinned(tool, pkg string) bool {
	trimmed := strings.TrimSpace(pkg)
	if trimmed == "" || isRemoteOrArchiveTarget(trimmed) {
		return false
	}

	switch tool {
	case "uvx", "uv", "pipx":
		// Python tools pin via == or @ (e.g. ruff==0.6.0, mcp==1.2.0, tool@1.0.0).
		if strings.Contains(trimmed, "==") {
			return true
		}
		if idx := strings.LastIndex(trimmed, "@"); idx > 0 && idx < len(trimmed)-1 {
			ver := strings.ToLower(trimmed[idx+1:])
			return ver != "latest"
		}
		return false
	default:
		// JS ecosystem (npx, pnpm dlx, yarn dlx, bun x): @version after optional @scope/.
		namePart := trimmed
		if strings.HasPrefix(namePart, "@") {
			slash := strings.Index(namePart, "/")
			if slash < 0 {
				return false
			}
			rest := namePart[slash+1:]
			at := strings.LastIndex(rest, "@")
			if at <= 0 || at == len(rest)-1 {
				return false
			}
			ver := strings.ToLower(rest[at+1:])
			return isConcreteVersionTag(ver)
		}
		at := strings.LastIndex(namePart, "@")
		if at <= 0 || at == len(namePart)-1 {
			return false
		}
		ver := strings.ToLower(namePart[at+1:])
		return isConcreteVersionTag(ver)
	}
}

func isConcreteVersionTag(ver string) bool {
	switch ver {
	case "", "latest", "next", "canary", "beta", "alpha", "dev", "nightly", "tag":
		return false
	default:
		return true
	}
}

func detectPackageJSONInstallHooks(workingDir string) []string {
	pkgPath := filepath.Join(workingDir, "package.json")
	data, err := os.ReadFile(pkgPath)
	if err != nil {
		return nil
	}
	var parsed struct {
		Scripts map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil || len(parsed.Scripts) == 0 {
		return nil
	}
	var found []string
	for _, key := range []string{"preinstall", "install", "postinstall"} {
		if val := strings.TrimSpace(parsed.Scripts[key]); val != "" {
			found = append(found, key)
		}
	}
	return found
}

func detectTyposquat(pkgSpec string) (string, bool) {
	if isRemoteOrArchiveTarget(pkgSpec) || strings.HasPrefix(pkgSpec, ".") || strings.HasPrefix(pkgSpec, "/") {
		return "", false
	}
	name := normalizePackageBaseName(pkgSpec)
	if len(name) < 4 {
		return "", false
	}
	// Exact match with a popular package is legitimate, not typosquatting.
	for _, pop := range popularPackages {
		if name == pop {
			return "", false
		}
	}
	for _, pop := range popularPackages {
		if len(pop) < 4 {
			continue
		}
		if levenshteinDistance(name, pop) == 1 || isAdjacentSwap(name, pop) {
			return pop, true
		}
	}
	return "", false
}

func normalizePackageBaseName(spec string) string {
	s := strings.ToLower(strings.TrimSpace(spec))
	// Strip Python extras like pkg[standard]
	if idx := strings.Index(s, "["); idx > 0 {
		s = s[:idx]
	}
	// Strip Python version operators
	for _, op := range []string{"===", "==", "!=", "~=", ">=", "<=", ">", "<"} {
		if idx := strings.Index(s, op); idx > 0 {
			s = s[:idx]
		}
	}
	// Handle scoped JS packages @scope/pkg@1.0.0 -> check bare pkg name after slash
	if strings.HasPrefix(s, "@") {
		if slash := strings.Index(s, "/"); slash > 0 && slash < len(s)-1 {
			s = s[slash+1:]
		}
	}
	if at := strings.LastIndex(s, "@"); at > 0 {
		s = s[:at]
	}
	return strings.TrimSpace(s)
}

func levenshteinDistance(a, b string) int {
	ra := []rune(a)
	rb := []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	prev := make([]int, lb+1)
	curr := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		prev[j] = j
	}
	for i := 1; i <= la; i++ {
		curr[0] = i
		for j := 1; j <= lb; j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			del := prev[j] + 1
			ins := curr[j-1] + 1
			sub := prev[j-1] + cost
			m := del
			if ins < m {
				m = ins
			}
			if sub < m {
				m = sub
			}
			curr[j] = m
		}
		prev, curr = curr, prev
	}
	return prev[lb]
}

func isAdjacentSwap(a, b string) bool {
	ra := []rune(a)
	rb := []rune(b)
	if len(ra) != len(rb) || len(ra) < 2 {
		return false
	}
	diffs := make([]int, 0, 3)
	for i := 0; i < len(ra); i++ {
		if ra[i] != rb[i] {
			diffs = append(diffs, i)
			if len(diffs) > 2 {
				return false
			}
		}
	}
	if len(diffs) != 2 {
		return false
	}
	i, j := diffs[0], diffs[1]
	return j == i+1 && ra[i] == rb[j] && ra[j] == rb[i]
}

func riskRank(level model.RiskLevel) int {
	switch level {
	case model.RiskCritical:
		return 4
	case model.RiskHigh:
		return 3
	case model.RiskMedium:
		return 2
	case model.RiskLow:
		return 1
	default:
		return 0
	}
}
